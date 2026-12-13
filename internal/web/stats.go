// Package web serves read-only HTTPS statistics inside the managed VPN.
package web

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"ssh-gate/internal/auth"
	"ssh-gate/internal/config"
	"ssh-gate/internal/ingress/relay"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/monitoring"
	"ssh-gate/internal/session"
	"ssh-gate/internal/vpn"
)

func StartStats(ctx context.Context, in config.Ingress, g *vpn.Guard, p *auth.Provider, r *session.Registry, pkiDir string, view func() monitoring.View) (lifecycle.Instance, error) {
	return startStats(ctx, in, g, p, r, pkiDir, view, func(addr netip.AddrPort) (*net.TCPListener, error) {
		return net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(addr))
	})
}

func startStats(ctx context.Context, in config.Ingress, g *vpn.Guard, p *auth.Provider, r *session.Registry, pkiDir string, view func() monitoring.View, listen func(netip.AddrPort) (*net.TCPListener, error)) (lifecycle.Instance, error) {
	if in.VPN.StatsHost == "" {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if g == nil || p == nil || r == nil || view == nil || in.Authentication == "" {
		return nil, errors.New("missing VPN statistics dependencies")
	}
	addr := netip.AddrPortFrom(in.VPN.Gateway, 443)
	if !in.VPN.Gateway.Is4() || in.VPN.Gateway.IsUnspecified() || in.VPN.Gateway != in.Pool.Addr().Next() || in.Listen != addr.String() {
		return nil, errors.New("statistics require the VPN gateway on port 443")
	}
	cfg, err := loadTLS(filepath.Join(pkiDir, in.Authentication, "server"), in.VPN.StatsHost)
	if err != nil {
		return nil, fmt.Errorf("statistics TLS: %w", err)
	}
	tcp, err := listen(addr)
	if err != nil {
		return nil, err
	}
	s := &statsListener{
		TCPReader: relay.NewTCPReader(tcp, g), guard: g, provider: p, registry: r, view: view,
		cfg: cfg, host: in.VPN.StatsHost, authentication: in.Authentication,
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(s.handle),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, bindingKey{}, binding(c))
		},
		ConnState: func(c net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				b := binding(c)
				b.cancelWatch()
				if b.admin != "" {
					r.End(b.admin)
				}
				b.release()
			}
		},
	}
	return monitoring.ServeHTTP(ctx, s, srv, s.Stop), nil
}

func loadTLS(dir, host string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "web.crt"), filepath.Join(dir, "web.key"))
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, errors.New("missing client CA")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: host}); err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert},
		ClientCAs: roots, ClientAuth: tls.VerifyClientCertIfGiven,
		SessionTicketsDisabled: true,
	}, nil
}

type statsListener struct {
	*relay.TCPReader
	cfg                  *tls.Config
	host, authentication string
	guard                *vpn.Guard
	provider             *auth.Provider
	registry             *session.Registry
	view                 func() monitoring.View
	serial               uint64 // owned by the accept loop
}

type bindingKey struct{}

// The client certificate and the VPN lease may belong to different devices.
type boundConn struct {
	net.Conn
	owner, admin session.ID
	denial       string
	logDenial    sync.Once
	lease        session.Lease
	live         context.Context
	cancelWatch  func() bool
	release      func()
}

func binding(c net.Conn) *boundConn { return c.(*tls.Conn).NetConn().(*boundConn) }

func (s *statsListener) Accept() (net.Conn, error) {
	for {
		c, err := s.TCPReader.Accept()
		if err != nil {
			return nil, err
		}
		ip := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()
		id, principal, lease, live, release, err := s.guard.Acquire(ip)
		if err != nil {
			_ = c.Close()
			continue
		}
		if principal.Provider != s.authentication {
			_ = c.Close()
			release()
			continue
		}
		b := &boundConn{Conn: c, owner: id, lease: lease, live: live, release: release}
		b.cancelWatch = context.AfterFunc(live, func() { _ = c.Close() })
		s.serial++
		tlsID := session.ID(fmt.Sprintf("https/%d/%d", lease.Epoch, s.serial))
		cfg := s.cfg.Clone()
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			if live.Err() != nil || !s.registry.Valid(id) {
				return errors.New("inactive VPN lease")
			}
			user, reason := s.admin(state)
			if reason != "" {
				b.denial = reason
				return nil // Only public pages and aggregate statistics.
			}
			err := s.registry.Register(tlsID, user, func(context.Context) error {
				err := c.Close()
				if errors.Is(err, net.ErrClosed) {
					return nil
				}
				return err
			})
			if err != nil {
				return err
			}
			b.admin = tlsID
			return nil
		}
		return tls.Server(b, cfg), nil
	}
}

// TLS verified the chain at handshake. Recheck its lifetime and current
// enrollment on each request, including requests on an idle connection.
func (s *statsListener) admin(state tls.ConnectionState) (session.Principal, string) {
	if len(state.PeerCertificates) == 0 {
		return session.Principal{}, "no_client_certificate"
	}
	now := time.Now()
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 {
			continue
		}
		valid := true
		for _, cert := range chain {
			if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
				valid = false
				break
			}
		}
		if valid {
			user, err := s.provider.Verify(chain[0])
			if err != nil || user.Provider != s.authentication {
				return session.Principal{}, "inactive_device"
			}
			if !user.Admin {
				return session.Principal{}, "not_admin"
			}
			return user, ""
		}
	}
	return session.Principal{}, "no_valid_chain"
}

func (s *statsListener) handle(w http.ResponseWriter, r *http.Request) {
	if !monitoring.ReadOnly(w, r) {
		return
	}
	b := r.Context().Value(bindingKey{}).(*boundConn)
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || b.lease.IP != remote.Addr() || b.live.Err() != nil || !s.registry.Valid(b.owner) ||
		(!strings.EqualFold(r.Host, s.host) && !strings.EqualFold(r.Host, s.host+":443")) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if b.admin != "" {
		if _, reason := s.admin(*r.TLS); reason != "" || !s.registry.Valid(b.admin) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
	}
	switch r.URL.Path {
	case "/api/stats/summary":
		s.summary(w, s.view())
	case "/api/admin/peers", "/api/admin/connections":
		if b.admin == "" {
			b.logDenial.Do(func() {
				slog.Info("statistics admin access denied", "reason", b.denial)
			})
			http.Error(w, "administrator certificate required", http.StatusForbidden)
			return
		}
		v := s.view()
		if r.URL.Path == "/api/admin/peers" {
			if v.Sessions == nil {
				http.Error(w, "sessions unavailable", http.StatusServiceUnavailable)
				return
			}
			monitoring.WriteJSON(w, map[string]any{"items": s.guard.Peers()})
			return
		}
		monitoring.Connections(w, r, v.Connections)
	default:
		statsUI(w, r)
	}
}

func (s *statsListener) summary(w http.ResponseWriter, v monitoring.View) {
	// Explicit allowlist. Never serialize records, peer identities or errors here.
	summary := map[string]any{
		"ready": v.Ready, "uptime_s": v.Uptime(), "vpn_peers": nil,
		"active_connections": nil, "vpn_connections": nil, "ssh_connected": nil, "ssh_servers": nil,
	}
	if v.Sessions != nil {
		summary["vpn_peers"] = len(s.guard.Peers())
	}
	if v.Upstreams != nil {
		servers := 0
		for _, server := range v.Upstreams {
			if server.Server != "" {
				servers++
			}
		}
		summary["ssh_servers"] = servers
		summary["ssh_connected"] = v.SSHConnected()
	}
	if v.Connections.Active != nil {
		vpnCount := 0
		for _, c := range v.Connections.Active {
			if c.Session != "" {
				vpnCount++
			}
		}
		summary["vpn_connections"] = vpnCount
		summary["active_connections"] = len(v.Connections.Active)
	}
	monitoring.WriteJSON(w, summary)
}
