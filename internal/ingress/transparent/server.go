// Package transparent accepts IPv4 TCP flows intercepted by TPROXY.
package transparent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"ssh-gate/internal/config"
	"ssh-gate/internal/gateway"
	"ssh-gate/internal/ingress/relay"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/session"
	"ssh-gate/internal/upstream"
)

type Guard interface {
	relay.ReleaseGuard
	Acquire(netip.Addr) (session.ID, session.Principal, session.Lease, context.Context, func(), error)
	Lookup(session.Lease, netip.Addr, time.Time) string
}

type server struct {
	cfg      config.Ingress
	opener   gateway.Opener
	guard    Guard
	networks func() ([]netip.Prefix, error)
	active   atomic.Int32
}

func Start(ctx context.Context, cfg config.Ingress, opener gateway.Opener, guard Guard) (lifecycle.Instance, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opener == nil {
		return nil, errors.New("missing transparent opener")
	}
	if cfg.Pool.IsValid() != (guard != nil) {
		return nil, errors.New("transparent guard required only for a managed VPN pool")
	}
	addr, err := netip.ParseAddrPort(cfg.Listen)
	if err != nil || addr.Addr() != netip.IPv4Unspecified() || addr.Port() == 0 {
		return nil, fmt.Errorf("transparent listen %q: expected 0.0.0.0:port", cfg.Listen)
	}
	if len(cfg.AllowedClients) == 0 {
		return nil, errors.New("transparent allowed_clients is empty")
	}
	for _, p := range cfg.AllowedClients {
		if !p.IsValid() || !p.Addr().Is4() || p.Masked().Addr().IsUnspecified() {
			return nil, fmt.Errorf("transparent allowed_clients: invalid IPv4 network %s", p)
		}
	}
	for _, p := range cfg.DeniedDestinations {
		if !p.IsValid() || !p.Addr().Is4() {
			return nil, fmt.Errorf("transparent denied_destinations: invalid IPv4 network %s", p)
		}
	}
	if _, err := interfaceNetworks(); err != nil {
		return nil, fmt.Errorf("transparent interface networks: %w", err)
	}
	ln, err := listen(ctx, cfg.Listen)
	if err != nil {
		return nil, err
	}
	s := &server{cfg: cfg, opener: opener, guard: guard, networks: interfaceNetworks}
	reader := relay.NewTCPReader(ln.(*net.TCPListener), guard)
	return relay.ServeAdmitted(ctx, reader, s.admit), nil
}

func interfaceNetworks() ([]netip.Prefix, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var own []netip.Prefix
	for _, addr := range addrs {
		n, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP.To4())
		if !ok {
			continue
		}
		bits, width := n.Mask.Size()
		if bits == 0 || width != 32 {
			bits = 32
		}
		own = append(own, netip.PrefixFrom(ip, bits).Masked())
	}
	if len(own) == 0 {
		return nil, errors.New("no IPv4 interface addresses")
	}
	return own, nil
}

func endpoint(a net.Addr) netip.AddrPort {
	tcp, ok := a.(*net.TCPAddr)
	if !ok || tcp == nil || tcp.Port <= 0 || tcp.Port > 65535 || tcp.IP.To4() == nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(tcp.AddrPort().Addr().Unmap(), uint16(tcp.Port))
}

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func contains(networks []netip.Prefix, ip netip.Addr) bool {
	return slices.ContainsFunc(networks, func(n netip.Prefix) bool { return n.Contains(ip) })
}

func (s *server) allowed(src, dst netip.Addr) bool {
	if !contains(s.cfg.AllowedClients, src) || s.cfg.Pool.IsValid() && !s.cfg.Pool.Contains(src) {
		return false
	}
	return dst.IsGlobalUnicast() && !dst.IsPrivate() && !contains(reserved, dst) &&
		!s.cfg.Pool.Contains(dst) && !contains(s.cfg.DeniedDestinations, dst)
}

func (s *server) admit(ctx context.Context, client upstream.Conn) func() {
	// Only the accept loop adds clients. Bind the lease here, before the
	// worker can wait for an interface snapshot or read application data.
	const maxConnections = 256
	if s.active.Load() >= maxConnections || ctx.Err() != nil {
		return nil
	}
	src, dst := endpoint(client.RemoteAddr()), endpoint(client.LocalAddr())
	if !s.allowed(src.Addr(), dst.Addr()) {
		return nil
	}

	req := gateway.Request{
		Ingress: s.cfg.Name, Protocol: "transparent", Source: src,
		Target: gateway.Target{Fixed: true, IP: dst.Addr(), Port: dst.Port()},
	}
	var lease session.Lease
	var release func()
	leaseCtx := ctx
	if s.guard != nil {
		id, principal, acquired, live, done, err := s.guard.Acquire(src.Addr())
		if err != nil {
			return nil
		}
		if live.Err() != nil || ctx.Err() != nil || acquired.IP != src.Addr() {
			client.Close()
			done()
			return nil
		}
		lease, leaseCtx, release = acquired, live, done
		req.Session, req.Principal = id, &principal
	}
	s.active.Add(1)
	return func() {
		defer s.active.Add(-1)
		if release != nil {
			defer release()
			defer client.Close()
			var cancel context.CancelFunc
			ctx, cancel = context.WithCancel(ctx)
			defer cancel()
			defer context.AfterFunc(leaseCtx, cancel)()
			defer context.AfterFunc(ctx, func() { client.Close() })()
		}
		if ctx.Err() != nil || leaseCtx.Err() != nil {
			return
		}
		// Host subnets can change while the listener is running.
		own, err := s.networks()
		if err != nil || len(own) == 0 || contains(own, dst.Addr()) || ctx.Err() != nil || leaseCtx.Err() != nil {
			return
		}
		s.forward(ctx, client, req, lease, leaseCtx)
	}
}

func (s *server) forward(ctx context.Context, client upstream.Conn, req gateway.Request, lease session.Lease, leaseCtx context.Context) {
	name, prefix, err := sniff(client)
	if err != nil || ctx.Err() != nil || leaseCtx.Err() != nil {
		return
	}
	if name != "" {
		req.Target.Hint, req.Target.Origin = name, "sni"
	} else if s.guard != nil {
		if hint := s.guard.Lookup(lease, req.Target.IP, time.Now()); hint != "" {
			req.Target.Hint, req.Target.Origin = hint, "dns"
		}
	}
	// A revocation during Lookup can precede its AfterFunc callback.
	if ctx.Err() != nil || leaseCtx.Err() != nil {
		return
	}
	result, err := s.opener.Open(ctx, req)
	if err != nil || result.Conn == nil || ctx.Err() != nil || leaseCtx.Err() != nil {
		if result.Conn != nil {
			result.Conn.Close()
		}
		return
	}
	// Replay inside Copy so a blocked prefix write is also cancellable.
	replay := &replayConn{Conn: client, input: io.MultiReader(bytes.NewReader(prefix), client)}
	relay.Copy(ctx, replay, result.Conn)
}

type replayConn struct {
	upstream.Conn
	input io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) { return c.input.Read(p) }
