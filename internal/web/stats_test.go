package web

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ssh-gate/internal/accounting"
	"ssh-gate/internal/auth"
	"ssh-gate/internal/config"
	"ssh-gate/internal/monitoring"
	"ssh-gate/internal/session"
	"ssh-gate/internal/upstream"
	"ssh-gate/internal/vpn"
)

const statsDomain = "report.example"

func testPair(t *testing.T, name string, signer *tls.Certificate, purpose x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if signer == nil {
		c.BasicConstraintsValid, c.IsCA = true, true
		c.KeyUsage |= x509.KeyUsageCertSign
		signer = &tls.Certificate{Leaf: c, PrivateKey: key}
	} else {
		c.ExtKeyUsage = []x509.ExtKeyUsage{purpose}
	}
	der, err := x509.CreateCertificate(rand.Reader, c, signer.Leaf, &key.PublicKey, signer.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func TestVisibility(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if disabled, err := StartStats(ctx, config.Ingress{}, nil, nil, nil, "", nil); err != nil || disabled != nil {
		t.Fatalf("disabled: %v %v", disabled, err)
	}
	ca := testPair(t, "ca.example", nil, 0)
	server := testPair(t, statsDomain, &ca, x509.ExtKeyUsageServerAuth)
	dir := t.TempDir()
	serverDir := filepath.Join(dir, "office", "server")
	if err := os.MkdirAll(serverDir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(file, kind string, der []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(serverDir, file), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("web.crt", "CERTIFICATE", server.Leaf.Raw)
	write("ca.crt", "CERTIFICATE", ca.Leaf.Raw)
	der, err := x509.MarshalPKCS8PrivateKey(server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	write("web.key", "PRIVATE KEY", der)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Leaf)
	reg := session.NewRegistry()
	provider := auth.New(config.Provider{Name: "office", Admins: []string{"alex"}}, reg)
	reg.SetPermissions("other", []string{"alex"}, nil)
	var office []session.Principal
	issue := func(provider, user, device string) tls.Certificate {
		pair := testPair(t, device+".example", &ca, x509.ExtKeyUsageClientAuth)
		p := session.Principal{Provider: provider, User: user, Device: device, Fingerprint: sha256.Sum256(pair.Leaf.Raw)}
		if provider == "office" {
			office = append(office, p)
		} else {
			reg.Publish(provider, []session.Principal{p})
		}
		return pair
	}
	a := issue("office", "alex", "laptop")
	b := issue("office", "alex", "phone")
	ordinary := issue("office", "sam", "tablet")
	foreign := issue("other", "alex", "foreign")
	reg.Publish("office", office)

	// A wider synthetic pool includes the single loopback address on macOS.
	pool := netip.MustParsePrefix("126.0.0.0/7")
	gateway := pool.Addr().Next()
	cfg := config.Ingress{
		Type: "stats", Listen: netip.AddrPortFrom(gateway, 443).String(),
		Authentication: "office", Pool: pool, VPN: config.VPN{Gateway: gateway, StatsHost: statsDomain},
	}
	guard := vpn.NewGuard(7, pool, reg)
	lease := session.Lease{IP: netip.MustParseAddr("127.0.0.1"), Epoch: 7, Number: 1}
	var snapshot atomic.Pointer[monitoring.View]
	snapshot.Store(&monitoring.View{
		Ready: true, StartedAt: time.Now(), Sessions: []session.ID{"ike/7/1"},
		Upstreams: []upstream.Status{{Group: "east", Server: "one", Healthy: true}},
		Connections: accounting.Snapshot{
			Active: []accounting.Record{{
				Session: "ike/7/1", Host: "private.example", DstIP: "192.0.2.1",
				Proto: "transparent", BytesUp: 300, BytesDown: 450,
			}},
			History: []accounting.Record{},
		},
	})
	bad := cfg
	bad.Listen = "0.0.0.0:443"
	if _, err := startStats(ctx, bad, guard, provider, reg, dir, func() monitoring.View { return *snapshot.Load() }, func(netip.AddrPort) (*net.TCPListener, error) {
		t.Fatal("attempted to bind outside the VPN")
		return nil, nil
	}); err == nil {
		t.Fatal("accepted a non-gateway address")
	}
	var addr string
	service, err := startStats(ctx, cfg, guard, provider, reg, dir, func() monitoring.View { return *snapshot.Load() }, func(bind netip.AddrPort) (*net.TCPListener, error) {
		if bind.String() != cfg.Listen {
			t.Fatal(bind)
		}
		ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err == nil {
			addr = ln.Addr().String()
		}
		return ln, err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer service.ForceClose()
	connect := func(certs ...tls.Certificate) (*tls.Conn, error) {
		dialer := net.Dialer{Timeout: 2 * time.Second}
		conn, err := tls.DialWithDialer(&dialer, "tcp4", addr, &tls.Config{RootCAs: roots, ServerName: statsDomain, Certificates: certs})
		if err == nil {
			t.Cleanup(func() { conn.Close() })
			conn.SetDeadline(time.Now().Add(4 * time.Second))
		}
		return conn, err
	}
	if conn, err := connect(a); err == nil {
		t.Fatal("handshake without lease", conn)
	}
	principal, err := provider.Verify(ordinary.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	if err := guard.Bind(lease, "ike/7/1", principal, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	// Force the client to present a certificate from a different CA with
	// the same subject. TLS 1.2 reports rejection before Dial returns.
	oldCA := testPair(t, "ca.example", nil, 0)
	old := testPair(t, "laptop.example", &oldCA, x509.ExtKeyUsageClientAuth)
	if c, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp4", addr, &tls.Config{
		RootCAs: roots, ServerName: statsDomain, MaxVersion: tls.VersionTLS12,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &old, nil },
	}); err == nil {
		c.Close()
		t.Fatal("accepted old CA")
	}
	open := func(certs ...tls.Certificate) *tls.Conn {
		t.Helper()
		conn, err := connect(certs...)
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	req := func(conn *tls.Conn, method, path, host string, want int) string {
		t.Helper()
		if _, err := fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\n\r\n", method, path, host); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		buf, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s %s %s: %d %q %v", method, host, path, resp.StatusCode, buf, err)
		}
		if resp.Header.Get("Cache-Control") != "no-store" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatal(resp.Header)
		}
		return string(buf)
	}
	get := func(c *tls.Conn, p string, want int) string { t.Helper(); return req(c, "GET", p, statsDomain, want) }
	var audit strings.Builder
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&audit, nil)))
	defer slog.SetDefault(previous)
	public := open()
	for _, path := range []string{"/", "/peers", "/connections", "/stats.css", "/connections.js", "/stats.js"} {
		body := get(public, path, 200)
		if body == "" || strings.Contains(body, "ssh-gate") || strings.Contains(body, "niakrisn") || strings.Contains(body, ".innerHTML") {
			t.Fatal(path)
		}
	}
	get(public, "/unknown", 404)
	summary := req(public, "GET", "/api/stats/summary", statsDomain+":443", 200)
	if !strings.Contains(summary, `"vpn_peers":1`) || !strings.Contains(summary, `"active_connections":1`) {
		t.Fatal(summary)
	}
	for _, private := range []string{"private", "dst_ip", "192.0.2.1", "ike/", "sam", "tablet", "east", `"one"`, "127.0.0.1"} {
		if strings.Contains(summary, private) {
			t.Fatal(summary)
		}
	}
	for _, host := range []string{statsDomain + ".other", statsDomain + ":8443", "127.0.0.1", statsDomain + "."} {
		req(public, "GET", "/", host, 403)
	}
	req(public, "POST", "/api/stats/summary", statsDomain, 405)
	adminA, adminB := open(a), open(b)
	for _, path := range []string{"/api/admin/peers", "/api/admin/connections"} {
		for _, c := range []*tls.Conn{adminA, adminB} {
			get(c, path, 200)
		}
		for _, c := range []*tls.Conn{public, open(ordinary), open(foreign)} {
			if body := get(c, path, 403); body != "administrator certificate required\n" {
				t.Fatalf("unexpected denial response: %q", body)
			}
		}
		req(adminA, "DELETE", path, statsDomain, 405)
	}
	if s := get(adminB, "/api/admin/connections?proto=transparent&q=private", 200); !strings.Contains(s, "192.0.2.1") {
		t.Fatal(s)
	}
	if s := get(adminB, "/api/admin/peers", 200); !strings.Contains(s, "ike/7/1") || !strings.Contains(s, `"device":"tablet"`) || strings.Contains(s, "https/") {
		t.Fatal(s)
	}
	if s := get(public, "/api/stats/summary", 200); !strings.Contains(s, `"vpn_peers":1`) {
		t.Fatal(s)
	}
	reg.SetPermissions("office", nil, nil)
	get(adminB, "/api/admin/connections", 403)
	reg.SetPermissions("office", []string{"alex"}, nil)
	get(adminB, "/api/admin/connections", 200)
	suspended := reg.Suspend("office", "alex", "laptop")
	if len(suspended) != 1 {
		t.Fatal(suspended)
	}
	get(adminA, "/api/admin/connections", 403)
	if err := reg.Terminate(ctx, suspended[0]); err != nil {
		t.Fatal(err)
	}
	closed := func(c *tls.Conn) {
		t.Helper()
		c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
			t.Fatalf("connection still open: %v", err)
		}
	}
	closed(adminA)
	get(adminB, "/api/admin/connections", 200)
	get(open(a), "/api/admin/peers", 403)
	snapshot.Store(&monitoring.View{})
	get(adminB, "/api/admin/connections", 503)
	get(adminB, "/api/admin/peers", 503)
	snapshot.Store(&monitoring.View{Sessions: []session.ID{}, Connections: accounting.Snapshot{Active: []accounting.Record{}, History: []accounting.Record{}}})
	if s := get(adminB, "/api/admin/connections", 200); !strings.Contains(s, `"items":[]`) {
		t.Fatal(s)
	}
	if err := guard.Release(ctx, lease); err != nil {
		t.Fatal(err)
	}
	closed(adminB)
	closed(public)
	if ids := reg.List(); len(ids) != 0 {
		t.Fatal(ids)
	}
	if err := service.StopAccept(); err != nil {
		t.Fatal(err)
	}
	if err := service.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-service.Done(); err != nil {
		t.Fatal(err)
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	// Both admin URLs on the same connection should produce a single event.
	for reason, want := range map[string]int{"no_client_certificate": 1, "not_admin": 2, "inactive_device": 3} {
		if got := strings.Count(audit.String(), "reason="+reason); got != want {
			t.Errorf("%s: got %d log entries, want %d", reason, got, want)
		}
	}
	for _, line := range strings.Split(audit.String(), "\n") {
		if strings.Contains(line, "statistics admin access denied") {
			for _, private := range []string{statsDomain, "127.0.0.1", "/api/", "office", "alex", "sam", "tablet", "foreign"} {
				if strings.Contains(line, private) {
					t.Errorf("denial log includes %q", private)
				}
			}
		}
	}
}
