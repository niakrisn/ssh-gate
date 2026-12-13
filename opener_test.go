package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fallbackDialer records every logical dial target. A dial to failTo is
// refused; any other target is redirected to redirect, so a successful Open
// returns a real connection without needing the fake public IPs to exist.
type fallbackDialer struct {
	failTo   string
	redirect string
	mu       sync.Mutex
	targets  []string
}

func (f *fallbackDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	f.mu.Lock()
	f.targets = append(f.targets, addr)
	f.mu.Unlock()
	if addr == f.failTo || f.failTo == "*" {
		return nil, errors.New("stub: connection refused")
	}
	return (&net.Dialer{}).DialContext(ctx, network, f.redirect)
}

func (f *fallbackDialer) Connected() bool { return true }
func (f *fallbackDialer) stop()           {}

func (f *fallbackDialer) dialed() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.targets...)
}

// TestOpenFallsBackToNextAddress: a host with two A records where the first
// address is dead must still connect — Open dials down the resolved list
// until one succeeds instead of failing on the first. (On v0.1.0 Open dialed
// only the picked address, so a stale first A record killed the connect.)
func TestOpenFallsBackToNextAddress(t *testing.T) {
	// Stand-in endpoint the redirected (successful) dial connects to.
	accept, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listener: %v", err)
	}
	defer accept.Close()

	fake := startFakeDoHServer(t, func(name, qtype string) dohAnswer {
		if name == "two.example" && qtype == "A" {
			return dohAnswer{status: 0, a: []string{"203.0.113.1", "203.0.113.2"}}
		}
		return dohAnswer{status: 0}
	})
	rules, err := NewRuleEngine(nil)
	if err != nil {
		t.Fatalf("NewRuleEngine: %v", err)
	}
	d, b := setBootstrap(t, fake)
	rules.SetDOH(b.addr, d)
	rules.dns.dohClient.Transport.(*http.Transport).TLSClientConfig = b.tls

	// Empty rules + public name → tunnel route; the stub dialer plays the
	// SSH tunnel: dead on the first A record, alive on the second.
	stub := &fallbackDialer{failTo: "203.0.113.1:443", redirect: accept.Addr().String()}
	o := &Opener{rules: rules, d: stub, family: FamilyBoth}

	conn, dst, route, _, err := o.Open(context.Background(), "127.0.0.1:1234", "tcp", "two.example", 443)
	if err != nil {
		t.Fatalf("Open: %v (dialed %v)", err, stub.dialed())
	}
	defer conn.Close()
	if route != RouteTunnel {
		t.Fatalf("route = %s, want tunnel", route)
	}
	if dst != "203.0.113.2" {
		t.Fatalf("dst = %s, want 203.0.113.2 (first address refused, second accepted)", dst)
	}
	got := stub.dialed()
	want := []string{"203.0.113.1:443", "203.0.113.2:443"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("dial targets = %v, want %v", got, want)
	}
}

// TestOpenRefusesPrivateViaTunnel: a tunnel-routed name whose answers are
// private or loopback must never reach the tunnel - the VPS would dial its
// own localhost, the cloud metadata service or the provider network. Public
// answers of the same name are still dialed.
func TestOpenRefusesPrivateViaTunnel(t *testing.T) {
	accept, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listener: %v", err)
	}
	defer accept.Close()

	fake := startFakeDoHServer(t, func(name, qtype string) dohAnswer {
		switch {
		case name == "rebind.example" && qtype == "A":
			return dohAnswer{a: []string{"169.254.169.254", "127.0.0.1", "0.0.0.0"}}
		case name == "rebind.example" && qtype == "AAAA":
			return dohAnswer{aaaa: []string{"fc00::1", "::ffff:10.0.0.1"}}
		case name == "mixed.example" && qtype == "A":
			return dohAnswer{a: []string{"127.0.0.1", "203.0.113.5"}}
		}
		return dohAnswer{status: 0}
	})
	rules, err := NewRuleEngine(nil)
	if err != nil {
		t.Fatalf("NewRuleEngine: %v", err)
	}
	d, b := setBootstrap(t, fake)
	rules.SetDOH(b.addr, d)
	rules.dns.dohClient.Transport.(*http.Transport).TLSClientConfig = b.tls

	stub := &fallbackDialer{redirect: accept.Addr().String()}
	o := &Opener{rules: rules, d: stub, family: FamilyBoth}

	if conn, _, _, _, err := o.Open(context.Background(), "127.0.0.1:1234", "socks5", "rebind.example", 80); err == nil {
		conn.Close()
		t.Fatal("Open(rebind.example) succeeded, want refusal")
	}
	if got := stub.dialed(); len(got) != 0 {
		t.Fatalf("tunnel dials for private-only answers: %v, want none", got)
	}

	conn, dst, _, _, err := o.Open(context.Background(), "127.0.0.1:1234", "socks5", "mixed.example", 80)
	if err != nil {
		t.Fatalf("Open(mixed.example): %v", err)
	}
	conn.Close()
	if dst != "203.0.113.5" {
		t.Fatalf("dst = %s, want the public address 203.0.113.5", dst)
	}
	if got := stub.dialed(); len(got) != 1 || got[0] != "203.0.113.5:80" {
		t.Fatalf("tunnel dials = %v, want only 203.0.113.5:80", got)
	}
}

// TestExplicitDirectRuleUsesLocalDNS: an explicit direct domain rule is
// classified before any pool is touched, so the name is resolved locally and
// the private answer is dialed directly.
func TestExplicitDirectRuleUsesLocalDNS(t *testing.T) {
	rules, err := NewRuleEngine([]string{"intranet.example"})
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	rules.dns.localLookup = func(context.Context, string) ([]net.IPAddr, error) {
		calls.Add(1)
		return []net.IPAddr{{IP: net.ParseIP("10.1.2.3")}}, nil
	}
	dst, err := (&Opener{rules: rules, d: &fallbackDialer{}, family: FamilyBoth}).prepare(context.Background(), "intranet.example", 443)
	if err != nil || dst.route != RouteDirect || dst.reason != "direct:intranet.example" {
		t.Fatalf("prepare=%+v err=%v", dst, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("local DNS calls=%d, want 1", calls.Load())
	}
}

func TestPrivateFromTunnelResolverRefused(t *testing.T) {
	f := startFakeDNSServer(t, func(string) (byte, netip.Addr) { return 0, netip.MustParseAddr("10.1.2.3") })
	rules, _ := tunnelServers(t, &channelDialer{}, f.addr)
	o := &Opener{rules: rules, d: &fallbackDialer{}, family: FamilyBoth}
	if dst, err := o.prepare(context.Background(), "rebind.example", 443); err == nil {
		t.Fatalf("prepare = %+v, want refusal", dst)
	}
}

// testEndpoint is a local listener that accepts and closes at once: the
// destination the stub dialers redirect to, so a successful Open needs no fake
// public IP to exist. It returns the redirect target and its port.
func testEndpoint(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listener: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	a := ln.Addr().(*net.TCPAddr)
	return a.String(), a.Port
}

// stubTunnel answers the tunnel resolvers in process and counts the lookups, so
// a policy check sees the remote resolver without a network round trip.
func stubTunnel(rules *RuleEngine, addrs []netip.Addr, err error) *atomic.Int64 {
	var calls atomic.Int64
	rules.dns.tunnelUp = func() bool { return true }
	rules.dns.tunnel = []*upstream{{name: "stub", lookup: func(context.Context, string) ([]netip.Addr, time.Time, error) {
		calls.Add(1)
		return addrs, time.Now(), err
	}}}
	return &calls
}

// stubLocal replaces the local resolver with one answer and counts the calls.
func stubLocal(rules *RuleEngine, ip string) *atomic.Int64 {
	var calls atomic.Int64
	rules.dns.localLookup = func(context.Context, string) ([]net.IPAddr, error) {
		calls.Add(1)
		return []net.IPAddr{{IP: net.ParseIP(ip)}}, nil
	}
	return &calls
}

// stubPools builds an SSH pool set whose every dial is redirected to endpoint:
// a tunnel connect succeeds and each pool records the targets it was asked to
// reach.
func stubPools(t *testing.T, endpoint string, ids ...string) (*sshDialerSet, map[string]*fallbackDialer) {
	t.Helper()
	set := &sshDialerSet{}
	dialers := make(map[string]*fallbackDialer, len(ids))
	for _, id := range ids {
		d := &fallbackDialer{redirect: endpoint}
		pool := newSSHTransportPool(d)
		pool.id = id
		set.pools = append(set.pools, pool)
		dialers[id] = d
	}
	return set, dialers
}

// poolProbeDialer plays one SSH server pool over a real tunnel DNS server: the
// resolver address is dialed for real, every other target is redirected, so the
// tunnel connect succeeds too. Each target is recorded, which tells the test
// which pool a request actually used.
type poolProbeDialer struct {
	dnsAddr  string
	redirect string
	mu       sync.Mutex
	targets  []string
}

func (d *poolProbeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.targets = append(d.targets, addr)
	d.mu.Unlock()
	target := d.redirect
	if addr == d.dnsAddr {
		target = addr
	}
	return (&net.Dialer{}).DialContext(ctx, network, target)
}

func (d *poolProbeDialer) Connected() bool { return true }
func (d *poolProbeDialer) stop()           {}

func (d *poolProbeDialer) dialed() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.targets...)
}

func (d *poolProbeDialer) count(want string) int {
	return countTarget(d.dialed(), want)
}

// countTarget counts one address in a recorded dial list.
func countTarget(targets []string, want string) int {
	n := 0
	for _, target := range targets {
		if target == want {
			n++
		}
	}
	return n
}

// TestOpenerClassifierPreservesResolverPolicy: the shared classifier must not
// change the Opener's DNS policy. The first decision uses the request name
// alone, so a name matched by a direct rule reaches neither the tunnel resolver
// nor an SSH pool; an ip: rule chosen by the tunnel answer switches the
// destination to local resolution exactly once and the tunnel answer never
// becomes the connect address; a forged local answer cannot pick the route;
// NXDOMAIN ends the request without a local retry. The tunnel lookup runs on
// the chosen pool and is cached for that server alone.
func TestOpenerClassifierPreservesResolverPolicy(t *testing.T) {
	const src = "192.0.2.7:5555"

	t.Run("direct name is decided before a pool is chosen", func(t *testing.T) {
		endpoint, port := testEndpoint(t)
		rules, err := NewRuleEngine([]string{"intranet.example"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(rules.Stop)
		remote := stubTunnel(rules, []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil)
		local := stubLocal(rules, "127.0.0.1")
		pools, dialers := stubPools(t, endpoint, "edge-a", "edge-b")
		o := &Opener{rules: rules, d: pools, family: FamilyBoth}

		conn, dst, route, reason, err := o.Open(context.Background(), src, "http", "intranet.example", port)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		conn.Close()
		if route != RouteDirect || reason != "direct:intranet.example" || dst != "127.0.0.1" {
			t.Fatalf("route=%s reason=%s dst=%s, want direct/direct:intranet.example/127.0.0.1", route, reason, dst)
		}
		if remote.Load() != 0 || local.Load() != 1 {
			t.Fatalf("lookups remote=%d local=%d, want 0/1", remote.Load(), local.Load())
		}
		for _, id := range []string{"edge-a", "edge-b"} {
			if got := dialers[id].dialed(); len(got) != 0 {
				t.Fatalf("%s dialed %v, want a direct name to skip every pool", id, got)
			}
		}
	})

	t.Run("ip rule from the tunnel answer resolves locally once", func(t *testing.T) {
		endpoint, port := testEndpoint(t)
		rules, err := NewRuleEngine([]string{"ip:203.0.113.0/24"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(rules.Stop)
		remote := stubTunnel(rules, []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil)
		local := stubLocal(rules, "127.0.0.1")
		pools, dialers := stubPools(t, endpoint, "edge-a", "edge-b")
		o := &Opener{rules: rules, d: pools, family: FamilyBoth}

		conn, dst, route, reason, err := o.Open(context.Background(), src, "socks5", "cdn.example", port)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		conn.Close()
		if route != RouteDirect || reason != "direct:ip:203.0.113.0/24" {
			t.Fatalf("route=%s reason=%s, want direct/direct:ip:203.0.113.0/24", route, reason)
		}
		// The tunnel answer only selected the rule; the connect address is the
		// local one.
		if dst != "127.0.0.1" {
			t.Fatalf("dst = %s, want the locally resolved 127.0.0.1", dst)
		}
		if remote.Load() != 1 || local.Load() != 1 {
			t.Fatalf("lookups remote=%d local=%d, want 1/1", remote.Load(), local.Load())
		}
		for _, id := range []string{"edge-a", "edge-b"} {
			if got := dialers[id].dialed(); len(got) != 0 {
				t.Fatalf("%s dialed %v, want the direct connect not to borrow a pool", id, got)
			}
		}
	})

	t.Run("local answer does not pick the route", func(t *testing.T) {
		endpoint, _ := testEndpoint(t)
		rules, err := NewRuleEngine([]string{"ip:10.0.0.0/8"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(rules.Stop)
		remote := stubTunnel(rules, []netip.Addr{netip.MustParseAddr("203.0.113.9")}, nil)
		// A local answer inside the ip: rule: if the first decision consulted
		// local DNS the name would silently go direct.
		local := stubLocal(rules, "10.9.9.9")
		pools, dialers := stubPools(t, endpoint, "edge-a", "edge-b")
		o := &Opener{rules: rules, d: pools, family: FamilyBoth}

		conn, dst, route, reason, err := o.Open(context.Background(), src, "socks5", "forged.example", 443)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		conn.Close()
		if route != RouteTunnel || reason != "fallback" || dst != "203.0.113.9" {
			t.Fatalf("route=%s reason=%s dst=%s, want tunnel/fallback/203.0.113.9", route, reason, dst)
		}
		if local.Load() != 0 {
			t.Fatalf("local resolver asked %d times, want a tunneled name kept off it", local.Load())
		}
		if remote.Load() != 1 {
			t.Fatalf("remote lookups = %d, want 1", remote.Load())
		}
		reached := countTarget(dialers["edge-a"].dialed(), "203.0.113.9:443") + countTarget(dialers["edge-b"].dialed(), "203.0.113.9:443")
		if reached != 1 {
			t.Fatalf("pool dials to 203.0.113.9:443 = %d, want 1", reached)
		}
	})

	t.Run("NXDOMAIN never retries locally", func(t *testing.T) {
		endpoint, port := testEndpoint(t)
		rules, err := NewRuleEngine(nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(rules.Stop)
		remote := stubTunnel(rules, nil, errNotFound)
		local := stubLocal(rules, "127.0.0.1")
		pools, dialers := stubPools(t, endpoint, "edge-a", "edge-b")
		o := &Opener{rules: rules, d: pools, family: FamilyBoth}

		conn, _, route, _, err := o.Open(context.Background(), src, "http", "missing.example", port)
		if conn != nil {
			conn.Close()
			t.Fatal("Open succeeded for NXDOMAIN")
		}
		if !errors.Is(err, errNotFound) {
			t.Fatalf("Open error = %v, want errNotFound", err)
		}
		if route != RouteTunnel {
			t.Fatalf("route = %s, want tunnel", route)
		}
		if local.Load() != 0 {
			t.Fatalf("local resolver asked %d times, want no local fallback after NXDOMAIN", local.Load())
		}
		// The definitive answer ends the request: the next pool is not asked.
		if remote.Load() != 1 {
			t.Fatalf("remote lookups = %d, want 1", remote.Load())
		}
		for _, id := range []string{"edge-a", "edge-b"} {
			if got := dialers[id].dialed(); len(got) != 0 {
				t.Fatalf("%s dialed %v after NXDOMAIN", id, got)
			}
		}
	})

	t.Run("tunnel lookup runs on the chosen pool and is cached per server", func(t *testing.T) {
		endpoint, _ := testEndpoint(t)
		resolver := startFakeDNSServer(t, func(string) (byte, netip.Addr) { return 0, netip.MustParseAddr("203.0.113.9") })
		rules, err := NewRuleEngine(nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(rules.Stop)
		set := &sshDialerSet{}
		probes := map[string]*poolProbeDialer{}
		for _, id := range []string{"edge-a", "edge-b"} {
			d := &poolProbeDialer{dnsAddr: resolver.addr, redirect: endpoint}
			pool := newSSHTransportPool(d)
			pool.id = id
			set.pools = append(set.pools, pool)
			probes[id] = d
		}
		rules.SetTunnelDNS([]string{resolver.addr}, set)
		o := &Opener{rules: rules, d: set, family: FamilyBoth}

		const host = "scoped.example"
		conn, dst, route, _, err := o.Open(context.Background(), src, "socks5", host, 443)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		conn.Close()
		if route != RouteTunnel || dst != "203.0.113.9" {
			t.Fatalf("route=%s dst=%s, want tunnel/203.0.113.9", route, dst)
		}

		chosen := set.selectPool(src, host, "")
		if chosen == nil {
			t.Fatal("no eligible SSH pool for the request")
		}
		other := "edge-a"
		if chosen.id == other {
			other = "edge-b"
		}
		if n := probes[chosen.id].count("203.0.113.9:443"); n != 1 {
			t.Fatalf("%s dialed the destination %d times, want 1", chosen.id, n)
		}
		// More than one connection is a property of the resolver exchange, not of
		// the route; what matters is which pool carried it.
		if n := probes[chosen.id].count(resolver.addr); n < 1 {
			t.Fatalf("%s dialed the tunnel resolver %d times, want the lookup on the chosen pool", chosen.id, n)
		}
		if got := probes[other].dialed(); len(got) != 0 {
			t.Fatalf("%s was touched by a request ranked onto %s: %v", other, chosen.id, got)
		}

		// The answer belongs to the chosen server's cache entry only, so a request
		// ranked onto the other server cannot reuse it, and no unscoped or local
		// entry was written for a tunneled name.
		rules.dns.mu.Lock()
		keys := make([]string, 0, len(rules.dns.cache))
		for k := range rules.dns.cache {
			keys = append(keys, k)
		}
		rules.dns.mu.Unlock()
		wantKey := "server:" + chosen.id + ":" + host
		if len(keys) != 1 || keys[0] != wantKey {
			t.Fatalf("DNS cache keys = %v, want only %q", keys, wantKey)
		}

		status := map[string]dnsServerStatus{}
		for _, s := range rules.DNSStatus().Servers {
			status[s.ServerID] = s
		}
		if got := status[chosen.id]; got.OK != 1 || got.Fail != 0 {
			t.Fatalf("%s resolver stats = ok %d fail %d, want 1/0", chosen.id, got.OK, got.Fail)
		}
		if got, ok := status[other]; !ok || got.OK != 0 || got.Fail != 0 {
			t.Fatalf("%s resolver stats = %+v (present=%v), want an untouched copy", other, got, ok)
		}
	})
}
