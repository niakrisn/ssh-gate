package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// pinnedDialer plays one SSH transport for the pinned tests: every logical dial
// target is recorded, successful dials are redirected to an endpoint that
// exists, and the transport can be made to refuse or to drop out of rotation
// while a connection already handed to the caller stays open.
type pinnedDialer struct {
	redirect string
	refuse   atomic.Bool
	live     atomic.Bool
	mu       sync.Mutex
	targets  []string
}

func newPinnedDialer(redirect string) *pinnedDialer {
	d := &pinnedDialer{redirect: redirect}
	d.live.Store(true)
	return d
}

func (d *pinnedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.targets = append(d.targets, addr)
	d.mu.Unlock()
	if d.refuse.Load() {
		return nil, errors.New("stub: destination refused")
	}
	return (&net.Dialer{}).DialContext(ctx, network, d.redirect)
}

func (d *pinnedDialer) Connected() bool { return d.live.Load() }
func (d *pinnedDialer) stop()           {}

func (d *pinnedDialer) dialed() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.targets...)
}

// pinnedPoolSet wires one transport into a one-server pool with the given quota.
func pinnedPoolSet(id string, d dialer, quota *serverQuota) *sshDialerSet {
	pool := newSSHTransportPool(d)
	pool.id, pool.quota = id, quota
	return &sshDialerSet{pools: []*sshTransportPool{pool}}
}

// pinnedRules builds an engine whose every resolver fails the test: the pinned
// path decides and connects from the packet destination alone, so a lookup here
// is already a policy violation.
func pinnedRules(t *testing.T, direct ...string) *RuleEngine {
	t.Helper()
	rules, err := NewRuleEngine(direct)
	if err != nil {
		t.Fatalf("NewRuleEngine: %v", err)
	}
	t.Cleanup(rules.Stop)
	rules.dns.localLookup = func(context.Context, string) ([]net.IPAddr, error) {
		t.Error("OpenPinned used the local resolver")
		return nil, errors.New("test: the local resolver must not run")
	}
	rules.dns.tunnelUp = func() bool { return true }
	rules.dns.tunnel = []*upstream{{name: "pinned", lookup: func(context.Context, string) ([]netip.Addr, time.Time, error) {
		t.Error("OpenPinned used the tunnel resolver")
		return nil, time.Time{}, errors.New("test: the tunnel resolver must not run")
	}}}
	return rules
}

// echoEndpoint is a real local destination: a pinned direct connection is proven
// by a completed round trip, not by recorded call arguments.
func echoEndpoint(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listener: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	a := ln.Addr().(*net.TCPAddr)
	return netip.AddrPortFrom(netip.MustParseAddr(a.IP.String()), uint16(a.Port))
}

// roundTrip checks the connection really carries the flow.
func roundTrip(t *testing.T, conn net.Conn) string {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if _, err := conn.Write([]byte("ping\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return strings.TrimSpace(line)
}

func TestOpenPinnedRejectsInvalidDestination(t *testing.T) {
	endpoint, _ := testEndpoint(t)
	d := newPinnedDialer(endpoint)
	o := &Opener{rules: pinnedRules(t), d: pinnedPoolSet("edge-a", d, nil)}
	for _, dst := range []netip.AddrPort{{}, netip.MustParseAddrPort("203.0.113.77:0")} {
		conn, _, _, _, err := o.OpenPinned(context.Background(), "192.0.2.7:5555", "transparent", dst, "", NameNone)
		if conn != nil {
			conn.Close()
		}
		if err == nil || len(d.dialed()) != 0 {
			t.Fatalf("OpenPinned(%v): err=%v, dial targets=%v; want rejection before dialing", dst, err, d.dialed())
		}
	}
}

// TestOpenPinnedNeverResolves: OpenPinned decides from the facts and dials the
// address it was given. Both resolvers fail the test on any call, a name from
// any source may only feed the rules, and the direct case is checked against a
// real local listener.
func TestOpenPinnedNeverResolves(t *testing.T) {
	const src = "192.0.2.7:5555"

	t.Run("direct destination is dialed as given", func(t *testing.T) {
		dst := echoEndpoint(t)
		// The SNI name matches a direct rule, but the packet address is loopback:
		// the address decides the reason, and the connect target is the listener -
		// not an address a resolver could have produced for that name.
		o := &Opener{rules: pinnedRules(t, "direct.example"), d: &sshDialerSet{}, family: FamilyBoth, dialTimeout: 2 * time.Second}
		conn, dialed, route, reason, err := o.OpenPinned(context.Background(), src, "http", dst, "direct.example", NameSNI)
		if err != nil {
			t.Fatalf("OpenPinned: %v", err)
		}
		defer conn.Close()
		if got := roundTrip(t, conn); got != "ping" {
			t.Fatalf("round trip = %q, want the echo of the pinned destination", got)
		}
		if route != RouteDirect || reason != "private" {
			t.Fatalf("route=%s reason=%s, want direct/private", route, reason)
		}
		if dialed != "127.0.0.1" {
			t.Fatalf("dialed = %s, want 127.0.0.1", dialed)
		}
	})

	t.Run("tunnel destination is dialed as given for every name source", func(t *testing.T) {
		endpoint, _ := testEndpoint(t)
		d := newPinnedDialer(endpoint)
		o := &Opener{rules: pinnedRules(t), d: pinnedPoolSet("edge-a", d, nil), family: FamilyBoth, dialTimeout: 2 * time.Second}
		dst := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.77"), 443)
		for _, name := range []struct {
			text   string
			source NameSource
		}{{"", NameNone}, {"elsewhere.example", NameSNI}, {"elsewhere.example", NameDNS}, {"elsewhere.example", NameSource(9)}} {
			conn, dialed, route, reason, err := o.OpenPinned(context.Background(), src, "http", dst, name.text, name.source)
			if err != nil {
				t.Fatalf("OpenPinned(%q/%v): %v", name.text, name.source, err)
			}
			if dialed != "203.0.113.77" || route != RouteTunnel || reason != "fallback" {
				conn.Close()
				t.Fatalf("OpenPinned(%q/%v) dialed=%s route=%s reason=%s, want 203.0.113.77/tunnel/fallback", name.text, name.source, dialed, route, reason)
			}
			conn.Close()
		}
		want := []string{"203.0.113.77:443", "203.0.113.77:443", "203.0.113.77:443", "203.0.113.77:443"}
		if got := d.dialed(); !slices.Equal(got, want) {
			t.Fatalf("pool dial targets = %v, want %v", got, want)
		}
	})
}

// TestOpenPinnedUsesOriginalDestination: the connect address and port come from
// dst only. The tunnel case reads the real direct-tcpip request the SSH server
// received, so the invariant is checked on the wire and not on wrapper arguments.
func TestOpenPinnedUsesOriginalDestination(t *testing.T) {
	const src = "192.0.2.7:5555"
	pinned := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.77"), 443)

	t.Run("the SSH channel opens to the pinned address", func(t *testing.T) {
		var (
			mu   sync.Mutex
			asks []string
		)
		sshAddr, signer := startTestSSHServerWithChannelHandler(t, "", true, func(open ssh.NewChannel) error {
			var dest struct {
				Host       string
				Port       uint32
				OriginHost string
				OriginPort uint32
			}
			if err := ssh.Unmarshal(open.ExtraData(), &dest); err != nil {
				t.Errorf("direct-tcpip data: %v", err)
			}
			mu.Lock()
			asks = append(asks, fmt.Sprintf("%s:%d", dest.Host, dest.Port))
			mu.Unlock()
			// The pinned address does not exist in the test network, just as an
			// unreachable target does not exist for the VPS. What the test reads is
			// the request the server received.
			return open.Reject(ssh.ConnectionFailed, "unreachable from the test server")
		})
		slot := &sshDialer{client: connectTestSSHClient(t, sshAddr, signer)}
		o := &Opener{rules: pinnedRules(t), d: pinnedPoolSet("edge-a", slot, nil), family: FamilyBoth, dialTimeout: 3 * time.Second, maxAttempts: 2}

		// "elsewhere.example" is what the client claims in SNI. A resolver would
		// answer another address for it, so any lookup fails the test, and the name
		// matches no rule: the flow stays tunneled.
		conn, dialed, route, reason, err := o.OpenPinned(context.Background(), src, "http", pinned, "elsewhere.example", NameSNI)
		if conn != nil {
			conn.Close()
			t.Fatal("OpenPinned succeeded against an unreachable destination")
		}
		if err == nil {
			t.Fatal("OpenPinned returned no error")
		}
		if route != RouteTunnel || reason != "fallback" {
			t.Fatalf("route=%s reason=%s, want tunnel/fallback", route, reason)
		}
		if dialed != "" {
			t.Fatalf("dialed = %s, want empty on failure", dialed)
		}
		mu.Lock()
		got := append([]string(nil), asks...)
		mu.Unlock()
		want := []string{"203.0.113.77:443"}
		if !slices.Equal(got, want) {
			t.Fatalf("direct-tcpip requests = %v, want %v: the channel must follow the packet address, not the name", got, want)
		}
	})

	t.Run("pools are ranked by the original address, not by the name", func(t *testing.T) {
		endpoint, _ := testEndpoint(t)
		a, b := newPinnedDialer(endpoint), newPinnedDialer(endpoint)
		poolA, poolB := newSSHTransportPool(a), newSSHTransportPool(b)
		poolA.id, poolB.id = "edge-a", "edge-b"
		set := &sshDialerSet{pools: []*sshTransportPool{poolA, poolB}}
		// The name matches no rule, so the flow is tunneled and the ranking picks the
		// server. Find a client for which ranking by address and ranking by name
		// disagree: the recorded dial then shows which key the pinned path used.
		const name = "elsewhere.example"
		o := &Opener{rules: pinnedRules(t), d: set, family: FamilyBoth, hashKey: "client_ip_destination", dialTimeout: 2 * time.Second, maxAttempts: 2}
		var client string
		for i := 1; i < 300 && client == ""; i++ {
			cand := fmt.Sprintf("192.0.2.%d:40000", i)
			byAddr := set.selectPool(cand, pinned.Addr().String(), o.hashKey)
			byName := set.selectPool(cand, name, o.hashKey)
			if byAddr != nil && byName != nil && byAddr.id != byName.id {
				client = cand
			}
		}
		if client == "" {
			t.Fatal("no client source separates the address key from the name key")
		}

		conn, dialed, route, _, err := o.OpenPinned(context.Background(), client, "http", pinned, name, NameSNI)
		if err != nil {
			t.Fatalf("OpenPinned: %v", err)
		}
		defer conn.Close()
		if route != RouteTunnel || dialed != "203.0.113.77" {
			t.Fatalf("route=%s dialed=%s, want tunnel/203.0.113.77", route, dialed)
		}
		want := set.selectPool(client, pinned.Addr().String(), o.hashKey).id
		if n := len(a.dialed()); (want == "edge-a") != (n == 1) {
			t.Fatalf("edge-a dials = %v, want the server ranked by the address (%s)", a.dialed(), want)
		}
		if n := len(b.dialed()); (want == "edge-b") != (n == 1) {
			t.Fatalf("edge-b dials = %v, want the server ranked by the address (%s)", b.dialed(), want)
		}
	})
}

// TestOpenPinnedQuotaAndFailureDoNotGoDirect: once the shared classifier chose
// the tunnel, the flow is not re-decided. No pool, an exhausted client-tunnel
// quota, a refused open and a cancelled request all end in an error, and the
// reserved slot comes back exactly once.
func TestOpenPinnedQuotaAndFailureDoNotGoDirect(t *testing.T) {
	const src = "192.0.2.7:5555"
	pinned := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.77"), 443)
	open := func(t *testing.T, set dialer, name string, source NameSource) (net.Conn, string, Route, string, error) {
		t.Helper()
		o := &Opener{rules: pinnedRules(t), d: set, family: FamilyBoth, hashKey: "client_ip_destination", dialTimeout: 2 * time.Second, maxAttempts: 2}
		return o.OpenPinned(context.Background(), src, "http", pinned, name, source)
	}

	t.Run("no eligible server is an error, never a direct dial", func(t *testing.T) {
		endpoint, _ := testEndpoint(t)
		down := newPinnedDialer(endpoint)
		down.live.Store(false)
		dead := newSSHTransportPool(down)
		dead.id = "edge-a"
		for name, set := range map[string]*sshDialerSet{
			"no servers":      {},
			"server not live": {pools: []*sshTransportPool{dead}},
		} {
			conn, dialed, route, reason, err := open(t, set, "elsewhere.example", NameSNI)
			if conn != nil || err == nil {
				t.Fatalf("%s: conn=%v err=%v, want a failure", name, conn, err)
			}
			if route != RouteTunnel || reason != "fallback" {
				t.Fatalf("%s: route=%s reason=%s, want tunnel/fallback", name, route, reason)
			}
			if dialed != "" {
				t.Fatalf("%s: dialed = %s, want empty", name, dialed)
			}
			if !strings.Contains(err.Error(), "no eligible SSH server") {
				t.Fatalf("%s: err = %v, want the missing-server failure", name, err)
			}
			if got := down.dialed(); len(got) != 0 {
				t.Fatalf("%s: transport dialed %v, want no dial at all", name, got)
			}
		}
	})

	t.Run("exhausted client-tunnel quota is an error", func(t *testing.T) {
		endpoint, _ := testEndpoint(t)
		quota := newServerQuota(1, 8, 8)
		held, err := quota.reserveTunnel()
		if err != nil {
			t.Fatal(err)
		}
		defer held()
		d := newPinnedDialer(endpoint)
		conn, _, route, _, err := open(t, pinnedPoolSet("edge-a", d, quota), "elsewhere.example", NameSNI)
		if conn != nil || err == nil {
			t.Fatalf("conn=%v err=%v, want the quota failure", conn, err)
		}
		if route != RouteTunnel {
			t.Fatalf("route = %s, want tunnel", route)
		}
		if !strings.Contains(err.Error(), "client tunnel limit reached") {
			t.Fatalf("err = %v, want the client-tunnel limit", err)
		}
		if len(quota.clientTunnels) != 1 {
			t.Fatalf("quota changed while refusing the request: %d", len(quota.clientTunnels))
		}
		if got := d.dialed(); len(got) != 0 {
			t.Fatalf("transport dialed %v, want the quota checked before any open", got)
		}
	})

	t.Run("a refused open releases the client tunnel slot", func(t *testing.T) {
		endpoint, _ := testEndpoint(t)
		quota := newServerQuota(2, 8, 8)
		d := newPinnedDialer(endpoint)
		d.refuse.Store(true)
		conn, _, route, reason, err := open(t, pinnedPoolSet("edge-a", d, quota), "elsewhere.example", NameSNI)
		if conn != nil || err == nil {
			t.Fatalf("conn=%v err=%v, want a failure", conn, err)
		}
		if route != RouteTunnel || reason != "fallback" {
			t.Fatalf("route=%s reason=%s, want tunnel/fallback", route, reason)
		}
		if len(quota.clientTunnels) != 0 {
			t.Fatalf("client tunnel slot leaked after a failed open: %d", len(quota.clientTunnels))
		}
		if got := d.dialed(); !slices.Equal(got, []string{"203.0.113.77:443"}) {
			t.Fatalf("pool dial targets = %v, want the pinned address once", got)
		}
	})

	t.Run("the slot returns on Close and a lost egress does not go direct", func(t *testing.T) {
		endpoint, _ := testEndpoint(t)
		quota := newServerQuota(2, 8, 8)
		d := newPinnedDialer(endpoint)
		o := &Opener{rules: pinnedRules(t), d: pinnedPoolSet("edge-a", d, quota), family: FamilyBoth, hashKey: "client_ip_destination", dialTimeout: 2 * time.Second, maxAttempts: 2}
		conn, dialed, route, _, err := o.OpenPinned(context.Background(), src, "http", pinned, "elsewhere.example", NameSNI)
		if err != nil {
			t.Fatalf("OpenPinned: %v", err)
		}
		if dialed != "203.0.113.77" || route != RouteTunnel {
			conn.Close()
			t.Fatalf("dialed=%s route=%s, want 203.0.113.77/tunnel", dialed, route)
		}
		if len(quota.clientTunnels) != 1 {
			t.Fatalf("client tunnel slot is not held by the open flow: %d", len(quota.clientTunnels))
		}

		// The egress disappears after the route was chosen. A new request has to
		// fail: it must not quietly re-decide and dial the same address directly.
		d.refuse.Store(true)
		d.live.Store(false)
		conn2, _, route2, _, err2 := o.OpenPinned(context.Background(), src, "http", pinned, "elsewhere.example", NameSNI)
		if conn2 != nil {
			conn2.Close()
			t.Fatal("OpenPinned succeeded after the SSH egress was lost")
		}
		if err2 == nil || route2 != RouteTunnel {
			t.Fatalf("err=%v route=%s after the egress was lost, want a tunnel failure", err2, route2)
		}
		if got := d.dialed(); !slices.Equal(got, []string{"203.0.113.77:443"}) {
			t.Fatalf("pool dial targets = %v, want only the first request", got)
		}

		conn.Close()
		if len(quota.clientTunnels) != 0 {
			t.Fatalf("client tunnel slot not released on Close: %d", len(quota.clientTunnels))
		}
	})

	t.Run("cancellation releases the client tunnel slot", func(t *testing.T) {
		quota := newServerQuota(1, 8, 8)
		stall := &stalledDestinationDialer{}
		o := &Opener{rules: pinnedRules(t), d: pinnedPoolSet("edge-a", stall, quota), family: FamilyBoth, hashKey: "client_ip_destination", dialTimeout: 30 * time.Second, maxAttempts: 2}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		time.AfterFunc(150*time.Millisecond, cancel)
		conn, _, route, _, err := o.OpenPinned(ctx, src, "http", pinned, "elsewhere.example", NameSNI)
		if conn != nil {
			conn.Close()
			t.Fatal("OpenPinned succeeded after the request was cancelled")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want the cancellation", err)
		}
		if route != RouteTunnel {
			t.Fatalf("route = %s, want tunnel", route)
		}
		if len(quota.clientTunnels) != 0 {
			t.Fatalf("client tunnel slot leaked after cancellation: %d", len(quota.clientTunnels))
		}
	})
}
