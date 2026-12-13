package main

// T3 tests for the transparent entry: access policy, name selection, the
// pinned open and the relay. Everything here runs on plain local TCP: the
// entry reads the original destination from LocalAddr of the accepted socket,
// so a test wraps a real socket with the endpoints an intercepted flow
// reports. Routes go through the existing pinned-SSH fixtures; the resolvers
// inside those fixtures are booby-trapped, which is what proves that a name
// (SNI or DNS hint) never turns into an address.

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestInterfaceNetworksIncludesSubnet(t *testing.T) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	got, err := interfaceNetworks()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.To4() == nil {
			continue
		}
		ones, bits := ipn.Mask.Size()
		if bits != 32 || ones <= 0 || ones >= 32 {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP.To4())
		if !ok {
			t.Fatal("invalid IPv4 interface address")
		}
		want := netip.PrefixFrom(ip, ones).Masked()
		checked++
		if !slices.Contains(got, want) {
			t.Errorf("interface %s: network %s missing from %v", ipn, want, got)
		}
	}
	if checked == 0 {
		t.Skip("no IPv4 interface with a subnet mask")
	}
}

// transparentAcceptQueue hands real accepted sockets to the transparent serve
// loop at the moment the test chooses; after Close it behaves like a closed
// listener so the accept loop ends.
type transparentAcceptQueue struct {
	conns     chan net.Conn
	done      chan struct{}
	closeOnce sync.Once
}

func newTransparentAcceptQueue() *transparentAcceptQueue {
	return &transparentAcceptQueue{conns: make(chan net.Conn, 16), done: make(chan struct{})}
}

func (q *transparentAcceptQueue) Accept() (net.Conn, error) {
	select {
	case <-q.done:
		return nil, net.ErrClosed
	default:
	}
	select {
	case c := <-q.conns:
		return c, nil
	case <-q.done:
		return nil, net.ErrClosed
	}
}

func (q *transparentAcceptQueue) Close() error {
	q.closeOnce.Do(func() { close(q.done) })
	return nil
}

func (q *transparentAcceptQueue) Addr() net.Addr { return &net.TCPAddr{} }

func (q *transparentAcceptQueue) feed(c net.Conn) { q.conns <- c }

// transparentInterceptedConn is a real server-side socket reported with the
// endpoints an intercepted entry sees: RemoteAddr is the internal VPN client,
// LocalAddr is the destination from the client's original SYN. The embedded
// *net.TCPConn keeps CloseWrite, which the half-close relay needs.
type transparentInterceptedConn struct {
	*net.TCPConn
	remote, local net.Addr
}

func (c transparentInterceptedConn) RemoteAddr() net.Addr { return c.remote }
func (c transparentInterceptedConn) LocalAddr() net.Addr  { return c.local }

// transparentFlow is one real local TCP pair.
type transparentFlow struct {
	client *net.TCPConn
	server transparentInterceptedConn
}

func transparentFlowPair(t *testing.T, clientAddr, originalDst string) transparentFlow {
	t.Helper()
	remote, err := net.ResolveTCPAddr("tcp", clientAddr)
	if err != nil {
		t.Fatalf("client endpoint %q: %v", clientAddr, err)
	}
	local, err := net.ResolveTCPAddr("tcp", originalDst)
	if err != nil {
		t.Fatalf("original destination %q: %v", originalDst, err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	type accepted struct {
		conn *net.TCPConn
		err  error
	}
	got := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- accepted{nil, err}
			return
		}
		got <- accepted{c.(*net.TCPConn), nil}
	}()
	rawClient, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	client := rawClient.(*net.TCPConn)
	acc := <-got
	if acc.err != nil {
		t.Fatalf("accept: %v", acc.err)
	}
	t.Cleanup(func() {
		client.Close()
		acc.conn.Close()
	})
	return transparentFlow{
		client: client,
		server: transparentInterceptedConn{TCPConn: acc.conn, remote: remote, local: local},
	}
}

// newTransparentTestServer wires one serve loop over the production registry,
// the shared 256-connection limit and the transparent ownership key.
// ownNetworks is pinned instead of read from the host interfaces: an unrelated
// VPN utun on the test machine must neither deny a test destination nor make
// loopback look allowed. 127.0.0.0/8 stays in, so the own-destination refusal
// is proven against the same policy the gateway runs.
func newTransparentTestServer(t *testing.T, opener *Opener, obs *DNSObservations, denied, own []string) (*TransparentServer, *transparentAcceptQueue) {
	t.Helper()
	cfg := TransparentConfig{
		Listen:         []string{"10.77.0.1:15001"},
		AllowedClients: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
	}
	for _, d := range denied {
		cfg.DeniedDestinations = append(cfg.DeniedDestinations, netip.MustParsePrefix(d))
	}
	srv, err := NewTransparentServer(cfg, opener, obs)
	if err != nil {
		t.Fatalf("NewTransparentServer: %v", err)
	}
	ownPrefixes := own
	if len(ownPrefixes) == 0 {
		ownPrefixes = []string{"127.0.0.0/8"}
	}
	pinned := make([]netip.Prefix, 0, len(ownPrefixes))
	for _, p := range ownPrefixes {
		pinned = append(pinned, netip.MustParsePrefix(p))
	}
	srv.ownNetworks = pinned
	q := newTransparentAcceptQueue()
	go srv.serve(q)
	t.Cleanup(func() {
		_ = srv.StopAccept()
		srv.ForceClose()
	})
	return srv, q
}

// transparentSSHOpener reuses the pinned-SSH fixtures: the transport records
// every logical dial target and redirects successful dials to redirect.
func transparentSSHOpener(t *testing.T, redirect netip.AddrPort, quota *serverQuota, directRules ...string) (*Opener, *pinnedDialer) {
	t.Helper()
	rules := pinnedRules(t, directRules...)
	pd := newPinnedDialer(redirect.String())
	return &Opener{rules: rules, d: pinnedPoolSet("edge-a", pd, quota), family: FamilyBoth, dialTimeout: 2 * time.Second, hashKey: "client_ip"}, pd
}

func transparentDrain(t *testing.T, srv *TransparentServer) {
	t.Helper()
	if err := srv.StopAccept(); err != nil {
		t.Fatalf("StopAccept: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Drain(ctx); err != nil {
		t.Fatalf("Drain: %v", err)
	}
	srv.clients.mu.Lock()
	n := len(srv.clients.clients)
	srv.clients.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d flows still owned after Drain", n)
	}
}

// transparentSlotsFree proves the entry returned every connection slot: a
// leaked slot is a flow that never finished releasing its descriptor.
func transparentSlotsFree(t *testing.T, srv *TransparentServer) {
	t.Helper()
	for i := range transparentMaxConns {
		if !srv.limiter.tryAcquire() {
			t.Fatalf("connection slot %d still busy after the flow ended", i+1)
		}
	}
	for range transparentMaxConns {
		srv.limiter.release()
	}
}

// transparentClosedAfter waits until the entry has ended the flow and reports
// the time since start. Any byte reaching the client is a failure: these
// flows must die in silence.
func transparentClosedAfter(t *testing.T, c *net.TCPConn, start time.Time, within time.Duration) time.Duration {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(within)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 1)
	for {
		n, err := c.Read(buf)
		if err != nil {
			if n > 0 {
				t.Fatalf("read %d bytes from a flow the entry must close in silence", n)
			}
			return time.Since(start)
		}
	}
}

// transparentRoundTrip sends payload and reads back exactly want bytes: every
// byte the sniff consumed plus every byte behind it must arrive exactly once.
func transparentRoundTrip(t *testing.T, c *net.TCPConn, payload []byte, want int) []byte {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}
	if _, err := c.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, want)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read back %d bytes: %v", want, err)
	}
	return buf
}

// transparentWaitFor polls a log buffer until every fragment appears.
func transparentWaitFor(t *testing.T, buf *syncBuffer, flush func(), want ...string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		flush()
		got := buf.String()
		missing := false
		for _, w := range want {
			if !strings.Contains(got, w) {
				missing = true
				break
			}
		}
		if !missing {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("log never contained %v\n---\n%s", want, got)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// transparentGreetingEcho is a real local endpoint that echoes the flow and
// can greet first, like a protocol the client never opens. Every finished
// connection is announced on the returned channel.
func transparentGreetingEcho(t *testing.T, greeting string) (netip.AddrPort, chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	closed := make(chan struct{}, 64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() {
					c.Close()
					closed <- struct{}{}
				}()
				if greeting != "" {
					if _, err := c.Write([]byte(greeting)); err != nil {
						return
					}
				}
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	ap, err := netip.ParseAddrPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("endpoint address: %v", err)
	}
	return ap, closed
}

// transparentBlockingTransport stands in for an SSH transport whose channel
// open never completes until the caller's context ends.
type transparentBlockingTransport struct {
	entered chan struct{}
	once    sync.Once
}

func (d *transparentBlockingTransport) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	d.once.Do(func() { close(d.entered) })
	<-ctx.Done()
	return nil, ctx.Err()
}

func (d *transparentBlockingTransport) Connected() bool { return true }
func (d *transparentBlockingTransport) stop()           {}

// transparentStalledTransport plays an SSH transport whose target stops
// reading. The entry gets one end of a net.Pipe and the test holds the other:
// net.Pipe is unbuffered, so an entry write finishes only while the test reads,
// which schedules the stall instead of racing a socket buffer.
type transparentStalledTransport struct {
	drainWrites int // write calls the peer consumes before it stops reading
	targets     []string
	attempts    chan struct{} // one signal per entry write attempt, before it blocks
	drained     chan struct{} // closed once the peer consumed drainWrites writes
	upstream    chan struct{} // closed when the entry has closed the upstream
	mu          sync.Mutex
}

func newTransparentStalledTransport(drainWrites int) *transparentStalledTransport {
	return &transparentStalledTransport{
		drainWrites: drainWrites,
		attempts:    make(chan struct{}, 16),
		drained:     make(chan struct{}),
		upstream:    make(chan struct{}),
	}
}

func (d *transparentStalledTransport) DialContext(_ context.Context, _, addr string) (net.Conn, error) {
	entry, peer := net.Pipe()
	d.mu.Lock()
	d.targets = append(d.targets, addr)
	d.mu.Unlock()
	go func() {
		defer peer.Close()
		buf := make([]byte, 16*1024)
		for range d.drainWrites {
			if _, err := peer.Read(buf); err != nil {
				return // the entry ended the pipe before the test drained it
			}
		}
		close(d.drained)
		<-d.upstream // hold the pipe open and read nothing: every later entry write blocks
	}()
	return &transparentStalledConn{Conn: entry, attempts: d.attempts, closed: d.upstream}, nil
}

func (d *transparentStalledTransport) Connected() bool { return true }
func (d *transparentStalledTransport) stop()           {}

func (d *transparentStalledTransport) dialed() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.targets...)
}

// transparentStalledConn is the entry's end of that pipe. It announces every
// write attempt before the attempt can block, and every close of the upstream.
type transparentStalledConn struct {
	net.Conn
	attempts  chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *transparentStalledConn) Write(p []byte) (int, error) {
	select {
	case c.attempts <- struct{}{}:
	default:
	}
	return c.Conn.Write(p)
}

func (c *transparentStalledConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// transparentStalledOpener wires a transport into the real pool and quota, so a
// flow books one client tunnel exactly as a tunnel route does.
func transparentStalledOpener(t *testing.T, d dialer, quota *serverQuota) *Opener {
	t.Helper()
	return &Opener{rules: pinnedRules(t), d: pinnedPoolSet("edge-a", d, quota),
		family: FamilyBoth, dialTimeout: 30 * time.Second, hashKey: "client_ip"}
}

// transparentWaitSignal waits for a one-shot signal and reports what being
// stuck means, instead of hiding it behind a bare timeout error.
func transparentWaitSignal(t *testing.T, signal <-chan struct{}, within time.Duration, stuck string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(within):
		t.Fatal(stuck)
	}
}

// transparentClearAttempts drops the write attempts announced before the point
// the test cares about.
func transparentClearAttempts(attempts chan struct{}) {
	for {
		select {
		case <-attempts:
		default:
			return
		}
	}
}

// TestTransparentSNISelectsRouteNotDestination: a name selects the route and
// never the address. The same SNI from different internal addresses reaches
// different destinations, nothing is resolved, and the sniffed bytes reach
// the target exactly once.
func TestTransparentSNISelectsRouteNotDestination(t *testing.T) {
	guardLocalResolver(t)

	t.Run("a direct domain rule moves the route, never the destination", func(t *testing.T) {
		app, access, flush := captureLogs(t)
		echo := echoEndpoint(t)
		opener, pd := transparentSSHOpener(t, echo, nil, "direct.example")
		srv, q := newTransparentTestServer(t, opener, newDNSObservations(time.Minute), nil, nil)

		cases := []struct{ client, dst string }{
			{"10.77.0.2:51000", "198.18.0.1:443"},
			{"10.77.0.3:51000", "198.18.0.2:443"},
		}
		hello := captureClientHello(t, "direct.example")
		flows := make([]transparentFlow, 0, len(cases))
		for _, c := range cases {
			flow := transparentFlowPair(t, c.client, c.dst)
			flows = append(flows, flow)
			q.feed(flow.server)
			if _, err := flow.client.Write(hello); err != nil {
				t.Fatalf("client write: %v", err)
			}
		}
		// The route is direct, so the entry dials the pinned address itself.
		// This host has no route to 198.18.0.0/15 and the fixture resolvers
		// fail the test on any lookup: if a name became a destination or one
		// shared DNS result answered for both sources, pinnedRules reports it.
		for i := range flows {
			transparentClosedAfter(t, flows[i].client, time.Now(), 5*time.Second)
		}
		accessGot := transparentWaitFor(t, access, flush,
			`"reason":"direct:direct.example"`, `"result":"dial_error"`)
		if n := strings.Count(accessGot, `"result":"dial_error"`); n != 2 {
			t.Fatalf("dial_error lines = %d, want one per flow:\n%s", n, accessGot)
		}
		if n := strings.Count(accessGot, `"host":"direct.example"`); n != 2 {
			t.Fatalf("hosted lines = %d, want both flows named by SNI:\n%s", n, accessGot)
		}
		appGot := transparentWaitFor(t, app, flush,
			"direct dial to 198.18.0.1:443 failed", "direct dial to 198.18.0.2:443 failed")
		if strings.Contains(appGot, "203.0.113") {
			t.Fatalf("a resolver answer leaked into the dial targets:\n%s", appGot)
		}
		if got := pd.dialed(); len(got) != 0 {
			t.Fatalf("direct flows reached the SSH pool: %v", got)
		}
		transparentDrain(t, srv)
		transparentSlotsFree(t, srv)
	})

	t.Run("the same SNI from another client keeps its own pinned destination", func(t *testing.T) {
		app, access, flush := captureLogs(t)
		echo := echoEndpoint(t)
		opener, pd := transparentSSHOpener(t, echo, nil)
		srv, q := newTransparentTestServer(t, opener, newDNSObservations(time.Minute), nil, nil)

		hello := captureClientHello(t, "direct.example")
		suffix := []byte("PAYLOAD-AFTER-HELLO")
		flow := transparentFlowPair(t, "10.77.0.2:51000", "198.18.0.1:443")
		q.feed(flow.server)
		if _, err := flow.client.Write(hello); err != nil {
			t.Fatalf("client write: %v", err)
		}
		got := transparentRoundTrip(t, flow.client, suffix, len(hello)+len(suffix))
		if !bytes.Equal(got, append(append([]byte(nil), hello...), suffix...)) {
			t.Fatalf("echoed flow differs byte-wise from hello+payload (%d bytes)", len(got))
		}
		if dialed := pd.dialed(); !slices.Equal(dialed, []string{"198.18.0.1:443"}) {
			t.Fatalf("dialed targets = %v, want exactly the pinned destination", dialed)
		}
		flow.client.Close()
		transparentDrain(t, srv)
		transparentWaitFor(t, access, flush,
			`"proto":"transparent"`, `"src":"10.77.0.2:51000"`, `"host":"direct.example"`,
			`"route":"tunnel"`, `"reason":"fallback"`, `"dst":"198.18.0.1"`, `"result":"ok"`)
		transparentWaitFor(t, app, flush, `"name_source":"sni"`)
		transparentSlotsFree(t, srv)
	})
}

// TestTransparentFallsBackToDNSAndIP: without SNI the name is exactly one
// fresh DNS observation of this very client for this destination - never a
// shared or ambiguous or expired one - and the flow is still dialed to the
// original packet destination.
func TestTransparentFallsBackToDNSAndIP(t *testing.T) {
	guardLocalResolver(t)
	app, access, flush := captureLogs(t)
	echo := echoEndpoint(t)
	opener, pd := transparentSSHOpener(t, echo, nil)
	srv, q := newTransparentTestServer(t, opener, newDNSObservations(time.Minute), nil, nil)
	obs := srv.obs

	seedHint := func(client, name, addr string, when time.Time) {
		t.Helper()
		query := obsQuery(t, 0x1234, name+".", dnsmessage.TypeA, dnsmessage.ClassINET)
		reply := obsReply(t, query, func(m *dnsmessage.Message) {
			m.Answers = obsRecords(t, name+".", 60, addr)
		})
		obs.Observe(netip.MustParseAddr(client), query, reply, when)
	}
	now := time.Now()
	seedHint("10.77.0.2", "hinted.example", "203.0.113.5", now)
	seedHint("10.77.0.4", "first.example", "203.0.113.6", now)
	seedHint("10.77.0.4", "second.example", "203.0.113.6", now)
	seedHint("10.77.0.5", "stale.example", "203.0.113.7", now.Add(-2*time.Minute))

	cases := []struct {
		name        string
		client, dst string
		wantHost    string
	}{
		{"fresh hint names the flow", "10.77.0.2:52000", "203.0.113.5:8080", `"host":"hinted.example"`},
		{"another client shares nothing", "10.77.0.3:52000", "203.0.113.5:8080", `"host":"203.0.113.5"`},
		{"ambiguous hint is refused", "10.77.0.4:52000", "203.0.113.6:8080", `"host":"203.0.113.6"`},
		{"expired hint is refused", "10.77.0.5:52000", "203.0.113.7:8080", `"host":"203.0.113.7"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flow := transparentFlowPair(t, tc.client, tc.dst)
			q.feed(flow.server)
			payload := []byte("HELLO-FOR-" + tc.client)
			got := transparentRoundTrip(t, flow.client, payload, len(payload))
			if string(got) != string(payload) {
				t.Fatalf("echo = %q, want %q", got, payload)
			}
			flow.client.Close()
		})
	}
	transparentDrain(t, srv)
	// The access line is written when the relay ends, so check the four
	// finished flows together once Drain has returned.
	transparentWaitFor(t, access, flush,
		`"host":"hinted.example"`, `"host":"203.0.113.5"`, `"host":"203.0.113.6"`,
		`"host":"203.0.113.7"`, `"route":"tunnel"`, `"reason":"fallback"`)

	appGot := transparentWaitFor(t, app, flush, `"name_source":"dns"`, `"dns_reason":"ambiguous"`)
	if n := strings.Count(appGot, `"name_source":"dns"`); n != 1 {
		t.Fatalf("dns-named flows = %d, want only the one fresh hint:\n%s", n, appGot)
	}
	if n := strings.Count(appGot, `"name_source":"none"`); n != 3 {
		t.Fatalf("unnamed flows = %d, want three (missing, ambiguous, expired):\n%s", n, appGot)
	}
	if n := strings.Count(appGot, `"dns_reason":"missing"`); n != 2 {
		t.Fatalf("dns_reason missing = %d, want two:\n%s", n, appGot)
	}
	wantDialed := []string{"203.0.113.5:8080", "203.0.113.5:8080", "203.0.113.6:8080", "203.0.113.7:8080"}
	if dialed := pd.dialed(); !slices.Equal(dialed, wantDialed) {
		t.Fatalf("dialed targets = %v, want exactly %v", dialed, wantDialed)
	}
	transparentSlotsFree(t, srv)
}

// TestTransparentECHRejectsOuterSNI: an outer ClientHello name carried beside
// ECH names nothing. It never selects the route, never reaches a log and never
// replaces the destination: the flow keeps the tunnel default and is named by
// the address it really reached.
func TestTransparentECHRejectsOuterSNI(t *testing.T) {
	guardLocalResolver(t)
	app, access, flush := captureLogs(t)
	echo := echoEndpoint(t)
	// The outer name matches a direct rule on purpose: trusting it would leave
	// the tunnel and dial 198.18.0.12:443 as a direct destination.
	opener, pd := transparentSSHOpener(t, echo, nil, "outer.example")
	srv, q := newTransparentTestServer(t, opener, newDNSObservations(time.Minute), nil, nil)

	flow := transparentFlowPair(t, "10.77.0.6:54010", "198.18.0.12:443")
	q.feed(flow.server)
	hello := tlsRecord(22, buildClientHello([]sniExt{
		{extServerName, serverNameData("outer.example")},
		{extEncryptedClientHello, []byte{0x00, 0x00}},
	}))
	suffix := []byte("PAYLOAD-AFTER-ECH")
	if _, err := flow.client.Write(hello); err != nil {
		t.Fatalf("client write: %v", err)
	}
	got := transparentRoundTrip(t, flow.client, suffix, len(hello)+len(suffix))
	if !bytes.Equal(got, append(append([]byte(nil), hello...), suffix...)) {
		t.Fatalf("echoed flow differs byte-wise from hello+payload (%d bytes)", len(got))
	}
	flow.client.Close()
	transparentDrain(t, srv)

	if dialed := pd.dialed(); !slices.Equal(dialed, []string{"198.18.0.12:443"}) {
		t.Fatalf("dialed targets = %v, want only the pinned destination", dialed)
	}
	transparentWaitFor(t, access, flush, `"proto":"transparent"`, `"route":"tunnel"`, `"reason":"fallback"`,
		`"host":"198.18.0.12"`, `"dst":"198.18.0.12"`, `"result":"ok"`)
	transparentWaitFor(t, app, flush, `"sni_reason":"ech"`, `"name_source":"none"`, `"dns_reason":"missing"`)
	flush()
	if both := app.String() + access.String(); strings.Contains(both, "outer.example") {
		t.Fatalf("the rejected ECH name reached the logs:\n%s", both)
	}
	transparentSlotsFree(t, srv)
}

// TestTransparentDeniedBeforeOpen: destinations the policy refuses - and any
// source outside allowed_clients - end without an outbound connection, and a
// matching SNI rule grants nothing. The refusal also happens before the sniff:
// a silent flow dies in well under the 500 ms the sniff would have waited.
func TestTransparentDeniedBeforeOpen(t *testing.T) {
	guardLocalResolver(t)
	_, access, flush := captureLogs(t)

	var upstreamAccepts atomic.Int64
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("upstream: %v", err)
	}
	t.Cleanup(func() { upstream.Close() })
	go func() {
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			upstreamAccepts.Add(1)
			c.Close()
		}
	}()

	echo := echoEndpoint(t)
	opener, pd := transparentSSHOpener(t, echo, nil, "direct.example")
	srv, q := newTransparentTestServer(t, opener, newDNSObservations(time.Minute),
		[]string{"198.19.0.0/24"}, []string{"127.0.0.0/8", "192.0.2.0/24"})

	cases := []struct{ name, client, dst string }{
		{"loopback of the gateway itself", "10.77.0.2:53000", upstream.Addr().String()},
		{"private through the tunnel", "10.77.0.2:53001", "10.77.0.9:443"},
		{"link-local metadata service", "10.77.0.2:53002", "169.254.169.254:80"},
		{"multicast", "10.77.0.2:53003", "224.0.0.5:5353"},
		{"reserved", "10.77.0.2:53004", "240.0.0.1:80"},
		{"operator-denied management network", "10.77.0.2:53005", "198.19.0.7:443"},
		{"own interface network", "10.77.0.2:53006", "192.0.2.7:443"},
		{"port 0 is not a service", "10.77.0.2:53007", "198.18.0.1:0"},
		{"destination not IPv4", "10.77.0.2:53008", "[2001:db8::1]:443"},
		{"source outside allowed_clients", "10.99.0.2:40000", "198.18.0.1:443"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flow := transparentFlowPair(t, tc.client, tc.dst)
			start := time.Now()
			q.feed(flow.server)
			if elapsed := transparentClosedAfter(t, flow.client, start, 3*time.Second); elapsed > 300*time.Millisecond {
				t.Fatalf("the entry waited %s before closing: access checks must run before the %s sniff",
					elapsed, sniffHelloTimeout)
			}
		})
	}

	t.Run("a matching direct rule exempts nothing", func(t *testing.T) {
		flow := transparentFlowPair(t, "10.77.0.2:53010", upstream.Addr().String())
		q.feed(flow.server)
		if _, err := flow.client.Write(captureClientHello(t, "direct.example")); err != nil {
			t.Fatalf("client write: %v", err)
		}
		transparentClosedAfter(t, flow.client, time.Now(), 3*time.Second)
	})

	transparentDrain(t, srv)
	if n := upstreamAccepts.Load(); n != 0 {
		t.Fatalf("denied destinations opened %d connections to the gateway itself", n)
	}
	if got := pd.dialed(); len(got) != 0 {
		t.Fatalf("denied flows reached the SSH pool: %v", got)
	}
	flush()
	if line := access.String(); strings.Contains(line, `"proto":"transparent"`) {
		t.Fatalf("a refused flow reached the access log:\n%s", line)
	}
	transparentSlotsFree(t, srv)
}

// TestTransparentShutdownHalfClose: the relay keeps the sniffed prefix and the
// half-close, ForceClose ends sniffing, dialing and both sides of an
// established relay, and a finished flow leaves no slots, quotas or owners
// behind.
func TestTransparentShutdownHalfClose(t *testing.T) {
	guardLocalResolver(t)

	for _, request := range []string{"HELLO-HALF-CLOSE", "\x16\x03", ""} {
		t.Run(fmt.Sprintf("half-close %q", request), func(t *testing.T) {
			app, access, flush := captureLogs(t)
			echo := echoEndpoint(t)
			quota := newServerQuota(1, 8, 2)
			opener, pd := transparentSSHOpener(t, echo, quota)
			srv, q := newTransparentTestServer(t, opener, newDNSObservations(time.Minute), nil, nil)

			flow := transparentFlowPair(t, "10.77.0.2:54000", "198.18.0.9:9")
			q.feed(flow.server)
			if err := flow.client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatalf("SetDeadline: %v", err)
			}
			if _, err := flow.client.Write([]byte(request)); err != nil {
				t.Fatalf("client write: %v", err)
			}
			if err := flow.client.CloseWrite(); err != nil {
				t.Fatalf("client CloseWrite: %v", err)
			}
			got, err := io.ReadAll(flow.client)
			if err != nil {
				t.Fatalf("reading until EOF: %v", err)
			}
			if string(got) != request {
				t.Fatalf("echo = %q, want the payload exactly once", got)
			}
			transparentDrain(t, srv)

			release, err := quota.reserveTunnel()
			if err != nil {
				t.Fatalf("client-tunnel quota still held after the flow ended: %v", err)
			}
			release()
			if dialed := pd.dialed(); !slices.Equal(dialed, []string{"198.18.0.9:9"}) {
				t.Fatalf("dialed targets = %v, want the pinned destination", dialed)
			}
			transparentWaitFor(t, access, flush, `"proto":"transparent"`, `"host":"198.18.0.9"`, `"result":"ok"`)
			if request == "HELLO-HALF-CLOSE" {
				transparentWaitFor(t, app, flush, `"sni_reason":"non_tls"`, `"name_source":"none"`, `"dns_reason":"missing"`)
			}
			transparentSlotsFree(t, srv)
		})
	}

	t.Run("server-first protocol starts after the bounded wait; ForceClose ends both ends", func(t *testing.T) {
		endpoint, closed := transparentGreetingEcho(t, "SERVER-FIRST")
		opener, _ := transparentSSHOpener(t, endpoint, nil)
		srv, q := newTransparentTestServer(t, opener, newDNSObservations(time.Minute), nil, nil)

		flow := transparentFlowPair(t, "10.77.0.3:54001", "198.18.0.8:9")
		start := time.Now()
		q.feed(flow.server)
		if err := flow.client.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		if _, err := io.ReadFull(flow.client, make([]byte, len("SERVER-FIRST"))); err != nil {
			t.Fatalf("the greeting never reached the client: %v", err)
		}
		if elapsed := time.Since(start); elapsed < 450*time.Millisecond {
			t.Fatalf("greeting arrived after %s: the relay must wait out the %s sniff first",
				elapsed, sniffHelloTimeout)
		}

		_ = srv.StopAccept()
		srv.ForceClose()
		select {
		case <-closed:
		case <-time.After(3 * time.Second):
			t.Fatal("ForceClose left the upstream end of the established relay open")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Drain(ctx); err != nil {
			t.Fatalf("Drain after ForceClose: %v", err)
		}
		transparentSlotsFree(t, srv)
	})

	t.Run("ForceClose cancels a dial in progress", func(t *testing.T) {
		_, access, flush := captureLogs(t)
		rules := pinnedRules(t)
		quota := newServerQuota(1, 8, 2)
		blocker := &transparentBlockingTransport{entered: make(chan struct{})}
		pool := newSSHTransportPool(blocker)
		pool.id, pool.quota = "edge-a", quota
		opener := &Opener{rules: rules, d: &sshDialerSet{pools: []*sshTransportPool{pool}},
			family: FamilyBoth, dialTimeout: 30 * time.Second, hashKey: "client_ip"}
		srv, q := newTransparentTestServer(t, opener, newDNSObservations(time.Minute), nil, nil)

		flow := transparentFlowPair(t, "10.77.0.4:54002", "198.18.0.7:443")
		q.feed(flow.server)
		if _, err := flow.client.Write(captureClientHello(t, "any.example")); err != nil {
			t.Fatalf("client write: %v", err)
		}
		select {
		case <-blocker.entered:
		case <-time.After(3 * time.Second):
			t.Fatal("the flow never reached the SSH dial")
		}
		// The tunnel slot is booked before the channel opens, so the ending
		// cancellation has to give this one back too.
		if _, err := quota.reserveTunnel(); err == nil {
			t.Fatal("the dial in progress never booked the client-tunnel quota")
		}
		// The dial budget is 30 s; only the cancellation may end this sooner.
		_ = srv.StopAccept()
		srv.ForceClose()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Drain(ctx); err != nil {
			t.Fatalf("Drain after ForceClose during the dial: %v", err)
		}
		release, err := quota.reserveTunnel()
		if err != nil {
			t.Fatalf("the canceled dial kept the client-tunnel quota: %v", err)
		}
		release()
		transparentWaitFor(t, access, flush, `"result":"dial_error"`, `"route":"tunnel"`)
		transparentSlotsFree(t, srv)
	})

	t.Run("ForceClose interrupts a silent sniff", func(t *testing.T) {
		echo := echoEndpoint(t)
		opener, _ := transparentSSHOpener(t, echo, nil)
		srv, q := newTransparentTestServer(t, opener, newDNSObservations(time.Minute), nil, nil)
		flow := transparentFlowPair(t, "10.77.0.5:54003", "198.18.0.6:443")
		q.feed(flow.server)
		time.Sleep(100 * time.Millisecond) // inside the sniff window
		_ = srv.StopAccept()
		srv.ForceClose()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Drain(ctx); err != nil {
			t.Fatalf("Drain after ForceClose during the sniff: %v", err)
		}
		transparentSlotsFree(t, srv)
	})
}

// TestTransparentStalledUpstreamWrite: a target that stops reading must not
// hold the flow. Closing the client socket alone cannot interrupt a write that
// is already heading upstream, so ending the flow has to close the upstream on
// its own; the client-tunnel quota and the connection slot come back with it.
func TestTransparentStalledUpstreamWrite(t *testing.T) {
	guardLocalResolver(t)

	// drainWrites is how many entry writes the target consumes before it stops
	// reading: none stalls the sniffed prefix, one stalls what follows it.
	stallFlow := func(t *testing.T, drainWrites int, stuck string) {
		t.Helper()
		_, access, flush := captureLogs(t)
		quota := newServerQuota(1, 8, 2)
		stall := newTransparentStalledTransport(drainWrites)
		srv, q := newTransparentTestServer(t, transparentStalledOpener(t, stall, quota),
			newDNSObservations(time.Minute), nil, nil)

		flow := transparentFlowPair(t, "10.77.0.7:54020", "198.18.0.14:443")
		q.feed(flow.server)
		hello := captureClientHello(t, "stalled.example")
		if _, err := flow.client.Write(hello); err != nil {
			t.Fatalf("client write: %v", err)
		}
		if drainWrites > 0 {
			transparentWaitSignal(t, stall.drained, 3*time.Second,
				"the sniffed prefix never reached the target")
			transparentClearAttempts(stall.attempts)
			if _, err := flow.client.Write([]byte("PAYLOAD-AFTER-THE-PREFIX")); err != nil {
				t.Fatalf("client write behind the prefix: %v", err)
			}
		}
		transparentWaitSignal(t, stall.attempts, 3*time.Second, stuck)

		// The flow owns the one client-tunnel slot: whatever ends this stuck
		// write must also hand that slot back.
		if _, err := quota.reserveTunnel(); err == nil {
			t.Fatal("the flow with the stuck write never booked the client-tunnel quota")
		}

		_ = srv.StopAccept()
		srv.ForceClose()
		transparentWaitSignal(t, stall.upstream, 3*time.Second,
			"ForceClose left the upstream open: a blocked write ends only once the upstream is closed")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Drain(ctx); err != nil {
			t.Fatalf("Drain with a write stuck toward the target: %v", err)
		}
		release, err := quota.reserveTunnel()
		if err != nil {
			t.Fatalf("the client-tunnel quota stayed booked after the flow ended: %v", err)
		}
		release()
		transparentSlotsFree(t, srv)
		if dialed := stall.dialed(); !slices.Equal(dialed, []string{"198.18.0.14:443"}) {
			t.Fatalf("dialed targets = %v, want the pinned destination", dialed)
		}
		transparentWaitFor(t, access, flush, `"proto":"transparent"`, `"host":"stalled.example"`,
			`"route":"tunnel"`, `"result":"relay_error"`)
	}

	t.Run("the sniffed prefix cannot be written", func(t *testing.T) {
		stallFlow(t, 0, "the entry never wrote the sniffed prefix to the target")
	})
	t.Run("the bytes behind the prefix cannot be written", func(t *testing.T) {
		stallFlow(t, 1, "the entry never wrote the bytes behind the prefix to the target")
	})
}

// TestTransparentConnectionLimit: one 256-connection limit per server instance
// covers all its listeners; over the limit a flow is closed without reading,
// without queueing and without any outbound connection.
func TestTransparentConnectionLimit(t *testing.T) {
	guardLocalResolver(t)
	_, access, flush := captureLogs(t)
	if transparentMaxConns != 256 {
		t.Fatalf("transparentMaxConns = %d, want 256", transparentMaxConns)
	}
	echo := echoEndpoint(t)
	opener, pd := transparentSSHOpener(t, echo, nil)
	srv, q := newTransparentTestServer(t, opener, newDNSObservations(time.Minute), nil, nil)
	if cap(srv.limiter.slots) != transparentMaxConns {
		t.Fatalf("limiter capacity = %d, want %d for all listeners of one instance",
			cap(srv.limiter.slots), transparentMaxConns)
	}

	taken := 0
	for srv.limiter.tryAcquire() {
		taken++
	}
	if taken != transparentMaxConns {
		t.Fatalf("acquired %d slots, want %d", taken, transparentMaxConns)
	}

	flow := transparentFlowPair(t, "10.77.0.2:55000", "198.18.0.5:443")
	q.feed(flow.server)
	if _, err := flow.client.Write([]byte("over the limit")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	transparentClosedAfter(t, flow.client, time.Now(), 3*time.Second)
	if got := pd.dialed(); len(got) != 0 {
		t.Fatalf("a rejected flow opened an outbound connection: %v", got)
	}
	flush()
	if line := access.String(); strings.Contains(line, `"proto":"transparent"`) {
		t.Fatalf("an over-limit flow reached the access log:\n%s", line)
	}

	srv.limiter.release()
	acceptedFlow := transparentFlowPair(t, "10.77.0.2:55001", "198.18.0.5:443")
	q.feed(acceptedFlow.server)
	payload := []byte("ONE SLOT FREED")
	got := transparentRoundTrip(t, acceptedFlow.client, payload, len(payload))
	if string(got) != string(payload) {
		t.Fatalf("echo = %q, want %q", got, payload)
	}
	acceptedFlow.client.Close()

	// The accepted flow released its own slot on close, so the test returns
	// the slots it still holds itself: taken-1. One release too many would
	// block on an empty limiter channel, which is exactly what a leaked slot
	// must never let an operator hit.
	for range taken - 1 {
		srv.limiter.release()
	}
	transparentDrain(t, srv)
	transparentSlotsFree(t, srv)
}

// TestTransparentNewRefusesInertConfig: a configuration that could only ever
// refuse everything, or could point the entry at something other than a
// concrete IPv4 listener, never starts.
func TestTransparentNewRefusesInertConfig(t *testing.T) {
	rules := pinnedRules(t)
	opener := &Opener{rules: rules, d: &sshDialerSet{}, family: FamilyBoth}
	cfg := func(mutate func(*TransparentConfig)) TransparentConfig {
		c := TransparentConfig{
			Listen:         []string{"10.77.0.1:15001"},
			AllowedClients: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
		}
		mutate(&c)
		return c
	}
	cases := []struct {
		name string
		give TransparentConfig
		nilD bool
	}{
		{"no listener", cfg(func(c *TransparentConfig) { c.Listen = nil }), false},
		{"IPv6 listener", cfg(func(c *TransparentConfig) { c.Listen = []string{"[2001:db8::1]:15001"} }), false},
		{"named listener", cfg(func(c *TransparentConfig) { c.Listen = []string{"vpn.example:15001"} }), false},
		{"listener without port", cfg(func(c *TransparentConfig) { c.Listen = []string{"10.77.0.1:"} }), false},
		{"no allowed clients", cfg(func(c *TransparentConfig) { c.AllowedClients = nil }), false},
		{"clients wider than IPv4", cfg(func(c *TransparentConfig) { c.AllowedClients = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")} }), false},
		{"denied destination is not a network", cfg(func(c *TransparentConfig) { c.DeniedDestinations = []netip.Prefix{{}} }), false},
		{"no opener", cfg(func(*TransparentConfig) {}), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := opener
			if tc.nilD {
				d = nil
			}
			srv, err := NewTransparentServer(tc.give, d, nil)
			if err == nil {
				t.Fatalf("NewTransparentServer accepted %s", tc.name)
			}
			if srv != nil {
				t.Fatalf("NewTransparentServer returned a server together with error %v", err)
			}
		})
	}
}

// transparentFreePort names an ephemeral TCP port on the loopback by opening
// and releasing one; the start tests bind nothing until the entry itself does.
func transparentFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe a free port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// TestTransparentStartOffLinux: on a platform without IP_TRANSPARENT the
// opt-in entry must be a startup failure before any socket is opened, not a
// warning next to a ready process. Start is that controlled opening: it has
// to report the refusal, hold no port, and leave shutdown clean.
func TestTransparentStartOffLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("the off-Linux refusal cannot be produced on Linux")
	}
	port := transparentFreePort(t)
	srv, err := NewTransparentServer(TransparentConfig{
		Listen:         []string{net.JoinHostPort("0.0.0.0", strconv.Itoa(port))},
		AllowedClients: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
	}, &Opener{rules: pinnedRules(t), d: &sshDialerSet{}, family: FamilyBoth}, newDNSObservations(time.Minute))
	if err != nil {
		t.Fatalf("NewTransparentServer: %v", err)
	}
	err = srv.Start()
	if err == nil {
		_ = srv.StopAccept()
		t.Fatal("Start reported success on a platform without IP_TRANSPARENT")
	}
	if !strings.Contains(err.Error(), "IP_TRANSPARENT") {
		t.Fatalf("error %q does not name the socket option this entry needs", err)
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("the refused entry holds port %d: %v", port, err)
	}
	ln.Close()
	if err := srv.StopAccept(); err != nil {
		t.Fatalf("StopAccept after a failed Start: %v", err)
	}
	srv.ForceClose()
}

// TestTransparentStartRollbackLinux proves the partial-failure contract of
// Start: when a later address cannot open, every socket the entry opened
// itself is closed again and the error is reported, so the process never
// reaches readiness serving a subset of its entry. Needs the same prepared
// TPROXY test environment as the original-destination test.
func TestTransparentStartRollbackLinux(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getenv("SSH_GATE_TPROXY_TEST") != "1" {
		t.Skip("needs a Linux TPROXY test environment (SSH_GATE_TPROXY_TEST=1)")
	}
	addr := net.JoinHostPort("0.0.0.0", strconv.Itoa(transparentFreePort(t)))
	srv, err := NewTransparentServer(TransparentConfig{
		Listen:         []string{addr, addr},
		AllowedClients: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/24")},
	}, &Opener{rules: pinnedRules(t), d: &sshDialerSet{}, family: FamilyBoth}, newDNSObservations(time.Minute))
	if err != nil {
		t.Fatalf("NewTransparentServer: %v", err)
	}
	if err := srv.Start(); err == nil {
		_ = srv.StopAccept()
		t.Fatal("Start accepted the same listen address twice")
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatalf("rollback left a socket open on %s: %v", addr, err)
	}
	ln.Close()
	if err := srv.StopAccept(); err != nil {
		t.Fatalf("StopAccept after a rolled-back Start: %v", err)
	}
	srv.ForceClose()
}

// transparentAnswerEndpoint is a real local TCP endpoint that answers every
// flow with body and then behaves as mode says: "fin" writes the whole answer
// and half-closes, waiting for the entry to end the flow; "rst-after-part"
// resets with the answer deliberately unfinished; "rst-when-full" keeps
// writing the whole (buffer-swallowing) body and resets once the entry has
// stopped taking it. finished is closed once the endpoint has seen its side
// end - that is the entry releasing the upstream.
func transparentAnswerEndpoint(t *testing.T, body []byte, mode string) (netip.AddrPort, chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("answer endpoint: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	finished := make(chan struct{}, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() {
					c.Close()
					finished <- struct{}{}
				}()
				tcp := c.(*net.TCPConn)
				if _, err := bufio.NewReader(c).ReadBytes('\n'); err != nil {
					return // the flow died before the request
				}
				switch mode {
				case "fin":
					if _, err := c.Write(body); err != nil {
						return
					}
					if err := tcp.CloseWrite(); err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, c) // until the entry ends the flow
				case "rst-after-part":
					if _, err := c.Write(body[:len(body)/2]); err != nil {
						return
					}
					_ = tcp.SetLinger(0) // the deferred Close resets mid-answer
				case "rst-when-full":
					for written := 0; written < len(body); {
						n, err := c.Write(body[written:])
						written += n
						if err != nil {
							return // the entry ended the flow: the reset is moot
						}
					}
					_ = tcp.SetLinger(0)
				}
			}()
		}
	}()
	ap, err := netip.ParseAddrPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("answer endpoint address: %v", err)
	}
	return ap, finished
}

func transparentBody(t *testing.T, size int) []byte {
	t.Helper()
	unit := []byte("BODY-PAYLOAD-")
	body := make([]byte, 0, size)
	for len(body) < size {
		body = append(body, unit...)
	}
	return body[:size]
}

// TestTransparentCloseAccounting: the relay names the side a flow died on.
// A client that took the whole answer and then reset (the phone-after-a-page
// load pattern) must not leave relay_error behind; bytes_down counts what the
// write to the client accepted, not what the relay read from upstream; an
// upstream that breaks mid-answer stays relay_error.
func TestTransparentCloseAccounting(t *testing.T) {
	guardLocalResolver(t)

	t.Run("client reset after a delivered answer is client_closed", func(t *testing.T) {
		app, access, flush := captureLogs(t)
		body := transparentBody(t, 256*1024)
		endpoint, finished := transparentAnswerEndpoint(t, body, "fin")
		opener, _ := transparentSSHOpener(t, endpoint, nil)
		srv, q := newTransparentTestServer(t, opener, newDNSObservations(time.Minute), nil, nil)

		flow := transparentFlowPair(t, "10.77.0.10:54100", "198.18.0.20:443")
		q.feed(flow.server)
		if err := flow.client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatalf("SetDeadline: %v", err)
		}
		if _, err := flow.client.Write([]byte("GET /full-answer\n")); err != nil {
			t.Fatalf("client write: %v", err)
		}
		got := make([]byte, len(body))
		if _, err := io.ReadFull(flow.client, got); err != nil {
			t.Fatalf("client read the answer: %v", err)
		}
		if !bytes.Equal(got, body) {
			t.Fatal("the delivered answer differs from what the endpoint sent")
		}
		// What a browser does once the page is complete: reset, not half-close.
		if err := flow.client.SetLinger(0); err != nil {
			t.Fatalf("SetLinger: %v", err)
		}
		if err := flow.client.Close(); err != nil {
			t.Fatalf("resetting close: %v", err)
		}

		transparentWaitSignal(t, finished, 5*time.Second,
			"the client reset left the upstream open")
		line := transparentWaitFor(t, access, flush, `"proto":"transparent"`,
			`"result":"client_closed"`, `"bytes_down":`+strconv.Itoa(len(body)))
		if strings.Contains(line, `"result":"relay_error"`) {
			t.Fatalf("a fully delivered answer with a client-side reset became relay_error:\n%s", line)
		}
		flush()
		if strings.Contains(app.String(), "connection failed") {
			t.Fatalf("a client-side close logged a connection failure:\n%s", app.String())
		}
		transparentDrain(t, srv)
		transparentSlotsFree(t, srv)
	})

	t.Run("client reset during the answer counts only delivered bytes", func(t *testing.T) {
		_, access, flush := captureLogs(t)
		// Far beyond any socket buffer: the relay must stall before the answer
		// is complete, so the reset always interrupts the transfer.
		body := transparentBody(t, 64*1024*1024)
		endpoint, finished := transparentAnswerEndpoint(t, body, "rst-when-full")
		opener, _ := transparentSSHOpener(t, endpoint, nil)
		srv, q := newTransparentTestServer(t, opener, newDNSObservations(time.Minute), nil, nil)

		flow := transparentFlowPair(t, "10.77.0.11:54101", "198.18.0.21:443")
		q.feed(flow.server)
		if err := flow.client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatalf("SetDeadline: %v", err)
		}
		if _, err := flow.client.Write([]byte("GET /unfinished-answer\n")); err != nil {
			t.Fatalf("client write: %v", err)
		}
		taken := make([]byte, 4096)
		if _, err := io.ReadFull(flow.client, taken); err != nil {
			t.Fatalf("client read the start of the answer: %v", err)
		}
		if err := flow.client.SetLinger(0); err != nil {
			t.Fatalf("SetLinger: %v", err)
		}
		if err := flow.client.Close(); err != nil {
			t.Fatalf("resetting close: %v", err)
		}

		transparentWaitSignal(t, finished, 10*time.Second,
			"the client reset left the upstream open")
		line := transparentWaitFor(t, access, flush, `"result":"client_closed"`)
		if strings.Contains(line, `"result":"relay_error"`) {
			t.Fatalf("a client-side reset became relay_error:\n%s", line)
		}
		m := regexp.MustCompile(`"bytes_down":(\d+)`).FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("no bytes_down in the access line:\n%s", line)
		}
		delivered, err := strconv.Atoi(m[1])
		if err != nil {
			t.Fatalf("bytes_down %q: %v", m[1], err)
		}
		if delivered < len(taken) || delivered >= len(body) {
			t.Fatalf("bytes_down = %d, want at least what the client read (%d) and less than the unfinished answer (%d):\n%s",
				delivered, len(taken), len(body), line)
		}
		transparentDrain(t, srv)
		transparentSlotsFree(t, srv)
	})

	t.Run("upstream reset during the answer stays relay_error", func(t *testing.T) {
		app, access, flush := captureLogs(t)
		body := transparentBody(t, 256*1024)
		endpoint, _ := transparentAnswerEndpoint(t, body, "rst-after-part")
		opener, _ := transparentSSHOpener(t, endpoint, nil)
		srv, q := newTransparentTestServer(t, opener, newDNSObservations(time.Minute), nil, nil)

		flow := transparentFlowPair(t, "10.77.0.12:54102", "198.18.0.22:443")
		q.feed(flow.server)
		if err := flow.client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatalf("SetDeadline: %v", err)
		}
		if _, err := flow.client.Write([]byte("GET /broken-answer\n")); err != nil {
			t.Fatalf("client write: %v", err)
		}
		// The client stays and reads: the break it experiences comes from the
		// upstream, and the entry must not blame the client for it. The copy
		// ends when the entry closes the flow.
		_, _ = io.Copy(io.Discard, flow.client)

		line := transparentWaitFor(t, access, flush, `"result":"relay_error"`)
		if strings.Contains(line, `"result":"client_closed"`) {
			t.Fatalf("an upstream reset was blamed on the client:\n%s", line)
		}
		flush()
		if !strings.Contains(app.String(), "connection failed") {
			t.Fatalf("an upstream reset left no service-log error:\n%s", app.String())
		}
		transparentDrain(t, srv)
		transparentSlotsFree(t, srv)
	})
}
