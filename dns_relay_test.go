package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// D2 is exercised with real local UDP and TCP clients against the relay, and a
// local framed DNS-over-TCP peer behind the fake dialer as the resolver. The
// SSH channel itself is D1's test surface, so no real SSH server is started
// here. Nothing consults the system resolver.

// drUpstream is a local DNS-over-TCP resolver stand-in. It answers one query
// per connection by query ID and can hold every answer back until release, so
// a test can watch the relay waiting on the upstream.
type drUpstream struct {
	Addr    string
	Queries chan []byte
	Served  atomic.Int64

	byID        map[uint16][]byte
	hold        chan struct{} // nil answers at once
	ln          net.Listener
	releaseOnce sync.Once
}

func drStartUpstream(t *testing.T, byID map[uint16][]byte, hold chan struct{}) *drUpstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &drUpstream{Addr: ln.Addr().String(), Queries: make(chan []byte, 512), byID: byID, hold: hold, ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go u.serve(c)
		}
	}()
	t.Cleanup(func() { u.release(); ln.Close() })
	return u
}

func (u *drUpstream) release() {
	if u.hold == nil {
		return
	}
	u.releaseOnce.Do(func() { close(u.hold) })
}

func (u *drUpstream) serve(c net.Conn) {
	defer c.Close()
	for {
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return
		}
		packet := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(c, packet); err != nil {
			return
		}
		select {
		case u.Queries <- packet:
		default:
		}
		if u.hold != nil {
			<-u.hold
		}
		answer, ok := u.byID[binary.BigEndian.Uint16(packet[:2])]
		if !ok {
			return
		}
		if _, err := c.Write(relayFrame(answer)); err != nil {
			return
		}
		u.Served.Add(1)
	}
}

// drHeld stands in for SSH channel opens that never answer. It keeps a limits
// test from needing one real socket per admitted request.
//
// dialed carries one token per open. A test that fills the request budget needs
// it because the relay admits a request in its read loop, before the worker
// goroutine that opens the channel exists: the in-flight counter can already
// read its maximum while the last open is still on its way.
type drHeld struct {
	conns       atomic.Int64
	released    chan struct{}
	releaseOnce sync.Once
	dialed      chan struct{}
}

func (h *drHeld) dial(context.Context, string, string) (net.Conn, error) {
	h.conns.Add(1)
	select {
	case h.dialed <- struct{}{}:
	default: // a test that does not wait for its own open must not be able to block the relay
	}
	return &drHeldConn{released: h.released, closed: make(chan struct{})}, nil
}

func (h *drHeld) release() { h.releaseOnce.Do(func() { close(h.released) }) }

type drHeldConn struct {
	released  chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *drHeldConn) Read([]byte) (int, error) {
	select {
	case <-c.released:
		return 0, io.EOF
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *drHeldConn) Write(b []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	return len(b), nil
}

func (c *drHeldConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (*drHeldConn) LocalAddr() net.Addr              { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53} }
func (*drHeldConn) RemoteAddr() net.Addr             { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354} }
func (*drHeldConn) SetDeadline(time.Time) error      { return nil }
func (*drHeldConn) SetReadDeadline(time.Time) error  { return nil }
func (*drHeldConn) SetWriteDeadline(time.Time) error { return nil }

func drCfg(listen, allowed []string, upstream string) DNSRelayConfig {
	cfg := DNSRelayConfig{Listen: listen, MaxAttempts: 1, HashKey: "client_ip"}
	for _, a := range allowed {
		cfg.AllowedClients = append(cfg.AllowedClients, netip.MustParsePrefix(a))
	}
	cfg.Upstreams = []netip.AddrPort{netip.MustParseAddrPort(upstream)}
	return cfg
}

// drEphemeralTries bounds how often a test may ask for another TCP/UDP pair.
const drEphemeralTries = 8

// drWantsEphemeral reports whether the listen set asks for port 0. TCP and UDP
// take their ephemeral ports independently, so the number TCP chose may already
// belong to an open UDP socket and the UDP half of the pair fails with
// EADDRINUSE - a property of the port range, not of the relay. A listen set of
// explicit ports has no such lottery, so its bind errors must reach the test
// unchanged.
func drWantsEphemeral(listen []string) bool {
	for _, l := range listen {
		// An address the constructor cannot parse is not an ephemeral pair either;
		// its error is reported by NewDNSRelay as it is.
		if ap, err := netip.ParseAddrPort(l); err == nil && ap.Port() == 0 {
			return true
		}
	}
	return false
}

// drNewRelay is NewDNSRelay for a test that takes an ephemeral endpoint: only an
// EADDRINUSE on a listen set containing port 0 is retried, everything else fails
// exactly as it does for the production caller. The constructor closes what it
// already bound when the pair misses, so a retry needs no cleanup of its own.
func drNewRelay(t *testing.T, cfg DNSRelayConfig, d dialer, obs *DNSObservations) *DNSRelay {
	t.Helper()
	var lastErr error
	for try := 0; try < drEphemeralTries; try++ {
		r, err := NewDNSRelay(cfg, d, obs)
		switch {
		case err == nil:
			return r
		case drWantsEphemeral(cfg.Listen) && errors.Is(err, syscall.EADDRINUSE):
			lastErr = err
		default:
			t.Fatalf("NewDNSRelay: %v", err)
		}
	}
	t.Fatalf("NewDNSRelay: no free TCP/UDP pair in %d tries, last error: %v", drEphemeralTries, lastErr)
	return nil
}

func drStart(t *testing.T, cfg DNSRelayConfig, d dialer, obs *DNSObservations) *DNSRelay {
	t.Helper()
	r := drNewRelay(t, cfg, d, obs)
	r.Start()
	t.Cleanup(func() {
		_ = r.StopAccept()
		r.ForceClose()
	})
	return r
}

// drQuery packs one query. ednsSize <= 0 sends no OPT record at all.
func drQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type, ednsSize int) []byte {
	t.Helper()
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qtype, Class: dnsmessage.ClassINET}},
	}
	if ednsSize > 0 {
		var h dnsmessage.ResourceHeader
		if err := h.SetEDNS0(ednsSize, 0, false); err != nil {
			t.Fatalf("edns header: %v", err)
		}
		msg.Additionals = append(msg.Additionals, dnsmessage.Resource{Header: h, Body: &dnsmessage.OPTResource{}})
	}
	packet, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	return packet
}

func drOneA(name string, a [4]byte) func(*dnsmessage.Message) {
	return func(m *dnsmessage.Message) {
		m.Answers = []dnsmessage.Resource{doHRecord(name, 120, &dnsmessage.AResource{A: a})}
	}
}

// drAddressAnswer packs a NOERROR answer with n A records: base with the last
// byte counting up from 1. Names are compressed when packing, so one record
// costs about 16 bytes and the fixture size is predictable from n.
func drAddressAnswer(t *testing.T, query []byte, n int, base [4]byte) []byte {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil {
		t.Fatalf("unpack query: %v", err)
	}
	msg.Response = true
	msg.RecursionAvailable = true
	name := msg.Questions[0].Name.String()
	for i := 0; i < n; i++ {
		a := base
		a[3] = byte(i + 1)
		msg.Answers = append(msg.Answers, doHRecord(name, 120, &dnsmessage.AResource{A: a}))
	}
	packet, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack answer: %v", err)
	}
	return packet
}

func drExchangeUDP(t *testing.T, addr string, query []byte, timeout time.Duration) ([]byte, error) {
	t.Helper()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(query); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func drExchangeTCP(t *testing.T, addr string, query []byte, timeout time.Duration) ([]byte, error) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(relayFrame(query)); err != nil {
		t.Fatal(err)
	}
	return drReadFrame(c)
}

func drReadFrame(c net.Conn) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, err
	}
	packet := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, packet); err != nil {
		return nil, err
	}
	return packet, nil
}

// drWaitState blocks until the relay reports the wanted number of live client
// connections and in-flight requests. A negative want means "any".
func drWaitState(t *testing.T, r *DNSRelay, wantConns, wantInflight int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		conns, inflight := r.queued()
		if (wantConns < 0 || conns == wantConns) && (wantInflight < 0 || inflight == wantInflight) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("relay state = %d client connections, %d requests; want %d and %d",
				conns, inflight, wantConns, wantInflight)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// drWaitHint waits for a hint of a delivered answer to appear. The relay
// observes what it wrote, so the client can read the answer slightly before
// the record exists.
func drWaitHint(t *testing.T, obs *DNSObservations, client, destination netip.Addr, want string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		name, reason := obs.Lookup(client, destination, time.Now())
		if name == want && reason == "" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("Lookup = %q (%s), want %q", name, reason, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func drQuestion(t *testing.T, packet []byte) dnsmessage.Question {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(packet); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if len(msg.Questions) != 1 {
		t.Fatalf("%d questions, want 1", len(msg.Questions))
	}
	return msg.Questions[0]
}

// TestDNSRelayUDPAndTCP answers a real UDP client and a real TCP client from
// the same endpoint, keeps several transports and message shapes intact, and
// refuses a client outside allowed_clients without touching SSH.
func TestDNSRelayUDPAndTCP(t *testing.T) {
	guardLocalResolver(t)

	q1 := drQuery(t, 0x1111, "direct.example.", dnsmessage.TypeHTTPS, 1232)
	a1 := relayResponse(t, q1, func(m *dnsmessage.Message) {
		m.Answers = []dnsmessage.Resource{doHRecord("direct.example.", 60, &dnsmessage.HTTPSResource{
			SVCBResource: dnsmessage.SVCBResource{
				Priority: 0,
				Target:   dnsmessage.MustNewName("."),
				Params:   []dnsmessage.SVCParam{{Key: dnsmessage.SVCParamIPv4Hint, Value: []byte{203, 0, 113, 1}}},
			},
		})}
	})
	q2 := drQuery(t, 0x2222, "second.example.", dnsmessage.TypeA, 0)
	a2 := relayResponse(t, q2, drOneA("second.example.", [4]byte{203, 0, 113, 2}))
	q3 := drQuery(t, 0x3333, "third.example.", dnsmessage.TypeTXT, 0)
	a3 := relayResponse(t, q3, func(m *dnsmessage.Message) {
		m.Answers = []dnsmessage.Resource{doHRecord("third.example.", 60, &dnsmessage.TXTResource{TXT: []string{"v=spf1 -all"}})}
	})
	up := drStartUpstream(t, map[uint16][]byte{0x1111: a1, 0x2222: a2, 0x3333: a3}, nil)

	d := &relayFakeDialer{}
	r := drStart(t, drCfg([]string{"127.0.0.1:0"}, []string{"127.0.0.0/8"}, up.Addr), d, nil)
	addr := r.Addrs()[0]

	got, err := drExchangeUDP(t, addr, q1, 5*time.Second)
	if err != nil {
		t.Fatalf("UDP query: %v", err)
	}
	if !bytes.Equal(got, a1) {
		t.Fatalf("UDP answer differs from what the resolver sent (%d bytes instead of %d)", len(got), len(a1))
	}

	// Two frames written back to back on one connection are answered in order,
	// one after another, on that same connection.
	tc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	if err := tc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := tc.Write(append(relayFrame(q2), relayFrame(q3)...)); err != nil {
		t.Fatalf("write two frames: %v", err)
	}
	for i, want := range [][]byte{a2, a3} {
		frame, err := drReadFrame(tc)
		if err != nil {
			t.Fatalf("TCP frame %d: %v", i+1, err)
		}
		if !bytes.Equal(frame, want) {
			t.Fatalf("TCP answer %d differs from what the resolver sent", i+1)
		}
	}
	// The client can read the last response before the upstream goroutine
	// returns from Write and records it.
	deadline := time.Now().Add(time.Second)
	for up.Served.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := up.Served.Load(); n != 3 {
		t.Fatalf("upstream served %d queries, want 3", n)
	}
	if _, ok := d.lastNetwork.Load("tcp"); !ok {
		t.Fatal("the relay must reach the resolver over tcp")
	}
	if !d.lastNoTrack.Load() {
		t.Fatal("relay opens must be marked no-track")
	}

	// A client outside allowed_clients is refused on both transports and through
	// Exchange, with no SSH open at all.
	blocked := &relayFakeDialer{}
	r2 := drStart(t, drCfg([]string{"127.0.0.1:0"}, []string{"10.98.0.0/16"}, up.Addr), blocked, nil)
	closedAddr := r2.Addrs()[0]
	if _, err := drExchangeUDP(t, closedAddr, q1, 500*time.Millisecond); err == nil {
		t.Fatal("a UDP client outside allowed_clients got an answer")
	}
	if _, err := drExchangeTCP(t, closedAddr, q1, 2*time.Second); err == nil {
		t.Fatal("a TCP client outside allowed_clients got an answer")
	}
	if _, err := r2.Exchange(context.Background(), netip.MustParseAddr("203.0.113.9"), q1); err == nil {
		t.Fatal("Exchange accepted a client outside allowed_clients")
	}
	if calls := blocked.calls.Load(); calls != 0 {
		t.Fatalf("a refused client caused %d SSH opens, want 0", calls)
	}
}

func drLocalRecordConfig(upstream string) DNSRelayConfig {
	cfg := drCfg([]string{"127.0.0.1:0"}, []string{"10.77.0.0/24"}, upstream)
	cfg.LocalRecords = []DNSLocalRecord{{
		Name: "sg.niakrisn.ru",
		IPv4: netip.MustParseAddr("10.77.0.1"),
	}}
	return cfg
}

func TestDNSRelayLocalRecordA(t *testing.T) {
	d := &relayFakeDialer{fail: true}
	r := drStart(t, drLocalRecordConfig("127.0.0.1:5354"), d, nil)
	query := drQuery(t, 0xA001, "SG.Niakrisn.ru.", dnsmessage.TypeA, 0)

	got, err := r.Exchange(context.Background(), netip.MustParseAddr("10.77.0.5"), query)
	if err != nil {
		t.Fatalf("local A query: %v", err)
	}
	var response dnsmessage.Message
	if err := response.Unpack(got); err != nil {
		t.Fatalf("unpack local A response: %v", err)
	}
	if !response.Response || response.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("response header = %+v, want successful DNS response", response.Header)
	}
	if len(response.Answers) != 1 {
		t.Fatalf("answers = %d, want one A record", len(response.Answers))
	}
	answer := response.Answers[0]
	addr, ok := answer.Body.(*dnsmessage.AResource)
	if !ok {
		t.Fatalf("answer body = %T, want AResource", answer.Body)
	}
	if answer.Header.TTL != 60 || addr.A != [4]byte{10, 77, 0, 1} {
		t.Fatalf("A answer = %v TTL %d, want 10.77.0.1 TTL 60", addr.A, answer.Header.TTL)
	}
	if calls := d.calls.Load(); calls != 0 {
		t.Fatalf("local A query opened %d SSH channels, want none", calls)
	}
}

func TestDNSRelayLocalRecordAAAA(t *testing.T) {
	d := &relayFakeDialer{fail: true}
	r := drStart(t, drLocalRecordConfig("127.0.0.1:5354"), d, nil)
	query := drQuery(t, 0xA002, "sg.niakrisn.ru.", dnsmessage.TypeAAAA, 0)

	got, err := r.Exchange(context.Background(), netip.MustParseAddr("10.77.0.5"), query)
	if err != nil {
		t.Fatalf("local AAAA query: %v", err)
	}
	var response dnsmessage.Message
	if err := response.Unpack(got); err != nil {
		t.Fatalf("unpack local AAAA response: %v", err)
	}
	if !response.Response || response.RCode != dnsmessage.RCodeSuccess || len(response.Answers) != 0 {
		t.Fatalf("AAAA response = %+v, want NOERROR with no answers", response)
	}
	if calls := d.calls.Load(); calls != 0 {
		t.Fatalf("local AAAA query opened %d SSH channels, want none", calls)
	}
}

func TestDNSRelayLocalRecordDoesNotUseUpstream(t *testing.T) {
	localQuery := drQuery(t, 0xA003, "sg.niakrisn.ru.", dnsmessage.TypeA, 0)
	otherQuery := drQuery(t, 0xA004, "other.example.", dnsmessage.TypeA, 0)
	upstreamAnswer := relayResponse(t, otherQuery, drOneA("other.example.", [4]byte{192, 0, 2, 53}))
	upstream := drStartUpstream(t, map[uint16][]byte{0xA004: upstreamAnswer}, nil)
	d := &relayFakeDialer{}
	r := drStart(t, drLocalRecordConfig(upstream.Addr), d, nil)
	client := netip.MustParseAddr("10.77.0.5")

	local, err := r.Exchange(context.Background(), client, localQuery)
	if err != nil {
		t.Fatalf("local query: %v", err)
	}
	if question := drQuestion(t, local); question.Name.String() != "sg.niakrisn.ru." {
		t.Fatalf("local response question = %q", question.Name.String())
	}
	if calls := d.calls.Load(); calls != 0 {
		t.Fatalf("local query opened %d SSH channels, want none", calls)
	}

	forwarded, err := r.Exchange(context.Background(), client, otherQuery)
	if err != nil || !bytes.Equal(forwarded, upstreamAnswer) {
		t.Fatalf("other-name response differs from SSH upstream: error=%v", err)
	}
	if calls := d.calls.Load(); calls != 1 {
		t.Fatalf("other name opened %d SSH channels, want one", calls)
	}

	if _, err := r.Exchange(context.Background(), netip.MustParseAddr("203.0.113.9"), localQuery); !errors.Is(err, errDNSRelayRefused) {
		t.Fatalf("local answer to a client outside allowed_clients = %v, want refusal", err)
	}
	if calls := d.calls.Load(); calls != 1 {
		t.Fatalf("blocked client caused another SSH open: %d total, want one", calls)
	}
}

func TestDNSRelayRecordsHintsForActiveAssignment(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			client := netip.MustParseAddr("127.0.0.1")
			dest := netip.MustParseAddr("203.0.113.7")
			obs := newManagedDNSObservations(time.Minute, netip.MustParsePrefix("127.0.0.0/24"))
			query := drQuery(t, 42, "lease.example.", dnsmessage.TypeA, 0)
			answer := relayResponse(t, query, drOneA("lease.example.", dest.As4()))
			up := drStartUpstream(t, map[uint16][]byte{42: answer}, nil)
			r := drStart(t, drCfg([]string{"127.0.0.1:0"}, []string{"127.0.0.0/24"}, up.Addr), &relayFakeDialer{}, obs)
			if !obs.assign(client, 1) {
				t.Fatal("assignment rejected")
			}
			exchange := drExchangeUDP
			if transport == "tcp" {
				exchange = drExchangeTCP
			}
			got, err := exchange(t, r.Addrs()[0], query, 3*time.Second)
			if err != nil || !bytes.Equal(got, answer) {
				t.Fatalf("DNS answer = %x, error = %v", got, err)
			}
			drWaitHint(t, obs, client, dest, "lease.example")
		})
	}
}

// TestDNSRelayUDPTruncation checks that an oversized answer becomes a correct
// TC reply over UDP - never a byte-cut answer and never the hidden full reply -
// and that the same question over TCP gets the whole original answer. Only
// bytes that were really delivered may reach the observations.
func TestDNSRelayUDPTruncation(t *testing.T) {
	guardLocalResolver(t)
	obs := newDNSObservations(time.Minute)

	cases := []struct {
		name        string
		id          uint16
		qname       string
		records     int
		edns        int
		base        [4]byte
		wantTC      bool
		wantMinSize int // bounds on the fixture itself, so the case tests what it says
		wantMaxSize int
	}{
		// Beyond the outgoing cap at all.
		{"over_cap", 0x4141, "big.example.", 140, 1232, [4]byte{203, 0, 1, 0}, true, dnsRelayMaxUDPOut, 0},
		// Under the cap but beyond the 512 bytes this client advertised.
		{"over_advertised", 0x4242, "mid.example.", 45, 512, [4]byte{203, 0, 2, 0}, true, dnsRelayMinUDPOut + 1, dnsRelayMaxUDPOut},
		// Small enough to go out whole.
		{"fits", 0x4343, "small.example.", 2, 1232, [4]byte{203, 0, 3, 0}, false, 0, dnsRelayMinUDPOut},
	}
	byID := make(map[uint16][]byte, len(cases))
	answers := make(map[uint16][]byte, len(cases))
	queries := make(map[uint16][]byte, len(cases))
	for _, c := range cases {
		q := drQuery(t, c.id, c.qname, dnsmessage.TypeA, c.edns)
		a := drAddressAnswer(t, q, c.records, c.base)
		if len(a) <= c.wantMinSize || (c.wantMaxSize > 0 && len(a) > c.wantMaxSize) {
			t.Fatalf("fixture for %s is %d bytes, want more than %d and no more than %d",
				c.name, len(a), c.wantMinSize, c.wantMaxSize)
		}
		queries[c.id], answers[c.id], byID[c.id] = q, a, a
	}

	up := drStartUpstream(t, byID, nil)
	r := drStart(t, drCfg([]string{"127.0.0.1:0"}, []string{"127.0.0.0/8"}, up.Addr), &relayFakeDialer{}, obs)
	addr := r.Addrs()[0]
	client := netip.MustParseAddr("127.0.0.1")

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			query, full := queries[c.id], answers[c.id]
			first := c.base
			first[3] = 1 // the answer starts at base with the last byte set to 1
			hint := netip.AddrFrom4(first)

			got, err := drExchangeUDP(t, addr, query, 5*time.Second)
			if err != nil {
				t.Fatalf("UDP query: %v", err)
			}
			if c.wantTC {
				drWantTruncated(t, got, query, full, c.edns > 0)
				// Once the request is over, every observation it could produce has
				// been made: the resolver's full answer never left the process, so it
				// must not have become a hint.
				drWaitState(t, r, -1, 0)
				if name, reason := obs.Lookup(client, hint, time.Now()); name != "" {
					t.Fatalf("the hidden full answer leaked into observations as %q (%s)", name, reason)
				}
			} else {
				if !bytes.Equal(got, full) {
					t.Fatalf("UDP answer was rewritten: %d bytes instead of the resolver's %d", len(got), len(full))
				}
				drWaitHint(t, obs, client, hint, normalizeHost(c.qname))
			}

			// The same question over TCP: the whole original answer, byte for byte.
			gotTCP, err := drExchangeTCP(t, addr, query, 5*time.Second)
			if err != nil {
				t.Fatalf("TCP query: %v", err)
			}
			if !bytes.Equal(gotTCP, full) {
				t.Fatalf("TCP answer differs from what the resolver sent (%d bytes instead of %d)", len(gotTCP), len(full))
			}
			drWaitHint(t, obs, client, hint, normalizeHost(c.qname))
		})
	}
}

// drWantTruncated checks a TC reply: same ID and question, no records of the
// hidden answer, EDNS kept, and nothing that looks like a byte-cut response.
func drWantTruncated(t *testing.T, got, query, full []byte, wantEDNS bool) {
	t.Helper()
	if len(got) >= len(full) {
		t.Fatalf("UDP returned %d bytes for a %d byte answer: no truncation happened", len(got), len(full))
	}
	if len(got) > dnsRelayMaxUDPOut {
		t.Fatalf("UDP answer is %d bytes, above the %d byte cap", len(got), dnsRelayMaxUDPOut)
	}
	if bytes.Equal(got, full[:len(got)]) {
		t.Fatal("the answer was cut as a byte array instead of rebuilt with TC")
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(got); err != nil {
		t.Fatalf("the truncated answer does not unpack: %v", err)
	}
	if !msg.Truncated {
		t.Fatal("TC is not set")
	}
	if msg.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("RCode = %v, want NOERROR for a truncated answer", msg.RCode)
	}
	if msg.AuthenticData {
		t.Fatal("AD must not be set")
	}
	want := drQuestion(t, query)
	if len(msg.Questions) != 1 {
		t.Fatalf("%d questions echoed, want 1", len(msg.Questions))
	}
	gotQ := msg.Questions[0]
	if gotQ.Type != want.Type || gotQ.Class != want.Class || !strings.EqualFold(gotQ.Name.String(), want.Name.String()) {
		t.Fatalf("echoed question %v does not match the query %v", gotQ, want)
	}
	if len(msg.Answers) != 0 || len(msg.Authorities) != 0 {
		t.Fatalf("the hidden answer leaked into the TC reply: %d answers, %d authorities",
			len(msg.Answers), len(msg.Authorities))
	}
	hasEDNS := false
	for _, rr := range msg.Additionals {
		if rr.Header.Type == dnsmessage.TypeOPT {
			hasEDNS = true
		}
	}
	if wantEDNS && !hasEDNS {
		t.Fatal("the client asked with EDNS, the answer dropped OPT")
	}
}

// TestDNSRelayLimitsAndStop covers the per-instance ceilings, the shared
// request budget over both transports, and the StopAccept/Drain/ForceClose
// contract.
func TestDNSRelayLimitsAndStop(t *testing.T) {
	guardLocalResolver(t)

	t.Run("tcp_conn_limit", func(t *testing.T) {
		q := drQuery(t, 0x5001, "limit.example.", dnsmessage.TypeA, 0)
		a := relayResponse(t, q, drOneA("limit.example.", [4]byte{203, 0, 113, 1}))
		up := drStartUpstream(t, map[uint16][]byte{0x5001: a}, nil)
		d := &relayFakeDialer{}
		r := drStart(t, drCfg([]string{"127.0.0.1:0"}, []string{"127.0.0.0/8"}, up.Addr), d, nil)
		addr := r.Addrs()[0]

		var kept []net.Conn
		defer func() {
			for _, c := range kept {
				c.Close()
			}
		}()
		for i := 0; i < dnsRelayMaxConns; i++ {
			c, err := net.DialTimeout("tcp", addr, 3*time.Second)
			if err != nil {
				t.Fatalf("connection %d: %v", i, err)
			}
			kept = append(kept, c)
		}
		drWaitState(t, r, dnsRelayMaxConns, 0)

		over, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("connect past the limit: %v", err)
		}
		defer over.Close()
		if err := over.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := over.Read(make([]byte, 1)); err == nil {
			t.Fatal("the connection past the limit was kept open and queued")
		}
		if served := up.Served.Load(); served != 0 {
			t.Fatalf("idle clients triggered %d resolver queries, want 0", served)
		}
	})

	t.Run("shared_request_limit", func(t *testing.T) {
		q := drQuery(t, 0x5002, "load.example.", dnsmessage.TypeA, 0)
		held := &drHeld{released: make(chan struct{}), dialed: make(chan struct{}, dnsRelayMaxInflight)}
		t.Cleanup(held.release)
		d := &relayFakeDialer{connFn: held.dial}
		r := drStart(t, drCfg([]string{"127.0.0.1:0"}, []string{"127.0.0.0/8"}, "127.0.0.1:5354"), d, nil)
		addr := r.Addrs()[0]

		pc, err := net.Dial("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()

		// The budget is filled one query at a time and every query is confirmed by
		// the channel open it caused. A burst gives no such handle: admission
		// happens in the read loop, before the worker that opens the channel exists,
		// so the in-flight counter reads 128 while the last opens are still due.
		deadline := time.Now().Add(15 * time.Second)
		for i := 1; i <= dnsRelayMaxInflight; i++ {
			if _, err := pc.Write(q); err != nil {
				t.Fatalf("write packet %d: %v", i, err)
			}
			select {
			case <-held.dialed:
			case <-time.After(time.Until(deadline)):
				t.Fatalf("packet %d of %d never opened a channel, SSH opens = %d",
					i, dnsRelayMaxInflight, d.calls.Load())
			}
		}
		drWaitState(t, r, 0, dnsRelayMaxInflight)
		if calls := d.calls.Load(); calls != int64(dnsRelayMaxInflight) {
			t.Fatalf("SSH opens = %d, want exactly the %d admitted packets", calls, dnsRelayMaxInflight)
		}

		// Over the limit: a TCP request is refused instead of waiting for a free
		// slot, and one more UDP packet is dropped. Neither refusal announces
		// itself, so both are proven by the open count at a point where nothing can
		// be admitted any more: StopAccept refuses both transports, so a datagram
		// still sitting in the socket buffer cannot slip in after the slots free.
		tc, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer tc.Close()
		if err := tc.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := tc.Write(relayFrame(q)); err != nil {
			t.Fatalf("write while overloaded: %v", err)
		}
		if _, err := drReadFrame(tc); err == nil {
			t.Fatal("a TCP request was queued behind the full UDP set")
		}
		if _, err := pc.Write(q); err != nil {
			t.Fatal(err)
		}
		if err := r.StopAccept(); err != nil {
			t.Fatalf("StopAccept over the limit: %v", err)
		}

		// Everything admitted before the overflow still finishes, and neither
		// overflow request cost an SSH channel.
		held.release()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := r.Drain(ctx); err != nil {
			t.Fatalf("Drain after the release: %v", err)
		}
		if conns, inflight := r.queued(); conns != 0 || inflight != 0 {
			t.Fatalf("after draining: %d connections, %d requests", conns, inflight)
		}
		if calls := d.calls.Load(); calls != int64(dnsRelayMaxInflight) {
			t.Fatalf("SSH opens = %d after overload, want the %d already admitted", calls, dnsRelayMaxInflight)
		}
	})

	t.Run("stop_and_drain", func(t *testing.T) {
		q := drQuery(t, 0x5003, "stop.example.", dnsmessage.TypeA, 0)
		a := relayResponse(t, q, drOneA("stop.example.", [4]byte{203, 0, 113, 3}))
		hold := make(chan struct{})
		up := drStartUpstream(t, map[uint16][]byte{0x5003: a}, hold)
		d := &relayFakeDialer{}
		r := drStart(t, drCfg([]string{"127.0.0.1:0"}, []string{"127.0.0.0/8"}, up.Addr), d, nil)
		addr := r.Addrs()[0]

		pc, err := net.Dial("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		if _, err := pc.Write(q); err != nil {
			t.Fatal(err)
		}
		drWaitState(t, r, 0, 1)

		start := time.Now()
		if err := r.StopAccept(); err != nil {
			t.Fatalf("StopAccept: %v", err)
		}
		if took := time.Since(start); took > time.Second {
			t.Fatalf("StopAccept blocked for %v, it must only stop admission", took)
		}

		// New work is refused, without any SSH open.
		before := d.calls.Load()
		for i := 0; i < 5; i++ {
			if _, err := pc.Write(q); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(100 * time.Millisecond)
		if calls := d.calls.Load(); calls != before {
			t.Fatalf("after StopAccept the relay opened %d more channels", calls-before)
		}

		// The accepted request still gets its answer: the UDP socket stays open
		// until accepted work is over.
		up.release()
		if err := pc.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		n, err := pc.Read(buf)
		if err != nil {
			t.Fatalf("the accepted UDP request lost its answer: %v", err)
		}
		if !bytes.Equal(buf[:n], a) {
			t.Fatal("the answer delivered after StopAccept is not the resolver's")
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := r.Drain(ctx); err != nil {
			t.Fatalf("Drain after the accepted answer: %v", err)
		}

		// TCP is not served any more.
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			_, rerr := c.Read(make([]byte, 1))
			c.Close()
			if rerr == nil {
				t.Fatal("a TCP client was served after StopAccept")
			}
		}
	})

	t.Run("force_close", func(t *testing.T) {
		q := drQuery(t, 0x5004, "force.example.", dnsmessage.TypeA, 0)
		hold := make(chan struct{})
		up := drStartUpstream(t, map[uint16][]byte{0x5004: nil}, hold)
		d := &relayFakeDialer{}
		r := drStart(t, drCfg([]string{"127.0.0.1:0"}, []string{"127.0.0.0/8"}, up.Addr), d, nil)
		addr := r.Addrs()[0]

		pc, err := net.Dial("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		if _, err := pc.Write(q); err != nil {
			t.Fatal(err)
		}
		drWaitState(t, r, 0, 1)

		if err := r.StopAccept(); err != nil {
			t.Fatalf("StopAccept: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		if err := r.Drain(ctx); err == nil {
			t.Fatal("Drain finished while an accepted request was still waiting on the resolver")
		}

		// ForceClose has to end the wait and take every socket away.
		r.ForceClose()
		r.ForceClose() // idempotent: shutdown calls it again after a failed drain
		if _, err := drExchangeUDP(t, addr, q, 300*time.Millisecond); err == nil {
			t.Fatal("UDP still answers after ForceClose")
		}
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			t.Fatal("TCP still accepts after ForceClose")
		}
		ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel2()
		if err := r.Drain(ctx2); err != nil {
			t.Fatalf("Drain after ForceClose: %v", err)
		}
	})
}

// TestDNSRelayStopWithActiveAndIdleClient stops the relay while one TCP client
// waits for an answer and another one is connected but silent. The idle client
// must not hold the shutdown until its 15 s idle timeout; the accepted request
// must still finish.
func TestDNSRelayStopWithActiveAndIdleClient(t *testing.T) {
	guardLocalResolver(t)
	q := drQuery(t, 0x6001, "drain.example.", dnsmessage.TypeA, 0)
	a := relayResponse(t, q, drOneA("drain.example.", [4]byte{203, 0, 113, 4}))
	hold := make(chan struct{})
	up := drStartUpstream(t, map[uint16][]byte{0x6001: a}, hold)
	d := &relayFakeDialer{}
	r := drStart(t, drCfg([]string{"127.0.0.1:0"}, []string{"127.0.0.0/8"}, up.Addr), d, nil)
	addr := r.Addrs()[0]

	active, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	idle, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	if err := active.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := active.Write(relayFrame(q)); err != nil {
		t.Fatal(err)
	}
	drWaitState(t, r, 2, 1)

	start := time.Now()
	if err := r.StopAccept(); err != nil {
		t.Fatalf("StopAccept: %v", err)
	}

	// The silent client is woken by its socket being closed, not by the idle
	// timeout.
	if err := idle.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := idle.Read(make([]byte, 1)); err == nil {
		t.Fatalf("the idle client survived StopAccept (read %d bytes)", n)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("StopAccept woke the idle client only after %v", took)
	}

	// The client with a complete request already accepted is not cut short.
	up.release()
	got, err := drReadFrame(active)
	if err != nil {
		t.Fatalf("the accepted TCP request lost its answer: %v", err)
	}
	if !bytes.Equal(got, a) {
		t.Fatal("the answer delivered after StopAccept is not the resolver's")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := r.Drain(ctx); err != nil {
		t.Fatalf("Drain after the accepted request finished: %v", err)
	}
	if conns, inflight := r.queued(); conns != 0 || inflight != 0 {
		t.Fatalf("after Drain: %d connections, %d requests", conns, inflight)
	}
}

// TestDNSRelayBindAtomic checks that a listen set is bound as a whole: when one
// endpoint fails, the pairs already open are closed again, and a configuration
// that could only refuse every client never reaches bind at all.
func TestDNSRelayBindAtomic(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	free := probe.Addr().String()
	probe.Close()

	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	taken := blocker.Addr().String()

	if _, err := NewDNSRelay(drCfg([]string{free, taken}, []string{"127.0.0.0/8"}, "127.0.0.1:5354"), &relayFakeDialer{}, nil); err == nil {
		t.Fatal("a listen set that could only be half bound was accepted")
	}
	ln, err := net.Listen("tcp", free)
	if err != nil {
		t.Fatalf("TCP for %s stayed bound after the failed constructor: %v", free, err)
	}
	ln.Close()
	udpAddr, err := net.ResolveUDPAddr("udp", free)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		t.Fatalf("UDP for %s stayed bound after the failed constructor: %v", free, err)
	}
	pc.Close()

	cases := map[string]func(*DNSRelayConfig){
		"no listen address": func(c *DNSRelayConfig) { c.Listen = nil },
		"no allowed client": func(c *DNSRelayConfig) { c.AllowedClients = nil },
		"no IP upstream":    func(c *DNSRelayConfig) { c.Upstreams = nil },
	}
	for name, mutate := range cases {
		bad := drCfg([]string{free}, []string{"127.0.0.0/8"}, "127.0.0.1:5354")
		mutate(&bad)
		if _, err := NewDNSRelay(bad, &relayFakeDialer{}, nil); err == nil {
			t.Fatalf("%s: a relay that can only refuse everything was accepted", name)
		}
	}
	if _, err := NewDNSRelay(drCfg([]string{free}, []string{"127.0.0.0/8"}, "127.0.0.1:5354"), nil, nil); err == nil {
		t.Fatal("a relay without a dialer was accepted")
	}
	if ln, err := net.Listen("tcp", free); err != nil {
		t.Fatalf("port %s was bound by a rejected configuration: %v", free, err)
	} else {
		ln.Close()
	}
}

// drWantReply checks a reply the relay produced itself: same ID and question as
// the query, the wanted RCode, no records and no AD.
func drWantReply(t *testing.T, got, query []byte, rcode dnsmessage.RCode) {
	t.Helper()
	var msg, q dnsmessage.Message
	if err := msg.Unpack(got); err != nil {
		t.Fatalf("the answer does not unpack: %v", err)
	}
	if err := q.Unpack(query); err != nil {
		t.Fatalf("unpack query: %v", err)
	}
	if !msg.Response {
		t.Fatal("the relay answered with a query")
	}
	if msg.ID != q.ID {
		t.Fatalf("ID = %d, want the query's %d", msg.ID, q.ID)
	}
	if msg.RCode != rcode {
		t.Fatalf("RCode = %v, want %v", msg.RCode, rcode)
	}
	if msg.AuthenticData {
		t.Fatal("AD must never be set by the relay")
	}
	if msg.Truncated {
		t.Fatal("TC must not be set on an error answer")
	}
	if len(msg.Questions) != 1 {
		t.Fatalf("%d questions echoed, want 1", len(msg.Questions))
	}
	if got, want := msg.Questions[0], q.Questions[0]; got.Type != want.Type || got.Class != want.Class ||
		!strings.EqualFold(got.Name.String(), want.Name.String()) {
		t.Fatalf("echoed question %v does not match %v", msg.Questions[0], q.Questions[0])
	}
	if len(msg.Answers) != 0 || len(msg.Authorities) != 0 {
		t.Fatalf("an error answer carried %d answers and %d authorities", len(msg.Answers), len(msg.Authorities))
	}
}

// TestDNSRelayErrorAnswers checks what a client gets when the query is not
// forwarded: REFUSED for an operation this relay does not serve, SERVFAIL when
// the resolver cannot be used, on both transports, and no hint from either.
func TestDNSRelayErrorAnswers(t *testing.T) {
	guardLocalResolver(t)
	obs := newDNSObservations(time.Minute)
	d := &relayFakeDialer{}
	r := drStart(t, drCfg([]string{"127.0.0.1:0"}, []string{"127.0.0.0/8"}, deadTCPPort(t)), d, obs)
	addr := r.Addrs()[0]

	axfr := drQuery(t, 0x7001, "zone.example.", dnsmessage.Type(252), 1232)
	got, err := drExchangeUDP(t, addr, axfr, 3*time.Second)
	if err != nil {
		t.Fatalf("AXFR over UDP: %v", err)
	}
	drWantReply(t, got, axfr, dnsmessage.RCodeRefused)
	if calls := d.calls.Load(); calls != 0 {
		t.Fatalf("a refused operation caused %d SSH opens, want 0", calls)
	}

	// The resolver cannot be reached: SERVFAIL, never a fake NXDOMAIN or empty
	// answer. The same connection is reused afterwards, so the error answer does
	// not end the session.
	q := drQuery(t, 0x7002, "down.example.", dnsmessage.TypeA, 0)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		query []byte
		rcode dnsmessage.RCode
	}{{axfr, dnsmessage.RCodeRefused}, {q, dnsmessage.RCodeServerFailure}} {
		if _, err := conn.Write(relayFrame(want.query)); err != nil {
			t.Fatal(err)
		}
		frame, err := drReadFrame(conn)
		if err != nil {
			t.Fatalf("query %d: %v", want.query[1], err)
		}
		drWantReply(t, frame, want.query, want.rcode)
	}

	drWaitState(t, r, -1, 0)
	if name, reason := obs.Lookup(netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("203.0.113.1"), time.Now()); name != "" {
		t.Fatalf("an error answer produced the hint %q (%s)", name, reason)
	}
}

// drBindUDP tries to take the relay's UDP endpoint over. It only succeeds once
// the relay has released that socket for good.
func drBindUDP(addr string) (net.PacketConn, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	return net.ListenUDP("udp", udpAddr)
}

// drPlainAnswer packs a small A answer from scratch. Unlike relayResponse it
// does not inherit the query's EDNS padding, so the fixture stays small enough
// to go out over UDP whole.
func drPlainAnswer(t *testing.T, id uint16, name string, a [4]byte) []byte {
	t.Helper()
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, Response: true, RecursionAvailable: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	msg.Answers = []dnsmessage.Resource{doHRecord(name, 120, &dnsmessage.AResource{A: a})}
	packet, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack answer: %v", err)
	}
	return packet
}

// drPaddedQuery packs a query that carries pad bytes of EDNS payload, so the
// datagram is larger than the read window a relay might pick by accident.
func drPaddedQuery(t *testing.T, id uint16, name string, ednsSize, pad int) []byte {
	t.Helper()
	var h dnsmessage.ResourceHeader
	if err := h.SetEDNS0(ednsSize, 0, false); err != nil {
		t.Fatalf("edns header: %v", err)
	}
	msg := dnsmessage.Message{
		Header:      dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions:   []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Additionals: []dnsmessage.Resource{{Header: h, Body: &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 65001, Data: bytes.Repeat([]byte{0x5a}, pad)}}}}},
	}
	packet, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack padded query: %v", err)
	}
	return packet
}

// TestDNSRelayConstructorEndpoints checks what NewDNSRelay accepts before it
// binds anything: a numeric, concrete IPv4 ip:port (port 0 stays allowed so a
// test can take an ephemeral port), IPv4 client prefixes that really restrict,
// and complete upstream ip:port pairs. A name is never resolved locally, and a
// rejected set leaves no port bound.
func TestDNSRelayConstructorEndpoints(t *testing.T) {
	guardLocalResolver(t)

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	free := probe.Addr().String()
	probe.Close()

	r, err := NewDNSRelay(drCfg([]string{"127.0.0.1:0"}, []string{"127.0.0.0/8"}, "127.0.0.1:5354"), &relayFakeDialer{}, nil)
	if err != nil {
		t.Fatalf("a numeric IPv4 endpoint with port 0 must be accepted: %v", err)
	}
	if port := netip.MustParseAddrPort(r.Addrs()[0]).Port(); port == 0 {
		t.Fatalf("port 0 reported %q, the endpoint actually bound is missing", r.Addrs()[0])
	}
	r.ForceClose()

	for _, listen := range []string{"localhost:0", "dns.example:53", ":0", "0.0.0.0:0", "[::]:0", "[::1]:53", "127.0.0.1"} {
		bad, err := NewDNSRelay(drCfg([]string{free, listen}, []string{"127.0.0.0/8"}, "127.0.0.1:5354"), &relayFakeDialer{}, nil)
		if err == nil {
			bad.ForceClose()
			t.Fatalf("listen endpoint %q was accepted: it is not a concrete numeric IPv4 endpoint", listen)
		}
	}

	for _, client := range []string{"0.0.0.0/0", "::/0", "::1/128", "2001:db8::/32"} {
		cfg := drCfg([]string{free}, []string{client}, "127.0.0.1:5354")
		bad, err := NewDNSRelay(cfg, &relayFakeDialer{}, nil)
		if err == nil {
			bad.ForceClose()
			t.Fatalf("allowed_clients %q was accepted: it is not a restricted IPv4 prefix", client)
		}
	}

	upstreams := map[string][]netip.AddrPort{
		"upstream with port 0":     {netip.MustParseAddrPort("127.0.0.1:0")},
		"upstream without address": {{}},
		"wildcard upstream":        {netip.MustParseAddrPort("0.0.0.0:53")},
	}
	for name, ups := range upstreams {
		cfg := drCfg([]string{free}, []string{"127.0.0.0/8"}, "127.0.0.1:5354")
		cfg.Upstreams = ups
		bad, err := NewDNSRelay(cfg, &relayFakeDialer{}, nil)
		if err == nil {
			bad.ForceClose()
			t.Fatalf("%s was accepted", name)
		}
	}

	ln, err := net.Listen("tcp", free)
	if err != nil {
		t.Fatalf("TCP %s stayed bound after the rejections: %v", free, err)
	}
	ln.Close()
	pc, err := drBindUDP(free)
	if err != nil {
		t.Fatalf("UDP %s stayed bound after the rejections: %v", free, err)
	}
	pc.Close()
}

// TestDNSRelayUDPSocketReleasedAfterDrain checks the socket lifetime of a normal
// shutdown: the UDP socket must stay open while accepted work still owes an
// answer, and StopAccept plus Drain must release it by themselves, because the
// common shutdown only calls ForceClose when Drain failed.
func TestDNSRelayUDPSocketReleasedAfterDrain(t *testing.T) {
	guardLocalResolver(t)
	q := drQuery(t, 0x8101, "socket.example.", dnsmessage.TypeA, 0)
	a := relayResponse(t, q, drOneA("socket.example.", [4]byte{203, 0, 113, 7}))
	hold := make(chan struct{})
	up := drStartUpstream(t, map[uint16][]byte{0x8101: a}, hold)
	r := drStart(t, drCfg([]string{"127.0.0.1:0"}, []string{"127.0.0.0/8"}, up.Addr), &relayFakeDialer{}, nil)
	addr := r.Addrs()[0]

	pc, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if _, err := pc.Write(q); err != nil {
		t.Fatal(err)
	}
	drWaitState(t, r, 0, 1)

	if err := r.StopAccept(); err != nil {
		t.Fatalf("StopAccept: %v", err)
	}

	// The accepted request still has to answer, so the endpoint is not free yet.
	if held, err := drBindUDP(addr); err == nil {
		held.Close()
		t.Fatal("the UDP socket was released before the accepted answer went out")
	}

	up.release()
	if err := pc.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := pc.Read(buf)
	if err != nil {
		t.Fatalf("the accepted UDP request lost its answer: %v", err)
	}
	if !bytes.Equal(buf[:n], a) {
		t.Fatal("the answer delivered after StopAccept is not the resolver's")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := r.Drain(ctx); err != nil {
		t.Fatalf("Drain after the accepted answer: %v", err)
	}

	// No ForceClose here: a successful Drain has to hand the endpoint back.
	rebound, err := drBindUDP(addr)
	if err != nil {
		t.Fatalf("the UDP endpoint %s stayed bound after Drain: %v", addr, err)
	}
	rebound.Close()
}

// TestDNSRelayForceCloseWithoutStopAccept shuts a relay down that never served
// anything and was never told to stop accepting. ForceClose alone has to end the
// shutdown, otherwise a failed startup waits for nothing.
func TestDNSRelayForceCloseWithoutStopAccept(t *testing.T) {
	guardLocalResolver(t)
	q := drQuery(t, 0x8102, "idle.example.", dnsmessage.TypeA, 0)
	r := drStart(t, drCfg([]string{"127.0.0.1:0"}, []string{"127.0.0.0/8"}, "127.0.0.1:5354"), &relayFakeDialer{}, nil)
	addr := r.Addrs()[0]

	r.ForceClose()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := r.Drain(ctx); err != nil {
		t.Fatalf("Drain after ForceClose without any work: %v", err)
	}
	if _, err := drExchangeUDP(t, addr, q, 300*time.Millisecond); err == nil {
		t.Fatal("UDP still answers after ForceClose")
	}
	if pc, err := drBindUDP(addr); err != nil {
		t.Fatalf("the UDP endpoint stayed bound after ForceClose: %v", err)
	} else {
		pc.Close()
	}
}

// TestDNSRelayStartDuringForceClose starts and closes relays back to back. Start
// reads the listen set while ForceClose takes the sockets away; the two must not
// touch that set without synchronization, which -race reports, and a relay
// closed with no work must still report Drain done.
func TestDNSRelayStartDuringForceClose(t *testing.T) {
	guardLocalResolver(t)
	cfg := drCfg([]string{"127.0.0.1:0", "127.0.0.1:0"}, []string{"127.0.0.0/8"}, "127.0.0.1:5354")
	for i := 0; i < 30; i++ {
		r := drNewRelay(t, cfg, &relayFakeDialer{}, nil)
		go r.Start()
		r.ForceClose()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := r.Drain(ctx)
		cancel()
		if err != nil {
			t.Fatalf("iteration %d: Drain after ForceClose: %v", i, err)
		}
	}
}

// TestDNSRelayUDPLargeQueryNotTruncated sends a query bigger than 4096 bytes.
// The resolver must see exactly the bytes the client sent: a read window smaller
// than a legal datagram cuts the query in the middle, and the client gets
// silence or an answer to a message nobody sent.
func TestDNSRelayUDPLargeQueryNotTruncated(t *testing.T) {
	guardLocalResolver(t)
	q := drPaddedQuery(t, 0x8201, "wide.example.", 1232, 5000)
	if len(q) <= 4096 {
		t.Fatalf("fixture is %d bytes, the test needs a query above 4096", len(q))
	}
	a := drPlainAnswer(t, 0x8201, "wide.example.", [4]byte{203, 0, 113, 8})
	up := drStartUpstream(t, map[uint16][]byte{0x8201: a}, nil)

	d := &relayFakeDialer{}
	r := drStart(t, drCfg([]string{"127.0.0.1:0"}, []string{"127.0.0.0/8"}, up.Addr), d, nil)

	got, err := drExchangeUDP(t, r.Addrs()[0], q, 5*time.Second)
	if err != nil {
		t.Fatalf("UDP query of %d bytes: %v", len(q), err)
	}
	if !bytes.Equal(got, a) {
		t.Fatalf("answer is %d bytes, want the resolver's %d", len(got), len(a))
	}
	select {
	case sent := <-up.Queries:
		if !bytes.Equal(sent, q) {
			t.Fatalf("the resolver received %d of the %d query bytes: the request was cut inside the relay", len(sent), len(q))
		}
	default:
		t.Fatalf("the resolver never saw the query, SSH opens = %d", d.calls.Load())
	}
}

// TestDNSRelayExchangeCountsInDrain checks that Exchange is the same admitted
// request as a UDP or TCP one: Drain waits for it, its answer is the resolver's
// bytes, and a client outside allowed_clients still costs no SSH open.
func TestDNSRelayExchangeCountsInDrain(t *testing.T) {
	guardLocalResolver(t)
	q := drQuery(t, 0x8301, "exchange.example.", dnsmessage.TypeA, 0)
	a := relayResponse(t, q, drOneA("exchange.example.", [4]byte{203, 0, 113, 9}))
	hold := make(chan struct{})
	up := drStartUpstream(t, map[uint16][]byte{0x8301: a}, hold)
	d := &relayFakeDialer{}
	r := drStart(t, drCfg([]string{"127.0.0.1:0"}, []string{"127.0.0.0/8"}, up.Addr), d, nil)

	type result struct {
		answer []byte
		err    error
	}
	done := make(chan result, 1)
	go func() {
		answer, err := r.Exchange(context.Background(), netip.MustParseAddr("127.0.0.1"), q)
		done <- result{answer, err}
	}()
	drWaitState(t, r, 0, 1)

	if err := r.StopAccept(); err != nil {
		t.Fatalf("StopAccept: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := r.Drain(ctx); err == nil {
		t.Fatal("Drain finished while Exchange was still exchanging")
	}

	up.release()
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("Exchange: %v", res.err)
		}
		if !bytes.Equal(res.answer, a) {
			t.Fatal("the Exchange answer differs from the resolver's")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Exchange never returned after the resolver answered")
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	if err := r.Drain(ctx2); err != nil {
		t.Fatalf("Drain after Exchange: %v", err)
	}
	if conns, inflight := r.queued(); conns != 0 || inflight != 0 {
		t.Fatalf("after Drain: %d connections, %d requests", conns, inflight)
	}

	if _, err := r.Exchange(context.Background(), netip.MustParseAddr("203.0.113.9"), q); !errors.Is(err, errDNSRelayRefused) {
		t.Fatalf("Exchange from a foreign client = %v, want a refusal", err)
	}
	if calls := d.calls.Load(); calls != 1 {
		t.Fatalf("SSH opens = %d, want the one admitted exchange", calls)
	}
}

// drSlowUDP stands in for a UDP socket whose peer stopped reading: a write is
// only released by the deadline the socket carries at the moment it starts.
type drSlowUDP struct {
	mu        sync.Mutex
	events    []string
	deadlines []time.Time
	entered   chan string
	proceed   chan struct{}
}

func (f *drSlowUDP) ReadFromUDP([]byte) (int, *net.UDPAddr, error) {
	return 0, nil, net.ErrClosed // these tests never read
}

func (*drSlowUDP) Close() error { return nil }

func (f *drSlowUDP) SetWriteDeadline(d time.Time) error {
	f.mu.Lock()
	f.deadlines = append(f.deadlines, d)
	f.events = append(f.events, "deadline")
	f.mu.Unlock()
	return nil
}

func (f *drSlowUDP) WriteToUDP(b []byte, _ *net.UDPAddr) (int, error) {
	f.mu.Lock()
	f.events = append(f.events, "write:"+string(b))
	wait := time.Until(f.deadlines[len(f.deadlines)-1])
	f.mu.Unlock()
	f.entered <- string(b)
	select {
	case <-time.After(wait):
		return 0, os.ErrDeadlineExceeded
	case <-f.proceed:
		return len(b), nil
	}
}

func (f *drSlowUDP) snapshot() ([]string, []time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...), append([]time.Time(nil), f.deadlines...)
}

// TestDNSRelayUDPWriteDeadline checks that one UDP answer really times out and
// that a worker queued behind it does not push the shared socket deadline
// forward: the blocked write has to be cut by its own term, not by the term of
// whoever writes next.
func TestDNSRelayUDPWriteDeadline(t *testing.T) {
	pc := &drSlowUDP{entered: make(chan string, 4), proceed: make(chan struct{})}
	sock := &dnsRelaySocket{udpSocket: pc}
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}

	firstStart := time.Now()
	first := make(chan error, 1)
	go func() {
		first <- sock.writeAnswer([]byte("a"), to, firstStart.Add(100*time.Millisecond))
	}()
	if got := <-pc.entered; got != "a" {
		t.Fatalf("first write = %q", got)
	}

	second := make(chan error, 1)
	go func() {
		second <- sock.writeAnswer([]byte("b"), to, time.Now().Add(300*time.Millisecond))
	}()

	time.Sleep(50 * time.Millisecond)
	events, deadlines := pc.snapshot()
	if len(deadlines) != 1 || !deadlines[0].Equal(firstStart.Add(100*time.Millisecond)) {
		t.Fatalf("socket deadlines = %v, the blocked write must keep its own", deadlines)
	}
	if strings.Join(events, " ") != "deadline write:a" {
		t.Fatalf("socket events = %v, want the second worker to wait without touching the deadline", events)
	}

	select {
	case err := <-first:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("first write err = %v, want a deadline error", err)
		}
		if took := time.Since(firstStart); took < 90*time.Millisecond {
			t.Fatalf("the write ended after %v, before its own deadline", took)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a blocked UDP write never ended: no deadline applies to it")
	}

	close(pc.proceed)
	select {
	case err := <-second:
		if err != nil {
			t.Fatalf("second write: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the second worker never got its turn")
	}
	events, deadlines = pc.snapshot()
	if strings.Join(events, " ") != "deadline write:a deadline write:b" {
		t.Fatalf("socket events = %v, want one deadline per write", events)
	}
	if len(deadlines) != 2 || !deadlines[1].After(deadlines[0]) {
		t.Fatalf("socket deadlines = %v, want a fresh one for the second write", deadlines)
	}
}
