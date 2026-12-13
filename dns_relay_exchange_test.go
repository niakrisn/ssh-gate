package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/dns/dnsmessage"
)

// All fixtures are synthetic messages against local peers. Nothing here
// resolves names through the system resolver or talks to a real network.

// relayTestQuery packs one synthetic query. edns adds an OPT record with DO.
func relayTestQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type, edns bool) []byte {
	t.Helper()
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qtype, Class: dnsmessage.ClassINET}},
	}
	if edns {
		var h dnsmessage.ResourceHeader
		if err := h.SetEDNS0(1232, 0, true); err != nil {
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

// relayResponse packs a response derived from query, then applies mutate.
func relayResponse(t *testing.T, query []byte, mutate func(*dnsmessage.Message)) []byte {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil {
		t.Fatalf("unpack query: %v", err)
	}
	msg.Response = true
	msg.RecursionAvailable = true
	if mutate != nil {
		mutate(&msg)
	}
	packet, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack response: %v", err)
	}
	return packet
}

func relayFrame(packet []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
}

// relayRawPeer serves framed DNS over TCP. reply sees the accepted query and
// writes raw bytes back, so tests can emit malformed frames on purpose.
func relayRawPeer(t *testing.T, reply func(c net.Conn, query []byte)) (string, chan []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	queries := make(chan []byte, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				var size [2]byte
				if _, err := io.ReadFull(c, size[:]); err != nil {
					return
				}
				packet := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(c, packet); err != nil {
					return
				}
				select {
				case queries <- packet:
				default:
				}
				if reply != nil {
					reply(c, packet)
				}
			}()
		}
	}()
	t.Cleanup(func() { ln.Close(); <-done })
	return ln.Addr().String(), queries
}

// relayAttemptLog records the (pool, upstream) order of dial attempts.
type relayAttemptLog struct {
	mu  sync.Mutex
	seq []string
}

func (l *relayAttemptLog) add(entry string) {
	l.mu.Lock()
	l.seq = append(l.seq, entry)
	l.mu.Unlock()
}

func (l *relayAttemptLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.seq...)
}

// relayFakeDialer is a connected dialer for one fake pool. It never resolves
// names: addresses are literals. It records no-track marks and the SSH open
// budget that exchangeDNSRelay threaded through the context.
type relayFakeDialer struct {
	id      string
	log     *relayAttemptLog
	fail    bool  // connected, but the channel open fails
	dialErr error // returned verbatim, e.g. a quota error
	connFn  func(ctx context.Context, network, addr string) (net.Conn, error)

	calls          atomic.Int64
	lastNoTrack    atomic.Bool
	lastBudgetLeft atomic.Int64
	lastNetwork    sync.Map // network -> true
}

func (f *relayFakeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	f.calls.Add(1)
	f.lastNoTrack.Store(ctx.Value(noTrackKey{}) != nil)
	f.lastNetwork.Store(network, true)
	if b, ok := ctx.Value(sshOpenBudgetKey{}).(*sshOpenBudget); ok {
		f.lastBudgetLeft.Store(int64(b.remaining()))
	} else {
		f.lastBudgetLeft.Store(-1)
	}
	if f.log != nil {
		f.log.add(f.id + " " + addr)
	}
	if f.dialErr != nil {
		return nil, f.dialErr
	}
	if f.fail {
		return nil, net.ErrClosed
	}
	if f.connFn != nil {
		return f.connFn(ctx, network, addr)
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	return d.DialContext(ctx, network, addr)
}

func (*relayFakeDialer) Connected() bool { return true }
func (*relayFakeDialer) stop()           {}

func relayCfg(maxAttempts int, upstreams ...string) DNSRelayConfig {
	cfg := DNSRelayConfig{MaxAttempts: maxAttempts}
	for _, u := range upstreams {
		cfg.Upstreams = append(cfg.Upstreams, netip.MustParseAddrPort(u))
	}
	return cfg
}

// deadTCPPort returns a 127.0.0.1 port with no listener behind it.
func deadTCPPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// guardLocalResolver fails the test if anything consults the system resolver.
func guardLocalResolver(t *testing.T) {
	t.Helper()
	orig := net.DefaultResolver.Dial
	net.DefaultResolver.Dial = func(context.Context, string, string) (net.Conn, error) {
		t.Error("local resolver must not be consulted")
		return nil, errors.New("local resolver disabled in test")
	}
	t.Cleanup(func() { net.DefaultResolver.Dial = orig })
}

// TestDNSRelayWireRoundTrip proves the exchange forwards the query byte for
// byte and returns the resolver response without repacking, for every common
// message shape the plan lists.
func TestDNSRelayWireRoundTrip(t *testing.T) {
	guardLocalResolver(t)
	const client = "10.77.0.5"
	qname := "direct.example."

	cases := []struct {
		name  string
		qtype dnsmessage.Type
		edns  bool
		reply func(*dnsmessage.Message)
	}{
		{"HTTPS", dnsmessage.TypeHTTPS, false, func(m *dnsmessage.Message) {
			q := m.Questions[0]
			m.Answers = []dnsmessage.Resource{doHRecord(q.Name.String(), 60, &dnsmessage.HTTPSResource{
				SVCBResource: dnsmessage.SVCBResource{
					Priority: 0,
					Target:   dnsmessage.MustNewName("."),
					Params:   []dnsmessage.SVCParam{{Key: dnsmessage.SVCParamIPv4Hint, Value: []byte{192, 0, 2, 1}}},
				},
			})}
		}},
		{"CNAME+A", dnsmessage.TypeA, false, func(m *dnsmessage.Message) {
			m.Answers = []dnsmessage.Resource{
				doHRecord(qname, 300, &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("alias.example.")}),
				doHRecord("alias.example.", 60, &dnsmessage.AResource{A: [4]byte{203, 0, 113, 1}}),
			}
		}},
		{"TXT", dnsmessage.TypeTXT, false, func(m *dnsmessage.Message) {
			m.Answers = []dnsmessage.Resource{doHRecord(qname, 60, &dnsmessage.TXTResource{TXT: []string{"v=spf1 -all"}})}
		}},
		{"NXDOMAIN+SOA", dnsmessage.TypeA, false, func(m *dnsmessage.Message) {
			m.RCode = dnsmessage.RCodeNameError
			m.Authorities = []dnsmessage.Resource{doHSOA(qname, 30, 30)}
		}},
		{"UnknownType", dnsmessage.Type(99), false, func(m *dnsmessage.Message) {
			m.Answers = []dnsmessage.Resource{doHRecord(qname, 60, &dnsmessage.UnknownResource{Type: 99, Data: []byte{0xde, 0xad}})}
		}},
		{"EDNSDO", dnsmessage.TypeA, true, func(m *dnsmessage.Message) {
			q := m.Questions[0]
			m.Answers = []dnsmessage.Resource{doHRecord(q.Name.String(), 60, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 2}})}
		}},
		{"QuestionCaseFold", dnsmessage.TypeA, false, func(m *dnsmessage.Message) {
			q := m.Questions[0]
			m.Questions[0].Name = dnsmessage.MustNewName("DIRECT.EXAMPLE.")
			m.Answers = []dnsmessage.Resource{doHRecord(q.Name.String(), 60, &dnsmessage.AResource{A: [4]byte{192, 0, 2, 3}})}
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			query := relayTestQuery(t, 0x4321, qname, tc.qtype, tc.edns)
			response := relayResponse(t, query, tc.reply)
			addr, queries := relayRawPeer(t, func(c net.Conn, _ []byte) { c.Write(relayFrame(response)) })
			d := &relayFakeDialer{}
			got, err := exchangeDNSRelay(context.Background(), relayCfg(3, addr), d, netip.MustParseAddr(client), query)
			if err != nil {
				t.Fatalf("exchange: %v", err)
			}
			if !bytes.Equal(got, response) {
				t.Fatal("response was repacked or altered: bytes differ from what the resolver sent")
			}
			if calls := d.calls.Load(); calls != 1 {
				t.Fatalf("dial calls = %d, want 1", calls)
			}
			if !d.lastNoTrack.Load() {
				t.Fatal("relay dial must be marked no-track")
			}
			if _, ok := d.lastNetwork.Load("tcp"); !ok {
				t.Fatal("relay must dial tcp")
			}
			if d.lastBudgetLeft.Load() != 3 {
				t.Fatalf("budget in ctx = %d, want the shared MaxAttempts budget (3)", d.lastBudgetLeft.Load())
			}
			select {
			case fwd := <-queries:
				if !bytes.Equal(fwd, query) {
					t.Fatal("query was not forwarded byte for byte")
				}
			case <-time.After(time.Second):
				t.Fatal("peer never saw the query")
			}
		})
	}
}

// TestDNSRelayRejectsMismatchedResponse: header or question mismatches,
// partial reads, and multi-message/stateful inputs all fail. Inputs fail
// before any SSH open.
func TestDNSRelayRejectsMismatchedResponse(t *testing.T) {
	client := netip.MustParseAddr("10.77.0.5")
	query := relayTestQuery(t, 0x4321, "direct.example.", dnsmessage.TypeA, false)
	valid := relayResponse(t, query, func(m *dnsmessage.Message) {
		m.Answers = []dnsmessage.Resource{doHRecord("direct.example.", 60, &dnsmessage.AResource{A: [4]byte{203, 0, 113, 9}})}
	})

	t.Run("response side", func(t *testing.T) {
		cases := []struct {
			name  string
			frame func() []byte
		}{
			{"wrongID", func() []byte {
				return relayFrame(relayResponse(t, query, func(m *dnsmessage.Message) { m.ID = 0x9999 }))
			}},
			{"echoRequest", func() []byte {
				var m dnsmessage.Message
				m.Unpack(valid)
				m.Response = false
				p, _ := m.Pack()
				return relayFrame(p)
			}},
			{"questionName", func() []byte {
				return relayFrame(relayResponse(t, query, func(m *dnsmessage.Message) {
					m.Questions[0].Name = dnsmessage.MustNewName("other.example.")
				}))
			}},
			{"questionType", func() []byte {
				return relayFrame(relayResponse(t, query, func(m *dnsmessage.Message) {
					m.Questions[0].Type = dnsmessage.TypeAAAA
				}))
			}},
			{"questionClass", func() []byte {
				return relayFrame(relayResponse(t, query, func(m *dnsmessage.Message) {
					m.Questions[0].Class = dnsmessage.Class(3)
				}))
			}},
			{"twoQuestions", func() []byte {
				return relayFrame(relayResponse(t, query, func(m *dnsmessage.Message) {
					m.Questions = append(m.Questions, m.Questions[0])
				}))
			}},
			{"opcodeStatus", func() []byte {
				return relayFrame(relayResponse(t, query, func(m *dnsmessage.Message) { m.OpCode = 1 }))
			}},
			{"truncated", func() []byte {
				return relayFrame(relayResponse(t, query, func(m *dnsmessage.Message) { m.Truncated = true }))
			}},
			{"shortFrame", func() []byte {
				declared := binary.BigEndian.AppendUint16(nil, 100)
				return append(declared, valid[:10]...)
			}},
			{"garbageBody", func() []byte { return relayFrame(bytes.Repeat([]byte{0xff}, 20)) }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				frame := tc.frame()
				addr, _ := relayRawPeer(t, func(c net.Conn, _ []byte) { c.Write(frame) })
				d := &relayFakeDialer{}
				got, err := exchangeDNSRelay(context.Background(), relayCfg(1, addr), d, client, query)
				if err == nil {
					t.Fatalf("accepted a bad response (%d bytes)", len(got))
				}
				if got != nil {
					t.Fatal("must return no response on error")
				}
				if calls := d.calls.Load(); calls != 1 {
					t.Fatalf("dial calls = %d, want exactly the one configured upstream", calls)
				}
			})
		}
	})

	t.Run("input side never dials", func(t *testing.T) {
		twoQ := relayTestQuery(t, 1, "direct.example.", dnsmessage.TypeA, false)
		var m dnsmessage.Message
		m.Unpack(twoQ)
		m.Questions = append(m.Questions, m.Questions[0])
		twoQPacked, _ := m.Pack()

		cases := []struct {
			name  string
			query []byte
		}{
			{"axfr", relayTestQuery(t, 1, "direct.example.", dnsmessage.Type(252), false)},
			{"ixfr", relayTestQuery(t, 1, "direct.example.", dnsmessage.Type(251), false)},
			{"updateOpcode", func() []byte {
				q := relayTestQuery(t, 1, "direct.example.", dnsmessage.TypeA, false)
				var mm dnsmessage.Message
				mm.Unpack(q)
				mm.OpCode = 5
				p, _ := mm.Pack()
				return p
			}()},
			{"notifyOpcode", func() []byte {
				q := relayTestQuery(t, 1, "direct.example.", dnsmessage.TypeA, false)
				var mm dnsmessage.Message
				mm.Unpack(q)
				mm.OpCode = 4
				p, _ := mm.Pack()
				return p
			}()},
			{"inputIsResponse", valid},
			{"twoQuestions", twoQPacked},
			{"shortInput", []byte{0x12, 0x34, 0x01}},
			{"oversized", bytes.Repeat([]byte{0}, 65536)},
			{"garbage", bytes.Repeat([]byte{0xff}, 13)},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				d := &relayFakeDialer{}
				if _, err := exchangeDNSRelay(context.Background(), relayCfg(3, "127.0.0.1:53"), d, client, tc.query); err == nil {
					t.Fatal("accepted an invalid query")
				}
				if calls := d.calls.Load(); calls != 0 {
					t.Fatalf("rejected input still dialed %d times", calls)
				}
			})
		}
	})
}

// TestDNSRelayCancelClosesChannel: cancelling the caller must close the SSH
// channel promptly (peer sees EOF) and surface context.Canceled.
func TestDNSRelayCancelClosesChannel(t *testing.T) {
	client := netip.MustParseAddr("10.77.0.5")
	query := relayTestQuery(t, 0x4321, "direct.example.", dnsmessage.TypeA, false)

	sawQuery := make(chan struct{})
	peerClosed := make(chan struct{})
	addr, _ := relayRawPeer(t, func(c net.Conn, _ []byte) {
		close(sawQuery)
		// Never answer; return when the relay closes the channel.
		io.Copy(io.Discard, c)
		peerClosed <- struct{}{}
	})

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-sawQuery
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err := exchangeDNSRelay(ctx, relayCfg(3, addr), &relayFakeDialer{}, client, query)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("cancel took %v; deadline won instead of closing the channel", elapsed)
	}
	select {
	case <-peerClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("SSH channel stayed open after cancel")
	}
}

// relayHalfWriteConn reports a short write as success, like a buggy transport.
type relayHalfWriteConn struct{ net.Conn }

func (c relayHalfWriteConn) Write(p []byte) (int, error) {
	if len(p) < 2 {
		return 0, io.ErrShortWrite
	}
	return c.Conn.Write(p[:len(p)/2])
}

func TestDNSRelayPartialWriteIsError(t *testing.T) {
	client := netip.MustParseAddr("10.77.0.5")
	query := relayTestQuery(t, 0x4321, "direct.example.", dnsmessage.TypeA, false)
	addr, _ := relayRawPeer(t, nil)
	d := &relayFakeDialer{connFn: func(ctx context.Context, network, a string) (net.Conn, error) {
		c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, a)
		if err != nil {
			return nil, err
		}
		return relayHalfWriteConn{c}, nil
	}}
	if _, err := exchangeDNSRelay(context.Background(), relayCfg(1, addr), d, client, query); err == nil {
		t.Fatal("partial write must fail the exchange")
	}
}

func TestDNSRelayQuotaFailsFast(t *testing.T) {
	client := netip.MustParseAddr("10.77.0.5")
	query := relayTestQuery(t, 0x4321, "direct.example.", dnsmessage.TypeA, false)
	d := &relayFakeDialer{dialErr: &pendingOpenLimitError{limit: 1}}
	_, err := exchangeDNSRelay(context.Background(), relayCfg(3, "127.0.0.1:53", "127.0.0.2:53"), d, client, query)
	if !sshQuotaExhausted(err) {
		t.Fatalf("err = %v, want the service quota error back unchanged", err)
	}
	if calls := d.calls.Load(); calls != 1 {
		t.Fatalf("quota exhaustion must fail immediately, got %d dials", calls)
	}
}

// TestDNSRelayPoolOrderAndRetry: within each ranked pool upstreams run in
// configuration order; a failed pool is left behind for the next available
// one, and the shared budget travels in the context untouched.
func TestDNSRelayPoolOrderAndRetry(t *testing.T) {
	client := netip.MustParseAddr("10.77.0.5")
	query := relayTestQuery(t, 0x4321, "direct.example.", dnsmessage.TypeA, false)
	response := relayResponse(t, query, func(m *dnsmessage.Message) {
		m.Answers = []dnsmessage.Resource{doHRecord("direct.example.", 60, &dnsmessage.AResource{A: [4]byte{203, 0, 113, 7}})}
	})
	liveAddr, _ := relayRawPeer(t, func(c net.Conn, _ []byte) { c.Write(relayFrame(response)) })
	dead := deadTCPPort(t)

	poolOf := func(id string, d dialer) *sshTransportPool {
		p := newSSHTransportPool(d)
		p.id = id
		return p
	}
	// Hash order decides ranking; probe it with neutral dialers, then put the
	// failing dialer on the pool that will be tried first.
	probe := &sshDialerSet{pools: []*sshTransportPool{poolOf("edge-a", &alwaysConnectedDialer{}), poolOf("edge-b", &alwaysConnectedDialer{})}}
	ranked := probe.rankedPools(client.String(), "direct.example.", "client_ip")
	if len(ranked) != 2 {
		t.Fatalf("ranked pools = %d, want 2", len(ranked))
	}
	firstID, secondID := ranked[0].id, ranked[1].id

	log := &relayAttemptLog{}
	first := &relayFakeDialer{id: firstID, log: log, fail: true}
	second := &relayFakeDialer{id: secondID, log: log}
	set := &sshDialerSet{pools: []*sshTransportPool{poolOf(firstID, first), poolOf(secondID, second)}}

	cfg := relayCfg(4, dead, liveAddr)
	cfg.HashKey = "client_ip" // must match the key the ranking probe used
	got, err := exchangeDNSRelay(context.Background(), cfg, set, client, query)
	if err != nil {
		t.Fatalf("exchange: %v (attempt log %v)", err, log.snapshot())
	}
	if !bytes.Equal(got, response) {
		t.Fatal("pool retry returned a different response")
	}
	want := []string{
		firstID + " " + dead, firstID + " " + liveAddr,
		secondID + " " + dead, secondID + " " + liveAddr,
	}
	if gotSeq := log.snapshot(); len(gotSeq) != len(want) {
		t.Fatalf("attempt sequence = %v, want %v", gotSeq, want)
	} else {
		for i := range want {
			if gotSeq[i] != want[i] {
				t.Fatalf("attempt sequence = %v, want %v", gotSeq, want)
			}
		}
	}
	if second.lastBudgetLeft.Load() != 4 {
		t.Fatalf("shared budget not in ctx: %d, want 4", second.lastBudgetLeft.Load())
	}
}

// TestDNSRelayRealDirectTCPIP runs one exchange over a real SSH server and a
// real direct-tcpip channel through sshDialer. MaxAttempts=2 must cover two
// real opens exactly: sshDialer charges its budget once per open, and the
// relay loop must not charge the same open a second time.
func TestDNSRelayRealDirectTCPIP(t *testing.T) {
	guardLocalResolver(t)
	client := netip.MustParseAddr("10.77.0.5")
	query := relayTestQuery(t, 0x4321, "direct.example.", dnsmessage.TypeA, false)
	response := relayResponse(t, query, func(m *dnsmessage.Message) {
		m.Answers = []dnsmessage.Resource{doHRecord("direct.example.", 60, &dnsmessage.AResource{A: [4]byte{203, 0, 113, 5}})}
	})
	liveAddr, _ := relayRawPeer(t, func(c net.Conn, _ []byte) { c.Write(relayFrame(response)) })
	f := startOpenForwardingSSH(t)
	dead := deadTCPPort(t)

	got, err := exchangeDNSRelay(context.Background(), relayCfg(2, dead, liveAddr), f.d, client, query)
	if err != nil {
		t.Fatalf("exchange over real SSH: %v", err)
	}
	if !bytes.Equal(got, response) {
		t.Fatal("response bytes differ through direct-tcpip")
	}
	if opens := f.opens.Load(); opens != 1 {
		t.Fatalf("forwarded direct-tcpip channels = %d, want 1", opens)
	}
}

// startOpenForwardingSSH is startForwardingSSH without the fixed destination:
// it forwards any direct-tcpip target so the relay can also try a dead
// upstream through the same real SSH server.
func startOpenForwardingSSH(t *testing.T) *forwardingSSH {
	t.Helper()
	f := &forwardingSSH{closed: make(chan struct{}, 64)}
	addr, signer := startTestSSHServerWithChannelHandler(t, "", true, func(open ssh.NewChannel) error {
		var dest struct {
			Host       string
			Port       uint32
			OriginHost string
			OriginPort uint32
		}
		if err := ssh.Unmarshal(open.ExtraData(), &dest); err != nil || open.ChannelType() != "direct-tcpip" {
			return open.Reject(ssh.Prohibited, "unexpected channel")
		}
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(dest.Host, fmt.Sprint(dest.Port)), time.Second)
		if err != nil {
			return open.Reject(ssh.ConnectionFailed, err.Error())
		}
		ch, requests, err := open.Accept()
		if err != nil {
			conn.Close()
			return err
		}
		f.opens.Add(1)
		f.active.Add(1)
		go ssh.DiscardRequests(requests)
		go func() {
			copied := make(chan struct{})
			go func() {
				io.Copy(conn, ch)
				conn.Close()
				close(copied)
			}()
			io.Copy(ch, conn)
			ch.Close()
			conn.Close()
			<-copied
			f.active.Add(-1)
			f.closed <- struct{}{}
		}()
		return nil
	})
	f.d = &sshDialer{client: connectTestSSHClient(t, addr, signer)}
	return f
}

// TestDNSRelaySharedDeadlineOnSilentResolver bounds the whole exchange by one
// shared 3 s deadline: a resolver that takes the query and stays silent must
// not cost MaxAttempts times the deadline, and the caller must get the deadline
// error rather than a hung channel.
func TestDNSRelaySharedDeadlineOnSilentResolver(t *testing.T) {
	guardLocalResolver(t)
	if dnsRelayDeadline != 3*time.Second {
		t.Fatalf("the shared exchange deadline is %v, the plan requires 3 s", dnsRelayDeadline)
	}
	client := netip.MustParseAddr("10.77.0.5")
	query := relayTestQuery(t, 0x4321, "direct.example.", dnsmessage.TypeA, false)

	hold := make(chan struct{})
	// The peer reads the query and never answers; its own socket deadline is
	// irrelevant because the handler performs no I/O while holding.
	addr, queries := relayRawPeer(t, func(net.Conn, []byte) { <-hold })
	t.Cleanup(func() { close(hold) })

	d := &relayFakeDialer{}
	// Two attempts on the same silent resolver: without a shared deadline this
	// would take twice as long.
	start := time.Now()
	_, err := exchangeDNSRelay(context.Background(), relayCfg(3, addr, addr), d, client, query)
	elapsed := time.Since(start)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the shared deadline", err)
	}
	if elapsed < dnsRelayDeadline-100*time.Millisecond {
		t.Fatalf("the exchange gave up after %v, before the %v deadline", elapsed, dnsRelayDeadline)
	}
	if elapsed > dnsRelayDeadline+time.Second {
		t.Fatalf("the %v deadline is not shared between attempts: it took %v", dnsRelayDeadline, elapsed)
	}
	if calls := d.calls.Load(); calls < 1 || calls > 2 {
		t.Fatalf("SSH opens = %d, want 1 or 2 inside one shared deadline", calls)
	}
	select {
	case <-queries:
	case <-time.After(time.Second):
		t.Fatal("the resolver never saw the query, so nothing was held open")
	}
}
