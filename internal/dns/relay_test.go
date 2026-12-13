package dns

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"ssh-gate/internal/config"
	"ssh-gate/internal/session"
	"ssh-gate/internal/upstream"
)

type relaySlot struct {
	online  bool
	opens   atomic.Int32
	timeout time.Duration
	wait    <-chan struct{}
	started chan struct{}
}

func (*relaySlot) Server() string      { return "one" }
func (s *relaySlot) Connected() bool   { return s.online }
func (*relaySlot) OutageEpoch() uint64 { return 0 }
func (*relaySlot) Close() error        { return nil }
func (s *relaySlot) Dial(ctx context.Context, addr netip.AddrPort, _ uint64) (upstream.Conn, error) {
	s.opens.Add(1)
	if s.wait != nil {
		close(s.started)
		select {
		case <-s.wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return localDial(ctx, addr)
}

type relayGuard struct {
	mu       sync.Mutex
	live     context.Context
	lease    session.Lease
	acquired atomic.Int32
	released chan struct{}
	observed chan []byte
}

func newRelayGuard(ctx context.Context) *relayGuard {
	return &relayGuard{
		live: ctx, lease: session.Lease{IP: netip.MustParseAddr("127.0.0.1"), Epoch: 7, Number: 1},
		released: make(chan struct{}, 10), observed: make(chan []byte, 10),
	}
}

func (g *relayGuard) Acquire(ip netip.Addr) (session.ID, session.Principal, session.Lease, context.Context, func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.acquired.Add(1)
	return "device", session.Principal{}, g.lease, g.live, func() { g.released <- struct{}{} }, nil
}

func (*relayGuard) OnRelease(func(context.Context) error) func() { return func() {} }

func (g *relayGuard) Observe(l session.Lease, query, reply []byte, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if l != g.lease || g.live.Err() != nil || len(query) == 0 || now.IsZero() {
		panic("invalid DNS observation")
	}
	g.observed <- bytes.Clone(reply)
}

func relayConfig() config.Ingress {
	return config.Ingress{Type: "dns", Listen: "127.0.0.1:0", DNSUpstream: "vpn",
		AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
}

func relayDeps(t *testing.T, slot *relaySlot, servers ...string) (*Registry, *upstream.Pool) {
	t.Helper()
	r := New(map[string]config.Resolver{"remote": {Type: "tcp", Servers: servers}})
	t.Cleanup(func() { r.Close() })
	p, err := upstream.Start(t.Context(), map[string]config.Upstream{
		"vpn": {Transport: "ssh", Resolver: "remote", Timeout: slot.timeout, Servers: []config.Server{{ID: "one", MaxPendingServiceOpens: 1}}},
	}, map[string]upstream.Factory{"ssh": func(context.Context, config.Upstream) ([]upstream.Slot, error) {
		return []upstream.Slot{slot}, nil
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return r, p
}

func startTestRelay(t *testing.T, cfg config.Ingress, guard Guard, slot *relaySlot, servers ...string) *relay {
	t.Helper()
	r, p := relayDeps(t, slot, servers...)
	inst, err := StartRelay(t.Context(), cfg, r, p, guard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		inst.ForceClose()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := inst.Drain(ctx); err != nil {
			t.Error(err)
		}
		if err := inst.Close(); err != nil {
			t.Error(err)
		}
	})
	return inst.(*relay)
}

func relayQuery(t *testing.T, name string, kind dnsmessage.Type) []byte {
	t.Helper()
	_, packet, err := newDNSQuestion(name, kind, 1234)
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func relaySend(t *testing.T, s *relay, proto string, packet []byte) net.Conn {
	t.Helper()
	c, err := net.DialTimeout(proto, s.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if proto == "udp" {
		_, err = c.Write(packet)
	} else {
		err = writeFrame(c, packet)
	}
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func relayAsk(t *testing.T, s *relay, proto string, query []byte) dnsmessage.Message {
	t.Helper()
	c := relaySend(t, s, proto, query)
	defer c.Close()
	var raw []byte
	var err error
	if proto == "udp" {
		b := make([]byte, 65535)
		n, readErr := c.Read(b)
		raw, err = b[:n], readErr
	} else {
		raw, err = readFrame(c)
	}
	if err != nil {
		t.Fatal(err)
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil || !msg.Response || msg.ID != 1234 {
		t.Fatal(msg, err)
	}
	return msg
}

func waitRelay(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for relay")
	}
}

func noRelayReply(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	n, err := c.Read(make([]byte, 512))
	if n != 0 || err == nil {
		t.Fatal("unexpected reply", n, err)
	}
	var network net.Error
	if c.LocalAddr().Network() == "tcp" && errors.As(err, &network) && network.Timeout() {
		t.Fatal("TCP connection stayed open")
	}
}

func TestRelay(t *testing.T) {
	cfg := relayConfig()
	cfg.Pool = cfg.AllowedClients[0]
	gatewayIP := netip.MustParseAddr("127.0.0.2")
	localIP := netip.MustParseAddr("127.0.0.19")
	cfg.VPN = config.VPN{Gateway: gatewayIP, StatsHost: "stats.vpn.test"}
	cfg.Records = map[string][]netip.Addr{"local.test": {localIP}}
	guard := newRelayGuard(t.Context())
	slot := &relaySlot{}
	s := startTestRelay(t, cfg, guard, slot, "127.0.0.1:53")
	for _, proto := range []string{"udp", "tcp"} {
		for host, want := range map[string]netip.Addr{"LOCAL.test": localIP, "Stats.vpn.test.": gatewayIP} {
			msg := relayAsk(t, s, proto, relayQuery(t, host, dnsmessage.TypeA))
			if len(msg.Answers) != 1 {
				t.Fatal(msg)
			}
			got := netip.AddrFrom4(msg.Answers[0].Body.(*dnsmessage.AResource).A)
			if got != want || slot.opens.Load() != 0 {
				t.Fatalf("%s %s: got %v, want %v, opens=%d", proto, host, got, want, slot.opens.Load())
			}
			waitRelay(t, guard.released)
			if len(guard.observed) != 1 {
				t.Fatal("missing observation")
			}
			var observed dnsmessage.Message
			if err := observed.Unpack(<-guard.observed); err != nil || len(observed.Answers) != 1 {
				t.Fatal(observed, err)
			}
		}
	}
	msg := relayAsk(t, s, "udp", relayQuery(t, "stats.vpn.test", dnsmessage.TypeAAAA))
	if msg.RCode != 0 || len(msg.Answers) != 0 || slot.opens.Load() != 0 {
		t.Fatal(msg)
	}
	waitRelay(t, guard.released)
}

func TestRelayBindRollback(t *testing.T) {
	cfg := relayConfig()
	c, err := net.ListenPacket("udp4", cfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cfg.Listen = c.LocalAddr().String()
	r, p := relayDeps(t, &relaySlot{}, "127.0.0.1:53")
	if inst, err := StartRelay(t.Context(), cfg, r, p, nil); err == nil {
		inst.Close()
		t.Fatal("ignored UDP bind failure")
	}
	ln, err := net.Listen("tcp4", cfg.Listen)
	if err != nil {
		t.Fatal("leaked TCP listener", err)
	}
	ln.Close()
}

func TestRelayForward(t *testing.T) {
	server, calls := tcpDNSPeer(t, func(c net.Conn) {
		q, err := readTCPDNSQuery(c)
		if err != nil {
			t.Error(err)
			return
		}
		reply := tcpDNSAnswer(q, 45)
		switch q.Questions[0].Name.String() {
		case "id.test.":
			reply.ID++
		case "question.test.":
			reply.Questions[0].Type = dnsmessage.TypeAAAA
		case "negative.test.":
			reply.RCode = dnsmessage.RCodeNameError
			reply.Answers = nil
		case "large.test.":
			for range 50 {
				reply.Answers = append(reply.Answers, reply.Answers[0])
			}
		}
		if err := writeTCPDNSAnswer(c, reply); err != nil {
			t.Error(err)
		}
	})
	s := startTestRelay(t, relayConfig(), nil, &relaySlot{online: true}, server)
	for _, name := range []string{"id.test", "question.test"} {
		msg := relayAsk(t, s, "udp", relayQuery(t, name, dnsmessage.TypeA))
		if msg.RCode != dnsmessage.RCodeServerFailure || len(msg.Answers) != 0 {
			t.Fatal(name, msg)
		}
	}
	msg := relayAsk(t, s, "tcp", relayQuery(t, "negative.test", dnsmessage.TypeA))
	if msg.RCode != dnsmessage.RCodeNameError {
		t.Fatal(msg)
	}
	q := relayQuery(t, "large.test", dnsmessage.TypeA)
	msg = relayAsk(t, s, "udp", q)
	if !msg.Truncated || len(msg.Answers) != 0 {
		t.Fatal(msg)
	}
	msg = relayAsk(t, s, "tcp", q)
	if msg.Truncated || len(msg.Answers) != 51 {
		t.Fatal(msg)
	}
	msg = relayAsk(t, s, "udp", relayQuery(t, "transfer.test", 252))
	if msg.RCode != dnsmessage.RCodeRefused || calls.Load() != 5 {
		t.Fatal(msg, calls.Load())
	}
}

func TestRelayLeaseCanceled(t *testing.T) {
	for _, proto := range []string{"udp", "tcp"} {
		t.Run(proto, func(t *testing.T) {
			started, closed := make(chan struct{}), make(chan struct{})
			server, _ := tcpDNSPeer(t, func(c net.Conn) {
				if _, err := readTCPDNSQuery(c); err != nil {
					t.Error(err)
					return
				}
				close(started)
				if _, err := c.Read(make([]byte, 1)); err == nil {
					t.Error("upstream left open")
				}
				close(closed)
			})
			ctx, revoke := context.WithCancel(t.Context())
			defer revoke()
			guard := newRelayGuard(ctx)
			cfg := relayConfig()
			cfg.Pool = cfg.AllowedClients[0]
			s := startTestRelay(t, cfg, guard, &relaySlot{online: true}, server)
			c := relaySend(t, s, proto, relayQuery(t, "public.test", dnsmessage.TypeA))
			waitRelay(t, started)
			if len(guard.released) != 0 {
				t.Fatal("early release")
			}
			revoke()
			waitRelay(t, closed)
			waitRelay(t, guard.released)
			noRelayReply(t, c)
			if len(guard.observed) != 0 {
				t.Fatal("observed canceled reply")
			}
		})
	}
}

func TestRelayAdmission(t *testing.T) {
	for _, kind := range []string{"foreign", "overload", "wrong lease"} {
		t.Run(kind, func(t *testing.T) {
			cfg := relayConfig()
			cfg.Pool = cfg.AllowedClients[0]
			g := newRelayGuard(t.Context())
			if kind == "foreign" {
				cfg.AllowedClients = []netip.Prefix{netip.MustParsePrefix("127.0.0.2/32")}
			}
			if kind == "wrong lease" {
				g.lease.IP = netip.MustParseAddr("127.0.0.3")
			}
			slot := &relaySlot{online: true}
			s := startTestRelay(t, cfg, g, slot, "192.0.2.1:53")
			if kind == "overload" {
				for range cap(s.requests) {
					s.requests <- struct{}{}
				}
			}
			for _, proto := range []string{"udp", "tcp"} {
				noRelayReply(t, relaySend(t, s, proto, relayQuery(t, "public.test", dnsmessage.TypeA)))
			}
			if slot.opens.Load() != 0 || len(g.observed) != 0 || kind == "foreign" && g.acquired.Load() != 0 {
				t.Fatal(slot.opens.Load(), len(g.observed), g.acquired.Load())
			}
		})
	}
}

func TestRelayGuardMode(t *testing.T) {
	r, p := relayDeps(t, &relaySlot{}, "127.0.0.1:53")
	for _, managed := range []bool{false, true} {
		cfg := relayConfig()
		var guard Guard
		if managed {
			cfg.Pool = cfg.AllowedClients[0]
		} else {
			guard = newRelayGuard(t.Context())
		}
		if inst, err := StartRelay(t.Context(), cfg, r, p, guard); err == nil {
			inst.Close()
			t.Fatal("accepted wrong guard mode", managed)
		}
	}
}

func TestRelayQueuedLeaseReuse(t *testing.T) {
	completed := make(chan struct{}, 2)
	server, _ := tcpDNSPeer(t, func(c net.Conn) {
		q, err := readTCPDNSQuery(c)
		if err != nil {
			t.Error(err)
			return
		}
		if err := writeTCPDNSAnswer(c, tcpDNSAnswer(q, 45)); err != nil {
			t.Error(err)
			return
		}
		// The relay has received the reply and closed its SSH channel.
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Error("unexpected second query")
		}
		completed <- struct{}{}
	})
	ctx, revoke := context.WithCancel(t.Context())
	defer revoke()
	g := newRelayGuard(ctx)
	cfg := relayConfig()
	cfg.Pool = cfg.AllowedClients[0]
	s := startTestRelay(t, cfg, g, &relaySlot{online: true}, server)
	s.writer <- struct{}{}
	q := relayQuery(t, "public.test", dnsmessage.TypeA)
	c := relaySend(t, s, "udp", q)
	waitRelay(t, completed)
	revoke()
	waitRelay(t, g.released)
	g.mu.Lock()
	g.live = t.Context()
	g.lease.Number++
	g.mu.Unlock()
	<-s.writer
	noRelayReply(t, c)
	if len(g.observed) != 0 {
		t.Fatal("late observation")
	}
	if reply := relayAsk(t, s, "udp", q); len(reply.Answers) != 1 {
		t.Fatal(reply)
	}
	waitRelay(t, g.released)
	if len(g.observed) != 1 {
		t.Fatal("new lease not observed")
	}
}

type pausedAdmission struct {
	*relayGuard
	entered, resume chan struct{}
	readers         []func(context.Context) error
	once            sync.Once
}

func (g *pausedAdmission) OnRelease(wait func(context.Context) error) func() {
	g.readers = append(g.readers, wait)
	return func() {}
}

func (g *pausedAdmission) Acquire(ip netip.Addr) (session.ID, session.Principal, session.Lease, context.Context, func(), error) {
	g.once.Do(func() {
		close(g.entered)
		<-g.resume
	})
	return g.relayGuard.Acquire(ip)
}

func TestRelayReuseDuringAdmission(t *testing.T) {
	for _, proto := range []string{"udp", "tcp"} {
		t.Run(proto, func(t *testing.T) {
			cfg := relayConfig()
			cfg.Pool = cfg.AllowedClients[0]
			cfg.Records = map[string][]netip.Addr{"local.test": {netip.MustParseAddr("127.0.0.19")}}
			old, revoke := context.WithCancel(t.Context())
			defer revoke()
			g := &pausedAdmission{relayGuard: newRelayGuard(old), entered: make(chan struct{}), resume: make(chan struct{})}
			s := startTestRelay(t, cfg, g, &relaySlot{}, "127.0.0.1:53")
			resume := sync.OnceFunc(func() { close(g.resume) })
			defer resume()
			query := relayQuery(t, "local.test", dnsmessage.TypeA)
			first := relaySend(t, s, proto, query)
			waitRelay(t, g.entered)
			queued := relaySend(t, s, proto, query)
			revoke()
			if len(g.readers) != 2 {
				t.Fatal("missing TCP or UDP admission barrier", len(g.readers))
			}
			wait := func(ctx context.Context) error {
				for _, read := range g.readers {
					if err := read(ctx); err != nil {
						return err
					}
				}
				return nil
			}
			short, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			if err := wait(short); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("released while Acquire was pending", err)
			}
			resume()
			ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
			defer stop()
			if err := wait(ctx); err != nil || g.acquired.Load() != 2 {
				t.Fatal("old input not drained", err, g.acquired.Load())
			}
			g.mu.Lock()
			g.live = t.Context()
			g.lease.Number++
			g.mu.Unlock()
			noRelayReply(t, first)
			noRelayReply(t, queued)
			if len(g.observed) != 0 {
				t.Fatal("observed old input")
			}
			if reply := relayAsk(t, s, proto, query); len(reply.Answers) != 1 {
				t.Fatal("first query of next lease", reply)
			}
		})
	}
}

func TestRelayEDNS(t *testing.T) {
	cfg := relayConfig()
	cfg.Records = map[string][]netip.Addr{}
	for i := range 100 {
		ip := netip.AddrFrom4([4]byte{127, 0, 0, byte(i + 1)})
		cfg.Records["huge.test"] = append(cfg.Records["huge.test"], ip)
		if i < 45 {
			cfg.Records["big.test"] = append(cfg.Records["big.test"], ip)
		}
	}
	s := startTestRelay(t, cfg, nil, &relaySlot{}, "127.0.0.1:53")
	for _, tc := range []struct {
		host       string
		size, want int
	}{{"big.test", 512, 0}, {"big.test", 1024, 45}, {"huge.test", 4096, 0}} {
		var q dnsmessage.Message
		if err := q.Unpack(relayQuery(t, tc.host, dnsmessage.TypeA)); err != nil {
			t.Fatal(err)
		}
		var h dnsmessage.ResourceHeader
		if err := h.SetEDNS0(tc.size, 0, false); err != nil {
			t.Fatal(err)
		}
		q.Additionals = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.OPTResource{}}}
		packet, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		m := relayAsk(t, s, "udp", packet)
		if m.Truncated != (tc.want == 0) || len(m.Answers) != tc.want || len(m.Additionals) != 1 || int(m.Additionals[0].Header.Class) > 1232 {
			t.Fatal(tc, m)
		}
	}
}

func TestRelayDeadline(t *testing.T) {
	server, calls := tcpDNSPeer(t, func(c net.Conn) {
		if _, err := readTCPDNSQuery(c); err != nil {
			t.Error(err)
			return
		}
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Error("unexpected second query")
		}
	})
	s := startTestRelay(t, relayConfig(), nil, &relaySlot{online: true, timeout: 100 * time.Millisecond}, server, server)
	msg := relayAsk(t, s, "udp", relayQuery(t, "public.test", dnsmessage.TypeA))
	if msg.RCode != dnsmessage.RCodeServerFailure || calls.Load() != 1 {
		t.Fatal(msg, calls.Load())
	}
}

func TestRelayAttempts(t *testing.T) {
	bad, badCalls := tcpDNSPeer(t, func(c net.Conn) {
		q, err := readTCPDNSQuery(c)
		if err != nil {
			t.Error(err)
			return
		}
		q.ID++
		if err := writeTCPDNSAnswer(c, tcpDNSAnswer(q, 45)); err != nil {
			t.Error(err)
		}
	})
	good, goodCalls := tcpDNSPeer(t, func(c net.Conn) {
		q, err := readTCPDNSQuery(c)
		if err != nil {
			t.Error(err)
			return
		}
		if err := writeTCPDNSAnswer(c, tcpDNSAnswer(q, 45)); err != nil {
			t.Error(err)
		}
	})
	query := relayQuery(t, "public.test", dnsmessage.TypeA)
	s := startTestRelay(t, relayConfig(), nil, &relaySlot{online: true}, bad, bad, bad, good)
	if msg := relayAsk(t, s, "udp", query); msg.RCode != dnsmessage.RCodeServerFailure || badCalls.Load() != 3 || goodCalls.Load() != 0 {
		t.Fatal(msg, badCalls.Load(), goodCalls.Load())
	}
	s = startTestRelay(t, relayConfig(), nil, &relaySlot{online: true}, bad, good, bad)
	if msg := relayAsk(t, s, "tcp", query); len(msg.Answers) != 1 || badCalls.Load() != 4 || goodCalls.Load() != 1 {
		t.Fatal(msg, badCalls.Load(), goodCalls.Load())
	}
}

func TestRelayQuota(t *testing.T) {
	hold := make(chan struct{})
	slot := &relaySlot{online: true, wait: hold, started: make(chan struct{})}
	s := startTestRelay(t, relayConfig(), nil, slot, "192.0.2.1:53", "192.0.2.2:53")
	query := relayQuery(t, "public.test", dnsmessage.TypeA)
	relaySend(t, s, "tcp", query)
	waitRelay(t, slot.started)
	msg := relayAsk(t, s, "udp", query)
	if msg.RCode != dnsmessage.RCodeServerFailure || slot.opens.Load() != 1 {
		t.Fatal(msg, slot.opens.Load())
	}
	state := s.pool.Snapshot()[0]
	if state.Active != 0 || state.PendingClient != 0 || state.PendingService != 1 || state.ServiceOpens != 1 {
		t.Fatal(state)
	}
	s.ForceClose()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := s.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	close(hold)
}

func TestRelayStopAccept(t *testing.T) {
	hold, started := make(chan struct{}), make(chan struct{})
	server, _ := tcpDNSPeer(t, func(c net.Conn) {
		q, err := readTCPDNSQuery(c)
		if err != nil {
			t.Error(err)
			return
		}
		close(started)
		<-hold
		if err := writeTCPDNSAnswer(c, tcpDNSAnswer(q, 60)); err != nil {
			t.Error(err)
		}
	})
	defer close(hold)
	s := startTestRelay(t, relayConfig(), nil, &relaySlot{online: true}, server)
	idle := relaySend(t, s, "tcp", relayQuery(t, "refused.test", 252))
	if _, err := readFrame(idle); err != nil {
		t.Fatal(err)
	}
	c := relaySend(t, s, "udp", relayQuery(t, "public.test", dnsmessage.TypeA))
	waitRelay(t, started)
	if err := s.StopAccept(); err != nil || s.Ready() {
		t.Fatal(err)
	}
	noRelayReply(t, idle)
	wait, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(s.Drain(wait), context.Canceled) {
		t.Fatal("drained before reply")
	}
	hold <- struct{}{}
	b := make([]byte, 512)
	n, err := c.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(b[:n]); err != nil || len(m.Answers) != 1 {
		t.Fatal(err, m)
	}
	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if err := s.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-s.Done(); err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", s.Addr().String())
	if err != nil {
		t.Fatal("UDP still bound", err)
	}
	udp.Close()
}

func TestRelayLoopFailure(t *testing.T) {
	for _, proto := range []string{"tcp", "udp"} {
		s := startTestRelay(t, relayConfig(), nil, &relaySlot{}, "127.0.0.1:53")
		if proto == "tcp" {
			s.tcp.Close()
		} else {
			s.udp.Close()
		}
		select {
		case err := <-s.Done():
			if err == nil || s.Ready() {
				t.Fatal(proto, err)
			}
		case <-time.After(time.Second):
			t.Fatal(proto, "loop exit not reported")
		}
	}
}
