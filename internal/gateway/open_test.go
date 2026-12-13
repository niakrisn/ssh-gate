package gateway

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ssh-gate/internal/config"
	"ssh-gate/internal/dns"
	"ssh-gate/internal/transport/direct"
	"ssh-gate/internal/upstream"
)

func TestOpen(t *testing.T) {
	r := request()
	r.Target.Name = "Test.Example."
	local := netip.MustParseAddrPort("192.168.1.1:443")
	route := config.Routing{Default: "remote", Rules: []config.RouteRule{
		{Match: subnet("192.168.0.0/16"), Upstream: "unused"},
		{Match: subnet("10.0.0.0/8"), Upstream: "local"},
	}}
	remote, directPath := path("remote", "a"), path("local", "")
	picker := paths{remote, directPath}
	var passes, opens int
	directPath.dial = func(_ context.Context, addr netip.AddrPort) (upstream.Conn, error) {
		opens++
		return &conn{}, nil
	}
	resolver := lookup(func(ctx context.Context, p upstream.Path, name string) ([]netip.Addr, error) {
		passes++
		if name != r.Target.Name || remote.active+directPath.active != 1 || p.(*testPath).active != 1 {
			t.Fatal("wrong name or reservation", name, p.Scope())
		}
		if p.Direct() {
			return []netip.Addr{local.Addr()}, nil
		}
		return ips("10.1.2.3"), nil
	})
	got, err := New(allow, route, picker, resolver, nil).Open(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	if got.Actual != local || passes != 2 || opens != 1 {
		t.Fatal(got)
	}
	if got.Reason != "routing.rules[1]" || got.Path != directPath.Scope() || directPath.active != 1 || remote.active != 0 {
		t.Fatal(got, directPath.active, remote.active)
	}
	got.Conn.Close()

	access := config.Access{Default: "allow", Rules: []config.AccessRule{{Match: subnet("192.168.0.0/16"), Action: "deny"}}}
	_, err = New(access, route, picker, resolver, nil).Open(t.Context(), r)
	wantFailure(t, err, "denied")
	route.Rules = nil
	_, err = New(allow, route, picker, resolver, nil).Open(t.Context(), r)
	wantFailure(t, err, "denied")
	if opens != 1 || passes != 5 || remote.active != 0 || directPath.active != 0 {
		t.Fatal(opens, passes, remote.active, directPath.active)
	}
}

var allow = config.Access{Default: "allow"}
var viaSSH = config.Routing{Default: "remote"}

func request() Request {
	return Request{Ingress: "proxy", Protocol: "http", Source: netip.MustParseAddrPort("192.0.2.10:5000"), Target: Target{Name: "test.example", Port: 443}}
}

func fixed() Request {
	r := request()
	r.Protocol = "transparent"
	r.Target = Target{Fixed: true, IP: netip.MustParseAddr("203.0.113.1"), Port: 443, Hint: "hint.example", Origin: "sni"}
	return r
}

func subnet(s string) config.Match { return config.Match{Destination: netip.MustParsePrefix(s)} }

func ips(addrs ...string) []netip.Addr {
	var out []netip.Addr
	for _, addr := range addrs {
		out = append(out, netip.MustParseAddr(addr))
	}
	return out
}

func wantFailure(t *testing.T, err error, kind string) {
	t.Helper()
	var fail *Failure
	if !errors.As(err, &fail) || fail.Kind != kind || errors.Unwrap(fail) == nil {
		t.Fatalf("want failure %s, got %v", kind, err)
	}
}

type lookup func(context.Context, upstream.Path, string) ([]netip.Addr, error)

func (f lookup) Lookup(ctx context.Context, p upstream.Path, name string, fresh bool) ([]netip.Addr, error) {
	if fresh {
		panic("client requested a probe")
	}
	return f(ctx, p, name)
}

func answers(addrs ...string) lookup {
	return func(context.Context, upstream.Path, string) ([]netip.Addr, error) {
		return ips(addrs...), nil
	}
}

type conn struct {
	net.Conn
	closes atomic.Int32
}

func (c *conn) CloseWrite() error { return nil }
func (c *conn) Close() error      { c.closes.Add(1); return nil }

type testPath struct {
	scope       upstream.Scope
	active, max int
	timeout     time.Duration
	dial        func(context.Context, netip.AddrPort) (upstream.Conn, error)
}

func path(group, server string) *testPath {
	return &testPath{scope: upstream.Scope{Group: group, Server: server}}
}

func (p *testPath) Scope() upstream.Scope        { return p.scope }
func (p *testPath) Direct() bool                 { return p.scope.Server == "" }
func (p *testPath) Limits() (int, time.Duration) { return p.max, p.timeout }
func (p *testPath) Reserve() (func(), error) {
	if p.active > 0 {
		return nil, upstream.ErrQuota
	}
	p.active++
	return func() { p.active-- }, nil
}
func (p *testPath) Open(ctx context.Context, addr netip.AddrPort, purpose upstream.Purpose, b *upstream.Budget) (upstream.Conn, error) {
	if purpose != upstream.Client {
		panic("wrong purpose")
	}
	if err := b.Spend(); err != nil {
		return nil, err
	}
	c, err := p.dial(ctx, addr)
	b.ReportAttempt(p.scope, addr, err)
	return c, err
}

type paths []*testPath

func (ps paths) Pick(group string, key upstream.Key, exclude []string) (upstream.Path, error) {
	for _, p := range ps {
		if p.scope.Group == group && !slices.Contains(exclude, p.scope.Server) {
			return p, nil
		}
	}
	return nil, upstream.ErrUnavailable
}

func TestOpenAdmission(t *testing.T) {
	p := path("remote", "a")
	sink := &record{}
	_, err := New(config.Access{Default: "deny"}, viaSSH, nil, nil, sink).Open(t.Context(), request())
	wantFailure(t, err, "denied")
	if sink.end != err || sink.ends != 1 || sink.begins != 1 {
		t.Fatal(sink)
	}
	access := config.Access{Default: "deny", Rules: []config.AccessRule{
		{Match: subnet("203.0.113.0/24"), Action: "allow"},
	}}
	route := config.Routing{Default: "remote", Rules: []config.RouteRule{
		{Match: subnet("192.0.2.0/24"), Upstream: "other"},
	}}
	p.dial = func(_ context.Context, a netip.AddrPort) (upstream.Conn, error) {
		if a.String() != "203.0.113.2:443" {
			t.Error(a)
		}
		return &conn{}, nil
	}
	got, err := New(access, route, paths{p}, answers("192.0.2.1", "::ffff:203.0.113.2"), nil).Open(t.Context(), request())
	if err != nil {
		t.Fatal(err)
	}
	got.Conn.Close()

	p.dial = nil
	for _, ip := range ips("::ffff:10.1.1.1", "169.254.169.254", "0.1.2.3", "100.64.0.1", "::1", "fc00::1", "fe80::1%lo", "127.0.0.1", "224.0.0.1") {
		r := request()
		r.Protocol = "socks5"
		r.Target = Target{IP: ip, Port: 80}
		_, err = New(allow, viaSSH, paths{p}, nil, nil).Open(t.Context(), r)
		wantFailure(t, err, "denied")
	}
}

func TestOpenInvalidName(t *testing.T) {
	p := path("remote", "a")
	p.dial = func(context.Context, netip.AddrPort) (upstream.Conn, error) { return &conn{}, nil }
	var lookups int
	resolver := lookup(func(context.Context, upstream.Path, string) ([]netip.Addr, error) {
		lookups++
		return ips("203.0.113.1"), nil
	})
	access := config.Access{Default: "allow", Rules: []config.AccessRule{
		{Match: config.Match{Domain: "test.example"}, Action: "deny"},
	}}
	g := New(access, viaSSH, paths{p}, resolver, nil)
	for _, name := range []string{"test.example..", "test.example.\u3002", "bad..test.example", "bad-.test.example", "Test.Example."} {
		r := request()
		r.Target.Name = name
		got, err := g.Open(t.Context(), r)
		if got.Conn != nil {
			got.Conn.Close()
		}
		if lookups != 0 {
			t.Fatalf("resolved %q before rejecting the request", name)
		}
		if name == "Test.Example." {
			wantFailure(t, err, "denied")
		} else {
			wantFailure(t, err, "invalid")
		}
	}
}

func TestOpenDirectFamily(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	local := ln.Addr().(*net.TCPAddr).AddrPort()
	cfg := config.Upstream{Transport: "direct", Resolver: "system", IPFamily: "ipv4", MaxAttempts: 1}
	pool, err := upstream.Start(t.Context(), map[string]config.Upstream{"local": cfg}, map[string]upstream.Factory{"direct": direct.Start}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	r := request()
	r.Target.Port = local.Port()
	for _, refine := range []bool{false, true} {
		route := config.Routing{Default: "local"}
		if refine {
			route.Rules = []config.RouteRule{{Match: subnet("2001:db8::/32"), Upstream: "unused"}}
		}
		sink := &record{}
		g := New(allow, route, wrapped{pool}, answers("2001:db8::1", "::ffff:127.0.0.1"), sink)
		got, err := g.Open(t.Context(), r)
		if got.Conn != nil {
			got.Conn.Close()
		}
		if err != nil || got.Actual != local || sink.attempts != 1 {
			t.Errorf("refine=%v: got %v, %v, attempts=%d", refine, got.Actual, err, sink.attempts)
		}
	}
}

func TestOpenDirectIPv6(t *testing.T) {
	p := path("local", "")
	p.scope.IPFamily = "ipv6"
	p.max = 1
	p.dial = func(context.Context, netip.AddrPort) (upstream.Conn, error) { return &conn{}, nil }
	sink := &record{}
	route := config.Routing{Default: "local", Rules: []config.RouteRule{
		{Match: subnet("192.0.2.0/24"), Upstream: "unused"},
	}}
	g := New(allow, route, paths{p}, answers("192.0.2.1", "2001:db8::1"), sink)
	got, err := g.Open(t.Context(), request())
	if err != nil {
		t.Fatal(err)
	}
	got.Conn.Close()
	if got.Actual.String() != "[2001:db8::1]:443" || sink.attempts != 1 {
		t.Fatal(got, sink.attempts)
	}

	g = New(allow, route, paths{p}, answers("192.0.2.1"), sink)
	_, err = g.Open(t.Context(), request())
	wantFailure(t, err, "dns")
	_, err = g.Open(t.Context(), fixed())
	wantFailure(t, err, "dial")
	if sink.attempts != 1 || p.active != 0 {
		t.Fatal(sink.attempts, p.active)
	}
}

func TestOpenFixed(t *testing.T) {
	r := fixed()
	byHint := config.Match{Domain: "hint.example"}
	route := config.Routing{Default: "local", Rules: []config.RouteRule{{Match: byHint, Upstream: "remote"}}}
	p := path("remote", "a")
	local := path("local", "")
	refused := errors.New("refused")
	p.dial = func(_ context.Context, a netip.AddrPort) (upstream.Conn, error) {
		if a != netip.AddrPortFrom(r.Target.IP, r.Target.Port) {
			t.Error(a)
		}
		return nil, refused
	}
	access := config.Access{Default: "allow", Rules: []config.AccessRule{{Match: byHint, Action: "deny"}}}
	_, err := New(access, route, paths{p, local}, nil, nil).Open(t.Context(), r)
	wantFailure(t, err, "dial")
	if !errors.Is(err, refused) || p.active != 0 || local.active != 0 {
		t.Fatal(err, p.active, local.active)
	}
	access = config.Access{Default: "deny", Rules: []config.AccessRule{{Match: byHint, Action: "allow"}}}
	_, err = New(access, route, nil, nil, nil).Open(t.Context(), r)
	wantFailure(t, err, "denied")
	r.Target.IP = netip.MustParseAddr("10.0.0.1")
	_, err = New(allow, config.Routing{Default: "local"}, paths{local}, nil, nil).Open(t.Context(), r)
	wantFailure(t, err, "denied")
}

func TestOpenServerBudget(t *testing.T) {
	for _, tc := range []struct {
		name  string
		max   int
		quota bool
		want  int
		fixed bool
	}{
		{"default", 0, false, 2, false},
		{"three", 3, false, 2, false},
		{"fixed", 3, false, 2, true},
		{"two", 2, false, 1, false},
		{"quota", 3, true, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b, c := path("remote", "a"), path("remote", "b"), path("remote", "c")
			a.max = tc.max
			refused := errors.New("refused")
			var lookups, opened []string
			route := config.Routing{Default: "remote", Rules: []config.RouteRule{{Match: subnet("198.51.100.0/24"), Upstream: "unused"}}}
			resolver := lookup(func(ctx context.Context, p upstream.Path, name string) ([]netip.Addr, error) {
				lookups = append(lookups, p.Scope().Server)
				if p == a {
					return ips("203.0.113.1", "::ffff:203.0.113.1"), nil
				}
				return ips("198.51.100.1"), nil
			})
			for _, p := range (paths{a, b, c}) {
				p.dial = func(ctx context.Context, addr netip.AddrPort) (upstream.Conn, error) {
					opened = append(opened, p.scope.Server)
					if (tc.fixed || p == a) != (addr.Addr().String() == "203.0.113.1") {
						t.Error(addr)
					}
					if tc.quota {
						return nil, upstream.ErrQuota
					}
					return nil, refused
				}
			}
			r := request()
			if tc.fixed {
				r = fixed()
			}
			_, err := New(allow, route, paths{a, b, c}, resolver, nil).Open(t.Context(), r)
			if tc.quota {
				wantFailure(t, err, "quota")
			} else if !errors.Is(err, refused) {
				t.Fatal(err)
			}
			if tc.fixed && len(lookups) != 0 || !tc.fixed && !slices.Equal(lookups, opened) {
				t.Fatal(lookups, opened)
			}
			if !slices.Equal(opened, []string{"a", "b"}[:tc.want]) || a.active+b.active+c.active != 0 {
				t.Fatal(opened, lookups, a.active, b.active, c.active)
			}
		})
	}
}

func TestOpenSecondDNS(t *testing.T) {
	a, b := path("remote", "a"), path("remote", "b")
	a.dial = func(context.Context, netip.AddrPort) (upstream.Conn, error) { return nil, upstream.ErrTransport }
	access := config.Access{Default: "allow", Rules: []config.AccessRule{{Match: subnet("203.0.113.0/24"), Action: "deny"}}}
	resolver := lookup(func(ctx context.Context, p upstream.Path, name string) ([]netip.Addr, error) {
		if p == a {
			return ips("192.0.2.1"), nil
		}
		return ips("203.0.113.1"), nil
	})
	_, err := New(access, viaSSH, paths{a, b}, resolver, nil).Open(t.Context(), request())
	wantFailure(t, err, "denied")
	if a.active != 0 || b.active != 0 {
		t.Fatal(a.active, b.active)
	}
}

func TestOpenDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := path("remote", "a"), path("local", "")
		a.max = 1
		a.timeout = 2 * time.Second
		route := config.Routing{Default: "remote", Rules: []config.RouteRule{{Match: subnet("10.0.0.0/8"), Upstream: "local"}}}
		resolver := lookup(func(ctx context.Context, p upstream.Path, name string) ([]netip.Addr, error) {
			if p == a {
				time.Sleep(time.Second)
				return ips("10.0.0.1"), nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		})
		for _, d := range []time.Duration{time.Minute, 1500 * time.Millisecond} {
			ctx, cancel := context.WithTimeout(t.Context(), d)
			start := time.Now()
			_, err := New(allow, route, paths{a, b}, resolver, nil).Open(ctx, request())
			cancel()
			wantFailure(t, err, "timeout")
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != min(d, a.timeout) || a.active+b.active != 0 {
				t.Fatal(err, time.Since(start))
			}
		}
	})
}

func TestOpenSimultaneousSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := path("remote", "a")
		first, second := &conn{}, &conn{}
		ready := make(chan struct{})
		p.dial = func(ctx context.Context, addr netip.AddrPort) (upstream.Conn, error) {
			if addr.Addr().String() == "203.0.113.1" {
				<-ready
				return first, nil
			}
			close(ready)
			return second, nil
		}
		sink := &record{}
		result, err := New(allow, viaSSH, paths{p}, answers("203.0.113.1", "203.0.113.2"), sink).Open(t.Context(), request())
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if first.closes.Load()+second.closes.Load() != 1 || p.active != 1 || sink.connected != 1 || sink.actual != result.Actual {
			t.Fatal(first, second, p.active, sink)
		}
		result.Conn.Close()
		result.Conn.Close()
		if first.closes.Load() != 1 || second.closes.Load() != 1 || p.active != 0 || sink.ends != 1 {
			t.Fatal(first, second, p.active, sink)
		}
	})
}

type record struct {
	begins, connected, ends, attempts int
	actual                            netip.AddrPort
	sent, received                    int64
	end                               error
}

func (s *record) Begin(Request) Flow                                     { s.begins++; return s }
func (s *record) ID() uint64                                             { return 1234 }
func (s *record) Attempt(upstream.Scope, netip.AddrPort, error)          { s.attempts++ }
func (s *record) Connected(_ upstream.Scope, a netip.AddrPort, _ string) { s.connected++; s.actual = a }
func (s *record) Bytes(sent, received int64)                             { s.sent += sent; s.received += received }
func (s *record) End(err error)                                          { s.ends++; s.end = err }

type wrapped struct{ Picker }

type localSlot struct {
	upstream.Slot
	listener netip.AddrPort
}

func (s localSlot) Dial(ctx context.Context, addr netip.AddrPort, epoch uint64) (upstream.Conn, error) {
	if addr.Addr() == fixed().Target.IP {
		addr = netip.AddrPortFrom(s.listener.Addr(), addr.Port())
	}
	return s.Slot.Dial(ctx, addr, epoch)
}

func TestOpenQuota(t *testing.T) {
	for _, kind := range []string{"pool", "wrapper", "test"} {
		for _, r := range []Request{request(), fixed()} {
			t.Run(kind+"/"+r.Protocol, func(t *testing.T) {
				ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				local := ln.Addr().(*net.TCPAddr).AddrPort()
				r.Target.Port = local.Port()
				factory := func(ctx context.Context, cfg config.Upstream) ([]upstream.Slot, error) {
					slots, err := direct.Start(ctx, cfg)
					if err == nil && r.Target.Fixed {
						slots[0] = localSlot{slots[0], local}
					}
					return slots, err
				}
				pool, err := upstream.Start(t.Context(), map[string]config.Upstream{"local": {Transport: "direct", Resolver: "system", MaxClientTunnels: 1}}, map[string]upstream.Factory{"direct": factory}, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer pool.Close()
				var picker Picker = pool
				if kind == "wrapper" {
					picker = wrapped{pool}
				}
				if kind == "test" {
					p := path("local", "")
					p.dial = func(ctx context.Context, addr netip.AddrPort) (upstream.Conn, error) {
						c, err := net.DialTCP("tcp4", nil, net.TCPAddrFromAddrPort(local))
						if err != nil {
							return nil, err
						}
						return c, nil
					}
					picker = paths{p}
				}
				sink := &record{}
				g := New(allow, config.Routing{Default: "local"}, picker, answers("127.0.0.1"), sink)
				got, err := g.Open(t.Context(), r)
				if err != nil {
					t.Fatal(err)
				}
				defer got.Conn.Close()
				ln.SetDeadline(time.Now().Add(time.Second))
				peer, err := ln.AcceptTCP()
				if err != nil {
					t.Fatal(err)
				}
				defer peer.Close()
				peer.SetDeadline(time.Now().Add(time.Second))
				got.Conn.SetDeadline(time.Now().Add(time.Second))
				if got.ID != 1234 || got.Path.Group != "local" || (r.Target.Fixed && got.Actual.Addr() != r.Target.IP) {
					t.Fatal(got)
				}
				if _, err := io.WriteString(got.Conn, "ping"); err != nil {
					t.Fatal(err)
				}
				if err := got.Conn.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				if b, err := io.ReadAll(peer); err != nil || string(b) != "ping" {
					t.Fatal(string(b), err)
				}
				_, err = g.Open(t.Context(), r)
				wantFailure(t, err, "quota")
				if !errors.Is(err, upstream.ErrQuota) {
					t.Fatal(err)
				}
				if _, err := peer.Write([]byte("ok")); err != nil {
					t.Fatal(err)
				}
				if err := peer.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				if b, err := io.ReadAll(got.Conn); err != nil || string(b) != "ok" {
					t.Fatal(string(b), err)
				}
				var wg sync.WaitGroup
				for range 3 {
					wg.Go(func() { got.Conn.Close() })
				}
				wg.Wait()
				if sink.sent != 4 || sink.received != 2 || sink.ends != 2 || sink.begins != 2 || sink.connected != 1 || sink.end != nil || sink.attempts != 1 {
					t.Fatal(sink)
				}
				again, err := g.Open(t.Context(), r)
				if err != nil {
					t.Fatal(err)
				}
				again.Conn.Close()
			})
		}
	}
}

func TestOpenNegativeDNS(t *testing.T) {
	a, b := path("remote", "a"), path("remote", "b")
	for _, cause := range []error{dns.ErrNotFound, upstream.ErrQuota} {
		resolver := lookup(func(ctx context.Context, p upstream.Path, name string) ([]netip.Addr, error) {
			if p != a {
				t.Fatal("retried", p.Scope())
			}
			return nil, cause
		})
		_, err := New(allow, viaSSH, paths{a, b}, resolver, nil).Open(t.Context(), request())
		if !errors.Is(err, cause) || a.active+b.active != 0 {
			t.Fatal(err)
		}
	}
}

type delayedSlot struct {
	started atomic.Int32
	release chan struct{}
	raw     [2]conn
}

func (s *delayedSlot) Server() string      { return "edge" }
func (s *delayedSlot) Connected() bool     { return true }
func (s *delayedSlot) OutageEpoch() uint64 { return 0 }
func (s *delayedSlot) Close() error        { return nil }
func (s *delayedSlot) Dial(ctx context.Context, a netip.AddrPort, _ uint64) (upstream.Conn, error) {
	i := s.started.Add(1) - 1
	<-s.release
	return &s.raw[i], nil
}

func TestOpenCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		slot := &delayedSlot{release: make(chan struct{})}
		cfg := config.Upstream{Transport: "ssh", Servers: []config.Server{{ID: "edge", MaxClientTunnels: 1}}}
		factory := func(context.Context, config.Upstream) ([]upstream.Slot, error) { return []upstream.Slot{slot}, nil }
		pool, err := upstream.Start(t.Context(), map[string]config.Upstream{"remote": cfg}, map[string]upstream.Factory{"ssh": factory}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		sink := &record{}
		engine := New(allow, viaSSH, pool, answers("203.0.113.1", "203.0.113.2", "203.0.113.3"), sink)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { _, err := engine.Open(ctx, request()); done <- err }()
		time.Sleep(time.Second)
		synctest.Wait()
		cancel()
		err = <-done
		synctest.Wait()
		pending := pool.Snapshot()[0]
		close(slot.release)
		synctest.Wait()
		wantFailure(t, err, "canceled")
		if pending.Active != 0 || pending.PendingClient != 2 || sink.ends != 1 || sink.attempts != 2 || sink.connected != 0 || sink.end != err {
			t.Fatal(pending, sink, err)
		}
		if slot.raw[0].closes.Load() != 1 || slot.raw[1].closes.Load() != 1 || pool.Snapshot()[0].PendingClient != 0 {
			t.Fatal(slot)
		}
	})
}

func TestOpenGroupBudget(t *testing.T) {
	route := config.Routing{Default: "remote", Rules: []config.RouteRule{
		{Match: subnet("192.0.2.0/24"), Upstream: "other"},
	}}
	for _, limit := range []int{1, 2, 3} {
		a, b := path("remote", "same"), path("other", "same")
		a.max = limit
		b.max = 3
		lookups := 0
		resolver := lookup(func(ctx context.Context, p upstream.Path, name string) ([]netip.Addr, error) {
			lookups++
			if p == a {
				return ips("192.0.2.1"), nil
			}
			if a.active != 0 || b.active != 1 {
				t.Fatal("wrong reserve", a.active, b.active)
			}
			return ips("10.2.0.1", "203.0.113.1", "203.0.113.2", "203.0.113.3"), nil
		})
		var opened atomic.Int32
		b.dial = func(_ context.Context, a netip.AddrPort) (upstream.Conn, error) {
			if a.Addr().IsPrivate() {
				t.Error("private dial", a)
			}
			opened.Add(1)
			return nil, io.EOF
		}
		_, err := New(allow, route, paths{a, b}, resolver, nil).Open(t.Context(), request())
		if limit == 1 && !errors.Is(err, upstream.ErrBudget) || limit > 1 && !errors.Is(err, io.EOF) {
			t.Fatal(limit, err)
		}
		if got := int(opened.Load()); got != limit-1 || lookups != min(limit, 2) || a.active != 0 || b.active != 0 {
			t.Fatal(limit, got, lookups, a.active, b.active)
		}
	}
}

func TestOpenNoDNS(t *testing.T) {
	p := path("local", "")
	p.dial = func(_ context.Context, a netip.AddrPort) (upstream.Conn, error) {
		if a.String() != "127.0.0.1:80" {
			t.Error(a)
		}
		return &conn{}, nil
	}
	g := New(allow, config.Routing{Default: "local"}, paths{p}, nil, nil)
	r := request()
	for _, target := range []Target{{Name: "127.0.0.1", Port: 80}, {IP: netip.MustParseAddr("::ffff:127.0.0.1"), Port: 80}} {
		r.Target = target
		got, err := g.Open(t.Context(), r)
		if err != nil {
			t.Fatal(err)
		}
		got.Conn.Close()
	}
	for _, target := range []Target{{Name: "test.example"}, {Fixed: true, Name: "test.example", Port: 80}, {Port: 80}} {
		r.Target = target
		_, err := g.Open(t.Context(), r)
		wantFailure(t, err, "invalid")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := g.Open(ctx, request())
	wantFailure(t, err, "canceled")
}

func TestOpenCandidateTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := path("remote", "a")
		start := time.Now()
		p.dial = func(ctx context.Context, a netip.AddrPort) (upstream.Conn, error) {
			if a.Addr().String() == "203.0.113.3" {
				return &conn{}, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		resolver := answers("203.0.113.1", "203.0.113.2", "203.0.113.3")
		got, err := New(allow, viaSSH, paths{p}, resolver, nil).Open(t.Context(), request())
		if err != nil {
			t.Fatal(err)
		}
		got.Conn.Close()
		if got.Actual.String() != "203.0.113.3:443" || time.Since(start) != 15*time.Second {
			t.Fatal(got, time.Since(start))
		}
	})
}
