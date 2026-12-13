package upstream

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ssh-gate/internal/config"
	"ssh-gate/internal/lifecycle"
)

func TestPoolCancelDuringFailedClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		closing, finish := make(chan struct{}), make(chan struct{})
		raw := &quotaConn{closing: func() { close(closing); <-finish }}
		p := quotaPath(t.Context(), quotaSlot{"a", func(context.Context, netip.AddrPort) (Conn, error) {
			return raw, errors.New("dial failed with a connection")
		}})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := p.Open(ctx, quotaAddr, Client, NewBudget(1, nil))
			done <- err
		}()
		<-closing
		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Error(err)
			}
		default:
			t.Error("canceled Open still waiting on Close")
		}
		if _, err := p.Open(t.Context(), quotaAddr, Client, NewBudget(1, nil)); !errors.Is(err, ErrQuota) {
			t.Error(err)
		}
		if p.loads[0] != 1 || p.pendingClient != 1 {
			t.Error(p.loads, p.pendingClient)
		}
		close(finish)
		synctest.Wait()
		if raw.closes != 1 || p.loads[0] != 0 || p.pendingClient != 0 {
			t.Fatal(raw.closes, p.loads, p.pendingClient)
		}
	})
}

type poolSlot struct {
	quotaSlot
	offline atomic.Bool
	epoch   *atomic.Uint64
	closes  atomic.Int32
}

func (s *poolSlot) Connected() bool { return !s.offline.Load() }
func (s *poolSlot) OutageEpoch() uint64 {
	if s.epoch == nil {
		return 0
	}
	return s.epoch.Load()
}

func (s *poolSlot) Close() error {
	s.closes.Add(1)
	s.offline.Store(true)
	return nil
}

func sshGroup(name string, ids ...string) config.Upstream {
	u := config.Upstream{Name: name, Transport: "ssh", Resolver: "remote", HashKey: "client_ip_destination",
		HealthURL: "https://127.0.0.1/test", HealthInterval: 10 * time.Second, HealthTimeout: 5 * time.Second}
	for _, id := range ids {
		u.Servers = append(u.Servers, config.Server{ID: id, Transports: 1, MaxClientTunnels: 1})
	}
	return u
}

func testPool(t *testing.T, groups []config.Upstream, factory Factory, probe Probe) *Pool {
	t.Helper()
	cfg := make(map[string]config.Upstream)
	for _, u := range groups {
		cfg[u.Name] = u
	}
	p, err := Start(t.Context(), cfg, map[string]Factory{"ssh": factory, "direct": factory}, probe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := p.Close(); err != nil {
			t.Error(err)
		}
	})
	return p
}

func mustPick(t *testing.T, p *Pool, group string, key Key, exclude ...string) Path {
	t.Helper()
	path, err := p.Pick(group, key, exclude)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPool(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := sshGroup("west", "a")
		u.Servers[0].Transports = 4
		gate := make(chan struct{})
		openGate := sync.OnceFunc(func() { close(gate) })
		defer openGate()
		var slots []*poolSlot
		factory := func(context.Context, config.Upstream) ([]Slot, error) {
			var out []Slot
			for range 4 {
				s := &poolSlot{quotaSlot: quotaSlot{"a", func(context.Context, netip.AddrPort) (Conn, error) {
					<-gate
					return &quotaConn{}, nil
				}}}
				slots = append(slots, s)
				out = append(out, s)
			}
			return out, nil
		}
		p := testPool(t, []config.Upstream{u}, factory, nil)
		path := mustPick(t, p, "west", Key{})
		release, err := path.Reserve()
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		const clients = 63
		var calls sync.WaitGroup
		conns := make(chan Conn, clients+1)
		for i := range clients + 1 {
			calls.Go(func() {
				purpose := Client
				budget := NewBudget(1, nil)
				if i == clients {
					purpose = DNS
					budget = nil
				}
				c, err := path.Open(t.Context(), quotaAddr, purpose, budget)
				if err != nil {
					t.Error(err)
					return
				}
				conns <- c
			})
		}
		synctest.Wait()
		s := p.Snapshot()[0]
		loads := s.Loads
		if slices.Max(loads)-slices.Min(loads) > 1 {
			t.Fatal(loads)
		}
		if s.Active != 1 || s.PendingClient != clients || s.PendingService != 1 || s.ServiceOpens != 1 || loads[0] != 16 {
			t.Fatal(s)
		}
		loads[0] = -1
		openGate()
		calls.Wait()
		close(conns)
		s = p.Snapshot()[0]
		if s.PendingClient != 0 || s.PendingService != 0 || !slices.Equal(s.Loads, []int{16, 16, 16, 16}) {
			t.Fatal(s)
		}
		for c := range conns {
			c.Close()
		}
		release()
		slots[0].offline.Store(true)
		one, err := path.Open(t.Context(), quotaAddr, Client, NewBudget(1, nil))
		if err != nil {
			t.Fatal(err)
		}
		if s = p.Snapshot()[0]; s.Loads[0] != 0 || slices.Max(s.Loads) != 1 || s.Active != 0 {
			t.Fatal(s)
		}
		one.Close()
	})
}

func TestPoolRendezvous(t *testing.T) {
	byIP := sshGroup("by-ip", "edge-a", "edge-b", "edge-c")
	byIP.HashKey = "client_ip"
	p := testPool(t, []config.Upstream{
		sshGroup("west", "edge-a", "edge-b", "edge-c"),
		sshGroup("east", "edge-c", "edge-a", "edge-b"),
		byIP, {Name: "local", Transport: "direct", Resolver: "system", IPFamily: "ipv6"},
	}, func(_ context.Context, u config.Upstream) ([]Slot, error) {
		if u.Transport == "direct" {
			return []Slot{quotaSlot{}}, nil
		}
		var slots []Slot
		for _, server := range u.Servers {
			slots = append(slots, quotaSlot{id: server.ID})
		}
		return slots, nil
	}, nil)
	key := func(client, host string) Key {
		return Key{Client: netip.MustParseAddrPort(client).Addr(), Destination: host}
	}
	a := key("192.0.2.8:41000", "EXAMPLE.COM.")
	b := key("192.0.2.8:55000", "example.com")
	c := key("[::ffff:192.0.2.8]:41000", "two.example")
	d := key("192.0.2.9:41000", "example.com")
	e := key("192.0.2.8:41000", "[::ffff:192.0.2.7]")
	for _, tc := range []struct {
		group string
		key   Key
		want  string
	}{
		{"west", a, "edge-c"}, {"west", b, "edge-c"}, {"east", b, "edge-c"},
		{"west", c, "edge-b"}, {"west", d, "edge-a"}, {"west", e, "edge-b"},
		{"by-ip", a, "edge-c"}, {"by-ip", c, "edge-c"}, {"by-ip", d, "edge-b"},
	} {
		got := mustPick(t, p, tc.group, tc.key).Scope()
		if got != (Scope{Resolver: "remote", Group: tc.group, Server: tc.want}) {
			t.Fatal(tc, got)
		}
	}
	if got := mustPick(t, p, "west", a, "edge-c").Scope().Server; got != "edge-a" {
		t.Fatal(got)
	}
	for _, group := range []string{"unknown", "west"} {
		if _, err := p.Pick(group, a, []string{"edge-a", "edge-c", "edge-b"}); !errors.Is(err, ErrUnavailable) {
			t.Fatal(group, err)
		}
	}
	local := mustPick(t, p, "local", a)
	if !local.Direct() || local.Scope() != (Scope{Resolver: "system", Group: "local", IPFamily: "ipv6"}) {
		t.Fatal(local)
	}
	for _, group := range []string{"west", "east"} {
		path := mustPick(t, p, group, a)
		release, err := path.Reserve()
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		if _, err := mustPick(t, p, group, a).Reserve(); !errors.Is(err, ErrQuota) {
			t.Fatal(group, err)
		}
	}
}

func TestPoolPassiveHealth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var failure error
		factory := func(context.Context, config.Upstream) ([]Slot, error) {
			return []Slot{quotaSlot{"a", func(context.Context, netip.AddrPort) (Conn, error) {
				return nil, failure
			}}}, nil
		}
		p := testPool(t, []config.Upstream{sshGroup("west", "a"), sshGroup("east", "a")}, factory,
			func(context.Context, Path, string) error { return nil })
		synctest.Wait()
		time.Sleep(10 * time.Second)
		synctest.Wait()
		path := mustPick(t, p, "west", Key{})
		fail := func(err error) {
			t.Helper()
			failure = err
			if _, got := path.Open(t.Context(), quotaAddr, Client, NewBudget(1, nil)); !errors.Is(got, err) {
				t.Fatal(got)
			}
		}
		for _, err := range []error{
			errors.New("destination refused"), ErrQuota, context.Canceled, context.DeadlineExceeded,
			errors.Join(ErrTransport, ErrQuota), errors.Join(ErrTransport, context.Canceled),
		} {
			for range 3 {
				fail(err)
			}
			mustPick(t, p, "west", Key{})
		}
		fail(ErrTransport)
		time.Sleep(31 * time.Second)
		fail(ErrTransport)
		fail(ErrTransport)
		mustPick(t, p, "west", Key{})
		fail(fmt.Errorf("connection lost: %w", ErrTransport))
		mustPick(t, p, "east", Key{})
		time.Sleep(30*time.Second - time.Nanosecond)
		if _, err := p.Pick("west", Key{}, nil); !errors.Is(err, ErrUnavailable) {
			t.Fatal(err)
		}
		time.Sleep(time.Nanosecond)
		mustPick(t, p, "west", Key{})
	})
}

func TestProbeLog(t *testing.T) {
	var out bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	defer slog.SetDefault(prev)

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	u := sshGroup("west", "a")
	slot := &poolSlot{epoch: new(atomic.Uint64)}
	p := newPath(ctx, u, u.Servers[0], []Slot{slot})
	p.health.enabled = true
	check := func(err error, want ...string) {
		t.Helper()
		out.Reset()
		p.check(func(context.Context, Path, string) error { return err }, u.HealthURL, u.HealthTimeout)
		got := out.String()
		if strings.Count(got, "\n") != min(1, len(want)) || strings.Contains(got, "secret") || strings.Contains(got, "https:") {
			t.Fatalf("unexpected probe log: %q", got)
		}
		if len(want) > 0 {
			for _, field := range append(want, "group=west", "server=a") {
				if !strings.Contains(got, field) {
					t.Fatalf("missing %q in %q", field, got)
				}
			}
		}
	}
	check(context.Canceled)
	check(ErrQuota)
	check(fmt.Errorf("secret %s: %w", u.HealthURL, probeHTTPStatus(503)), "reason=http_status", "status=503", "healthy=false")
	check(probeHTTPStatus(503))
	check(nil)
	check(nil, "healthy=true")
	check(nil)
	failure := errors.New("secret")
	check(failure, "reason=unknown", "healthy=true")
	check(failure)
	check(failure, "reason=unknown", "healthy=false")
	check(failure)
	check(nil)
	check(nil, "healthy=true")
	check(context.DeadlineExceeded, "reason=timeout")
	out.Reset()
	p.check(func(context.Context, Path, string) error {
		slot.epoch.Add(1)
		return failure
	}, u.HealthURL, u.HealthTimeout)
	if out.Len() != 0 {
		t.Fatalf("logged stale probe: %s", &out)
	}
	stop()
	check(failure)
}

func TestPoolActiveHealth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := sshGroup("west", "a")
		u.HealthInterval, u.HealthTimeout = 7*time.Second, 2*time.Second
		slot := &poolSlot{quotaSlot: quotaSlot{id: "a"}, epoch: new(atomic.Uint64)}
		factory := func(context.Context, config.Upstream) ([]Slot, error) { return []Slot{slot}, nil }
		result := make(chan error, 1)
		result <- nil
		p := testPool(t, []config.Upstream{u}, factory, func(ctx context.Context, p Path, url string) error {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) != u.HealthTimeout || p.Scope() != (Scope{Resolver: "remote", Group: "west", Server: "a"}) || url != u.HealthURL {
				t.Error(deadline, p.Scope(), url)
			}
			select {
			case err := <-result:
				return err
			default:
				t.Error("unexpected probe")
				return context.Canceled
			}
		})
		check := func(want bool) {
			t.Helper()
			synctest.Wait()
			_, err := p.Pick("west", Key{}, nil)
			if len(result) != 0 || !p.Ready() || (err == nil) != want || p.Snapshot()[0].Healthy != want {
				t.Fatal(len(result), err, p.Snapshot())
			}
		}
		tick := func(err error, want bool) {
			t.Helper()
			result <- err
			time.Sleep(u.HealthInterval)
			check(want)
		}
		check(false)
		tick(nil, true)
		for _, err := range []error{fmt.Errorf("service busy: %w", ErrQuota), context.Canceled} {
			for range 3 {
				tick(err, true)
			}
		}
		for _, want := range []bool{true, true, false} {
			tick(context.DeadlineExceeded, want)
		}
		tick(nil, false)
		tick(nil, true)
		generation := p.paths[0].health.generation
		slot.offline.Store(true)
		slot.epoch.Add(1)
		if p.Snapshot()[0].Healthy {
			t.Fatal("snapshot ignored missing transport")
		}
		slot.offline.Store(false)
		if p.Snapshot()[0].Healthy || p.paths[0].health.generation != generation {
			t.Fatal("snapshot reused old checks or changed probe state")
		}
		check(false)
		tick(nil, false)
		tick(nil, true)
	})
}

func TestPoolOutageBetweenPicks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := sshGroup("west", "a")
		u.Servers[0].Transports = 2
		epoch := new(atomic.Uint64)
		first := &poolSlot{quotaSlot: quotaSlot{id: "a"}, epoch: epoch}
		second := &poolSlot{quotaSlot: quotaSlot{id: "a"}, epoch: epoch}
		p := testPool(t, []config.Upstream{u}, func(context.Context, config.Upstream) ([]Slot, error) {
			return []Slot{first, second}, nil
		}, func(context.Context, Path, string) error { return nil })
		synctest.Wait()
		time.Sleep(u.HealthInterval)
		synctest.Wait()
		mustPick(t, p, "west", Key{})
		first.offline.Store(true)
		mustPick(t, p, "west", Key{})
		second.offline.Store(true)
		epoch.Add(1)
		second.offline.Store(false)
		for range 2 {
			if _, err := p.Pick("west", Key{}, nil); !errors.Is(err, ErrUnavailable) {
				t.Fatal("picked server without two fresh probes", err)
			}
			time.Sleep(u.HealthInterval)
			synctest.Wait()
		}
		mustPick(t, p, "west", Key{})
	})
}

func TestPoolStalePath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := sshGroup("west", "a")
		slot := &poolSlot{epoch: new(atomic.Uint64), quotaSlot: quotaSlot{"a", func(context.Context, netip.AddrPort) (Conn, error) {
			return &quotaConn{}, nil
		}}}
		factory := func(context.Context, config.Upstream) ([]Slot, error) { return []Slot{slot}, nil }
		p := testPool(t, []config.Upstream{u}, factory, func(context.Context, Path, string) error { return nil })
		synctest.Wait()
		time.Sleep(u.HealthInterval)
		synctest.Wait()
		path := mustPick(t, p, "west", Key{})
		release, err := path.Reserve()
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		slot.epoch.Add(1)
		budget := NewBudget(1, nil)
		for i, service := range []Purpose{DNS, Check} {
			c, err := path.Open(t.Context(), quotaAddr, Client, budget)
			if c != nil {
				c.Close()
			}
			if !errors.Is(err, ErrUnavailable) || budget.Remaining() != 1 {
				t.Fatalf("after %d fresh checks: err=%v, remaining=%d", i, err, budget.Remaining())
			}
			c, err = path.Open(t.Context(), quotaAddr, service, nil)
			if err != nil {
				t.Fatal(err)
			}
			c.Close()
			time.Sleep(u.HealthInterval)
			synctest.Wait()
		}
		c, err := path.Open(t.Context(), quotaAddr, Client, budget)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		if s := p.Snapshot()[0]; !s.Healthy || s.ServiceOpens != 2 || budget.Remaining() != 0 {
			t.Fatal(s, budget.Remaining())
		}
	})
}

func TestPoolOutageDuringProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := sshGroup("west", "a")
		slot := &poolSlot{quotaSlot: quotaSlot{id: "a"}, epoch: new(atomic.Uint64)}
		calls := 0
		p := testPool(t, []config.Upstream{u}, func(context.Context, config.Upstream) ([]Slot, error) {
			return []Slot{slot}, nil
		}, func(context.Context, Path, string) error {
			calls++
			if calls == 3 {
				slot.offline.Store(true)
				slot.epoch.Add(1)
				slot.offline.Store(false)
			}
			return nil
		})
		synctest.Wait()
		time.Sleep(u.HealthInterval)
		synctest.Wait()
		mustPick(t, p, "west", Key{})
		time.Sleep(2 * u.HealthInterval)
		synctest.Wait()
		if _, err := p.Pick("west", Key{}, nil); !errors.Is(err, ErrUnavailable) {
			t.Fatal("counted an old probe after reconnect", err)
		}
		time.Sleep(u.HealthInterval)
		synctest.Wait()
		mustPick(t, p, "west", Key{})
	})
}

func TestPoolStaleProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := sshGroup("west", "a")
		slot := &poolSlot{}
		slot.quotaSlot = quotaSlot{"a", func(context.Context, netip.AddrPort) (Conn, error) {
			slot.offline.Store(true)
			return nil, ErrTransport
		}}
		old := make(chan struct{})
		var calls atomic.Int32
		p := testPool(t, []config.Upstream{u}, func(context.Context, config.Upstream) ([]Slot, error) {
			return []Slot{slot}, nil
		}, func(ctx context.Context, _ Path, _ string) error {
			if calls.Add(1) == 3 {
				select {
				case <-old:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		})
		synctest.Wait()
		time.Sleep(2 * u.HealthInterval)
		synctest.Wait()
		path := mustPick(t, p, "west", Key{})
		if _, err := path.Open(t.Context(), quotaAddr, Client, NewBudget(1, nil)); !errors.Is(err, ErrTransport) {
			t.Fatal(err)
		}
		slot.offline.Store(false)
		close(old)
		synctest.Wait()
		time.Sleep(u.HealthInterval)
		synctest.Wait()
		if _, err := p.Pick("west", Key{}, nil); !errors.Is(err, ErrUnavailable) || calls.Load() != 4 {
			t.Fatal(calls.Load(), err)
		}
		time.Sleep(u.HealthInterval)
		synctest.Wait()
		mustPick(t, p, "west", Key{})
	})
}

func TestPoolStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		final := make(chan struct{})
		finish := sync.OnceFunc(func() { close(final) })
		defer finish()
		slot := &poolSlot{quotaSlot: quotaSlot{"a", func(context.Context, netip.AddrPort) (Conn, error) {
			<-final
			return nil, errors.New("stopped")
		}}}
		factory := func(context.Context, config.Upstream) ([]Slot, error) { return []Slot{slot}, nil }
		p := testPool(t, []config.Upstream{sshGroup("west", "a")}, factory, func(ctx context.Context, p Path, _ string) error {
			_, err := p.Open(ctx, quotaAddr, Check, nil)
			return err
		})
		var instance lifecycle.Instance = p
		synctest.Wait()
		if s := p.Snapshot()[0]; s.PendingService != 1 || s.ServiceOpens != 1 {
			t.Fatal(s)
		}
		if err := instance.StopAccept(); err != nil || p.Ready() {
			t.Fatal(err)
		}
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := instance.Drain(ctx); !errors.Is(err, context.DeadlineExceeded) || slot.closes.Load() != 1 {
			t.Fatal(err, slot.closes.Load())
		}
		instance.ForceClose()
		finish()
		if err := p.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-instance.Done(); err != nil {
			t.Fatal(err)
		}
		if err := p.Close(); err != nil || slot.closes.Load() != 1 || p.Snapshot()[0].PendingService != 0 {
			t.Fatal(err, slot.closes.Load(), p.Snapshot())
		}
	})
}

func TestPoolFactoryRollback(t *testing.T) {
	one, two := &poolSlot{}, &poolSlot{}
	failure := errors.New("start failed")
	cfg := map[string]config.Upstream{"a": {Name: "a", Transport: "direct"}, "b": {Name: "b", Transport: "direct"}}
	p, err := Start(t.Context(), cfg, map[string]Factory{"direct": func(ctx context.Context, u config.Upstream) ([]Slot, error) {
		if u.Name == "b" {
			return []Slot{two}, failure
		}
		return []Slot{one}, nil
	}}, nil)
	if p != nil || !errors.Is(err, failure) || one.closes.Load() != 1 || two.closes.Load() != 1 {
		t.Fatal(p, err, one.closes.Load(), two.closes.Load())
	}
}

func TestPoolLateTransportLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := sshGroup("west", "a")
		slot := &poolSlot{}
		answer := make(chan struct{})
		slot.quotaSlot = quotaSlot{"a", func(context.Context, netip.AddrPort) (Conn, error) {
			<-answer
			slot.offline.Store(true)
			return nil, ErrTransport
		}}
		p := testPool(t, []config.Upstream{u}, func(context.Context, config.Upstream) ([]Slot, error) {
			return []Slot{slot}, nil
		}, func(context.Context, Path, string) error { return nil })
		finish := sync.OnceFunc(func() { close(answer) })
		defer finish()
		synctest.Wait()
		time.Sleep(u.HealthInterval)
		synctest.Wait()
		path := mustPick(t, p, "west", Key{})
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			_, err := path.Open(ctx, quotaAddr, Client, NewBudget(1, nil))
			done <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		finish()
		synctest.Wait()
		slot.offline.Store(false)
		if _, err := p.Pick("west", Key{}, nil); !errors.Is(err, ErrUnavailable) {
			t.Fatal("reconnected without new probes", err)
		}
		time.Sleep(2 * u.HealthInterval)
		synctest.Wait()
		mustPick(t, p, "west", Key{})
	})
}
