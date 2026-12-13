package vpn

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ssh-gate/internal/config"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/network"
	"ssh-gate/internal/session"
)

var errStep = errors.New("injected VPN failure")

type groupFixture struct {
	t     *testing.T
	in    config.Ingress
	deps  Dependencies
	h     *Handle
	p     session.Principal
	lease session.Lease
	guard *Guard
	peers map[string]*groupPeer
	fail  string
	tun   bytes.Buffer

	mu                        sync.Mutex
	trace                     []string
	events                    chan error
	removed                   bool
	opened, watching, overlap bool
}

func (f *groupFixture) log(event string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.trace = append(f.trace, event)
}

type testTUN struct {
	io.ReadWriter
	f *groupFixture
}

func (d *testTUN) Name() string { return d.f.in.VPN.TUN }
func (d *testTUN) Close() error {
	f := d.f
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.opened || f.watching {
		f.t.Error("duplicate or premature TUN close")
	}
	f.opened = false
	f.trace = append(f.trace, "tun")
	if f.fail == "tun" {
		return errStep
	}
	return nil
}

func (f *groupFixture) Create(context.Context, network.Profile) (network.Device, int, error) {
	f.log("open")
	if f.fail == "open" {
		return nil, 0, errStep
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.overlap = f.overlap || f.opened || f.watching
	f.opened = true
	f.guard = nil
	return &testTUN{ReadWriter: &f.tun, f: f}, 42, nil
}

func (f *groupFixture) Check(context.Context, string, int) error {
	if f.fail == "reconcile" && f.guard != nil {
		return errStep
	}
	return nil
}

func (f *groupFixture) Inspect(context.Context, network.Profile, int) (network.State, error) {
	if f.removed {
		return network.Missing, nil
	}
	return network.Exact, nil
}
func (f *groupFixture) Apply(context.Context, network.Profile, int) error {
	f.removed = false
	return nil
}
func (f *groupFixture) Remove(context.Context, network.Profile, int) error {
	f.log("remove")
	f.removed = true
	if f.fail == "remove" {
		return errStep
	}
	return nil
}

func (f *groupFixture) Subscribe(ctx context.Context) (<-chan error, error) {
	f.log("watch")
	if f.fail == "watch" {
		return nil, errStep
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	events := make(chan error, 1)
	f.events = events
	f.watching = true
	go func() {
		<-ctx.Done()
		time.Sleep(time.Millisecond)
		f.mu.Lock()
		f.trace = append(f.trace, "unwatch")
		f.watching = false
		f.mu.Unlock()
		close(events)
	}()
	return events, nil
}

type groupPeer struct {
	done         chan error
	offline      atomic.Bool
	stop         func()
	drain        func(context.Context) error
	force, close func()
	closeErr     error
}

func (p *groupPeer) Ready() bool        { return !p.offline.Load() }
func (p *groupPeer) Done() <-chan error { return p.done }
func (p *groupPeer) StopAccept() error {
	p.offline.Store(true)
	if p.stop != nil {
		p.stop()
	}
	return nil
}
func (p *groupPeer) Drain(ctx context.Context) error {
	if p.drain != nil {
		return p.drain(ctx)
	}
	return nil
}
func (p *groupPeer) ForceClose() {
	if p.force != nil {
		p.force()
	}
}
func (p *groupPeer) Close() error {
	if p.close != nil {
		p.close()
	}
	return p.closeErr
}

func newGroupFixture(t *testing.T) *groupFixture {
	r, p, lease, pool := leaseFixture(t)
	f := &groupFixture{t: t, h: NewHandle(p.Provider), p: p, lease: lease, peers: make(map[string]*groupPeer)}
	f.in = config.Ingress{Type: "ikev2", Authentication: p.Provider, Pool: pool, DNSUpstream: "ssh", Listen: "192.0.2.1",
		VPN: config.VPN{TUN: "veepvpn", MTU: config.DefaultVPNMTU, Port: 15001, Mark: 1, Table: 100, Pref: 100, Gateway: pool.Addr().Next(), StatsHost: "stats.example.org"}}
	listener := func(_ context.Context, in config.Ingress, g *Guard) (lifecycle.Instance, error) {
		name := in.Type
		f.log(name)
		if f.guard != nil && f.guard != g || g.ready == nil || !g.ready() {
			t.Error("listener started without a shared, ready guard")
		}
		f.guard = g
		want := map[string]string{"dns": "10.77.0.1:53", "transparent": "0.0.0.0:15001", "stats": "10.77.0.1:443", "ikev2": f.in.Listen}
		if in.Listen != want[name] || in.Listen == "" {
			t.Error("wrong listener", in)
		}
		peer := &groupPeer{done: make(chan error, 1), stop: func() { f.log("stop-" + name) }, close: func() { f.log("close-" + name) }}
		f.peers[name] = peer
		if f.fail == name {
			return peer, errStep
		}
		return peer, nil
	}
	f.deps = Dependencies{
		Registry: r, Network: network.Providers{Link: f, Address: f, Route: f, Rule: f, Firewall: f, Observer: f},
		Relay: listener, Transparent: listener, Stats: listener,
		IKE: func(ctx context.Context, in config.Ingress, d network.Device, g *Guard) (lifecycle.Instance, error) {
			peer, err := listener(ctx, in, g)
			if err == nil {
				// IKE may start closing the TUN as soon as its context ends.
				closeTUN := sync.OnceValue(d.Close)
				context.AfterFunc(ctx, func() { closeTUN() })
				p := f.peers[in.Type]
				p.stop = func() { f.log("stop-ikev2"); p.closeErr = closeTUN() }
			}
			return peer, err
		},
	}
	return f
}

func (f *groupFixture) start() lifecycle.Instance {
	f.t.Helper()
	inst, err := f.h.Start(f.t.Context(), f.lease.Epoch, f.in, f.deps)
	if err != nil || inst == nil || !inst.Ready() {
		f.t.Fatal("start failed", err, f.trace)
	}
	return inst
}

func stopGroup(t *testing.T, inst lifecycle.Instance) error {
	var stack lifecycle.Stack
	stack.Add(inst)
	return stack.Shutdown(t.Context())
}

func TestGroupIsolation(t *testing.T) {
	for _, step := range []string{"open", "watch", "dns", "transparent", "stats", "reconcile", "ikev2"} {
		t.Run("rollback_"+step, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newGroupFixture(t)
				f.fail = step
				inst, err := f.h.Start(t.Context(), f.lease.Epoch, f.in, f.deps)
				if inst != nil || !errors.Is(err, errStep) || errors.Is(err, lifecycle.ErrNotStopped) {
					t.Fatal(inst, err)
				}
				var want []string
				for _, event := range []string{"open", "watch", "dns", "transparent", "stats", "reconcile", "ikev2"} {
					if event != "reconcile" {
						want = append(want, event)
					}
					if event == step {
						break
					}
				}
				if step == "watch" {
					want = append(want, "watch", "watch")
				}
				if step != "watch" && step != "open" {
					want = append(want, "unwatch")
				}
				for _, kind := range []string{"stop-", "close-"} {
					for _, name := range []string{"ikev2", "stats", "transparent", "dns"} {
						if slices.Contains(want, name) {
							want = append(want, kind+name)
						}
					}
				}
				if step != "open" {
					want = append(want, "remove", "tun")
				}
				if !slices.Equal(f.trace, want) {
					t.Fatalf("got %v, want %v", f.trace, want)
				}
			})
		})
	}

	t.Run("restart_and_late_exit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newGroupFixture(t)
			f.in.VPN.StatsHost, f.deps.Stats = "", nil
			sshClosed := false
			proxy := &groupPeer{close: func() { sshClosed = true }}
			supervisor := lifecycle.New([]lifecycle.Group{
				{Name: "proxy", Critical: true, Start: func(context.Context, uint64) (lifecycle.Instance, error) { return proxy, nil }},
				{Name: "vpn", Start: func(ctx context.Context, epoch uint64) (lifecycle.Instance, error) {
					return f.h.Start(ctx, epoch, f.in, f.deps)
				}},
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- supervisor.Run(ctx) }()
			time.Sleep(time.Second)
			synctest.Wait()
			first, oldIKE := f.guard, f.peers["ikev2"]
			if !supervisor.Snapshot()[1].Ready || first.Epoch() != 1 || f.peers["stats"] != nil {
				t.Fatal(supervisor.Snapshot())
			}
			f.peers["dns"].done <- errStep
			time.Sleep(time.Second)
			synctest.Wait()
			oldIKE.done <- errStep
			time.Sleep(time.Second)
			synctest.Wait()
			overlapping := f.overlap
			if !proxy.Ready() || sshClosed || overlapping {
				t.Fatal("group isolation")
			}
			if !supervisor.Snapshot()[1].Ready || first == f.guard || f.guard.Epoch() != 2 {
				t.Fatal(supervisor.Snapshot())
			}
			f.deps.Registry.Block(f.p.Provider)
			if err := f.h.StopProvider(ctx, f.p.Provider); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Minute)
			synctest.Wait()
			if f.opened || !proxy.Ready() || supervisor.Snapshot()[1].Epoch != 3 {
				t.Fatal("restart budget consumed while blocked", supervisor.Snapshot())
			}
			f.deps.Registry.Publish(f.p.Provider, nil)
			time.Sleep(time.Second)
			synctest.Wait()
			if !supervisor.Snapshot()[1].Ready || f.guard.Epoch() != 3 || f.overlap {
				t.Fatal("no recovery after PKI publication", supervisor.Snapshot())
			}
			cancel()
			if err := <-done; err != nil || f.opened || f.watching {
				t.Fatal(err, f.trace)
			}
		})
	})

	t.Run("lost_observation_before_ike", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newGroupFixture(t)
			stats := f.deps.Stats
			f.deps.Stats = func(ctx context.Context, in config.Ingress, g *Guard) (lifecycle.Instance, error) {
				inst, err := stats(ctx, in, g)
				f.events <- errStep
				synctest.Wait()
				return inst, err
			}
			_, err := f.h.Start(t.Context(), 1, f.in, f.deps)
			if err == nil || f.opened || f.peers["ikev2"] != nil {
				t.Fatal("manual reconciliation bypassed the subscription", err, f.trace)
			}
		})
	})

	t.Run("immediate_ike_exit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newGroupFixture(t)
			ike := f.deps.IKE
			f.deps.IKE = func(ctx context.Context, in config.Ingress, d network.Device, g *Guard) (lifecycle.Instance, error) {
				inst, err := ike(ctx, in, d, g)
				close(f.peers["ikev2"].done)
				return inst, err
			}
			_, err := f.h.Start(t.Context(), 1, f.in, f.deps)
			if err == nil || f.opened || f.watching || !f.removed {
				t.Fatal("unexpected exit ignored", err, f.trace)
			}
		})
	})

	t.Run("unexpected_tun_close", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newGroupFixture(t)
			// A failed packet pump closes TUN before the serve loop exits.
			f.deps.IKE = func(_ context.Context, _ config.Ingress, d network.Device, _ *Guard) (lifecycle.Instance, error) {
				p := &groupPeer{done: make(chan error, 1)}
				f.peers["ikev2"] = p
				p.stop = sync.OnceFunc(func() { d.Close() })
				return p, nil
			}
			g := f.start()
			f.peers["ikev2"].stop()
			f.peers["ikev2"].done <- errStep
			if err := <-g.Done(); !errors.Is(err, errStep) || g.Ready() {
				t.Fatal("missing TUN failure", err)
			}
			if err := stopGroup(t, g); err != nil || f.opened || f.watching {
				t.Fatal(err, f.trace)
			}
		})
	})

	t.Run("block_during_start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newGroupFixture(t)
			reg := f.deps.Registry
			reg.Block(f.p.Provider)
			if _, err := f.h.Start(t.Context(), 1, f.in, f.deps); err == nil || len(f.trace) != 0 {
				t.Fatal("started without a confirmed snapshot", err, f.trace)
			}
			reg.Publish(f.p.Provider, nil)
			binding := make(chan struct{})
			f.deps.Stats = func(ctx context.Context, in config.Ingress, g *Guard) (lifecycle.Instance, error) {
				close(binding)
				<-ctx.Done()
				return nil, ctx.Err()
			}
			start := make(chan error, 1)
			go func() {
				_, err := f.h.Start(t.Context(), 1, f.in, f.deps)
				start <- err
			}()
			<-binding
			if _, err := f.h.Start(t.Context(), 2, f.in, f.deps); err == nil {
				t.Fatal("overlapping starts")
			}
			reg.Block(f.p.Provider)
			if err := f.h.StopProvider(t.Context(), f.p.Provider); err != nil {
				t.Fatal(err)
			}
			if err := <-start; !errors.Is(err, context.Canceled) || f.opened || f.watching || f.peers["ikev2"] != nil {
				t.Fatal(err, f.trace)
			}
		})
	})

	t.Run("missing_release", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newGroupFixture(t)
			g := f.start()
			if err := f.guard.Bind(f.lease, "phone", f.p, func(context.Context) error { return nil }); err != nil {
				t.Fatal(err)
			}
			if err := stopGroup(t, g); !errors.Is(err, lifecycle.ErrNotStopped) || f.removed {
				t.Fatal("missing release accepted", err, f.trace)
			}
			if _, err := f.h.Start(t.Context(), 6, f.in, f.deps); err == nil {
				t.Fatal("reused a pool with active leases")
			}
		})
	})

	t.Run("ready_and_done", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newGroupFixture(t)
			g := f.start()
			for name, peer := range f.peers {
				peer.offline.Store(true)
				if g.Ready() {
					t.Fatal("ignored readiness", name)
				}
				peer.offline.Store(false)
			}
			f.events <- errStep
			synctest.Wait()
			if g.Ready() || f.guard.ready() {
				t.Fatal("ready without subscription")
			}
			time.Sleep(2 * time.Second)
			synctest.Wait()
			if !g.Ready() {
				t.Fatal("did not recover")
			}
			f.fail = "watch"
			f.events <- errStep
			if err := <-g.Done(); !errors.Is(err, errStep) || g.Ready() {
				t.Fatal("missed watcher failure", err)
			}
			if err := stopGroup(t, g); err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("unconfirmed_disconnect", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newGroupFixture(t)
			g := f.start()
			reg := f.deps.Registry
			if err := f.h.StopProvider(t.Context(), "other"); err != nil || !g.Ready() {
				t.Fatal(err)
			}
			if err := f.guard.Bind(f.lease, "phone", f.p, func(context.Context) error { return errStep }); err != nil {
				t.Fatal(err)
			}
			_, _, _, work, release, err := f.guard.Acquire(f.lease.IP)
			if err != nil {
				t.Fatal(err)
			}
			f.peers["ikev2"].drain = func(ctx context.Context) error { return f.guard.Release(ctx, f.lease) }
			if err = reg.Terminate(t.Context(), "phone"); !errors.Is(err, errStep) {
				t.Fatal(err)
			}
			reg.Block(f.p.Provider)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err = f.h.StopProvider(ctx, f.p.Provider); !errors.Is(err, context.DeadlineExceeded) || work.Err() == nil || g.Ready() || f.removed {
				t.Fatal("premature isolation", err, f.trace)
			}
			release()
			if err = f.h.StopProvider(t.Context(), f.p.Provider); err != nil || len(reg.List()) != 0 || !f.removed {
				t.Fatal(err, f.trace)
			}
			if err = stopGroup(t, g); err != nil {
				t.Fatal(err)
			}
			start := func(ctx context.Context) <-chan error {
				done := make(chan error, 1)
				go func() {
					inst, err := f.h.Start(ctx, f.lease.Epoch+1, f.in, f.deps)
					if err == nil {
						err = stopGroup(t, inst)
					}
					done <- err
				}()
				synctest.Wait()
				return done
			}
			waitCtx, stop := context.WithCancel(t.Context())
			wait := start(waitCtx)
			if err = f.h.StopProvider(t.Context(), f.p.Provider); err != nil {
				t.Fatal(err)
			}
			stop()
			if err = <-wait; !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			wait = start(t.Context())
			if len(wait) > 0 || f.opened {
				t.Fatal("started before publication")
			}
			reg.Publish(f.p.Provider, nil)
			if err = <-wait; err != nil || f.guard.Epoch() != f.lease.Epoch+1 {
				t.Fatal(err)
			}
		})
	})

	t.Run("force_and_failed_cleanup", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newGroupFixture(t)
			g := f.start()
			unblock := make(chan struct{})
			f.peers["dns"].drain = func(context.Context) error { <-unblock; return nil }
			f.peers["dns"].force = func() { close(unblock) }
			f.fail = "remove"
			err := stopGroup(t, g)
			if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, errStep) || !errors.Is(err, lifecycle.ErrNotStopped) {
				t.Fatal(err)
			}
			if _, err = f.h.Start(t.Context(), 6, f.in, f.deps); err == nil || f.opened {
				t.Fatal("restart after failed cleanup")
			}
		})
	})
}

type repairingFirewall struct {
	network.Object
	missing          atomic.Bool
	applying, resume chan struct{}
}

func (f *repairingFirewall) Inspect(ctx context.Context, p network.Profile, index int) (network.State, error) {
	if f.missing.Load() {
		return network.Missing, nil
	}
	return f.Object.Inspect(ctx, p, index)
}

func (f *repairingFirewall) Apply(ctx context.Context, _ network.Profile, _ int) error {
	close(f.applying)
	select {
	case <-f.resume:
		f.missing.Store(false)
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestGroupFirewallRepair(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newGroupFixture(t)
		firewall := &repairingFirewall{Object: f, applying: make(chan struct{}), resume: make(chan struct{})}
		f.deps.Network.Firewall = firewall
		var tun network.Device
		ike := f.deps.IKE
		f.deps.IKE = func(ctx context.Context, in config.Ingress, d network.Device, g *Guard) (lifecycle.Instance, error) {
			tun = d
			return ike(ctx, in, d, g)
		}
		g := f.start()
		if err := f.guard.Bind(f.lease, "phone", f.p, func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
		_, _, _, live, release, err := f.guard.Acquire(f.lease.IP)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := tun.Write([]byte("A")); n != 1 || err != nil {
			t.Error("initial packet", n, err)
		}
		firewall.missing.Store(true)
		f.events <- nil
		<-firewall.applying
		if n, err := tun.Write([]byte("B")); g.Ready() || live.Err() != nil || n != 0 || err == nil || f.tun.String() != "A" {
			t.Error("forwarded while firewall missing", n, err, f.tun.String())
		}
		close(firewall.resume)
		synctest.Wait()
		if n, err := tun.Write([]byte("C")); !g.Ready() || live.Err() != nil || n != 1 || err != nil || f.tun.String() != "AC" {
			t.Error("bad recovery", n, err, f.tun.String())
		}
		release()
		if err := f.guard.Release(t.Context(), f.lease); err != nil {
			t.Fatal(err)
		}
		if err := stopGroup(t, g); err != nil {
			t.Fatal(err)
		}
	})
}

type queueDevice struct {
	network.Device
	empty bool
	err   error
}

func (q queueDevice) ReadQueueEmpty() (bool, error) { return q.empty, q.err }

func TestGroupReadQueue(t *testing.T) {
	for _, tt := range []struct {
		name  string
		dev   network.Device
		empty bool
		err   error
	}{
		{"missing", &testTUN{}, false, nil},
		{"pending", queueDevice{}, false, nil},
		{"empty", queueDevice{empty: true}, true, nil},
		{"failed", queueDevice{err: errStep}, false, errStep},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			var dev network.Device = watchedDevice{Device: tt.dev, cancel: cancel}
			q, ok := dev.(interface{ ReadQueueEmpty() (bool, error) })
			if !ok {
				t.Fatal("missing queue probe on IKE device")
			}
			empty, err := q.ReadQueueEmpty()
			if empty != tt.empty || !errors.Is(err, tt.err) || !errors.Is(context.Cause(ctx), tt.err) {
				t.Fatal(empty, err, context.Cause(ctx))
			}
		})
	}
}

func TestGroupEarlyIKEFailure(t *testing.T) {
	for _, name := range []string{"UDP IKE", "TUN read"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newGroupFixture(t)
				cause := errors.New(name)
				f.deps.IKE = func(ctx context.Context, _ config.Ingress, d network.Device, _ *Guard) (lifecycle.Instance, error) {
					p := &groupPeer{done: make(chan error, 1)}
					// The responder interrupts TUN I/O before returning the
					// original error. D7 ignores exits during planned stops.
					if err := d.Close(); err != nil {
						t.Error(err)
					}
					synctest.Wait()
					if ctx.Err() == nil {
						p.done <- cause
					} else {
						p.done <- nil
					}
					return p, nil
				}
				_, err := f.h.Start(t.Context(), 1, f.in, f.deps)
				if !errors.Is(err, cause) || f.opened || f.watching {
					t.Fatal(err, f.trace)
				}
			})
		})
	}
}

func TestGroupDeviceCloseFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newGroupFixture(t)
		f.fail = "tun"
		g := f.start()
		err := stopGroup(t, g)
		if !errors.Is(err, errStep) || !errors.Is(err, lifecycle.ErrNotStopped) || !f.removed {
			t.Fatal("lost TUN close error", err, f.trace)
		}
		if _, err := f.h.Start(t.Context(), 6, f.in, f.deps); err == nil {
			t.Fatal("restarted after unconfirmed TUN close")
		}
	})
}
