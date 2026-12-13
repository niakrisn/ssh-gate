package network

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type testDevice struct {
	bytes.Buffer
	name     string
	closes   int
	closeErr error
}

func (d *testDevice) Name() string { return d.name }
func (d *testDevice) Close() error {
	d.closes++
	return d.closeErr
}

type testLink struct {
	dev            *testDevice
	index, creates int
	createErr      error
	checkErr       error
}

func (l *testLink) Create(ctx context.Context, p Profile) (Device, int, error) {
	l.creates++
	return l.dev, l.index, errors.Join(ctx.Err(), l.createErr)
}

func (l *testLink) Check(ctx context.Context, name string, index int) error {
	if name != "vpn0" || index != 42 {
		return errors.New("wrong interface identity")
	}
	return errors.Join(l.checkErr, ctx.Err())
}

type testObject struct {
	name                         string
	state                        State
	writes                       *[]string
	preflight, repairs, removes  int
	applyErr, readErr, removeErr error
	afterApply                   func()
	afterRemove                  func()
}

func (o *testObject) Inspect(ctx context.Context, p Profile, index int) (State, error) {
	if index == 0 {
		o.preflight++
	} else if index != 42 {
		return Conflict, errors.New("wrong index")
	}
	err := o.readErr
	o.readErr = nil
	return o.state, errors.Join(err, ctx.Err())
}

func (o *testObject) Apply(ctx context.Context, p Profile, index int) error {
	if index != 42 || p.VPN.TUN != "vpn0" || ctx.Err() != nil {
		return errors.New("invalid apply")
	}
	*o.writes = append(*o.writes, "+"+o.name)
	if o.state == Exact {
		return errors.New("already present")
	}
	o.state = Exact
	if o.afterApply != nil {
		o.afterApply()
	}
	o.repairs++
	return o.applyErr
}

func (o *testObject) Remove(ctx context.Context, p Profile, index int) error {
	if index != 42 || p.VPN.TUN != "vpn0" || ctx.Err() != nil {
		return errors.New("invalid remove")
	}
	*o.writes = append(*o.writes, "-"+o.name)
	o.removes++
	if o.removeErr == nil || errors.Is(o.removeErr, ErrWriteUnconfirmed) {
		o.state = Missing
		if o.afterRemove != nil {
			o.afterRemove()
		}
	}
	return o.removeErr
}

type testNetwork struct {
	now                            time.Time
	link                           *testLink
	address, route, rule, firewall *testObject
	writes                         []string
	manager                        *Manager
}

func newTestNetwork() *testNetwork {
	n := &testNetwork{link: &testLink{dev: &testDevice{name: "vpn0"}, index: 42}}
	obj := func(name string) *testObject {
		return &testObject{name: name, state: Missing, writes: &n.writes}
	}
	n.address, n.route, n.rule, n.firewall = obj("address"), obj("route"), obj("rule"), obj("firewall")
	var p Profile
	p.VPN.TUN = "vpn0"
	n.manager = New(p, Providers{
		Link: n.link, Address: n.address, Route: n.route, Rule: n.rule, Firewall: n.firewall,
	}, func() time.Time { return n.now })
	return n
}

func (n *testNetwork) open(t *testing.T) {
	t.Helper()
	if d, err := n.manager.Open(t.Context()); err != nil || d != n.link.dev {
		t.Fatalf("Open = %v, %v", d, err)
	}
	for _, o := range []*testObject{n.address, n.route, n.rule, n.firewall} {
		if o.preflight != 1 {
			t.Fatalf("%s preflight count = %d", o.name, o.preflight)
		}
		o.repairs = 0
	}
}

type slowRemoval struct {
	Object
	deleted bool
}

func (s slowRemoval) Remove(ctx context.Context, p Profile, index int) error {
	if _, ok := ctx.Deadline(); !ok {
		return errors.New("unbounded cleanup")
	}
	if s.deleted {
		if err := s.Object.Remove(ctx, p, index); err != nil {
			return err
		}
		<-ctx.Done()
		return errors.Join(ctx.Err(), ErrWriteUnconfirmed)
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestReconcileCleanupDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newTestNetwork()
		n.open(t)
		n.manager.objects[ruleObject].provider = slowRemoval{Object: n.rule}
		n.manager.objects[routeObject].provider = slowRemoval{Object: n.route, deleted: true}
		if err := n.manager.Close(); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrWriteUnconfirmed) ||
			n.route.removes != 1 || n.address.removes != 1 || n.link.dev.closes != 1 {
			t.Fatal(err, n.writes, n.link.dev.closes)
		}
	})
}

func TestReconcileUnconfirmed(t *testing.T) {
	lost := errors.Join(ErrWriteUnconfirmed, context.DeadlineExceeded)
	readErr := errors.New("cannot read after write")
	for _, tc := range []struct {
		name        string
		state       State
		readErr     error
		unconfirmed bool
	}{
		{"matching rule", Exact, nil, true},
		{"conflicting rule", Conflict, nil, true},
		{"unreadable rule", Missing, readErr, true},
		{"absent rule", Missing, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newTestNetwork()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			n.rule.applyErr = lost
			n.rule.afterApply = func() {
				cancel()
				n.rule.state, n.rule.readErr = tc.state, tc.readErr
			}
			if dev, err := n.manager.Open(ctx); dev != nil || !errors.Is(err, lost) {
				t.Fatal(dev, err)
			}
			for range 2 {
				err := n.manager.Close()
				if errors.Is(err, ErrWriteUnconfirmed) != tc.unconfirmed || !tc.unconfirmed && err != nil ||
					tc.readErr != nil && !errors.Is(err, tc.readErr) {
					t.Fatalf("close: %v", err)
				}
			}
			if n.rule.removes != 0 || n.route.removes != 1 || n.link.dev.closes != 1 {
				t.Fatal(n.writes, n.link.dev.closes)
			}
		})
	}
	t.Run("repair cannot adopt matching route", func(t *testing.T) {
		n := newTestNetwork()
		n.open(t)
		n.route.state, n.route.applyErr = Missing, lost
		for range 2 {
			if err := n.manager.Reconcile(t.Context()); !errors.Is(err, lost) {
				t.Fatal(err, n.writes)
			}
		}
		if err := n.manager.Close(); !errors.Is(err, lost) || n.route.removes != 0 || n.route.repairs != 1 {
			t.Fatal(err, n.writes)
		}
	})
	t.Run("conflict after acknowledged creation", func(t *testing.T) {
		n := newTestNetwork()
		n.route.afterApply = func() { n.route.state = Conflict }
		if _, err := n.manager.Open(t.Context()); err == nil || !strings.Contains(err.Error(), "route conflict") {
			t.Fatal(err)
		}
		if err := n.manager.Close(); !errors.Is(err, ErrWriteUnconfirmed) || n.route.removes != 0 {
			t.Fatal(err, n.writes)
		}
	})
	t.Run("repair after confirmed absence", func(t *testing.T) {
		n := newTestNetwork()
		n.open(t)
		n.route.state, n.route.applyErr = Missing, lost
		if err := n.manager.Reconcile(t.Context()); !errors.Is(err, lost) {
			t.Fatal(err)
		}
		n.route.state, n.route.applyErr = Missing, nil
		if err := n.manager.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := n.manager.Close(); err != nil || n.route.removes != 1 {
			t.Fatal(err, n.writes)
		}
	})
	t.Run("unreadable reserved table", func(t *testing.T) {
		n := newTestNetwork()
		n.firewall.applyErr = lost
		n.firewall.afterApply = func() { n.firewall.readErr = readErr }
		if _, err := n.manager.Open(t.Context()); !errors.Is(err, lost) {
			t.Fatal(err)
		}
		if err := n.manager.Close(); !errors.Is(err, readErr) || !errors.Is(err, lost) || n.firewall.removes != 0 {
			t.Fatal(err, n.writes)
		}
	})
	t.Run("confirmed reserved table", func(t *testing.T) {
		n := newTestNetwork()
		n.firewall.applyErr = lost
		if _, err := n.manager.Open(t.Context()); !errors.Is(err, lost) {
			t.Fatal(err)
		}
		if err := n.manager.Close(); err != nil || n.firewall.removes != 1 {
			t.Fatal(err, n.writes)
		}
	})
	t.Run("lost delete reply", func(t *testing.T) {
		n := newTestNetwork()
		n.open(t)
		n.route.removeErr = lost
		n.rule.removeErr = lost
		n.rule.afterRemove = func() { n.rule.state = Exact }
		if err := n.manager.Close(); !errors.Is(err, lost) || strings.Contains(err.Error(), "route") ||
			!strings.Contains(err.Error(), "rule") || n.rule.removes != 1 || n.route.removes != 1 {
			t.Fatal(err, n.writes)
		}
	})
}

func TestReconcile(t *testing.T) {
	t.Run("rolling limits per object", func(t *testing.T) {
		n := newTestNetwork()
		n.open(t)
		m, rule, ctx := n.manager, n.rule, t.Context()
		for range 3 {
			rule.state = Missing
			if err := m.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			n.now = n.now.Add(10 * time.Second)
		}
		n.route.state = Missing
		if err := m.Reconcile(ctx); err != nil || n.route.repairs != 1 {
			t.Fatal(n.route.repairs, err)
		}
		rule.state = Missing
		if m.Reconcile(ctx) == nil || rule.repairs != 3 {
			t.Fatal(rule.repairs)
		}
		n.now = n.now.Add(30 * time.Second)
		if err := m.Reconcile(ctx); err != nil || rule.repairs != 4 {
			t.Fatal(rule.repairs, err)
		}
		rule.state = Missing
		if err := m.Reconcile(ctx); err == nil || !strings.Contains(err.Error(), "rule") || rule.repairs != 4 {
			t.Fatal(rule.repairs, err)
		}
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("order and double close", func(t *testing.T) {
		n := newTestNetwork()
		m := n.manager
		if m.Reconcile(t.Context()) == nil {
			t.Fatal("reconciled before open")
		}
		n.open(t)
		if _, err := m.Open(t.Context()); err == nil || n.link.creates != 1 {
			t.Fatal("reopened an active manager")
		}
		n.address.state = Repairable
		if err := m.Reconcile(t.Context()); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
		}
		want := []string{"+address", "+route", "+rule", "+firewall", "+address", "-firewall", "-rule", "-route", "-address"}
		if !slices.Equal(n.writes, want) || n.link.dev.closes != 1 {
			t.Fatal(n.writes, n.link.dev.closes)
		}
		if m.Reconcile(t.Context()) == nil {
			t.Fatal("reconciled after close")
		}
	})
	t.Run("preflight conflict", func(t *testing.T) {
		n := newTestNetwork()
		n.firewall.state = Conflict
		if d, err := n.manager.Open(t.Context()); d != nil || err == nil || !strings.Contains(err.Error(), "firewall") || n.link.creates != 0 || len(n.writes) != 0 {
			t.Fatal(d, err, n.writes)
		}
	})
	t.Run("invalid providers and unknown states", func(t *testing.T) {
		n := newTestNetwork()
		for _, providers := range []Providers{{}, {Link: n.link}} {
			m := New(Profile{}, providers, nil)
			if _, err := m.Open(t.Context()); err == nil {
				t.Fatal("accepted incomplete providers")
			}
		}
		n.route.state = State(255)
		if _, err := n.manager.Open(t.Context()); err == nil || n.link.creates != 0 {
			t.Fatal("invalid inspection did not prevent TUN creation")
		}
	})
	t.Run("partial create", func(t *testing.T) {
		n := newTestNetwork()
		n.link.createErr = errors.New("create failed")
		if _, err := n.manager.Open(t.Context()); !errors.Is(err, n.link.createErr) || n.link.dev.closes != 1 || len(n.writes) != 0 {
			t.Fatal(err, n.link.dev.closes, n.writes)
		}
	})
	t.Run("conflict blocks earlier repairs", func(t *testing.T) {
		n := newTestNetwork()
		n.open(t)
		n.address.state = Missing
		n.rule.state = Conflict
		if err := n.manager.Reconcile(t.Context()); err == nil || !strings.Contains(err.Error(), "rule") || n.address.repairs != 0 {
			t.Fatal(err, n.writes)
		}
		_ = n.manager.Close()
		if n.rule.removes != 0 || n.address.removes != 0 || n.route.removes != 1 {
			t.Fatal(n.writes)
		}
	})
	t.Run("readback error after ACK rolls back", func(t *testing.T) {
		n := newTestNetwork()
		readErr := errors.New("read failed")
		n.rule.afterApply = func() { n.rule.readErr = readErr }
		d, err := n.manager.Open(t.Context())
		want := []string{"+address", "+route", "+rule", "-rule", "-route", "-address"}
		if d != nil || !errors.Is(err, readErr) || !slices.Equal(n.writes, want) || n.link.dev.closes != 1 {
			t.Fatal(d, err, n.writes, n.link.dev.closes)
		}
	})
	t.Run("missing after ACK", func(t *testing.T) {
		n := newTestNetwork()
		n.route.afterApply = func() { n.route.state = Missing }
		if _, err := n.manager.Open(t.Context()); err == nil || !strings.Contains(err.Error(), "route") || n.route.removes != 0 || n.rule.repairs != 0 || n.address.removes != 1 {
			t.Fatal(err, n.writes)
		}
	})
	t.Run("preexisting exact and raced creation are foreign", func(t *testing.T) {
		n := newTestNetwork()
		n.route.state = Exact
		n.firewall.state = Exact
		n.rule.applyErr = errors.New("already exists")
		if _, err := n.manager.Open(t.Context()); !errors.Is(err, n.rule.applyErr) || n.route.removes != 0 || n.rule.removes != 0 || n.firewall.removes != 0 || n.address.removes != 1 {
			t.Fatal(err, n.writes)
		}
	})
	t.Run("only the reserved table is adopted after success", func(t *testing.T) {
		n := newTestNetwork()
		n.route.state, n.rule.state, n.firewall.state = Exact, Exact, Exact
		n.open(t)
		want := []string{"+address", "-firewall", "-address"}
		if err := n.manager.Close(); err != nil || !slices.Equal(n.writes, want) {
			t.Fatal(err, n.writes)
		}
	})
	t.Run("cancel after ACK still rolls back", func(t *testing.T) {
		n := newTestNetwork()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		n.route.afterApply = cancel
		if _, err := n.manager.Open(ctx); !errors.Is(err, context.Canceled) || n.route.removes != 1 || n.address.removes != 1 || n.link.dev.closes != 1 {
			t.Fatal(err, n.writes)
		}
	})
	t.Run("lost ownership before failed repair", func(t *testing.T) {
		n := newTestNetwork()
		n.open(t)
		n.rule.state = Missing
		n.rule.applyErr = errors.New("already exists")
		if err := n.manager.Reconcile(t.Context()); !errors.Is(err, n.rule.applyErr) {
			t.Fatal(err)
		}
		if err := n.manager.Close(); err != nil || n.rule.removes != 0 {
			t.Fatal(err, n.writes)
		}
	})
	t.Run("wrong name or index", func(t *testing.T) {
		for _, change := range []func(*testLink){
			func(l *testLink) { l.dev.name = "other" },
			func(l *testLink) { l.index = 0 },
			func(l *testLink) { l.index = 43 },
		} {
			n := newTestNetwork()
			change(n.link)
			if _, err := n.manager.Open(t.Context()); err == nil || n.link.dev.closes != 1 || len(n.writes) != 0 {
				t.Fatal(err, n.writes, n.link.dev.closes)
			}
		}
	})
	t.Run("replaced interface", func(t *testing.T) {
		n := newTestNetwork()
		n.open(t)
		n.link.checkErr = errors.New("index changed")
		n.route.state = Missing
		if err := n.manager.Reconcile(t.Context()); !errors.Is(err, n.link.checkErr) || !strings.Contains(err.Error(), "vpn0") || n.route.repairs != 0 {
			t.Fatal(err, n.writes)
		}
		_ = n.manager.Close()
		if n.address.removes != 0 || n.rule.removes != 1 || n.firewall.removes != 1 {
			t.Fatal(n.writes)
		}
	})
	t.Run("transferred device", func(t *testing.T) {
		n := newTestNetwork()
		n.open(t)
		n.manager.Transferred()
		n.address.state = Missing
		n.link.checkErr = errors.New("device closed by IKE")
		if err := n.manager.Close(); err != nil || n.link.dev.closes != 0 || n.firewall.removes != 1 || n.rule.removes != 1 || n.route.removes != 1 {
			t.Fatal(err, n.writes, n.link.dev.closes)
		}
	})
	t.Run("cleanup checks state and joins errors", func(t *testing.T) {
		n := newTestNetwork()
		n.open(t)
		n.firewall.state = Conflict
		n.rule.readErr = errors.New("cannot inspect rule")
		readErr := n.rule.readErr
		n.route.removeErr = errors.New("cannot remove route")
		n.link.dev.closeErr = errors.New("cannot close TUN")
		for range 2 {
			err := n.manager.Close()
			if !errors.Is(err, readErr) || !errors.Is(err, n.route.removeErr) || !errors.Is(err, n.link.dev.closeErr) {
				t.Fatal(err)
			}
		}
		if n.firewall.removes != 0 || n.rule.removes != 0 || n.route.removes != 1 || n.address.removes != 1 || n.link.dev.closes != 1 {
			t.Fatal(n.writes, n.link.dev.closes)
		}
	})
	t.Run("verify removal without retrying a possible replacement", func(t *testing.T) {
		n := newTestNetwork()
		n.open(t)
		readErr := errors.New("read failed")
		n.route.afterRemove = func() { n.route.readErr = readErr }
		n.rule.afterRemove = func() { n.rule.state = Exact }
		err := n.manager.Close()
		if !errors.Is(err, readErr) || !strings.Contains(err.Error(), "rule") || n.rule.removes != 1 || n.address.removes != 1 {
			t.Fatal(err, n.writes)
		}
	})
	t.Run("serialized repairs", func(t *testing.T) {
		n := newTestNetwork()
		n.open(t)
		n.route.state = Missing
		var wg sync.WaitGroup
		for range 12 {
			wg.Go(func() {
				if err := n.manager.Reconcile(t.Context()); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if err := n.manager.Close(); err != nil || n.route.repairs != 1 {
			t.Fatal(err, n.writes)
		}
	})
}
