package vpn

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"ssh-gate/internal/session"
)

func leaseFixture(t *testing.T) (*session.Registry, session.Principal, session.Lease, netip.Prefix) {
	t.Helper()
	r := session.NewRegistry()
	p := session.Principal{Provider: "ca", User: "u", Device: "d", Fingerprint: [32]byte{1}}
	r.SetPermissions(p.Provider, []string{p.User}, map[string][]string{p.User: {"staff"}})
	r.Publish(p.Provider, []session.Principal{p})
	p, ok := r.Lookup(p.Provider, p.Fingerprint)
	if !ok {
		t.Fatal("inactive certificate")
	}
	l := session.Lease{Epoch: 5, Number: 1, IP: netip.MustParseAddr("10.77.0.2")}
	return r, p, l, netip.MustParsePrefix("10.77.0.0/24")
}

func leaseAnswer(t *testing.T, name string, dst netip.Addr) ([]byte, []byte) {
	t.Helper()
	q := dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	msg := dnsmessage.Message{Questions: []dnsmessage.Question{q}}
	query, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	msg.Response = true
	msg.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 90},
		Body:   &dnsmessage.AResource{A: dst.As4()},
	}}
	answer, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return query, answer
}

func TestLeaseReuse(t *testing.T) {
	r, p, first, pool := leaseFixture(t)
	g := NewGuard(first.Epoch, pool, r)
	stop := func(context.Context) error { return nil }
	now := time.Now()
	dst := netip.MustParseAddr("203.0.113.1")
	q, a := leaseAnswer(t, "one.test", dst)
	if err := g.Bind(first, "one", p, stop); err != nil {
		t.Fatal(err)
	}
	id, who, got, live, done, err := g.Acquire(first.IP)
	if err != nil || id != "one" || got != first || who.Device != p.Device || !who.Admin || !slices.Equal(who.Groups, p.Groups) {
		t.Fatal(id, who, got, err)
	}
	who.Groups[0] = "changed"
	p.Groups[0] = "updated"
	_, who, _, _, done2, err := g.Acquire(first.IP)
	if err != nil || who.Groups[0] != "staff" {
		t.Fatal("mutable session identity", who, err)
	}
	p.Groups[0] = "staff"
	done2()
	done2()
	g.Observe(first, q, a, now)
	if g.Lookup(first, dst, now) != "one.test" || g.Lookup(first, dst, now.Add(30*time.Second)) != "" {
		t.Fatal("missing hint or wrong TTL")
	}
	g.Observe(first, q, a, now)
	next := first
	next.Number++
	released := make(chan error, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() { released <- g.Release(ctx, first) }()
	select {
	case <-live.Done():
	case <-ctx.Done():
		t.Fatal("release did not cancel work")
	}
	if _, _, _, _, _, err := g.Acquire(first.IP); err == nil || g.Lookup(first, dst, now) != "" {
		t.Fatal("release admitted new work")
	}
	if g.Bind(next, "two", p, stop) == nil {
		t.Fatal("reused a busy IP")
	}
	select {
	case err := <-released:
		t.Fatal("released before work returned", err)
	default:
	}
	done()
	if err := <-released; err != nil || len(r.List()) != 0 {
		t.Fatal(err, r.List())
	}
	if err := g.Release(t.Context(), first); err != nil {
		t.Fatal("duplicate release", err)
	}
	if g.Bind(first, "one", p, stop) == nil {
		t.Fatal("reopened an old lease")
	}
	if err := g.Bind(next, "two", p, stop); err != nil {
		t.Fatal(err)
	}
	g.Observe(first, q, a, now)
	if g.Lookup(next, dst, now) != "" {
		t.Fatal("stale hint")
	}
	g.Release(t.Context(), first)
	g.Observe(next, q, a, now)
	if g.Lookup(next, dst, now) != "one.test" || g.Lookup(first, dst, now) != "" {
		t.Fatal("stale release affected new owner")
	}
	if err := g.Release(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	old := next
	next.Epoch++
	g = NewGuard(next.Epoch, pool, r)
	if err := g.Bind(next, "three", p, stop); err != nil {
		t.Fatal(err)
	}
	g.Observe(old, q, a, now)
	if g.Lookup(next, dst, now) != "" {
		t.Fatal("stale hint")
	}
	g.Release(t.Context(), old)
	if !r.Valid("three") || g.Epoch() != next.Epoch {
		t.Fatal("previous epoch affected new owner")
	}
	if err := g.Release(t.Context(), next); err != nil {
		t.Fatal(err)
	}
}

func TestLeaseReleaseRetry(t *testing.T) {
	r, p, l, pool := leaseFixture(t)
	g := NewGuard(l.Epoch, pool, r)
	stop := func(ctx context.Context) error { return g.Release(ctx, l) }
	if err := g.Bind(l, "one", p, stop); err != nil {
		t.Fatal(err)
	}
	_, _, _, live, done, err := g.Acquire(l.IP)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 0)
	defer cancel()
	if err := g.Release(ctx, l); !errors.Is(err, context.DeadlineExceeded) || live.Err() == nil {
		t.Fatal("expected timeout and cancellation", err)
	}
	done()
	if err := g.Release(ctx, l); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("an expired retry confirmed release", err)
	}
	next := l
	next.Number++
	if g.Bind(next, "two", p, stop) == nil || !slices.Equal(r.List(), []session.ID{"one"}) {
		t.Fatal("timeout released owner")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := g.Release(t.Context(), l); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if err := g.Bind(next, "two", p, func(ctx context.Context) error { return g.Release(ctx, next) }); err != nil {
		t.Fatal(err)
	}
	if err := r.Terminate(t.Context(), "two"); err != nil || len(r.List()) != 0 {
		t.Fatal(err, r.List())
	}
}

func TestLeaseReleaseWaitsForReaders(t *testing.T) {
	r, p, a, pool := leaseFixture(t)
	g := NewGuard(a.Epoch, pool, r)
	stop := func(context.Context) error { return nil }
	b := session.Lease{Epoch: a.Epoch, IP: a.IP.Next(), Number: 2}
	if err := g.Bind(a, "old", p, stop); err != nil {
		t.Fatal(err)
	}
	if err := g.Bind(b, "other", p, stop); err != nil {
		t.Fatal(err)
	}
	_, _, _, live, done, err := g.Acquire(a.IP)
	if err != nil {
		t.Fatal(err)
	}
	g.Cancel(a)
	g.Cancel(a)
	done()
	next := a
	next.Number = 3
	if live.Err() == nil || !r.Valid("old") || g.Bind(next, "next", p, stop) == nil {
		t.Fatal("cancellation lost the lease or failed to stop work")
	}
	if _, _, _, _, _, err := g.Acquire(a.IP); err == nil {
		t.Fatal("admitted work on canceled lease")
	}
	unregister := g.OnRelease(func(ctx context.Context) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("unbounded wait for listener")
		}
		id, _, _, _, complete, err := g.Acquire(b.IP)
		if err != nil || id != "other" {
			t.Fatal("other address blocked", id, err)
		}
		complete()
		return context.DeadlineExceeded
	})
	if err := g.Release(t.Context(), a); !errors.Is(err, context.DeadlineExceeded) || !r.Valid("old") {
		t.Fatal("registration lost on timeout", err)
	}
	if g.Bind(next, "next", p, stop) == nil {
		t.Fatal("reused address with pending reads")
	}
	unregister()
	if err := g.Release(t.Context(), a); err != nil || r.Valid("old") {
		t.Fatal("release after listener stopped", err)
	}
	if err := g.Bind(next, "next", p, stop); err != nil {
		t.Fatal(err)
	}
	g.Cancel(a)
	id, _, _, _, complete, err := g.Acquire(a.IP)
	if err != nil || id != "next" {
		t.Fatal("delayed cancellation affected next owner", id, err)
	}
	complete()
}

func TestLeaseAdmission(t *testing.T) {
	r, p, l, pool := leaseFixture(t)
	g := NewGuard(l.Epoch, pool, r)
	var ready atomic.Bool
	g.ready = ready.Load
	stop := func(context.Context) error { return nil }
	if g.Bind(l, "one", p, stop) == nil {
		t.Fatal("bound on unverified network")
	}
	ready.Store(true)
	for _, bad := range []session.Lease{
		{Epoch: l.Epoch + 1, Number: 1, IP: l.IP},
		{Epoch: l.Epoch, IP: l.IP},
		{Epoch: l.Epoch, Number: 1, IP: pool.Addr()},
		{Epoch: l.Epoch, Number: 1, IP: pool.Addr().Next()},
		{Epoch: l.Epoch, Number: 1, IP: netip.MustParseAddr("10.77.0.255")},
		{Epoch: l.Epoch, Number: 1, IP: netip.MustParseAddr("10.77.1.2")},
	} {
		if g.Bind(bad, "bad", p, stop) == nil {
			t.Fatal("invalid lease", bad)
		}
	}
	inactive := p
	inactive.Fingerprint[0]++
	if g.Bind(l, "one", inactive, stop) == nil || len(r.List()) != 0 {
		t.Fatal("inactive owner published")
	}
	if err := g.Release(t.Context(), l); err != nil {
		t.Fatal("failed assignment must be safe to release", err)
	}
	l.Number++
	if err := g.Bind(l, "one", p, stop); err != nil {
		t.Fatal(err)
	}
	_, _, _, live, done, err := g.Acquire(l.IP)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	dst := netip.MustParseAddr("203.0.113.2")
	q, a := leaseAnswer(t, "one.test", dst)
	q2, a2 := leaseAnswer(t, "two.test", dst)
	g.Observe(l, q, a, now)
	deny := func() {
		t.Helper()
		g.Observe(l, q2, a2, now)
		if _, _, _, _, _, err := g.Acquire(l.IP); err == nil || g.Lookup(l, dst, now) != "" {
			t.Fatal("admitted work")
		}
	}
	ready.Store(false)
	deny()
	ready.Store(true)
	if live.Err() != nil || g.Lookup(l, dst, now) != "one.test" {
		t.Fatal("lease lost during temporary repair")
	}
	r.Suspend(p.Provider, p.User, p.Device)
	deny()
	r.Publish(p.Provider, []session.Principal{p})
	if g.Lookup(l, dst, now) != "one.test" {
		t.Fatal("recorded a hint during suspension")
	}
	g.stopAccept()
	g.stopAccept()
	deny()
	if live.Err() == nil {
		t.Fatal("work still running after stop")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(g.waitReleased(ctx), context.Canceled) {
		t.Fatal("confirmed stop before release")
	}
	done()
	if err := g.Release(t.Context(), l); err != nil {
		t.Fatal(err)
	}
	if err := g.waitReleased(t.Context()); err != nil {
		t.Fatal(err)
	}
	l.Number++
	if g.Bind(l, "new", p, stop) == nil {
		t.Fatal("reopened stopped guard")
	}
}

func TestLeaseIsolation(t *testing.T) {
	r, p, a, pool := leaseFixture(t)
	second := p
	second.Device = "other"
	second.Fingerprint[0]++
	r.Publish(p.Provider, []session.Principal{p, second})
	b := session.Lease{Epoch: a.Epoch, Number: a.Number + 1, IP: a.IP.Next()}
	g := NewGuard(a.Epoch, pool, r)
	if err := g.Bind(a, "one", p, func(ctx context.Context) error { return g.Release(ctx, a) }); err != nil {
		t.Fatal(err)
	}
	if err := g.Bind(b, "two", second, func(ctx context.Context) error { return g.Release(ctx, b) }); err != nil {
		t.Fatal(err)
	}
	_, _, _, live, done, err := g.Acquire(a.IP)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	terminated := make(chan error, 1)
	go func() { terminated <- r.Terminate(ctx, "one") }()
	select {
	case <-live.Done():
	case <-ctx.Done():
		t.Fatal("termination did not reach lease")
	}

	id, who, lease, other, complete, err := g.Acquire(b.IP)
	if err != nil || id != "two" || who.Device != second.Device || lease != b || other.Err() != nil {
		t.Fatal("other lease unavailable", id, who, lease, err)
	}
	dst, now := netip.MustParseAddr("203.0.113.7"), time.Now()
	q, reply := leaseAnswer(t, "second.test", dst)
	g.Observe(b, q, reply, now)
	done()
	if err := <-terminated; err != nil {
		t.Fatal(err)
	}
	if !r.Valid("two") || other.Err() != nil || g.Lookup(b, dst, now) != "second.test" {
		t.Fatal("terminating one device affected another")
	}

	g.stopAccept()
	complete()
	if other.Err() == nil || !slices.Equal(r.List(), []session.ID{"two"}) {
		t.Fatal("stop must cancel work and keep the IKE registration")
	}
	canceled, stop := context.WithCancel(t.Context())
	stop()
	if !errors.Is(g.waitReleased(canceled), context.Canceled) {
		t.Fatal("completed work is not proof of IKE release")
	}
	if err := g.Release(ctx, b); err != nil {
		t.Fatal(err)
	}
	if err := g.waitReleased(ctx); err != nil {
		t.Fatal(err)
	}
	empty := NewGuard(a.Epoch+1, pool, r)
	empty.stopAccept()
	empty.stopAccept()
	if err := empty.waitReleased(ctx); err != nil {
		t.Fatal("empty generation did not stop", err)
	}
}
