// Package vpn owns the leases and listeners of a managed VPN generation.
package vpn

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"ssh-gate/internal/dns"
	"ssh-gate/internal/session"
)

// Guard is private to one VPN generation. Assignments from IKE have
// increasing numbers for each IP, including across address reuse.
type Guard struct {
	epoch    uint64
	pool     netip.Prefix
	registry *session.Registry
	hints    *dns.Observations

	// Set to Manager.Ready before sharing the guard with the listeners.
	ready func() bool

	mu       sync.RWMutex
	owners   map[netip.Addr]*owner
	last     map[netip.Addr]uint64
	readers  map[*reader]struct{}
	ctx      context.Context
	cancel   context.CancelFunc
	stopped  bool
	released chan struct{}
}

type owner struct {
	lease     session.Lease
	id        session.ID
	principal session.Principal
	ctx       context.Context
	cancel    context.CancelFunc
	work      int
	drained   chan struct{} // non-nil once admission has closed
}

type reader struct{ wait func(context.Context) error }

func NewGuard(epoch uint64, pool netip.Prefix, registry *session.Registry) *Guard {
	ctx, cancel := context.WithCancel(context.Background())
	return &Guard{
		epoch:    epoch,
		pool:     pool.Masked(),
		registry: registry,
		hints:    dns.NewObservations(30 * time.Second),
		owners:   make(map[netip.Addr]*owner),
		last:     make(map[netip.Addr]uint64),
		readers:  make(map[*reader]struct{}),
		ctx:      ctx,
		cancel:   cancel,
		released: make(chan struct{}),
	}
}

func (g *Guard) Epoch() uint64 { return g.epoch }

func (g *Guard) accepts() bool {
	return !g.stopped && (g.ready == nil || g.ready())
}

func (g *Guard) validLease(l session.Lease) bool {
	// The network, gateway and broadcast addresses are reserved.
	return l.Epoch == g.epoch && l.Number != 0 && l.IP.Is4() &&
		g.pool.Contains(l.IP) && l.IP.Compare(g.pool.Addr().Next()) > 0 && g.pool.Contains(l.IP.Next())
}

func (g *Guard) Bind(l session.Lease, id session.ID, p session.Principal, stop func(context.Context) error) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.accepts() || g.registry == nil {
		return errors.New("VPN not accepting leases")
	}
	if !g.validLease(l) || g.owners[l.IP] != nil || l.Number <= g.last[l.IP] {
		return errors.New("invalid or busy VPN lease")
	}
	if err := g.registry.Register(id, p, stop); err != nil {
		return err
	}
	p.Groups = slices.Clone(p.Groups)
	ctx, cancel := context.WithCancel(g.ctx)
	g.owners[l.IP] = &owner{lease: l, id: id, principal: p, ctx: ctx, cancel: cancel}
	g.last[l.IP] = l.Number
	return nil
}

// Call under mu. A lease is closed to work while Release waits for its
// last user, even if a timeout requires IKE to retry the release.
func (g *Guard) active(ip netip.Addr) *owner {
	o := g.owners[ip]
	if o == nil || o.drained != nil || !g.accepts() || !g.registry.Valid(o.id) {
		return nil
	}
	return o
}

func (g *Guard) Acquire(ip netip.Addr) (session.ID, session.Principal, session.Lease, context.Context, func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	o := g.active(ip)
	if o == nil {
		return "", session.Principal{}, session.Lease{}, nil, nil, errors.New("no active VPN lease")
	}
	o.work++
	done := sync.OnceFunc(func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		o.work--
		if o.work == 0 && o.drained != nil {
			close(o.drained)
		}
	})
	p := o.principal
	p.Groups = slices.Clone(p.Groups)
	return o.id, p, o.lease, o.ctx, done, nil
}

// OnRelease registers a listener before its first read. Unregister only
// after its last admission, including any outstanding call to Acquire.
func (g *Guard) OnRelease(wait func(context.Context) error) func() {
	r := &reader{wait: wait}
	g.mu.Lock()
	g.readers[r] = struct{}{}
	g.mu.Unlock()
	return func() {
		g.mu.Lock()
		delete(g.readers, r)
		g.mu.Unlock()
	}
}

func (o *owner) stopAdmission() {
	if o.drained == nil {
		o.drained = make(chan struct{})
		if o.work == 0 {
			close(o.drained)
		}
	}
}

// Cancel stops work immediately. Only IKE's Release confirms that packets
// have stopped entering the TUN and the IP can be returned to the pool.
func (g *Guard) Cancel(l session.Lease) {
	g.mu.Lock()
	o := g.owners[l.IP]
	if o == nil || o.lease != l {
		g.mu.Unlock()
		return
	}
	o.stopAdmission()
	g.mu.Unlock()
	o.cancel()
}

func (g *Guard) Release(ctx context.Context, l session.Lease) error {
	if !g.validLease(l) {
		return errors.New("invalid VPN lease")
	}
	g.mu.Lock()
	o := g.owners[l.IP]
	if o == nil {
		// IKE also releases failed assignments. Remember the number so
		// a delayed Bind cannot turn a released address back into a lease.
		g.last[l.IP] = max(g.last[l.IP], l.Number)
		g.mu.Unlock()
		return nil
	}
	if o.lease != l {
		g.mu.Unlock()
		return errors.New("VPN address belongs to a different lease")
	}
	o.stopAdmission()
	readers := slices.Collect(maps.Keys(g.readers))
	g.mu.Unlock()

	o.cancel()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-o.drained:
	}

	// No more packets from this lease can arrive. Finish any admission
	// already in progress and consume queued input before reusing the IP.
	// IKE retries on timeout, even when it supplied no deadline itself.
	wait, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	for _, r := range readers {
		if err := r.wait(wait); err != nil {
			return err
		}
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if g.owners[l.IP] != o {
		return nil // another Release finished first
	}
	// Both signals can be ready on a retry with an expired deadline.
	if err := ctx.Err(); err != nil {
		return err
	}
	g.hints.Forget(l)
	g.registry.End(o.id)
	delete(g.owners, l.IP)
	if g.stopped && len(g.owners) == 0 {
		close(g.released)
	}
	return nil
}

func (g *Guard) Observe(l session.Lease, query, response []byte, now time.Time) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if o := g.active(l.IP); o != nil && o.lease == l {
		g.hints.Observe(l, query, response, now)
	}
}

func (g *Guard) Lookup(l session.Lease, dst netip.Addr, now time.Time) string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if o := g.active(l.IP); o != nil && o.lease == l {
		return g.hints.Lookup(l, dst, now)
	}
	return ""
}

// Only IKE can confirm that a session has stopped by calling Release.
// Cancel its work now, but keep the owner and registration until then.
func (g *Guard) stopAccept() {
	g.mu.Lock()
	if !g.stopped {
		g.stopped = true
		if len(g.owners) == 0 {
			close(g.released)
		}
	}
	g.mu.Unlock()
	g.cancel()
}

func (g *Guard) waitReleased(ctx context.Context) error {
	select {
	case <-g.released:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
