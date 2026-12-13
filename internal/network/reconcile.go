package network

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	addressObject = iota
	routeObject
	ruleObject
	firewallObject
	objectCount
)

const cleanupTimeout = 5 * time.Second

type managedObject struct {
	name        string
	provider    Object
	owned       bool
	unconfirmed error
	repairs     []time.Time
}

func (o *managedObject) recordRepair(now time.Time) error {
	for len(o.repairs) > 0 && now.Sub(o.repairs[0]) >= time.Minute {
		o.repairs = o.repairs[1:]
	}
	if len(o.repairs) >= 3 {
		return fmt.Errorf("VPN %s repair limit reached", o.name)
	}
	o.repairs = append(o.repairs, now)
	return nil
}

// Manager controls the network for a single VPN generation.
type Manager struct {
	mu          sync.Mutex
	watch       watcher
	profile     Profile
	providers   Providers
	now         func() time.Time
	objects     [objectCount]managedObject
	device      Device
	index       int
	transferred bool
	closed      bool
	closeErr    error
}

func New(p Profile, providers Providers, now func() time.Time) *Manager {
	if now == nil {
		now = time.Now
	}
	return &Manager{
		profile: p, providers: providers, now: now,
		objects: [objectCount]managedObject{
			addressObject:  {name: "TUN settings (address, state, MTU)", provider: providers.Address},
			routeObject:    {name: "route", provider: providers.Route},
			ruleObject:     {name: "rule", provider: providers.Rule},
			firewallObject: {name: "firewall", provider: providers.Firewall},
		},
	}
}

func (m *Manager) Open(ctx context.Context) (Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.device != nil {
		return nil, errors.New("VPN network already opened or closed")
	}
	if err := m.open(ctx); err != nil {
		return nil, errors.Join(err, m.closeLocked())
	}
	// The firewall table is reserved for this VPN. Adopt an existing
	// matching table only once the entire network has been verified.
	m.objects[firewallObject].owned = true
	return m.device, nil
}

func (m *Manager) open(ctx context.Context) error {
	if m.providers.Link == nil {
		return errors.New("missing VPN link provider")
	}
	if _, err := m.snapshot(ctx); err != nil {
		return err
	}
	name := m.profile.VPN.TUN
	var err error
	m.device, m.index, err = m.providers.Link.Create(ctx, m.profile)
	if err != nil {
		return fmt.Errorf("create VPN TUN %s: %w", name, err)
	}
	if m.device == nil || m.index <= 0 || m.device.Name() != name {
		return fmt.Errorf("invalid VPN TUN identity for %s (index %d)", name, m.index)
	}
	return m.reconcile(ctx, true)
}

func (m *Manager) checkLink(ctx context.Context) error {
	name := m.profile.VPN.TUN
	if err := m.providers.Link.Check(ctx, name, m.index); err != nil {
		return fmt.Errorf("check VPN TUN %s (index %d): %w", name, m.index, err)
	}
	return ctx.Err()
}

func (m *Manager) inspect(ctx context.Context, o *managedObject) (State, error) {
	if o.provider == nil {
		return 0, fmt.Errorf("missing VPN %s provider", o.name)
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	state, err := o.provider.Inspect(ctx, m.profile, m.index)
	if err != nil {
		return 0, fmt.Errorf("inspect VPN %s: %w", o.name, errors.Join(o.unconfirmed, err))
	}
	switch state {
	case Exact, Repairable:
		// After a lost ACK, even an exact match may belong to a competing
		// creator. Only the reserved firewall table can be adopted.
		if o.unconfirmed != nil {
			if o != &m.objects[firewallObject] || state != Exact {
				return state, fmt.Errorf("cannot confirm VPN %s cleanup: %w", o.name, o.unconfirmed)
			}
			o.unconfirmed = nil
			o.owned = true
		}
	case Missing:
		// A new object at this location needs its own successful Apply.
		o.owned = false
		o.unconfirmed = nil
	case Conflict:
		// The conflicting set may still include the object we created.
		if o.owned {
			o.owned = false
			o.unconfirmed = ErrWriteUnconfirmed
		}
		return state, errors.Join(fmt.Errorf("VPN %s conflict", o.name), o.unconfirmed)
	default:
		return state, fmt.Errorf("invalid VPN %s state %d", o.name, state)
	}
	return state, nil
}

// Check every object for conflicts before the first write.
func (m *Manager) snapshot(ctx context.Context) ([objectCount]State, error) {
	var states [objectCount]State
	for i := range m.objects {
		s, err := m.inspect(ctx, &m.objects[i])
		if err != nil {
			return states, err
		}
		if s != Exact {
			m.watch.status.And(^verified)
		}
		states[i] = s
	}
	return states, ctx.Err()
}

func (m *Manager) Reconcile(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.device == nil {
		return errors.New("VPN network is not open")
	}
	if err := m.reconcile(ctx, false); err != nil {
		m.watch.status.And(^verified)
		return err
	}
	m.watch.status.Or(verified)
	return nil
}

func (m *Manager) reconcile(ctx context.Context, initial bool) error {
	if err := m.checkLink(ctx); err != nil {
		return err
	}
	states, err := m.snapshot(ctx)
	if err != nil {
		return err
	}
	for i, state := range states {
		if state == Exact {
			continue
		}
		o := &m.objects[i]
		if !initial {
			if err := o.recordRepair(m.now()); err != nil {
				return err
			}
		}
		if err := o.provider.Apply(ctx, m.profile, m.index); err != nil {
			if errors.Is(err, ErrWriteUnconfirmed) {
				o.owned = false
				o.unconfirmed = err
			}
			return fmt.Errorf("apply VPN %s: %w", o.name, err)
		}
		// The write succeeded even if cancellation or a read error follows.
		o.owned = true
		got, err := m.inspect(ctx, o)
		if err != nil {
			return err
		}
		if got != Exact {
			return fmt.Errorf("VPN %s not confirmed after apply", o.name)
		}
	}
	return m.checkLink(ctx)
}

// Transferred leaves closing the TUN descriptor to IKE.
func (m *Manager) Transferred() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.device != nil {
		m.transferred = true
	}
}

// Close reports any unconfirmed cleanup, including rollback during Open.
// The caller must not start another generation if Close fails.
func (m *Manager) Close() error {
	// Cancel and join the watcher before taking the snapshot lock. Its
	// current inspection may still hold the lock and need cancellation.
	m.watch.mu.Lock()
	defer m.watch.mu.Unlock()
	if m.watch.cancel != nil {
		m.watch.cancel()
		<-m.watch.done
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closeLocked()
}

func (m *Manager) closeLocked() error {
	if m.closed {
		return m.closeErr
	}
	m.closed = true
	var errs []error
	for i := len(m.objects) - 1; i >= 0; i-- {
		if m.objects[i].owned || m.objects[i].unconfirmed != nil {
			errs = append(errs, m.remove(i))
		}
	}
	if m.device != nil && !m.transferred {
		if err := m.device.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close VPN TUN %s: %w", m.profile.VPN.TUN, err))
		}
	}
	m.closeErr = errors.Join(errs...)
	return m.closeErr
}

func (m *Manager) remove(i int) error {
	// A stalled provider must not consume the next object's cleanup time.
	ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	o := &m.objects[i]
	state, err := m.inspect(ctx, o)
	if err != nil || state == Missing {
		return err
	}
	if i == addressObject {
		if err := m.checkLink(ctx); err != nil {
			return err
		}
	}
	removeErr := o.provider.Remove(ctx, m.profile, m.index)
	if removeErr != nil {
		if !errors.Is(removeErr, ErrWriteUnconfirmed) {
			return fmt.Errorf("remove VPN %s: %w", o.name, removeErr)
		}
		// Verify a lost delete reply independently, never repeat the delete.
		var stop context.CancelFunc
		ctx, stop = context.WithTimeout(context.Background(), cleanupTimeout)
		defer stop()
	}
	state, err = m.inspect(ctx, o)
	if err != nil {
		return errors.Join(removeErr, err)
	}
	if state != Missing {
		return errors.Join(fmt.Errorf("VPN %s still present after removal", o.name), removeErr)
	}
	return nil
}
