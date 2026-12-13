package network

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

const resyncInterval = 15 * time.Second

const (
	observed uint32 = 1 << iota
	verified
)

type watcher struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}

	// A successful manual Reconcile must not restore a lost subscription.
	status atomic.Uint32
}

// Ready stays true during a routine check until drift is found.
func (m *Manager) Ready() bool {
	return m.watch.status.Load() == observed|verified
}

func (m *Manager) startWatch(ctx context.Context) (context.Context, error) {
	m.watch.mu.Lock()
	defer m.watch.mu.Unlock()
	if m.watch.cancel != nil {
		return nil, errors.New("VPN network watcher already started")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.device == nil {
		return nil, errors.New("VPN network is not open")
	}
	if m.providers.Observer == nil {
		return nil, errors.New("missing VPN network observer")
	}
	ctx, m.watch.cancel = context.WithCancel(ctx)
	m.watch.done = make(chan struct{})
	return ctx, nil
}

// Watch runs once per open network. Returning joins all subscription readers.
func (m *Manager) Watch(ctx context.Context) error {
	ctx, err := m.startWatch(ctx)
	if err != nil {
		return err
	}
	defer close(m.watch.done)
	defer m.watch.cancel()
	failures := 0
	for ctx.Err() == nil {
		stable, err := m.observe(ctx)
		if ctx.Err() != nil {
			break
		}
		if stable {
			failures = 0
		}
		failures++
		if failures == 3 {
			return fmt.Errorf("VPN network recovery failed after %d attempts: %w", failures, err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
	return ctx.Err()
}

func (m *Manager) observe(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	events, err := m.providers.Observer.Subscribe(ctx)
	if err != nil {
		return false, fmt.Errorf("subscribe to VPN network: %w", err)
	}
	if events == nil {
		return false, errors.New("missing VPN network event channel")
	}

	ticker := time.NewTicker(resyncInterval)
	defer ticker.Stop()
	var checking chan error
	defer func() {
		m.watch.status.And(^observed)
		cancel()
		for range events {
		}
		if checking != nil {
			<-checking
		}
	}()

	// Measure healthy observation at loss, before waiting for shutdown.
	var healthySince time.Time
	stable := func() bool {
		return !healthySince.IsZero() && time.Since(healthySince) >= resyncInterval
	}

	// A timer requests another check. Only a change notification makes the
	// current snapshot stale and delays readiness until the next snapshot.
	scheduled, dirty := true, false
	result := make(chan error, 1)
	for {
		if checking == nil && (scheduled || dirty) {
			scheduled, dirty = false, false
			checking = result
			go func() { result <- m.Reconcile(ctx) }()
		}
		var event error
		var ok bool
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case event, ok = <-events:
		case <-ticker.C:
			scheduled = true
			continue
		case err := <-checking:
			checking = nil
			if err != nil {
				return stable(), err
			}
			if !healthySince.IsZero() || dirty {
				continue
			}
			// A loss or change may already be queued alongside the snapshot.
			select {
			case <-ctx.Done():
				return false, ctx.Err()
			case event, ok = <-events:
			default:
				healthySince = time.Now()
				m.watch.status.Or(observed)
				continue
			}
		}
		if !ok {
			return stable(), errors.New("VPN network subscription closed")
		}
		if event != nil {
			return stable(), fmt.Errorf("VPN network observation: %w", event)
		}
		dirty = true
	}
}
