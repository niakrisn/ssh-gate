package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// Factory starts one generation. A non-nil instance transfers to the
// supervisor even on error, so a partial start can be rolled back.
type Factory func(context.Context, uint64) (Instance, error)

type Group struct {
	Name     string
	Critical bool
	Start    Factory
}

type State struct {
	Name, Phase, Reason string
	Epoch               uint64
	Ready               bool
}

type Supervisor struct {
	groups []Group
	mu     sync.RWMutex
	states []State
	done   <-chan struct{}
}

func New(groups []Group) *Supervisor {
	s := &Supervisor{groups: slices.Clone(groups), states: make([]State, len(groups))}
	for i, group := range groups {
		s.states[i] = State{Name: group.Name, Phase: "stopped"}
	}
	return s
}

func (s *Supervisor) Snapshot() []State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.states)
}

// SnapshotReady returns a copy and the readiness of the same group states.
func (s *Supervisor) SnapshotReady() ([]State, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.states), s.readyLocked()
}

// Ready requires at least one ready ingress and every critical ingress.
func (s *Supervisor) Ready() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.readyLocked()
}

func (s *Supervisor) readyLocked() bool {
	select {
	case <-s.done:
		return false
	default:
	}
	anyReady := false
	for i, state := range s.states {
		if !state.Ready && s.groups[i].Critical {
			return false
		}
		anyReady = anyReady || state.Ready
	}
	return anyReady
}

func (s *Supervisor) publish(i int, epoch uint64, phase string, cause error) {
	state := State{Name: s.groups[i].Name, Epoch: epoch, Phase: phase, Ready: phase == "ready"}
	if cause != nil {
		state.Reason = cause.Error()
	}
	s.mu.Lock()
	s.states[i] = state
	s.mu.Unlock()
}

// Run owns all ingress generations until cancellation or a critical failure.
// Each supervisor can run once. An optional failure remains in Snapshot.
// An unconfirmed stop is returned at shutdown even for an optional group.
func (s *Supervisor) Run(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	s.mu.Lock()
	if s.done != nil {
		s.mu.Unlock()
		return errors.New("supervisor already started")
	}
	s.done = ctx.Done()
	s.mu.Unlock()

	var workers sync.WaitGroup
	errs := make([]error, len(s.groups))
	for i, group := range s.groups {
		workers.Go(func() {
			if err := s.supervise(ctx, i); err != nil {
				errs[i] = fmt.Errorf("%s: %w", group.Name, err)
				if group.Critical {
					cancel()
				}
			}
		})
	}
	<-ctx.Done()
	workers.Wait()
	return errors.Join(errs...)
}

// One worker owns a group's state, channel reads and shutdown in order.
// No observer from a previous generation survives a restart.
func (s *Supervisor) supervise(ctx context.Context, i int) error {
	var restarts []time.Time
	var epoch uint64
	for ctx.Err() == nil {
		epoch++
		s.publish(i, epoch, "starting", nil)
		run, cancel := context.WithCancel(ctx)
		instance, failure := s.groups[i].Start(run, epoch)
		if failure == nil {
			if instance == nil {
				failure = errors.New("start returned no instance")
			} else {
				failure = s.watch(run, i, epoch, instance)
			}
		}

		s.publish(i, epoch, "stopping", failure)
		cancel()
		var stopErr error
		if instance != nil {
			var stack Stack
			stack.Add(instance)
			stopErr = stack.Shutdown(run)
		}
		failure = errors.Join(failure, stopErr)
		if ctx.Err() != nil {
			if errors.Is(failure, ErrNotStopped) {
				s.publish(i, epoch, "failed", failure)
				return failure
			}
			s.publish(i, epoch, "stopped", stopErr)
			return stopErr
		}

		// Count actual restarts after cleanup, excluding the initial start.
		now := time.Now()
		for len(restarts) > 0 && now.Sub(restarts[0]) >= time.Minute {
			restarts = restarts[1:]
		}
		if !errors.Is(failure, ErrNotStopped) && len(restarts) < 3 {
			restarts = append(restarts, now)
			continue
		}
		if len(restarts) >= 3 {
			failure = fmt.Errorf("restart limit reached: %w", failure)
		}
		s.publish(i, epoch, "failed", failure)
		if s.groups[i].Critical || errors.Is(failure, ErrNotStopped) {
			return failure
		}
		return nil
	}
	s.publish(i, epoch, "stopped", nil)
	return nil
}

func loopExit(err error) error {
	if err == nil {
		return errors.New("serve loop exited unexpectedly")
	}
	return err
}

func (s *Supervisor) watch(ctx context.Context, i int, epoch uint64, instance Instance) error {
	done := instance.Done()
	// A loop can exit before Start returns or while Ready runs. Neither
	// case should trigger a first readiness notification.
	checkExit := func() error {
		select {
		case err := <-done:
			return loopExit(err)
		default:
			return ctx.Err()
		}
	}
	// Instance has no readiness notification. Poll in the owning worker
	// so readers never call a component during shutdown.
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	ready := false
	for {
		if err := checkExit(); err != nil {
			return err
		}
		if current := instance.Ready(); current != ready {
			if err := checkExit(); err != nil {
				return err
			}
			ready = current
			if ready {
				s.publish(i, epoch, "ready", nil)
			} else {
				s.publish(i, epoch, "recovering", errors.New("instance not ready"))
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case err := <-done:
			return loopExit(err)
		case <-ticker.C:
		}
	}
}
