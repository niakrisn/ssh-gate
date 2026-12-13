package lifecycle

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type generationInstance struct {
	done    chan error
	unready atomic.Bool
	probe   func()
	drain   func(context.Context) error
	close   func() error
}

func (i *generationInstance) Ready() bool {
	if i.probe != nil {
		i.probe()
	}
	return !i.unready.Load()
}
func (i *generationInstance) Done() <-chan error { return i.done }
func (*generationInstance) StopAccept() error    { return nil }
func (*generationInstance) ForceClose()          {}
func (i *generationInstance) Drain(ctx context.Context) error {
	if i.drain != nil {
		return i.drain(ctx)
	}
	return nil
}
func (i *generationInstance) Close() error {
	if i.close != nil {
		return i.close()
	}
	return nil
}

func runSupervisor(t *testing.T, s *Supervisor) (context.CancelFunc, <-chan error) {
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	synctest.Wait()
	return cancel, done
}

type generationError func() string

func (e generationError) Error() string { return e() }

func TestSnapshotReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bind := make(chan struct{})
		s := New([]Group{
			{Name: "required", Critical: true, Start: func(ctx context.Context, _ uint64) (Instance, error) {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-bind:
					return &generationInstance{}, nil
				}
			}},
			{Name: "other", Start: func(context.Context, uint64) (Instance, error) {
				return &generationInstance{}, nil
			}},
		})
		cancel, done := runSupervisor(t, s)
		defer cancel()
		starting, ready := s.SnapshotReady()
		if ready || starting[0].Phase != "starting" || !starting[1].Ready {
			t.Fatal("before bind", starting, ready)
		}
		close(bind)
		synctest.Wait()
		active, ready := s.SnapshotReady()
		if !ready || !active[0].Ready || starting[0].Ready {
			t.Fatal("after bind", starting, active, ready)
		}
		active[0].Ready = false
		if !s.Ready() || !s.Snapshot()[0].Ready {
			t.Fatal("snapshot changed live state")
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if states, ready := s.SnapshotReady(); ready || states[0].Ready || states[1].Ready {
			t.Fatal("after stop", states, ready)
		}
	})
}

func TestGeneration(t *testing.T) {
	t.Run("already_closed_before_probe", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			defer close(release)
			exited := make(chan error)
			close(exited)
			s := New([]Group{{Name: "proxy", Critical: true, Start: func(_ context.Context, epoch uint64) (Instance, error) {
				if epoch == 1 {
					return &generationInstance{done: exited, probe: func() { <-release }}, nil
				}
				return &generationInstance{}, nil
			}}})
			cancel, done := runSupervisor(t, s)
			defer cancel()
			if state := s.Snapshot()[0]; !s.Ready() || state.Epoch != 2 {
				t.Fatal(state)
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("exit_during_probe", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var s *Supervisor
			s = New([]Group{{Name: "proxy", Critical: true, Start: func(context.Context, uint64) (Instance, error) {
				exited := make(chan error, 1)
				return &generationInstance{done: exited, probe: func() {
					exited <- generationError(func() string {
						if s.Ready() {
							t.Error("published readiness after exit")
						}
						return "listener lost"
					})
				}}, nil
			}}})
			if err := s.Run(t.Context()); err == nil || s.Snapshot()[0].Epoch != 4 {
				t.Fatalf("error %v, states %v", err, s.Snapshot())
			}
		})
	})

	t.Run("late_event_after_drain", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			release := make(chan struct{})
			first := &generationInstance{done: make(chan error, 2)}
			first.drain = func(context.Context) error { <-release; return nil }
			second := &generationInstance{done: make(chan error)}
			var previous context.Context
			var closed bool
			var otherStarts int
			var s *Supervisor
			first.close = func() error {
				if s.Snapshot()[0].Ready {
					t.Error("ready during shutdown")
				}
				closed = true
				return nil
			}
			s = New([]Group{
				{Name: "vpn", Start: func(ctx context.Context, epoch uint64) (Instance, error) {
					if epoch == 1 {
						previous = ctx
						return first, nil
					}
					if !closed || previous.Err() == nil || ctx.Err() != nil {
						t.Error("overlapping generations")
					}
					return second, nil
				}},
				{Name: "proxy", Critical: true, Start: func(context.Context, uint64) (Instance, error) {
					otherStarts++
					return &generationInstance{}, nil // No serve loop to observe.
				}},
			})
			cancel, done := runSupervisor(t, s)
			defer cancel()
			first.done <- errors.New("lost device")
			synctest.Wait()
			stopping := s.Snapshot()[0]
			if stopping.Epoch != 1 || stopping.Ready || !s.Ready() {
				t.Fatal(s.Snapshot())
			}
			close(release)
			synctest.Wait()
			first.done <- errors.New("late failure")
			close(first.done)
			synctest.Wait()
			snapshot := s.Snapshot()
			active := snapshot[0]
			if active.Epoch != 2 || !active.Ready || otherStarts != 1 {
				t.Fatal(snapshot)
			}
			snapshot[1].Ready = false
			if !s.Ready() || !s.Snapshot()[1].Ready {
				t.Fatal("snapshot changed live state")
			}
			cancel()
			if err := <-done; err != nil || s.Ready() {
				t.Fatalf("stop: %v, states %v", err, s.Snapshot())
			}
			for _, state := range s.Snapshot() {
				if state.Phase != "stopped" || state.Ready {
					t.Fatal(state)
				}
			}
		})
	})

	t.Run("recover_in_place", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			critical := &generationInstance{done: make(chan error)}
			other := &generationInstance{}
			s := New([]Group{
				{Name: "critical", Critical: true, Start: func(context.Context, uint64) (Instance, error) { return critical, nil }},
				{Name: "other", Start: func(context.Context, uint64) (Instance, error) { return other, nil }},
			})
			if s.Ready() {
				t.Fatal("ready before start")
			}
			cancel, done := runSupervisor(t, s)
			defer cancel()
			if !s.Ready() {
				t.Fatal(s.Snapshot())
			}
			critical.unready.Store(true)
			time.Sleep(time.Second)
			synctest.Wait()
			if s.Ready() || s.Snapshot()[0].Phase != "recovering" {
				t.Fatal(s.Snapshot())
			}
			critical.unready.Store(false)
			time.Sleep(time.Second)
			synctest.Wait()
			if state := s.Snapshot()[0]; !s.Ready() || state.Epoch != 1 || !state.Ready || state.Reason != "" {
				t.Fatal(s.Snapshot())
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("rolling_limit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var current *generationInstance
			s := New([]Group{{Name: "optional", Start: func(context.Context, uint64) (Instance, error) {
				current = &generationInstance{done: make(chan error, 1)}
				return current, nil
			}}})
			cancel, done := runSupervisor(t, s)
			defer cancel()
			// Restarts at 0, 20, 40 and 60 seconds. Only the first has expired.
			for i := range 4 {
				if i != 0 {
					time.Sleep(20 * time.Second)
				}
				close(current.done)
				synctest.Wait()
				if state := s.Snapshot()[0]; state.Epoch != uint64(i+2) || !s.Ready() {
					t.Fatal(state)
				}
			}
			current.done <- errors.New("listener lost")
			synctest.Wait()
			if state := s.Snapshot()[0]; state.Phase != "failed" || state.Epoch != 5 || !strings.Contains(state.Reason, "listener lost") || s.Ready() {
				t.Fatal(state)
			}
			select {
			case err := <-done:
				t.Fatalf("optional failure stopped supervisor: %v", err)
			default:
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	})

	t.Run("partial_start_exhausts_critical_budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			failure := errors.New("bind failed")
			closed := 0
			s := New([]Group{{Name: "proxy", Critical: true, Start: func(_ context.Context, epoch uint64) (Instance, error) {
				if epoch != uint64(closed+1) {
					t.Error("missing rollback")
				}
				return &generationInstance{close: func() error { closed++; return nil }}, failure
			}}})
			err := s.Run(t.Context())
			if !errors.Is(err, failure) || closed != 4 || s.Ready() || s.Snapshot()[0].Phase != "failed" {
				t.Fatalf("closed %d, error %v, states %v", closed, err, s.Snapshot())
			}
		})
	})

	t.Run("unconfirmed_stop_blocks_restart", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			failure := errors.New("still live")
			s := New([]Group{{Name: "vpn", Critical: true, Start: func(context.Context, uint64) (Instance, error) {
				done := make(chan error, 1)
				done <- nil
				return &generationInstance{done: done, close: func() error { return failure }}, nil
			}}})
			err := s.Run(t.Context())
			if !errors.Is(err, ErrNotStopped) || !errors.Is(err, failure) || s.Snapshot()[0].Epoch != 1 {
				t.Fatalf("error %v, states %v", err, s.Snapshot())
			}
		})
	})

	t.Run("optional_unconfirmed_stop_survives_until_shutdown", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			failure := errors.New("handler still active")
			s := New([]Group{
				{Name: "vpn", Start: func(context.Context, uint64) (Instance, error) {
					exited := make(chan error)
					close(exited)
					return &generationInstance{done: exited, drain: func(context.Context) error { return failure }}, nil
				}},
				{Name: "proxy", Critical: true, Start: func(context.Context, uint64) (Instance, error) {
					return &generationInstance{}, nil
				}},
			})
			cancel, done := runSupervisor(t, s)
			defer cancel()
			if vpn := s.Snapshot()[0]; vpn.Phase != "failed" || vpn.Epoch != 1 || !s.Ready() {
				t.Fatal(s.Snapshot())
			}
			cancel()
			if err := <-done; !errors.Is(err, ErrNotStopped) || !errors.Is(err, failure) {
				t.Fatalf("lost shutdown error: %v", err)
			}
		})
	})

	t.Run("cancel_during_start", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var closed int
			s := New([]Group{{Name: "vpn", Critical: true, Start: func(ctx context.Context, _ uint64) (Instance, error) {
				<-ctx.Done()
				return &generationInstance{close: func() error { closed++; return nil }}, ctx.Err()
			}}})
			cancel, done := runSupervisor(t, s)
			cancel()
			if err := <-done; err != nil || closed != 1 || s.Snapshot()[0].Epoch != 1 {
				t.Fatalf("closed %d, error %v, states %v", closed, err, s.Snapshot())
			}
		})
	})
}
