package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

type rollbackInstance struct {
	id       int
	trace    chan string
	stopErr  error
	closeErr error
	drain    func(context.Context) error
	force    func()
}

func (*rollbackInstance) Ready() bool        { return true }
func (*rollbackInstance) Done() <-chan error { return nil }
func (i *rollbackInstance) StopAccept() error {
	i.trace <- fmt.Sprintf("stop%d", i.id)
	return i.stopErr
}
func (i *rollbackInstance) Drain(ctx context.Context) error {
	i.trace <- fmt.Sprintf("drain%d", i.id)
	return i.drain(ctx)
}
func (i *rollbackInstance) ForceClose() {
	i.trace <- fmt.Sprintf("force%d", i.id)
	if i.force != nil {
		i.force()
	}
}
func (i *rollbackInstance) Close() error {
	i.trace <- fmt.Sprintf("close%d", i.id)
	return i.closeErr
}

func collectTrace(trace <-chan string) []string {
	var events []string
	for len(trace) > 0 {
		events = append(events, <-trace)
	}
	return events
}

func TestRollbackOrder(t *testing.T) {
	t.Run("independent_groups", func(t *testing.T) {
		var input, shared Stack
		trace := make(chan string, 16)
		for id, stack := range []*Stack{&input, &shared, &shared} {
			stack.Add(&rollbackInstance{id: id, trace: trace, drain: func(context.Context) error { return nil }})
		}
		if err := input.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := collectTrace(trace); !slices.Equal(got, []string{"stop0", "drain0", "close0"}) {
			t.Fatalf("input shutdown affected shared services: %v", got)
		}
		if err := shared.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
	})

	for acquired := 1; acquired <= 3; acquired++ {
		t.Run(fmt.Sprintf("failure_after_%d", acquired), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var stack Stack
				trace := make(chan string, 32)
				forced := make(chan struct{})
				stopErr := errors.New("stop failed")
				closeErr := errors.New("close failed")
				start := time.Now()
				for id := range acquired {
					instance := &rollbackInstance{id: id, trace: trace}
					if id == acquired-1 {
						instance.stopErr, instance.closeErr = stopErr, closeErr
					}
					instance.drain = func(ctx context.Context) error {
						if elapsed := time.Since(start); elapsed != 0 {
							t.Errorf("drain %d waited %v for another handler", id, elapsed)
						}
						if deadline, ok := ctx.Deadline(); !ok || deadline.Sub(start) != 5*time.Second || ctx.Err() != nil {
							t.Errorf("drain %d: deadline %v, error %v", id, deadline, ctx.Err())
						}
						if id == 0 {
							<-forced // A blocked handler can outlive ctx.
							time.Sleep(100 * time.Millisecond)
							trace <- "finished"
						} else {
							time.Sleep(time.Second)
						}
						return nil
					}
					if id == 0 {
						instance.force = func() { close(forced) }
					}
					stack.Add(instance)
				}

				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				cancel()
				results := make(chan error, 2)
				for range 2 {
					go func() { results <- stack.Shutdown(ctx) }()
				}
				for range 2 {
					err := <-results
					for _, want := range []error{stopErr, context.DeadlineExceeded, closeErr, ErrNotStopped} {
						if !errors.Is(err, want) {
							t.Errorf("shutdown error %v does not include %v", err, want)
						}
					}
				}
				if elapsed := time.Since(start); elapsed != 5100*time.Millisecond {
					t.Fatalf("shutdown took %v", elapsed)
				}
				got := collectTrace(trace)
				if len(got) < 2*acquired {
					t.Fatalf("missing stops or drains: %v", got)
				}
				slices.Sort(got[acquired : 2*acquired])
				var want []string
				for id := range acquired {
					want = append(want, fmt.Sprintf("stop%d", acquired-1-id))
				}
				for id := range acquired {
					want = append(want, fmt.Sprintf("drain%d", id))
				}
				want = append(want, "force0", "finished")
				for id := range acquired {
					want = append(want, fmt.Sprintf("close%d", acquired-1-id))
				}
				if !slices.Equal(got, want) {
					t.Fatalf("got %v, want %v", got, want)
				}
			})
		})
	}

	t.Run("confirm_after_force", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var stack Stack
			trace := make(chan string, 8)
			finished := make(chan struct{})
			stack.Add(&rollbackInstance{
				trace: trace,
				drain: func(ctx context.Context) error {
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-finished:
						return nil
					}
				},
				force: func() {
					time.AfterFunc(time.Millisecond, func() {
						trace <- "finished"
						close(finished)
					})
				},
			})
			err := stack.Shutdown(t.Context())
			if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrNotStopped) {
				t.Fatal(err)
			}
			want := []string{"stop0", "drain0", "force0", "drain0", "finished", "close0"}
			if got := collectTrace(trace); !slices.Equal(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
		})
	})

	t.Run("drain_error_survives_cleanup_timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var stack Stack
			drainErr := errors.New("drain failed")
			first := true
			stack.Add(&rollbackInstance{trace: make(chan string, 8), drain: func(ctx context.Context) error {
				if first {
					first = false
					return drainErr
				}
				<-ctx.Done()
				return ctx.Err()
			}})
			err := stack.Shutdown(t.Context())
			for _, want := range []error{drainErr, context.DeadlineExceeded, ErrNotStopped} {
				if !errors.Is(err, want) {
					t.Errorf("shutdown error %v does not include %v", err, want)
				}
			}
		})
	})

	t.Run("unconfirmed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var stack Stack
			trace := make(chan string, 8)
			stuck := make(chan struct{})
			defer close(stuck)
			stack.Add(&rollbackInstance{trace: trace, drain: func(context.Context) error {
				<-stuck
				return nil
			}})
			start := time.Now()
			for range 2 {
				if err := stack.Shutdown(t.Context()); !errors.Is(err, ErrNotStopped) {
					t.Fatalf("missing stop failure: %v", err)
				}
			}
			got := collectTrace(trace)
			if time.Since(start) != 6*time.Second || !slices.Equal(got, []string{"stop0", "drain0", "force0"}) {
				t.Fatalf("unconfirmed after %v: %v", time.Since(start), got)
			}
			defer func() {
				if recover() == nil {
					t.Fatal("accepted a new acquisition on a used stack")
				}
			}()
			stack.Add(&rollbackInstance{})
		})
	})
}
