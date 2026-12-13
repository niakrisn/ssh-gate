package network

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type testObserver func(context.Context) (<-chan error, error)

func (subscribe testObserver) Subscribe(ctx context.Context) (<-chan error, error) {
	return subscribe(ctx)
}

type watchedObject struct {
	Object
	inspect func(context.Context)
}

func (o *watchedObject) Inspect(ctx context.Context, p Profile, index int) (State, error) {
	o.inspect(ctx)
	return o.Object.Inspect(ctx, p, index)
}

func startWatch(t *testing.T, m *Manager, observer testObserver) (context.CancelFunc, <-chan error) {
	t.Helper()
	if m.Ready() {
		t.Fatal("ready before subscription")
	}
	m.providers.Observer = observer
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- m.Watch(ctx) }()
	synctest.Wait()
	return cancel, done
}

func testEvents(ctx context.Context) chan error {
	events := make(chan error, 1)
	go func() {
		<-ctx.Done()
		close(events)
	}()
	return events
}

func TestWatch(t *testing.T) {
	t.Run("requires open network and observer", func(t *testing.T) {
		n := newTestNetwork()
		if err := n.manager.Watch(t.Context()); err == nil {
			t.Fatal("watched an unopened network")
		}
		n.open(t)
		if err := n.manager.Watch(t.Context()); err == nil || n.manager.Ready() {
			t.Fatal("missing observer")
		}
		if err := n.manager.Close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("loss while reading and delayed recovery", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newTestNetwork()
			n.open(t)
			m := n.manager
			var events chan error
			release := make(chan struct{})
			var attempts []time.Time
			reads := 0
			m.objects[routeObject].provider = &watchedObject{n.route, func(ctx context.Context) {
				reads++
				if reads == 2 || reads == 3 {
					select {
					case <-ctx.Done():
					case <-release:
					}
				}
			}}
			cancel, done := startWatch(t, m, func(ctx context.Context) (<-chan error, error) {
				attempts = append(attempts, time.Now())
				events = testEvents(ctx)
				return events, nil
			})
			defer cancel()
			if !m.Ready() || reads != 1 {
				t.Fatal("missing initial snapshot", reads)
			}
			events <- nil
			synctest.Wait()
			if !m.Ready() || reads != 2 {
				t.Fatal("healthy inspection interrupted readiness")
			}
			events <- errors.New("lost notifications")
			synctest.Wait()
			if m.Ready() {
				t.Fatal("still ready after loss")
			}
			time.Sleep(time.Second)
			synctest.Wait()
			if len(attempts) != 2 || attempts[1].Sub(attempts[0]) != time.Second || reads != 3 {
				t.Fatal("missing retry snapshot", attempts, reads)
			}
			if m.Ready() {
				t.Fatal("unverified network")
			}
			close(release)
			synctest.Wait()
			if !m.Ready() {
				t.Fatal("not ready after confirmation")
			}
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) || m.Ready() {
				t.Fatal("shutdown", err, m.Ready())
			}
		})
	})
	t.Run("slow snapshot with periodic check pending", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newTestNetwork()
			n.open(t)
			m := n.manager
			reads := 0
			m.objects[routeObject].provider = &watchedObject{n.route, func(ctx context.Context) {
				reads++
				select {
				case <-ctx.Done():
				case <-time.After(16 * time.Second):
				}
			}}
			cancel, done := startWatch(t, m, func(ctx context.Context) (<-chan error, error) {
				return testEvents(ctx), nil
			})
			defer cancel()
			time.Sleep(16 * time.Second)
			synctest.Wait()
			if !m.Ready() || reads != 2 {
				t.Fatal("periodic check blocked readiness", reads, m.Ready())
			}
			cancel()
			<-done
		})
	})
	t.Run("change during first snapshot and silent drift", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newTestNetwork()
			n.open(t)
			m := n.manager
			var events chan error
			reads := 0
			m.objects[firewallObject].provider = &watchedObject{n.firewall, func(context.Context) {
				reads++
				if reads == 1 {
					// The snapshot has already passed the route.
					n.route.state = Missing
					events <- nil
				}
			}}
			var repaired time.Time
			n.route.afterApply = func() {
				repaired = time.Now()
				if m.Ready() {
					t.Error("ready during repair")
				}
			}
			cancel, done := startWatch(t, m, func(ctx context.Context) (<-chan error, error) {
				events = testEvents(ctx)
				return events, nil
			})
			defer cancel()
			if reads < 2 || n.route.repairs != 1 || !m.Ready() {
				t.Fatal("lost change during snapshot", reads, n.route.repairs)
			}
			m.mu.Lock()
			n.route.state = Missing
			m.mu.Unlock()
			time.Sleep(15 * time.Second)
			synctest.Wait()
			if n.route.repairs != 2 || !repaired.Equal(time.Now()) || !m.Ready() {
				t.Fatal("periodic repair", n.route.repairs, m.Ready())
			}
			n.rule.state = Conflict
			if err := m.Reconcile(t.Context()); err == nil || m.Ready() {
				t.Fatal("explicit inspection ignored conflict")
			}
			cancel()
			<-done
		})
	})
	t.Run("burst and consecutive failures", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newTestNetwork()
			n.open(t)
			lost := errors.New("overrun")
			attempts := 0
			cancel, done := startWatch(t, n.manager, func(ctx context.Context) (<-chan error, error) {
				attempts++
				switch attempts {
				case 1:
					events := make(chan error, 65)
					for range 64 {
						events <- nil
					}
					events <- lost
					go func() { <-ctx.Done(); close(events) }()
					return events, nil
				case 2:
					events := make(chan error)
					close(events)
					return events, nil
				default:
					return nil, lost
				}
			})
			defer cancel()
			if n.manager.Ready() {
				t.Fatal("ignored queued loss")
			}
			time.Sleep(2 * time.Second)
			synctest.Wait()
			select {
			case err := <-done:
				if attempts != 3 || !errors.Is(err, lost) || !strings.Contains(err.Error(), "3") {
					t.Fatal(attempts, err)
				}
			default:
				t.Fatal("missing terminal error", attempts)
			}
		})
	})
	t.Run("cancel during retry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newTestNetwork()
			n.open(t)
			attempts := 0
			cancel, done := startWatch(t, n.manager, func(context.Context) (<-chan error, error) {
				attempts++
				return nil, errors.New("subscribe failed")
			})
			start := time.Now()
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) || attempts != 1 || time.Since(start) != 0 {
				t.Fatal("late cancellation", err, attempts)
			}
		})
	})
	t.Run("stable observation clears previous failures", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newTestNetwork()
			n.open(t)
			var events chan error
			attempts := 0
			cancel, done := startWatch(t, n.manager, func(ctx context.Context) (<-chan error, error) {
				attempts++
				if attempts < 3 {
					return nil, errors.New("bind failed")
				}
				events = testEvents(ctx)
				return events, nil
			})
			defer cancel()
			time.Sleep(17 * time.Second)
			synctest.Wait()
			if !n.manager.Ready() {
				t.Fatal("network did not recover")
			}
			events <- errors.New("lost subscription")
			synctest.Wait()
			if err := n.manager.Reconcile(t.Context()); err != nil || n.manager.Ready() {
				t.Fatal("manual inspection restored a lost subscription", err)
			}
			time.Sleep(time.Second)
			synctest.Wait()
			if attempts != 4 || !n.manager.Ready() {
				t.Fatal("previous failures still counted", attempts)
			}
			cancel()
			<-done
		})
	})
	t.Run("slow shutdown does not count towards recovery", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newTestNetwork()
			n.open(t)
			attempts := 0
			events := make(chan error)
			lost := errors.New("lost subscription")
			cancel, done := startWatch(t, n.manager, func(ctx context.Context) (<-chan error, error) {
				attempts++
				if attempts < 3 {
					return nil, errors.New("bind failed")
				}
				go func() {
					<-ctx.Done()
					time.Sleep(2 * time.Second)
					close(events)
				}()
				return events, nil
			})
			defer cancel()
			time.Sleep(2 * time.Second)
			synctest.Wait()
			if !n.manager.Ready() {
				t.Fatal("third subscription did not start")
			}
			time.Sleep(14 * time.Second)
			events <- lost
			synctest.Wait()
			time.Sleep(2 * time.Second)
			synctest.Wait()
			select {
			case err := <-done:
				if !errors.Is(err, lost) || attempts != 3 {
					t.Fatal("unexpected failure", err, attempts)
				}
			default:
				t.Fatal("shutdown time reset the failure count")
			}
		})
	})
	t.Run("close waits for provider", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := newTestNetwork()
			n.open(t)
			release := make(chan struct{})
			cancel, done := startWatch(t, n.manager, func(ctx context.Context) (<-chan error, error) {
				events := make(chan error)
				go func() {
					<-ctx.Done()
					<-release
					close(events)
				}()
				return events, nil
			})
			defer cancel()
			if !n.manager.Ready() || n.manager.Watch(t.Context()) == nil {
				t.Fatal("expected a single active watcher")
			}
			closed := make(chan error, 1)
			go func() { closed <- n.manager.Close() }()
			synctest.Wait()
			if n.manager.Ready() || n.firewall.removes != 0 || n.link.dev.closes != 0 {
				t.Fatal("network closed before provider stopped")
			}
			close(release)
			if err := <-closed; err != nil || n.link.dev.closes != 1 || n.firewall.removes != 1 {
				t.Fatal("cleanup", err)
			}
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		})
	})
}
