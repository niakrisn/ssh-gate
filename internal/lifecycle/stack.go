package lifecycle

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Stack owns the resources of a single group. The zero value is ready to use.
type Stack struct {
	mu        sync.Mutex
	instances []Instance
	done      chan struct{}
	err       error
}

// Add transfers ownership immediately after acquisition, before shutdown starts.
func (s *Stack) Add(instance Instance) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done != nil {
		panic("lifecycle: Add after shutdown")
	}
	s.instances = append(s.instances, instance)
}

// Shutdown stops the group once. Concurrent and later calls share the result.
// The startup context may already be canceled, so shutdown has its own budget.
func (s *Stack) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if done := s.done; done != nil {
		s.mu.Unlock()
		<-done
		return s.err
	}
	s.done = make(chan struct{})
	instances := s.instances
	s.instances = nil
	s.mu.Unlock()

	s.err = shutdownGroup(context.WithoutCancel(ctx), instances)
	close(s.done)
	return s.err
}

func shutdownGroup(ctx context.Context, instances []Instance) error {
	var errs []error
	for i := len(instances) - 1; i >= 0; i-- {
		if err := instances[i].StopAccept(); err != nil {
			errs = append(errs, err)
		}
	}

	deadline := time.Now().Add(5 * time.Second)
	drain, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	cleanup, stop := context.WithDeadline(ctx, deadline.Add(time.Second))
	defer stop()
	// Each worker can report both its initial error and a failed confirmation.
	failures := make(chan error, 2*len(instances))
	done := make(chan struct{}, len(instances))
	for _, instance := range instances {
		go func() {
			drainInstance(drain, cleanup, instance, failures)
			done <- struct{}{}
		}()
	}
wait:
	for range instances {
		select {
		case <-done:
		case <-cleanup.Done():
			// A stuck handler may still use earlier acquisitions.
			errs = append(errs, ErrNotStopped, cleanup.Err())
			break wait
		}
	}
	for len(failures) > 0 {
		errs = append(errs, <-failures)
	}
	if err := errors.Join(errs...); errors.Is(err, ErrNotStopped) {
		return err
	}

	for i := len(instances) - 1; i >= 0; i-- {
		if err := instances[i].Close(); err != nil {
			errs = append(errs, ErrNotStopped, err)
		}
	}
	return errors.Join(errs...)
}

func drainInstance(drain, cleanup context.Context, instance Instance, failures chan<- error) {
	// A blocked Drain may itself need ForceClose to wake up.
	forced := make(chan struct{})
	stop := context.AfterFunc(drain, func() {
		instance.ForceClose()
		close(forced)
	})
	err := instance.Drain(drain)
	if err != nil {
		// Record the cause before waiting for ForceClose or another Drain.
		failures <- err
	}
	if !stop() {
		<-forced
		if err == nil {
			failures <- drain.Err()
			return
		}
	} else if err == nil {
		return
	} else {
		instance.ForceClose()
	}
	if confirm := instance.Drain(cleanup); confirm != nil {
		failures <- errors.Join(ErrNotStopped, confirm)
	}
}
