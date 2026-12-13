package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"ssh-gate/internal/accounting"
	"ssh-gate/internal/auth"
	"ssh-gate/internal/config"
	"ssh-gate/internal/control"
	"ssh-gate/internal/dns"
	"ssh-gate/internal/gateway"
	"ssh-gate/internal/identity"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/monitoring"
	"ssh-gate/internal/session"
	"ssh-gate/internal/transport/direct"
	"ssh-gate/internal/transport/ssh"
	"ssh-gate/internal/upstream"
)

type controlService interface {
	Provider(string) (*auth.Provider, error)
	Done() <-chan error
	Close() error
}

type daemon struct {
	open         func(context.Context, config.Plan, *session.Registry, control.Runtime) (controlService, error)
	monitor      func(config.Plan, func() monitoring.View) (lifecycle.Instance, error)
	transports   map[string]upstream.Factory
	probe        func(*dns.Registry) upstream.Probe
	log, access  *slog.Logger
	startTimeout time.Duration
}

func newDaemon(log, access *slog.Logger) daemon {
	return daemon{
		open: func(ctx context.Context, p config.Plan, reg *session.Registry, r control.Runtime) (controlService, error) {
			s, err := identity.Open(ctx, p, reg, r)
			if err != nil {
				return nil, err
			}
			return s, nil
		},
		monitor:    monitoring.Start,
		transports: map[string]upstream.Factory{"direct": direct.Start, "ssh": ssh.Start},
		probe:      func(r *dns.Registry) upstream.Probe { return upstream.HTTPS(r) },
		log:        log, access: access, startTimeout: 30 * time.Second,
	}
}

// Run owns a single daemon and its process loggers until shutdown completes.
func Run(ctx context.Context, plan config.Plan) error {
	journal := monitoring.NewJournal(os.Stderr)
	previous := slog.Default()
	slog.SetDefault(journal.Service)
	var access *slog.Logger
	if plan.AccessLog {
		access = journal.Access
	}
	d := newDaemon(journal.Service, access)
	err := d.run(ctx, plan)
	slog.SetDefault(previous)
	return errors.Join(err, journal.Close())
}

// Only an internal failure carries this marker. A later parent cancellation
// cannot change the first cause recorded by WithCancelCause.
type coreFailure struct{ error }

func (e coreFailure) Unwrap() error { return e.error }

func (d daemon) run(parent context.Context, plan config.Plan) (err error) {
	if len(plan.Ingresses) == 0 {
		return errors.New("no ingress configured")
	}
	if parent.Err() != nil {
		return nil
	}
	rt := newRuntime(plan)
	ctx, stop := context.WithCancelCause(parent)
	timer := time.AfterFunc(d.startTimeout, func() { stop(coreFailure{fmt.Errorf("daemon startup: %w", context.DeadlineExceeded)}) })
	var notify monitoring.Notifier
	var control controlService
	var cancelPool context.CancelFunc
	var workers sync.WaitGroup
	s := sources{ctx: ctx}
	defer func() {
		timer.Stop()
		stop(nil)
		workers.Wait()
		_ = notify.Stop()
		// The supervisor has already joined all generations. Do not release
		// the state lock until control has finished its accepted operations.
		rt.sources.Store(nil)
		var cleanup error
		if s.dns != nil {
			cleanup = s.dns.Close()
		}
		if cancelPool != nil {
			cancelPool()
		}
		if s.pool != nil {
			cleanup = errors.Join(cleanup, shutdown(s.pool))
		}
		if s.monitor != nil {
			cleanup = errors.Join(cleanup, shutdown(s.monitor))
		}
		if control != nil {
			cleanup = errors.Join(cleanup, control.Close())
		}
		err = errors.Join(err, cleanup)
		if cause, failed := context.Cause(ctx).(coreFailure); failed {
			err = errors.Join(cause.error, err)
		} else if parent.Err() != nil && cleanStop(err) {
			err = nil
		}
		if err != nil {
			d.log.Error("daemon stopped", "reason", err)
		} else {
			d.log.Info("daemon stopped")
		}
	}()

	watch := func(name string, done <-chan error) {
		failed := func(reason error) {
			if reason == nil {
				reason = errors.New("serve loop exited unexpectedly")
			}
			stop(coreFailure{fmt.Errorf("%s: %w", name, reason)})
		}
		// An exit before the constructor returned must preclude startup.
		select {
		case reason := <-done:
			failed(reason)
			return
		default:
		}
		workers.Go(func() {
			select {
			case reason := <-done:
				failed(reason)
			case <-ctx.Done():
			}
		})
	}

	control, err = d.open(ctx, plan, rt.registry, rt)
	if err != nil {
		return fmt.Errorf("control: %w", err)
	}
	watch("control", control.Done())
	if ctx.Err() != nil {
		return nil
	}
	s.monitor, err = d.monitor(plan, rt.View)
	if err != nil {
		return fmt.Errorf("monitoring: %w", err)
	}
	watch("monitoring", s.monitor.Done())
	if ctx.Err() != nil {
		return nil
	}
	s.store = accounting.New(1000, 10*time.Minute, time.Now)
	s.dns = dns.New(plan.Resolvers)
	rt.publish(s)

	// Cancellation must interrupt a constructor. Once acquired, the pool
	// stays up until every dependent ingress has drained.
	lifetime, cancel := context.WithCancel(context.WithoutCancel(ctx))
	cancelPool = cancel
	interrupt := context.AfterFunc(ctx, cancel)
	s.pool, err = upstream.Start(lifetime, plan.Upstreams, d.transports, d.probe(s.dns))
	interrupt()
	if err != nil {
		cancel()
		return fmt.Errorf("pool: %w", err)
	}
	watch("pool", s.pool.Done())
	if ctx.Err() != nil {
		return nil
	}
	engine := gateway.New(plan.Access, plan.Routing, s.pool, s.dns, s.store)
	g := ingresses{rt: rt, control: control, shared: s, opener: loggedOpener{engine, d.log, d.access}, log: d.log}
	s.groups = lifecycle.New(g.groups())
	rt.publish(s)
	return d.supervise(s, timer, &notify)
}

func shutdown(instance lifecycle.Instance) error {
	var stack lifecycle.Stack
	stack.Add(instance)
	return stack.Shutdown(context.Background())
}

// A forced close at the end of Drain is normal on SIGTERM, provided the
// stack confirmed that every worker and resource stopped.
func cleanStop(err error) bool {
	if err == nil || err == context.Canceled || err == context.DeadlineExceeded {
		return true
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range joined.Unwrap() {
			if !cleanStop(e) {
				return false
			}
		}
		return true
	}
	if e := errors.Unwrap(err); e != nil {
		return cleanStop(e)
	}
	return false
}

func (d daemon) supervise(s sources, timer *time.Timer, notify *monitoring.Notifier) error {
	done := make(chan error, 1)
	go func() { done <- s.groups.Run(s.ctx) }()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var previous []lifecycle.State
	report := func() bool {
		current, ready := s.groupStatus()
		for i, state := range current {
			if i < len(previous) && previous[i] == state {
				continue
			}
			level := slog.LevelInfo
			if state.Reason != "" {
				level = slog.LevelWarn
			}
			d.log.Log(s.ctx, level, "ingress state", "group", state.Name, "epoch", state.Epoch, "phase", state.Phase, "reason", state.Reason)
		}
		previous = current
		return ready
	}
	defer report()
	for {
		select {
		case <-s.ctx.Done():
			_ = notify.Stop()
			return <-done
		case err := <-done:
			return err
		case <-ticker.C:
			ready := report()
			if ready {
				timer.Stop()
			}
			if s.ctx.Err() == nil {
				if err := notify.Update(ready, previous); err != nil {
					d.log.Debug("systemd notification failed", "error", err)
				}
			}
		}
	}
}

// Keep destinations out of the service journal, including errors from
// network libraries that may contain a hostname or address.
type loggedOpener struct {
	gateway.Opener
	log, access *slog.Logger
}

func (g loggedOpener) Open(ctx context.Context, r gateway.Request) (gateway.Result, error) {
	result, err := g.Opener.Open(ctx, r)
	kind := "connected"
	if err != nil {
		kind = "failed"
		var failure *gateway.Failure
		if errors.As(err, &failure) {
			kind = failure.Kind
		}
		g.log.Info("open failed", "ingress", r.Ingress, "protocol", r.Protocol, "reason", kind)
	}
	if g.access != nil {
		g.access.Info("open", "ingress", r.Ingress, "protocol", r.Protocol, "source", r.Source, "host", r.Target.Name, "ip", r.Target.IP, "port", r.Target.Port, "result", kind)
	}
	return result, err
}
