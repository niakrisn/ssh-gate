package vpn

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"ssh-gate/internal/config"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/network"
	"ssh-gate/internal/session"
)

type Dependencies struct {
	Network                   network.Providers
	Registry                  *session.Registry
	Transparent, Relay, Stats func(context.Context, config.Ingress, *Guard) (lifecycle.Instance, error)
	IKE                       func(context.Context, config.Ingress, network.Device, *Guard) (lifecycle.Instance, error)
}

// Handle lives across restarts of a single provider's managed VPN.
type Handle struct {
	provider string
	mu       sync.Mutex
	current  *generation
	blocked  bool
}

func NewHandle(provider string) *Handle { return &Handle{provider: provider} }

// After a failed device disconnect, wait for the coordinator to publish a
// verified snapshot. Retrying immediately would exhaust the restart budget.
func (h *Handle) reserve(ctx context.Context, g *generation) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		h.mu.Lock()
		if h.current != nil {
			h.mu.Unlock()
			return errors.New("previous VPN generation still owns the network")
		}
		if g.guard.registry.Published(h.provider) {
			h.current, h.blocked = g, false
			h.mu.Unlock()
			return nil
		}
		blocked := h.blocked
		h.mu.Unlock()
		if !blocked {
			return fmt.Errorf("VPN provider %q has no confirmed snapshot", h.provider)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// StopProvider is called after Registry.Block. Closing the generation must
// not depend on the supervisor being scheduled or on the caller's deadline.
func (h *Handle) StopProvider(ctx context.Context, provider string) error {
	if provider != h.provider {
		return nil
	}
	h.mu.Lock()
	h.blocked = true
	g := h.current
	h.mu.Unlock()
	if g == nil {
		return ctx.Err()
	}
	g.cancel(fmt.Errorf("VPN provider %q blocked", provider))
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-g.shutdown():
		return errors.Join(g.shutdownErr, ctx.Err())
	}
}

func (h *Handle) Start(ctx context.Context, epoch uint64, in config.Ingress, d Dependencies) (lifecycle.Instance, error) {
	p, err := network.Build(in)
	if err != nil {
		return nil, err
	}
	if h.provider == "" || h.provider != in.Authentication || d.Registry == nil {
		return nil, errors.New("invalid VPN provider or missing registry")
	}
	if d.Relay == nil || d.Transparent == nil || d.IKE == nil || p.Stats.Type != "" && d.Stats == nil {
		return nil, errors.New("missing VPN listener factory")
	}
	run, cancel := context.WithCancelCause(ctx)
	g := &generation{
		handle: h, ctx: run, cancel: cancel,
		done: make(chan error, 1), started: make(chan struct{}), draining: make(chan struct{}, 1),
		manager: network.New(p, d.Network, nil), guard: NewGuard(epoch, p.Pool, d.Registry),
	}
	g.guard.ready = g.manager.Ready
	g.stop = sync.OnceValue(g.stopMembers)
	g.close = sync.OnceValue(g.closeResources)
	if err := h.reserve(run, g); err != nil {
		cancel(err)
		g.guard.stopAccept()
		return nil, err
	}

	err = g.start(in, p, d)
	close(g.started)
	if err != nil {
		cancel(err)
		<-g.shutdown()
		return nil, errors.Join(err, g.shutdownErr)
	}
	go func() {
		<-run.Done()
		g.done <- context.Cause(run)
		close(g.done)
	}()
	return g, nil
}

type generation struct {
	handle   *Handle
	ctx      context.Context
	cancel   context.CancelCauseFunc
	done     chan error
	guard    *Guard
	manager  *network.Manager
	watchers sync.WaitGroup
	members  []lifecycle.Instance

	started      chan struct{}
	shutdownOnce sync.Once
	stopped      chan struct{}
	shutdownErr  error

	stop, close func() error
	force       sync.Once
	draining    chan struct{}
	drained     bool
}

// An IKE packet pump can close its device before reporting an error. The
// managed TUN uses plain packets. Preserve any extra interface if the pump
// ever requires GSO support from the injected device.
type watchedDevice struct {
	network.Device
	ready     func() bool
	cancel    context.CancelCauseFunc
	stopWatch context.CancelFunc
	watchDone <-chan struct{}
}

var errNetworkNotReady = errors.New("VPN network not ready")

func (d watchedDevice) Write(packet []byte) (int, error) {
	// Established Child SAs bypass Guard. Drop their packets until the
	// firewall and the rest of the managed network are confirmed again.
	if !d.ready() {
		return 0, errNetworkNotReady
	}
	return d.Device.Write(packet)
}

func (d watchedDevice) ReadQueueEmpty() (bool, error) {
	q, ok := d.Device.(interface{ ReadQueueEmpty() (bool, error) })
	if !ok {
		return false, nil
	}
	empty, err := q.ReadQueueEmpty()
	if err != nil {
		d.cancel(fmt.Errorf("VPN TUN read queue: %w", err))
	}
	return empty, err
}

func (d watchedDevice) Close() error {
	d.stopWatch()
	<-d.watchDone
	return d.Device.Close()
}

func (g *generation) start(in config.Ingress, p network.Profile, d Dependencies) error {
	dev, err := g.manager.Open(g.ctx)
	if err != nil {
		return err
	}
	// The IKE adapter owns the TUN after a successful start. Never propagate
	// cancellation to that adapter until all network readers have exited.
	listeners, stop := context.WithCancel(context.WithoutCancel(g.ctx))
	watch, stopWatch := context.WithCancel(g.ctx)
	watchDone := make(chan struct{})
	g.watchers.Go(func() {
		err := g.manager.Watch(watch)
		if watch.Err() == nil {
			g.cancel(err)
		}
		stopWatch()
		g.guard.stopAccept()
		close(watchDone)
		// On an early TUN close the responder still has to report its
		// original UDP or TUN failure. Canceling it here would hide that
		// failure as a normal stop. Its Done cancels the group instead.
		<-g.ctx.Done()
		stop()
	})
	for !g.manager.Ready() {
		select {
		case <-g.ctx.Done():
			return context.Cause(g.ctx)
		case <-time.After(10 * time.Millisecond):
		}
	}

	if err := g.add(d.Relay(listeners, p.Relay, g.guard)); err != nil {
		return fmt.Errorf("VPN DNS: %w", err)
	}
	if err := g.add(d.Transparent(listeners, p.Transparent, g.guard)); err != nil {
		return fmt.Errorf("VPN transparent TCP: %w", err)
	}
	if p.Stats.Type != "" {
		if err := g.add(d.Stats(listeners, p.Stats, g.guard)); err != nil {
			return fmt.Errorf("VPN HTTPS: %w", err)
		}
	}
	if err := g.manager.Reconcile(g.ctx); err != nil {
		return err
	}
	if !g.Ready() {
		return errors.New("VPN not ready before IKE")
	}
	tun := watchedDevice{
		Device: dev, ready: g.manager.Ready, cancel: g.cancel,
		stopWatch: stopWatch, watchDone: watchDone,
	}
	ike, err := d.IKE(listeners, in, tun, g.guard)
	if err == nil && ike != nil {
		g.manager.Transferred()
	}
	if err := g.add(ike, err); err != nil {
		return fmt.Errorf("VPN IKE: %w", err)
	}
	return nil
}

func (g *generation) add(inst lifecycle.Instance, err error) error {
	if inst != nil {
		g.members = append(g.members, inst)
	}
	if err != nil {
		return err
	}
	if inst == nil {
		return errors.New("missing listener instance")
	}
	done := inst.Done()
	exit := func(err error) {
		if err == nil {
			err = errors.New("VPN listener exited unexpectedly")
		}
		g.cancel(err)
	}
	select {
	case err := <-done:
		exit(err)
	default:
		g.watchers.Go(func() {
			select {
			case <-g.ctx.Done():
			case err := <-done:
				exit(err)
			}
		})
	}
	return context.Cause(g.ctx)
}

func (g *generation) Ready() bool {
	if g.ctx.Err() != nil || !g.guard.registry.Published(g.handle.provider) {
		return false
	}
	for _, inst := range g.members {
		if !inst.Ready() {
			return false
		}
	}
	return g.manager.Ready() && g.ctx.Err() == nil
}

func (g *generation) Done() <-chan error { return g.done }

// Startup rollback and provider stops share a stack. The supervisor may
// also stop this instance at the same time through its own stack.
func (g *generation) shutdown() <-chan struct{} {
	g.shutdownOnce.Do(func() {
		g.stopped = make(chan struct{})
		go func() {
			<-g.started
			var stack lifecycle.Stack
			stack.Add(g)
			g.shutdownErr = stack.Shutdown(g.ctx)
			close(g.stopped)
		}()
	})
	return g.stopped
}

func (g *generation) StopAccept() error {
	g.guard.stopAccept()
	g.cancel(context.Canceled)
	g.watchers.Wait()
	return g.stop()
}

func (g *generation) stopMembers() error {
	var errs []error
	for i := len(g.members) - 1; i >= 0; i-- {
		errs = append(errs, g.members[i].StopAccept())
	}
	return errors.Join(errs...)
}

func (g *generation) Drain(ctx context.Context) error {
	// A second stack may be confirming the same shutdown. Respect each
	// caller's deadline while waiting to enter the listeners' Drain methods.
	select {
	case g.draining <- struct{}{}:
		defer func() { <-g.draining }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if g.drained {
		return nil
	}
	for _, inst := range g.members {
		if err := inst.Drain(ctx); err != nil {
			return err
		}
	}
	if err := g.guard.waitReleased(ctx); err != nil {
		return err
	}
	g.drained = true
	return nil
}

func (g *generation) ForceClose() {
	g.force.Do(func() {
		for i := len(g.members) - 1; i >= 0; i-- {
			g.members[i].ForceClose()
		}
	})
}

func (g *generation) Close() error { return g.close() }

func (g *generation) closeResources() error {
	// Join an in-flight ForceClose and disarm the second stack's timer.
	g.force.Do(func() {})
	var errs []error
	for i := len(g.members) - 1; i >= 0; i-- {
		errs = append(errs, g.members[i].Close())
	}
	errs = append(errs, g.manager.Close())
	if err := errors.Join(errs...); err != nil {
		return err
	}
	g.handle.mu.Lock()
	g.handle.current = nil
	g.handle.mu.Unlock()
	return nil
}
