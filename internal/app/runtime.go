package app

import (
	"context"
	"sync/atomic"
	"time"

	"ssh-gate/internal/accounting"
	"ssh-gate/internal/config"
	"ssh-gate/internal/control"
	"ssh-gate/internal/dns"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/monitoring"
	"ssh-gate/internal/session"
	"ssh-gate/internal/upstream"
	"ssh-gate/internal/vpn"
)

// Runtime is available to control before any ingress starts. Only the owner
// publishes sources. Readers never hold a lock across component calls.
type Runtime struct {
	plan     config.Plan
	started  time.Time
	registry *session.Registry
	handle   *vpn.Handle
	sources  atomic.Pointer[sources]
}

type sources struct {
	ctx     context.Context
	monitor lifecycle.Instance
	store   *accounting.Store
	dns     *dns.Registry
	pool    *upstream.Pool
	groups  *lifecycle.Supervisor
}

var _ control.Runtime = (*Runtime)(nil)

func newRuntime(plan config.Plan) *Runtime {
	r := &Runtime{plan: plan, started: time.Now(), registry: session.NewRegistry()}
	for _, in := range plan.Ingresses {
		if in.Type == "ikev2" {
			r.handle = vpn.NewHandle(in.Authentication)
			break
		}
	}
	return r
}

func (r *Runtime) publish(s sources) { r.sources.Store(&s) }

func (s *sources) groupStatus() ([]lifecycle.State, bool) {
	if s.groups == nil {
		return nil, false
	}
	states, ready := s.groups.SnapshotReady()
	return states, ready && s.monitor.Ready() && s.pool.Ready() && s.ctx.Err() == nil
}

func (r *Runtime) View() monitoring.View {
	v := monitoring.View{StartedAt: r.started}
	if r.registry != nil {
		v.Sessions = append([]session.ID{}, r.registry.List()...)
	}
	s := r.sources.Load()
	if s == nil {
		return v
	}
	if s.store != nil {
		v.Connections = s.store.Snapshot()
	}
	if s.dns != nil {
		v.DNS = s.dns.Snapshot()
	}
	if s.pool != nil {
		v.Upstreams = s.pool.Snapshot()
	}
	v.Groups, v.Ready = s.groupStatus()
	return v
}

func (r *Runtime) Status() any { return r.View().Status(r.plan) }
func (r *Runtime) Upstreams() any {
	if s := r.sources.Load(); s != nil && s.pool != nil {
		return s.pool.Snapshot()
	}
	return nil
}

func (r *Runtime) StopProvider(ctx context.Context, name string) error {
	if r.handle == nil {
		return nil
	}
	return r.handle.StopProvider(ctx, name)
}
