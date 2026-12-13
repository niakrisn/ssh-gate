package upstream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"ssh-gate/internal/config"
	"ssh-gate/internal/lifecycle"
)

type Factory func(context.Context, config.Upstream) ([]Slot, error)
type Probe func(context.Context, Path, string) error

type Key struct {
	Client      netip.Addr
	Destination string
}

type Status struct {
	Group, Server                         string
	Healthy                               bool
	Active, PendingClient, PendingService int
	ServiceOpens                          uint64
	Loads                                 []int
}

type group struct {
	hashKey string
	paths   []*path
}

type Pool struct {
	groups map[string]group
	paths  []*path

	lifetime context.Context
	stop     context.CancelFunc
	done     chan error
	drained  chan struct{}
	closeErr error
}

var _ lifecycle.Instance = (*Pool)(nil)

// Start takes ownership of all slots, including partial results on failure.
// Factories are keyed by transport. A nil probe disables active checks.
func Start(ctx context.Context, groups map[string]config.Upstream, factories map[string]Factory, probe Probe) (*Pool, error) {
	lifetime, stop := context.WithCancel(ctx)
	p := &Pool{
		groups:   make(map[string]group, len(groups)),
		lifetime: lifetime,
		stop:     stop,
		done:     make(chan error),
		drained:  make(chan struct{}),
	}
	var slots []Slot
	rollback := func(err error) (*Pool, error) {
		stop()
		if closeErr := closeSlots(slots); closeErr != nil {
			return nil, errors.Join(err, lifecycle.ErrNotStopped, closeErr)
		}
		return nil, err
	}

	for _, name := range slices.Sorted(maps.Keys(groups)) {
		if err := lifetime.Err(); err != nil {
			return rollback(err)
		}
		u := groups[name]
		u.Name = name
		factory := factories[u.Transport]
		if factory == nil {
			return rollback(fmt.Errorf("upstream %s: no factory for %q", name, u.Transport))
		}
		active := u.Transport != "direct" && probe != nil
		if active && (u.HealthInterval <= 0 || u.HealthTimeout <= 0) {
			return rollback(fmt.Errorf("upstream %s: invalid probe timing", name))
		}
		got, err := factory(lifetime, u)
		slots = append(slots, got...)
		if err != nil {
			return rollback(fmt.Errorf("upstream %s: %w", name, err))
		}
		g, err := newGroup(lifetime, u, got, active)
		if err != nil {
			return rollback(fmt.Errorf("upstream %s: %w", name, err))
		}
		p.groups[name] = g
		p.paths = append(p.paths, g.paths...)
	}
	if err := lifetime.Err(); err != nil {
		return rollback(err)
	}

	var workers sync.WaitGroup
	for _, path := range p.paths {
		if path.health.enabled {
			u := groups[path.scope.Group]
			workers.Go(func() { path.checkLoop(probe, u) })
		}
	}
	go func() {
		<-lifetime.Done()
		close(p.done)
		// Interrupt all transports before waiting for checks and late results.
		p.closeErr = closeSlots(slots)
		workers.Wait()
		for _, path := range p.paths {
			// After cancellation, beginOpen cannot add work past this snapshot.
			path.mu.Lock()
			pending := path.pendingClient != 0 || path.pendingService != 0
			path.mu.Unlock()
			if pending {
				path.opens.Wait()
			}
		}
		close(p.drained)
	}()
	return p, nil
}

func newGroup(ctx context.Context, u config.Upstream, slots []Slot, active bool) (group, error) {
	byID := make(map[string][]Slot)
	for _, s := range slots {
		if s == nil {
			return group{}, errors.New("nil transport slot")
		}
		id := s.Server()
		byID[id] = append(byID[id], s)
	}
	servers := u.Servers
	if u.Transport == "direct" {
		servers = []config.Server{{}}
	}
	g := group{hashKey: u.HashKey}
	for _, s := range servers {
		if len(byID[s.ID]) == 0 {
			return group{}, fmt.Errorf("no slots for server %q", s.ID)
		}
		path := newPath(ctx, u, s, byID[s.ID])
		path.health.enabled = active
		g.paths = append(g.paths, path)
		delete(byID, s.ID)
	}
	if len(byID) != 0 {
		return group{}, errors.New("slots for unknown server")
	}
	return g, nil
}

func closeSlots(slots []Slot) error {
	var failures []error
	for i := len(slots) - 1; i >= 0; i-- {
		if slots[i] != nil {
			if err := slots[i].Close(); err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}

func (p *Pool) Ready() bool        { return p.lifetime.Err() == nil }
func (p *Pool) Done() <-chan error { return p.done }
func (p *Pool) ForceClose()        { p.stop() }

func (p *Pool) StopAccept() error {
	p.stop()
	return nil
}

func (p *Pool) Drain(ctx context.Context) error {
	select {
	case <-p.drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *Pool) Close() error {
	p.stop()
	<-p.drained
	return p.closeErr
}

func (k Key) hashKey(strategy string) string {
	client := k.Client.Unmap().String()
	if strategy == "client_ip" {
		return client
	}
	host := k.Destination
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		host = ip.Unmap().String()
	} else {
		host = strings.TrimSuffix(strings.ToLower(host), ".")
	}
	return client + "\x00" + host
}

func (p *Pool) Pick(name string, key Key, exclude []string) (Path, error) {
	if err := p.lifetime.Err(); err != nil {
		return nil, err
	}
	g, ok := p.groups[name]
	if !ok {
		return nil, ErrUnavailable
	}
	base := key.hashKey(g.hashKey)
	var best *path
	var highest [sha256.Size]byte
	for _, candidate := range g.paths {
		id := candidate.scope.Server
		if slices.Contains(exclude, id) || !candidate.available() {
			continue
		}
		score := sha256.Sum256([]byte(base + "\x00" + id))
		if best == nil || bytes.Compare(score[:], highest[:]) > 0 {
			best, highest = candidate, score
		}
	}
	if best == nil {
		return nil, ErrUnavailable
	}
	return best, nil
}

func (p *Pool) Snapshot() []Status {
	out := make([]Status, 0, len(p.paths))
	for _, path := range p.paths {
		path.mu.Lock()
		out = append(out, Status{
			Group: path.scope.Group, Server: path.scope.Server,
			Healthy: path.healthySnapshot(),
			Active:  path.active, PendingClient: path.pendingClient, PendingService: path.pendingService,
			ServiceOpens: path.serviceOpens, Loads: slices.Clone(path.loads),
		})
		path.mu.Unlock()
	}
	return out
}
