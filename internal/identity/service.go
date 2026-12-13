package identity

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"ssh-gate/internal/auth"
	"ssh-gate/internal/config"
	"ssh-gate/internal/control"
	"ssh-gate/internal/session"
)

var ErrBusy = errors.New("identity database already has an owner")

type Service struct {
	server *control.Server
	coord  *Coordinator
	close  func() error

	mu        sync.RWMutex
	providers map[string]*serviceProvider
	retryCtx  context.Context
	loads     singleflight.Group
}

type serviceProvider struct {
	provider *auth.Provider
	retry    bool // after startup, accessed only inside loads.Do for this name
}

func Open(ctx context.Context, plan config.Plan, reg *session.Registry, rt control.Runtime) (*Service, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if reg == nil || rt == nil {
		return nil, errors.New("missing identity dependency")
	}
	db, err := openOwnedStore(plan.StateDir)
	if err != nil {
		return nil, err
	}
	c := NewCoordinator(plan, db, reg, rt)
	retryCtx, cancelRetries := context.WithCancel(context.Background())
	s := &Service{coord: c, providers: make(map[string]*serviceProvider), retryCtx: retryCtx}
	s.close = sync.OnceValue(func() error {
		cancelRetries()
		var err error
		if s.server != nil {
			// Wait for accepted control operations, including disconnected clients.
			err = s.server.Close()
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.providers = nil
		for name := range c.providers {
			reg.Block(name)
		}
		return errors.Join(err, db.Close())
	})
	for name := range c.providers {
		reg.Block(name)
		provider := auth.New(plan.Providers[name], reg)
		// Load blocks only this provider on failure. Its group can retry
		// without taking down control or unrelated listeners.
		s.providers[name] = &serviceProvider{provider: provider, retry: c.Load(ctx, name) != nil}
	}
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	s.server, err = control.Serve(plan.ControlSocket, rt, reg, c)
	if err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

func (s *Service) Provider(name string) (*auth.Provider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.providers == nil {
		return nil, os.ErrClosed
	}
	entry, ok := s.providers[name]
	if !ok {
		return nil, fmt.Errorf("unknown provider %q", name)
	}
	// Share failures too. A later call can retry, but concurrent callers
	// must not queue a fresh timeout each while Close waits for them.
	_, err, _ := s.loads.Do(name, func() (any, error) {
		if !entry.retry {
			return nil, nil
		}
		ctx, cancel := context.WithTimeout(s.retryCtx, 25*time.Second)
		defer cancel()
		err := s.coord.Load(ctx, name)
		entry.retry = err != nil
		return nil, err
	})
	if err != nil {
		return nil, fmt.Errorf("provider %s: %w", name, err)
	}
	return entry.provider, nil
}

func (s *Service) Done() <-chan error { return s.server.Done() }
func (s *Service) Close() error       { return s.close() }
