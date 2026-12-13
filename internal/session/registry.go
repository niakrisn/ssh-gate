package session

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
)

type permissions struct {
	groups []string
	admin  bool
}

type registration struct {
	principal Principal
	stop      func(context.Context) error
	ended     chan struct{}
	attempt   *stopAttempt
}

type stopAttempt struct {
	done     chan struct{}
	err      error
	canceled bool
	retry    *stopAttempt // first successor of a canceled attempt, under Registry.mu
}

// Registry serializes changes to active certificates with session admission.
type Registry struct {
	mu       sync.RWMutex
	rights   map[string]map[string]permissions
	active   map[string]map[[32]byte]Principal
	sessions map[ID]*registration
}

func NewRegistry() *Registry {
	return &Registry{
		rights:   make(map[string]map[string]permissions),
		active:   make(map[string]map[[32]byte]Principal),
		sessions: make(map[ID]*registration),
	}
}

// SetPermissions installs the provider's configured user rights at startup.
func (r *Registry) SetPermissions(provider string, admins []string, groups map[string][]string) {
	rights := make(map[string]permissions, len(groups))
	for user, names := range groups {
		rights[user] = permissions{groups: slices.Clone(names)}
	}
	for _, user := range admins {
		p := rights[user]
		p.admin = true
		rights[user] = p
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.rights[provider] = rights
	for fp, p := range r.active[provider] {
		r.active[provider][fp] = r.withPermissions(p)
	}
}

func (r *Registry) withPermissions(p Principal) Principal {
	rights := r.rights[p.Provider][p.User]
	p.Admin, p.Groups = rights.admin, rights.groups
	return p
}

// Publish replaces a provider's active certificates. Ambiguous identities
// block admission for that provider until a consistent snapshot arrives.
func (r *Registry) Publish(provider string, active []Principal) {
	r.mu.Lock()
	defer r.mu.Unlock()
	next := make(map[[32]byte]Principal, len(active))
	devices := make(map[[2]string]bool, len(active))
	for _, p := range active {
		device := [2]string{p.User, p.Device}
		_, duplicate := next[p.Fingerprint]
		if provider == "" || p.Provider != provider || p.User == "" || p.Device == "" || duplicate || devices[device] {
			delete(r.active, provider)
			return
		}
		devices[device] = true
		next[p.Fingerprint] = r.withPermissions(p)
	}
	r.active[provider] = next
}

func (r *Registry) Block(provider string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.active, provider)
}

// Published distinguishes a confirmed empty snapshot from a blocked provider.
func (r *Registry) Published(provider string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.active[provider]
	return ok
}

func sameDevice(p Principal, provider, user, device string) bool {
	return p.Provider == provider && p.User == user && p.Device == device
}

// Suspend closes admission and captures all sessions, including stops
// awaiting End, in the same critical section as Register.
func (r *Registry) Suspend(provider, user, device string) []ID {
	r.mu.Lock()
	defer r.mu.Unlock()
	for fp, p := range r.active[provider] {
		if sameDevice(p, provider, user, device) {
			delete(r.active[provider], fp)
		}
	}
	var ids []ID
	for id, s := range r.sessions {
		if sameDevice(s.principal, provider, user, device) {
			ids = append(ids, id)
		}
	}
	return ids
}

func (r *Registry) Lookup(provider string, fingerprint [32]byte) (Principal, bool) {
	p, active, _ := r.LookupWithStatus(provider, fingerprint)
	return p, active
}

// LookupWithStatus checks enrollment and provider availability against the
// same snapshot, including an empty but published list of active devices.
func (r *Registry) LookupWithStatus(provider string, fingerprint [32]byte) (p Principal, active, published bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	devices, published := r.active[provider]
	p, active = devices[fingerprint]
	p.Groups = slices.Clone(p.Groups)
	return p, active, published
}

func (r *Registry) allowed(p Principal) bool {
	current, ok := r.active[p.Provider][p.Fingerprint]
	return ok && current.User == p.User && current.Device == p.Device &&
		current.Admin == p.Admin && slices.Equal(current.Groups, p.Groups)
}

func (r *Registry) Allowed(p Principal) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.allowed(p)
}

func (r *Registry) Register(id ID, p Principal, stop func(context.Context) error) error {
	if id == "" || stop == nil {
		return errors.New("missing session ID or stop function")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.allowed(p) {
		return errors.New("session identity is not active")
	}
	if r.sessions[id] != nil {
		return errors.New("session ID already registered")
	}
	r.sessions[id] = &registration{
		principal: r.active[p.Provider][p.Fingerprint],
		stop:      stop,
		ended:     make(chan struct{}),
	}
	return nil
}

func (r *Registry) Valid(id ID) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s := r.sessions[id]
	return s != nil && s.attempt == nil && r.allowed(s.principal)
}

func (r *Registry) End(id ID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := r.sessions[id]; s != nil {
		delete(r.sessions, id)
		close(s.ended)
	}
}

func (r *Registry) List() []ID {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Sorted(maps.Keys(r.sessions))
}

// Terminate denies new work before calling the owner. Concurrent callers
// share the stop attempt. Only End confirms that the session is gone.
func (r *Registry) Terminate(ctx context.Context, id ID) error {
	return r.terminate(ctx, id, nil)
}

// TerminateSuspended protects a different device that reused the ID after
// the original session ended while a storage transaction was in flight.
func (r *Registry) TerminateSuspended(ctx context.Context, id ID, provider, user, device string) error {
	return r.terminate(ctx, id, func(p Principal) bool {
		return sameDevice(p, provider, user, device)
	})
}

func (r *Registry) terminate(ctx context.Context, id ID, matches func(Principal) bool) error {
	r.mu.Lock()
	s := r.sessions[id]
	if s == nil || matches != nil && !matches(s.principal) {
		r.mu.Unlock()
		return nil
	}
	attempt := s.attempt
	start := attempt == nil || attempt.err != nil
	for {
		if start {
			next := &stopAttempt{done: make(chan struct{})}
			if attempt != nil && attempt.canceled {
				attempt.retry = next
			}
			attempt = next
			s.attempt = attempt
		}
		r.mu.Unlock()

		if start {
			go func(attempt *stopAttempt) {
				err := s.stop(ctx)
				r.mu.Lock()
				attempt.err = err
				attempt.canceled = ctx.Err() != nil && errors.Is(err, ctx.Err())
				close(attempt.done)
				r.mu.Unlock()
			}(attempt)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-attempt.done:
			if !start && attempt.canceled && ctx.Err() == nil {
				// Every waiter follows the same successor even if it
				// already failed and a later caller started another stop.
				r.mu.Lock()
				start = attempt.retry == nil
				if !start {
					attempt = attempt.retry
				} else if r.sessions[id] != s {
					r.mu.Unlock()
					return nil
				}
				continue
			}
			if attempt.err != nil {
				return attempt.err
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.ended:
			return nil
		}
	}
}
