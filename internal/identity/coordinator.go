package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math"
	"time"

	"ssh-gate/internal/config"
	"ssh-gate/internal/pki"
	"ssh-gate/internal/session"
)

type ProviderStopper interface {
	StopProvider(context.Context, string) error
}

var errIncomplete = errors.New("PKI operation incomplete: retry the original request")

type providerState struct {
	gate       chan struct{}
	pending    *cutover
	readFailed bool
}

// Only the process owning the database can have unfinished sessions.
// The database journal remains authoritative across restarts.
type cutover struct {
	change    pki.Change
	before    pki.Record
	ids       []session.ID
	committed bool
}

type Coordinator struct {
	plan          config.Plan
	store         Store
	reg           *session.Registry
	rt            ProviderStopper
	providers     map[string]*providerState
	loadAuthority func(config.Plan, string) (*x509.Certificate, error)
}

func NewCoordinator(plan config.Plan, store Store, reg *session.Registry, rt ProviderStopper) *Coordinator {
	c := &Coordinator{plan: plan, store: store, reg: reg, rt: rt,
		providers: make(map[string]*providerState), loadAuthority: pki.LoadAuthority}
	for name, cfg := range plan.Providers {
		if name != "" && cfg.Name == name && cfg.Type == "x509" {
			c.providers[name] = &providerState{gate: make(chan struct{}, 1)}
		}
	}
	return c
}

func (c *Coordinator) lock(ctx context.Context, name string) (*providerState, error) {
	s := c.providers[name]
	if s == nil {
		return nil, errors.New("unknown X.509 provider")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case s.gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			s.unlock()
			return nil, err
		}
		return s, nil
	}
}

func (s *providerState) unlock() { <-s.gate }

// Calls that can change admission run under the provider gate, including
// reads: an older failed read must not override a later confirmed snapshot.
func (c *Coordinator) block(name string) {
	c.providers[name].readFailed = true
	c.reg.Block(name)
}

func (c *Coordinator) publish(name string, view snapshot) {
	c.reg.Publish(name, view.active)
	c.providers[name].readFailed = false
}

func (c *Coordinator) operation(ctx context.Context, ch pki.Change) (pki.Record, error) {
	r, err := c.store.Operation(ctx, ch.ID)
	if err == nil && (r.ID != ch.ID || !validRecord(r)) {
		err = errors.New("inconsistent PKI journal")
	}
	if err != nil && !errors.Is(err, pki.ErrOperationNotFound) {
		c.block(ch.Device.Provider)
	}
	return r, err
}

type snapshot struct {
	records []pki.Record
	current map[pki.Device]pki.Record
	active  []session.Principal
}

func validRecord(r pki.Record) bool {
	return r.Change.Valid() && r.Expected < math.MaxInt64 && r.Generation == r.Expected+1 &&
		r.Revoked == (r.Action == "revoke") && (r.Action == "issue" || r.Expected > 0)
}

func sameRecord(a, b pki.Record) bool {
	return a.Change.Equal(b.Change) && a.Generation == b.Generation && a.Revoked == b.Revoked
}

// Apply uses its own deadline. A timeout here means storage could not
// confirm admission, even when the CLI has already disconnected.
func (c *Coordinator) snapshot(ctx context.Context, name string) (snapshot, error) {
	view, err := c.readSnapshot(ctx, name)
	if err != nil {
		c.block(name)
	}
	return view, err
}

// Check the complete snapshot before publishing any part of it. Expired
// devices retain their generation for revocation and replacement.
func (c *Coordinator) readSnapshot(ctx context.Context, name string) (snapshot, error) {
	records, err := c.store.List(ctx, name)
	if err != nil {
		return snapshot{}, err
	}
	out := snapshot{records: records, current: make(map[pki.Device]pki.Record, len(records))}
	ids := make(map[string]bool, len(records))
	fingerprints := make(map[[32]byte]bool, len(records))
	var ca *x509.Certificate
	for _, r := range records {
		if err := ctx.Err(); err != nil {
			return snapshot{}, err
		}
		d := r.Device
		if _, duplicate := out.current[d]; duplicate || d.Provider != name || ids[r.ID] || !validRecord(r) {
			return snapshot{}, errors.New("inconsistent PKI registry")
		}
		out.current[d] = r
		ids[r.ID] = true
		if r.Revoked {
			continue
		}
		if ca == nil {
			ca, err = c.loadAuthority(c.plan, name)
			if err != nil {
				return snapshot{}, err
			}
		}
		if err := pki.VerifyDevice(c.plan.Providers[name], ca, r.Change); err != nil {
			if errors.Is(err, pki.ErrDeviceExpired) {
				continue
			}
			return snapshot{}, err
		}
		fp := sha256.Sum256(r.DER)
		if fingerprints[fp] {
			return snapshot{}, errors.New("duplicate device certificate")
		}
		fingerprints[fp] = true
		out.active = append(out.active, session.Principal{Provider: name, User: d.User, Device: d.Name, Fingerprint: fp})
	}
	return out, nil
}

// Load initializes admission before the provider starts. It cannot replace
// a pending cutover or reopen a provider blocked by a failed termination.
func (c *Coordinator) Load(ctx context.Context, provider string) error {
	_, err := c.read(ctx, provider, true)
	return err
}

func (c *Coordinator) List(ctx context.Context, provider string) ([]pki.Record, error) {
	return c.read(ctx, provider, false)
}

func (c *Coordinator) read(ctx context.Context, provider string, load bool) ([]pki.Record, error) {
	s, err := c.lock(ctx, provider)
	if err != nil {
		return nil, err
	}
	defer s.unlock()
	if load && s.pending != nil {
		return nil, errIncomplete
	}
	view, err := c.readSnapshot(ctx, provider)
	if err != nil {
		// Only an interrupted read-only CLI request leaves admission alone.
		if load || ctx.Err() == nil || !errors.Is(err, ctx.Err()) {
			c.block(provider)
		}
		return nil, err
	}
	if s.pending == nil && (load || s.readFailed) {
		c.publish(provider, view)
	}
	return view.records, nil
}

func (c *Coordinator) checkChange(ch pki.Change, before pki.Record) error {
	active := before.Generation != 0 && !before.Revoked
	if before.Generation != ch.Expected || ch.Expected >= math.MaxInt64 || active != (ch.Action != "issue") {
		return pki.ErrConflict
	}
	if ch.Action == "revoke" {
		return nil
	}
	name := ch.Device.Provider
	ca, err := c.loadAuthority(c.plan, name)
	if err != nil {
		return err
	}
	return pki.VerifyDevice(c.plan.Providers[name], ca, ch)
}

func (c *Coordinator) Apply(ctx context.Context, ch pki.Change) (pki.Record, error) {
	if !ch.Valid() {
		return pki.Record{}, errors.New("invalid PKI change")
	}
	d := ch.Device
	s, err := c.lock(ctx, d.Provider)
	if err != nil {
		return pki.Record{}, err
	}
	defer s.unlock()
	retrying := s.pending != nil && s.pending.change.ID == ch.ID
	if retrying && !s.pending.change.Equal(ch) {
		return pki.Record{}, pki.ErrConflict
	}

	// Once accepted, CLI cancellation must not interrupt cutover. Reserve
	// five more seconds for stopping the group if isolation fails.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 25*time.Second)
	defer cancel()
	ch.DER = bytes.Clone(ch.DER)
	record, err := c.operation(ctx, ch)
	if err == nil {
		if !record.Change.Equal(ch) {
			return pki.Record{}, pki.ErrConflict
		}
		if !retrying {
			// A completed replay must never suspend a newer generation.
			return record, nil
		}
		return c.finish(ctx, s, record, nil)
	}
	if !errors.Is(err, pki.ErrOperationNotFound) {
		return pki.Record{}, err
	}
	if s.pending != nil && (!retrying || s.pending.committed) {
		return pki.Record{}, errIncomplete
	}

	view, err := c.snapshot(ctx, d.Provider)
	if err != nil {
		return pki.Record{}, err
	}
	before := view.current[d]
	if s.pending != nil && !sameRecord(before, s.pending.before) {
		c.block(d.Provider)
		return pki.Record{}, errIncomplete
	}
	if err := c.checkChange(ch, before); err != nil {
		// The journal and snapshot now confirm rollback. A certificate
		// may have expired while the database was unavailable.
		if retrying {
			s.pending = nil
			c.publish(d.Provider, view)
		}
		return pki.Record{}, err
	}
	s.pending = &cutover{change: ch, before: before, ids: c.reg.Suspend(d.Provider, d.User, d.Name)}
	record, applyErr := c.store.Apply(ctx, ch)
	if applyErr == nil && validRecord(record) && record.Change.Equal(ch) {
		return c.finish(ctx, s, record, nil)
	}

	// A lost commit reply is neither a rollback nor proof of success.
	// Restore old admission only when both the journal and snapshot agree.
	record, err = c.operation(ctx, ch)
	if err == nil && record.Change.Equal(ch) {
		return c.finish(ctx, s, record, nil)
	}
	view, listErr := c.snapshot(ctx, d.Provider)
	if applyErr != nil && (errors.Is(err, pki.ErrOperationNotFound) || err == nil && !record.Change.Equal(ch)) &&
		listErr == nil && sameRecord(before, view.current[d]) {
		s.pending = nil
		c.publish(d.Provider, view)
		return pki.Record{}, applyErr
	}
	return c.finish(ctx, s, pki.Record{}, errors.Join(errIncomplete, err, listErr))
}

func (c *Coordinator) finish(ctx context.Context, s *providerState, record pki.Record, uncertain error) (pki.Record, error) {
	p := s.pending
	d := p.change.Device
	p.committed = uncertain == nil
	// Start all stops together so a stalled owner cannot prevent closing
	// the device's other IKE and HTTPS sessions.
	results := make(chan error, len(p.ids))
	for _, id := range p.ids {
		go func() { results <- c.reg.TerminateSuspended(ctx, id, d.Provider, d.User, d.Name) }()
	}
	var stopErr error
	for range p.ids {
		stopErr = errors.Join(stopErr, <-results)
	}
	if stopErr != nil {
		c.reg.Block(d.Provider)
		if c.rt != nil {
			stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			stopErr = errors.Join(stopErr, c.rt.StopProvider(stopCtx, d.Provider))
		}
		return pki.Record{}, errors.Join(errIncomplete, stopErr)
	}
	if uncertain != nil {
		return pki.Record{}, uncertain
	}
	view, err := c.snapshot(ctx, d.Provider)
	if err != nil {
		return pki.Record{}, errors.Join(errIncomplete, err)
	}
	latest := view.current[d]
	if latest.Generation <= record.Generation && !sameRecord(latest, record) {
		c.block(d.Provider)
		return pki.Record{}, errIncomplete
	}
	c.publish(d.Provider, view)
	s.pending = nil
	return record, nil
}
