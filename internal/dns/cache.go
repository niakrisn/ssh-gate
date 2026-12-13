package dns

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"ssh-gate/internal/config"
	"ssh-gate/internal/upstream"
)

type queryKey struct {
	scope upstream.Scope
	host  string
}

type cacheEntry struct {
	addrs   []netip.Addr
	expires time.Time
}

// A lookup belongs to its waiters together. Only the last cancellation
// can close a shared channel. Fresh probes never enter the shared map.
type lookup struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	addrs   []netip.Addr
	err     error
}

func (r *Registry) start(ctx context.Context, p upstream.Path, k queryKey, cfg config.Resolver, fresh bool) ([]netip.Addr, error) {
	r.mu.Lock()
	if err := r.ctx.Err(); err != nil {
		r.mu.Unlock()
		return nil, err
	}
	var q *lookup
	if !fresh {
		if e, ok := r.cache[k]; ok && time.Now().Before(e.expires) {
			r.mu.Unlock()
			if len(e.addrs) == 0 {
				return nil, ErrNotFound
			}
			return slices.Clone(e.addrs), nil
		}
		q = r.running[k]
	}
	if q == nil {
		timeout := 3 * time.Second
		if p.Direct() {
			timeout = 5 * time.Second
		}
		if _, limit := p.Limits(); limit > 0 {
			timeout = min(timeout, limit)
		}
		// A probe can give its earlier deadline to both resolver families.
		if deadline, ok := ctx.Deadline(); fresh && ok {
			timeout = min(timeout, time.Until(deadline))
		}
		work, cancel := context.WithTimeout(r.ctx, timeout)
		q = &lookup{done: make(chan struct{}), cancel: cancel}
		if !fresh {
			r.running[k] = q
		}
		r.workers.Go(func() {
			defer cancel()
			answer, err := r.resolve(work, p, k, cfg, fresh)
			r.mu.Lock()
			defer r.mu.Unlock()
			if work.Err() != nil {
				err = work.Err()
			}
			if r.running[k] == q {
				delete(r.running, k)
				if err == nil || errors.Is(err, ErrNotFound) {
					r.store(k, cfg, answer, err)
				}
			}
			q.addrs, q.err = answer.addrs, err
			close(q.done)
		})
	}
	q.waiters++
	r.mu.Unlock()

	select {
	case <-ctx.Done():
	case <-r.ctx.Done():
	case <-q.done:
	}
	r.mu.Lock()
	q.waiters--
	if q.waiters == 0 {
		if r.running[k] == q {
			delete(r.running, k)
		}
		q.cancel()
	}
	r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	if q.err != nil {
		return nil, q.err
	}
	return slices.Clone(q.addrs), nil
}

// Called with r.mu held. Wire TTL, including zero, can only shorten the
// configured lifetime. Partial answers expire immediately.
func (r *Registry) store(k queryKey, cfg config.Resolver, answer dnsAnswer, err error) {
	now := time.Now()
	ttl := cfg.TTL
	if err != nil {
		ttl = cfg.NegativeTTL
	}
	expires := now.Add(ttl)
	if !answer.validUntil.IsZero() && answer.validUntil.Before(expires) {
		expires = answer.validUntil
	}
	if !expires.After(now) {
		return
	}
	if len(r.cache) >= 1000 {
		var oldest queryKey
		var first time.Time
		for key, e := range r.cache {
			if first.IsZero() || e.expires.Before(first) {
				oldest, first = key, e.expires
			}
		}
		delete(r.cache, oldest)
	}
	r.cache[k] = cacheEntry{addrs: answer.addrs, expires: expires}
}
