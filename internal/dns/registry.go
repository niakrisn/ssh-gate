// Package dns resolves names within a selected upstream path.
package dns

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"ssh-gate/internal/config"
	"ssh-gate/internal/matcher"
	"ssh-gate/internal/upstream"
)

type Status struct {
	Scope     upstream.Scope
	Resolver  string // Numeric endpoint, or "system" for a direct path.
	Available bool
	RTT       time.Duration
}

type endpoint struct {
	scope  upstream.Scope
	server string
}

type health struct {
	available   bool
	rtt         time.Duration
	pausedUntil time.Time
	probing     bool
}

type Registry struct {
	resolvers   map[string]config.Resolver
	localLookup func(context.Context, string, string) ([]netip.Addr, error)
	rootCAs     *x509.CertPool
	ctx         context.Context
	cancel      context.CancelFunc
	workers     sync.WaitGroup

	mu      sync.Mutex
	cache   map[queryKey]cacheEntry
	running map[queryKey]*lookup
	health  map[endpoint]*health
}

func New(resolvers map[string]config.Resolver) *Registry {
	ctx, cancel := context.WithCancel(context.Background())
	r := &Registry{
		resolvers:   make(map[string]config.Resolver, len(resolvers)),
		localLookup: net.DefaultResolver.LookupNetIP,
		ctx:         ctx,
		cancel:      cancel,
		cache:       make(map[queryKey]cacheEntry),
		running:     make(map[queryKey]*lookup),
		health:      make(map[endpoint]*health),
	}
	for name, cfg := range resolvers {
		cfg.Servers = slices.Clone(cfg.Servers)
		cfg.TTL = cmp.Or(cfg.TTL, 30*time.Second)
		cfg.NegativeTTL = cmp.Or(cfg.NegativeTTL, 10*time.Second)
		r.resolvers[name] = cfg
	}
	return r
}

func (r *Registry) Close() error {
	// Closing admission and registering workers use the same lock.
	r.mu.Lock()
	r.cancel()
	r.mu.Unlock()
	r.workers.Wait()
	return nil
}

func (r *Registry) Snapshot() []Status {
	r.mu.Lock()
	out := make([]Status, 0, len(r.health))
	for ep, h := range r.health {
		out = append(out, Status{Scope: ep.scope, Resolver: ep.server, Available: h.available, RTT: h.rtt})
	}
	r.mu.Unlock()
	slices.SortFunc(out, func(a, b Status) int {
		return cmp.Or(
			cmp.Compare(a.Scope.Group, b.Scope.Group),
			cmp.Compare(a.Scope.Server, b.Scope.Server),
			cmp.Compare(a.Scope.Resolver, b.Scope.Resolver),
			cmp.Compare(a.Scope.IPFamily, b.Scope.IPFamily),
			cmp.Compare(a.Resolver, b.Resolver),
		)
	})
	return out
}

func (r *Registry) Lookup(ctx context.Context, p upstream.Path, host string, fresh bool) ([]netip.Addr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	// A trailing dot disables search suffixes in the system resolver.
	// Remote questions are always absolute, so both spellings share a key.
	host = matcher.CanonicalName(host)
	if host == "" {
		return nil, errors.New("invalid DNS name")
	}
	if !p.Direct() {
		host = strings.TrimSuffix(host, ".")
	}
	k := queryKey{scope: p.Scope(), host: host}
	cfg, ok := r.resolvers[k.scope.Resolver]
	if !ok || (p.Direct() && cfg.Type != "system") || (!p.Direct() && cfg.Type != "tcp" && cfg.Type != "doh") {
		return nil, fmt.Errorf("invalid resolver %q for path", k.scope.Resolver)
	}
	return r.start(ctx, p, k, cfg, fresh)
}

func (r *Registry) resolve(ctx context.Context, p upstream.Path, k queryKey, cfg config.Resolver, fresh bool) (dnsAnswer, error) {
	if p.Direct() {
		start := time.Now()
		ips, err := r.localLookup(ctx, "ip", k.host)
		var dnsErr *net.DNSError
		if (err == nil && len(ips) == 0) || (errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
			err = ErrNotFound
		}
		ips = slices.Clone(ips)
		for i := range ips {
			ips[i] = ips[i].Unmap()
		}
		r.record(endpoint{k.scope, "system"}, start, err, false)
		return dnsAnswer{addrs: ips}, err
	}

	deadline, _ := ctx.Deadline()
	var last error
	for i, server := range cfg.Servers {
		if err := ctx.Err(); err != nil {
			return dnsAnswer{}, err
		}
		addr, err := netip.ParseAddrPort(server)
		if err != nil {
			return dnsAnswer{}, err
		}
		ep := endpoint{k.scope, server}
		ok, probe := r.claim(ep, fresh)
		if !ok {
			continue
		}
		// Reserve time for subsequent servers even if one is silent.
		attempt, cancel := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(cfg.Servers)-i))
		start := time.Now()
		var answer dnsAnswer
		if cfg.Type == "tcp" {
			answer, err = lookupTCP(attempt, p, addr, k.host)
		} else {
			answer, err = r.lookupDoH(attempt, p, addr, cfg.URL, k.host)
		}
		cancel()
		r.record(ep, start, err, probe)
		if err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, upstream.ErrQuota) {
			return answer, err
		}
		last = err
	}
	if last == nil {
		last = errUnreachable
	}
	return dnsAnswer{}, fmt.Errorf("no DNS server answered: %w", last)
}

// A failed open pauses one endpoint on one path. A name-specific failure
// must not keep the next name from reaching the same server.
func (r *Registry) claim(ep endpoint, fresh bool) (allowed, probe bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.health[ep]
	if fresh || h == nil || h.pausedUntil.IsZero() {
		return true, false
	}
	if h.probing || time.Now().Before(h.pausedUntil) {
		return false, false
	}
	h.probing = true
	return true, true
}

func (r *Registry) record(ep endpoint, start time.Time, err error, probe bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.health[ep]
	if probe {
		h.probing = false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, upstream.ErrQuota) || errors.Is(err, upstream.ErrTransport) || errors.Is(err, upstream.ErrUnavailable) {
		return
	}
	if h == nil {
		h = &health{}
		r.health[ep] = h
	}
	h.available = err == nil || errors.Is(err, ErrNotFound)
	h.rtt = time.Since(start)
	h.pausedUntil = time.Time{}
	if errors.Is(err, errUnreachable) {
		h.pausedUntil = time.Now().Add(10 * time.Second)
	}
}
