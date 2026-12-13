package gateway

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"ssh-gate/internal/access"
	"ssh-gate/internal/dns"
	"ssh-gate/internal/matcher"
	"ssh-gate/internal/routing"
	"ssh-gate/internal/upstream"
)

var errDenied = errors.New("destination not allowed")

func (e *Engine) Open(ctx context.Context, r Request) (Result, error) {
	started := time.Now()
	var flow Flow
	if e.sink != nil {
		flow = e.sink.Begin(r)
	}
	result, err := e.open(ctx, started, r, flow)
	if err != nil && flow != nil {
		flow.End(err)
	}
	return result, err
}

func (e *Engine) open(ctx context.Context, started time.Time, r Request, flow Flow) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, failure("canceled", err)
	}
	f, err := r.facts()
	if err != nil {
		return Result{}, failure("invalid", err)
	}
	if r.Target.Fixed && !public(f.IP) || access.Decide(e.access, f) == matcher.No {
		return Result{}, failure("denied", errDenied)
	}
	key := upstream.Key{Client: f.Source, Destination: f.Name}
	if f.IP.IsValid() {
		key.Destination = f.IP.String()
	}
	group, reason := routing.Select(e.routing, f, nil)
	p, err := e.picker.Pick(group, key, nil)
	if err != nil {
		return Result{}, failure("unavailable", err)
	}
	limit, timeout := p.Limits()
	if limit <= 0 {
		limit = 3
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithDeadline(ctx, started.Add(timeout))
	defer cancel()
	budget := newBudget(limit, flow)
	refine := f.Name != ""
	var excluded []string
	for {
		if err := ctx.Err(); err != nil {
			return Result{}, failure("canceled", err)
		}
		release, err := p.Reserve()
		if err != nil {
			return Result{}, failure("unavailable", err)
		}

		next := group
		ips, fail := e.resolve(ctx, p, f)
		if fail == nil && refine {
			// Only the first successful answer can refine the route. Even a
			// private answer may match an explicit CIDR rule for Direct.
			refine = false
			next, reason = routing.Select(e.routing, f, ips)
		}
		if fail == nil && next == group {
			actual, conn, err := dialCandidates(ctx, p, ips, f.Port, budget)
			if err == nil {
				if err := ctx.Err(); err != nil {
					go conn.Close()
					release()
					return Result{}, failure("canceled", err)
				}
				result := Result{Conn: conn, Actual: actual, Path: p.Scope(), Reason: reason}
				return track(result, flow, release), nil
			}
			fail = failure("dial", err)
		}
		release()
		if err := ctx.Err(); err != nil {
			return Result{}, failure("canceled", err)
		}
		if next != group {
			group, excluded = next, nil
		} else {
			if p.Direct() || !fail.retryable() || budget.Remaining() < 2 {
				return Result{}, fail
			}
			excluded = append(excluded, p.Scope().Server)
		}
		prev := p
		p, err = e.picker.Pick(group, key, excluded)
		if fail != nil && errors.Is(err, upstream.ErrUnavailable) {
			return Result{}, fail
		}
		if err != nil {
			return Result{}, failure("unavailable", err)
		}
		// Even across groups a change of SSH server costs one attempt.
		// Leave at least one for the client channel before querying DNS.
		if !prev.Direct() && !p.Direct() {
			if budget.Remaining() < 2 {
				return Result{}, failure("unavailable", upstream.ErrBudget)
			}
			if err := budget.Spend(); err != nil {
				return Result{}, failure("unavailable", err)
			}
		}
	}
}

func (f *Failure) retryable() bool {
	return f.Kind != "denied" && f.Kind != "quota" && f.Kind != "canceled" &&
		!errors.Is(f, dns.ErrNotFound) && !errors.Is(f, upstream.ErrBudget)
}

func (e *Engine) resolve(ctx context.Context, p upstream.Path, f matcher.Facts) ([]netip.Addr, *Failure) {
	family := p.Scope().IPFamily
	if f.IP.IsValid() {
		if !familyMatches(family, f.IP) {
			return nil, failure("dial", errors.New("unsupported destination IP family"))
		}
		return []netip.Addr{f.IP}, nil
	}
	answers, err := e.resolver.Lookup(ctx, p, f.Name, false)
	if err != nil {
		return nil, failure("dns", err)
	}
	seen := make(map[netip.Addr]bool, len(answers))
	allowed := make([]netip.Addr, 0, len(answers))
	for _, ip := range answers {
		f.IP = ip.Unmap().WithZone("")
		if !f.IP.IsValid() || !familyMatches(family, f.IP) || seen[f.IP] {
			continue
		}
		seen[f.IP] = true
		if access.Decide(e.access, f) == matcher.Yes {
			allowed = append(allowed, f.IP)
		}
	}
	if len(seen) == 0 {
		return nil, failure("dns", dns.ErrNotFound)
	}
	if len(allowed) == 0 {
		return nil, failure("denied", errDenied)
	}
	return allowed, nil
}
