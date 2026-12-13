package gateway

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"ssh-gate/internal/upstream"
)

var (
	thisNetwork   = netip.MustParsePrefix("0.0.0.0/8")
	sharedNetwork = netip.MustParsePrefix("100.64.0.0/10")
)

func public(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !thisNetwork.Contains(ip) && !sharedNetwork.Contains(ip)
}

func familyMatches(family string, ip netip.Addr) bool {
	return family == "" || family == "both" || family == "ipv4" && ip.Is4() || family == "ipv6" && ip.Is6()
}

type attempt struct {
	addr netip.AddrPort
	conn upstream.Conn
	err  error
}

// Keep at most two opens in flight. Path.Open handles late SSH replies
// independently, so joining both waiters also finishes their accounting.
func dialCandidates(parent context.Context, p upstream.Path, ips []netip.Addr, port uint16, budget *upstream.Budget) (netip.AddrPort, upstream.Conn, error) {
	var zero netip.AddrPort
	var delay time.Duration
	if !p.Direct() {
		ips = slices.DeleteFunc(ips, func(ip netip.Addr) bool { return !public(ip) })
		if len(ips) == 0 {
			return zero, nil, errDenied
		}
		delay = 250 * time.Millisecond
	}
	n := min(len(ips), budget.Remaining())
	if n == 0 {
		return zero, nil, upstream.ErrBudget
	}
	deadline, _ := parent.Deadline()
	perAttempt := max(2*time.Second, time.Until(deadline)/time.Duration((n+1)/2))
	ctx, cancel := context.WithCancelCause(parent)
	var workers sync.WaitGroup
	defer func() { cancel(nil); workers.Wait() }()
	results := make(chan attempt)
	next, active := 0, 0
	launch := func() {
		addr := netip.AddrPortFrom(ips[next], port)
		next++
		active++
		workers.Go(func() {
			call, stop := context.WithTimeout(ctx, perAttempt)
			defer stop()
			conn, err := p.Open(call, addr, upstream.Client, budget)
			switch {
			case errors.Is(err, upstream.ErrQuota):
				cancel(err)
			case call.Err() != nil:
				err = call.Err()
			case conn == nil && err == nil:
				err = upstream.ErrUnavailable
			}
			if err != nil && conn != nil {
				go conn.Close()
				conn = nil
			}
			select {
			case results <- attempt{addr, conn, err}:
			case <-ctx.Done():
				if conn != nil {
					go conn.Close()
				}
			}
		})
	}
	var first error
	for {
		if ctx.Err() != nil {
			return zero, nil, context.Cause(ctx)
		}
		if active == 0 {
			if next == n {
				return zero, nil, first
			}
			launch()
		}
		var fallback <-chan time.Time
		if active == 1 && next < n {
			fallback = time.After(delay)
		}
		select {
		case <-ctx.Done():
			return zero, nil, context.Cause(ctx)
		case <-fallback:
			if ctx.Err() == nil {
				launch()
			}
		case r := <-results:
			active--
			if ctx.Err() != nil {
				if r.conn != nil {
					go r.conn.Close()
				}
				return zero, nil, context.Cause(ctx)
			}
			if r.err == nil {
				return r.addr, r.conn, nil
			}
			if first == nil {
				first = r.err
			}
			if next < n {
				launch()
			}
		}
	}
}
