package upstream

import (
	"context"
	"errors"
	"time"

	"ssh-gate/internal/config"
)

const (
	failureWindow     = 30 * time.Second
	exclusionPeriod   = 30 * time.Second
	transportFailures = 3
	probeFailures     = 3
	probeSuccesses    = 2
)

// All health state belongs to one path and is protected by path.mu.
type health struct {
	enabled, allowed    bool
	successes, failures int
	generation          uint64
	outageEpoch         uint64
	recent              []time.Time
	excludedUntil       time.Time
}

func (h *health) eligible(now time.Time) bool {
	return (!h.enabled || h.allowed) && !now.Before(h.excludedUntil)
}

func (h *health) requireProbe() {
	h.allowed = false
	h.successes, h.failures = 0, 0
	h.generation++
}

func (p *path) connected() bool {
	for _, s := range p.slots {
		if s.Connected() {
			return true
		}
	}
	return false
}

// Called with p.mu held. The server may have lost and restored all its
// transports since the last Pick or during a probe.
func (p *path) observeConnection() bool {
	if !p.connected() {
		p.health.requireProbe()
		return false
	}
	if epoch := p.slots[0].OutageEpoch(); epoch != p.health.outageEpoch {
		p.health.outageEpoch = epoch
		p.health.requireProbe()
	}
	return true
}

func (p *path) available() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.observeConnection() && p.health.eligible(time.Now())
}

func (p *path) acceptsClient(epoch uint64) bool {
	return p.health.eligible(time.Now()) && (!p.health.enabled || epoch == p.health.outageEpoch)
}

// Snapshot must not acknowledge an outage or update any probe counters.
func (p *path) healthySnapshot() bool {
	return p.lifetime.Err() == nil && p.connected() && p.acceptsClient(p.slots[0].OutageEpoch())
}

func (p *path) transportFailed(ctx context.Context, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	h := &p.health
	// A canceled waiter does not count towards passive exclusion. A real
	// disconnect still invalidates probes for the previous connection.
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, ErrQuota) {
		if !p.connected() {
			h.requireProbe()
		}
		return
	}
	now := time.Now()
	for len(h.recent) > 0 && now.Sub(h.recent[0]) > failureWindow {
		h.recent = h.recent[1:]
	}
	h.recent = append(h.recent, now)
	if len(h.recent) >= transportFailures {
		h.excludedUntil = now.Add(exclusionPeriod)
		h.recent = nil
		h.requireProbe()
	} else if !p.connected() {
		h.requireProbe()
	}
}

func (p *path) checkLoop(probe Probe, u config.Upstream) {
	ticker := time.NewTicker(u.HealthInterval)
	defer ticker.Stop()
	for p.lifetime.Err() == nil {
		p.check(probe, u.HealthURL, u.HealthTimeout)
		select {
		case <-p.lifetime.Done():
			return
		case <-ticker.C:
		}
	}
}

func (p *path) check(probe Probe, url string, timeout time.Duration) {
	p.mu.Lock()
	if !p.observeConnection() {
		p.mu.Unlock()
		return
	}
	generation := p.health.generation
	p.mu.Unlock()

	ctx, cancel := context.WithTimeout(p.lifetime, timeout)
	err := probe(ctx, p, url)
	if err == nil {
		err = ctx.Err()
	}
	cancel()

	p.mu.Lock()
	h := &p.health
	// A check started before the loss cannot confirm the new transport.
	if !p.observeConnection() || generation != h.generation || p.lifetime.Err() != nil ||
		errors.Is(err, context.Canceled) || errors.Is(err, ErrQuota) {
		p.mu.Unlock()
		return
	}
	wasAllowed := h.allowed
	if err != nil {
		h.successes = 0
		h.failures++
		if h.failures >= probeFailures {
			h.allowed = false
		}
	} else {
		h.failures = 0
		h.successes++
		if h.successes >= probeSuccesses {
			h.allowed = true
		}
	}
	allowed := h.allowed
	report := h.failures == 1 || allowed != wasAllowed
	p.mu.Unlock()
	if report {
		logProbe(p.scope, allowed, err)
	}
}
