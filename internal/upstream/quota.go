package upstream

import (
	"context"
	"errors"
	"net/netip"
	"sync"
)

var (
	ErrQuota  = errors.New("upstream quota reached")
	ErrBudget = errors.New("upstream attempts exhausted")
)

// Budget is shared by all concurrent opens and server changes of a flow.
type Budget struct {
	mu        sync.Mutex
	remaining int
	attempt   func(Scope, netip.AddrPort, error)
}

func NewBudget(limit int, attempt func(Scope, netip.AddrPort, error)) *Budget {
	return &Budget{remaining: limit, attempt: attempt}
}

// Remaining is a snapshot for scheduling. Only Spend commits an attempt.
func (b *Budget) Remaining() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.remaining
}

func (b *Budget) Spend() error {
	if b == nil {
		return ErrBudget
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.remaining <= 0 {
		return ErrBudget
	}
	b.remaining--
	return nil
}

// ReportAttempt records the outcome of one client dial. Path.Open calls it
// once after a successful Spend, including on failure or cancellation.
func (b *Budget) ReportAttempt(scope Scope, addr netip.AddrPort, err error) {
	if b != nil && b.attempt != nil {
		b.attempt(scope, addr, err)
	}
}

// All counters are protected by path.mu.
type quota struct {
	maxActive, maxClient, maxService      int
	active, pendingClient, pendingService int
	serviceOpens                          uint64
}

func (p *path) Reserve() (func(), error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.lifetime.Err(); err != nil {
		return nil, err
	}
	if p.maxActive > 0 && p.active >= p.maxActive {
		return nil, ErrQuota
	}
	p.active++
	return sync.OnceFunc(func() {
		p.mu.Lock()
		p.active--
		p.mu.Unlock()
	}), nil
}

func (p *path) beginOpen(ctx context.Context, purpose Purpose, budget *Budget) (int, uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	if err := p.lifetime.Err(); err != nil {
		return 0, 0, err
	}
	switch purpose {
	case Client:
		if p.maxClient > 0 && p.pendingClient >= p.maxClient {
			return 0, 0, ErrQuota
		}
	case DNS, Check:
		if p.maxService > 0 && p.pendingService >= p.maxService {
			return 0, 0, ErrQuota
		}
	default:
		return 0, 0, errors.New("invalid upstream purpose")
	}
	i := p.selectSlot()
	if i < 0 {
		return 0, 0, ErrUnavailable
	}
	epoch := p.slots[i].OutageEpoch()
	if purpose == Client {
		// A path picked before DNS may have lost its last SSH transport.
		// Probes and their DNS lookups must still be able to open channels.
		if !p.acceptsClient(epoch) {
			return 0, 0, ErrUnavailable
		}
		if err := budget.Spend(); err != nil {
			return 0, 0, err
		}
		p.pendingClient++
	} else {
		p.pendingService++
		p.serviceOpens++
	}
	p.loads[i]++
	p.opens.Add(1)
	return i, epoch, nil
}

func (p *path) finishOpen(i int, purpose Purpose, connected bool) {
	p.mu.Lock()
	if purpose == Client {
		p.pendingClient--
	} else {
		p.pendingService--
	}
	if !connected {
		p.loads[i]--
	}
	p.mu.Unlock()
	p.opens.Done()
}
