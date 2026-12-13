package upstream

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"ssh-gate/internal/config"
)

type Conn interface {
	net.Conn
	CloseWrite() error
}

type Slot interface {
	Server() string
	Connected() bool
	// All slots of a server share this counter. It advances when the last
	// connected slot goes down. Direct always returns zero.
	OutageEpoch() uint64
	// Dial must use the transport from the admitted outage epoch. If that
	// epoch has changed, return ErrUnavailable without opening a channel.
	Dial(ctx context.Context, addr netip.AddrPort, epoch uint64) (Conn, error)
	Close() error
}

type Scope struct {
	Resolver, Group, Server string
	IPFamily                string // Direct only: ipv4, ipv6, both or empty (both).
}

type Purpose uint8

const (
	Client Purpose = iota
	DNS
	Check
)

type Path interface {
	Scope() Scope
	Direct() bool
	Limits() (int, time.Duration)
	// Reserve covers a logical flow, including all its attempts. The caller
	// releases it on failure or on full close of the winning connection.
	Reserve() (func(), error)
	// Client opens call Spend before dialing and ReportAttempt once on return.
	// DNS and Check use a nil budget.
	Open(context.Context, netip.AddrPort, Purpose, *Budget) (Conn, error)
}

var (
	ErrUnavailable = errors.New("no connected upstream transport")
	// Slots wrap ErrTransport only for confirmed transport failures.
	ErrTransport = errors.New("upstream transport failed")
)

// One path per group and server is shared by all ingress points.
type path struct {
	lifetime    context.Context
	scope       Scope
	direct      bool
	maxAttempts int
	timeout     time.Duration
	slots       []Slot

	mu sync.Mutex
	quota
	health health
	loads  []int
	opens  sync.WaitGroup
}

func newPath(lifetime context.Context, group config.Upstream, server config.Server, slots []Slot) *path {
	p := &path{
		lifetime:    lifetime,
		scope:       Scope{Resolver: group.Resolver, Group: group.Name, Server: server.ID},
		direct:      group.Transport == "direct",
		maxAttempts: group.MaxAttempts,
		timeout:     group.Timeout,
		slots:       slots,
		loads:       make([]int, len(slots)),
		quota: quota{
			maxActive:  server.MaxClientTunnels,
			maxClient:  server.MaxPendingOpens,
			maxService: server.MaxPendingServiceOpens,
		},
	}
	if p.direct {
		p.scope.IPFamily = group.IPFamily
		p.quota = quota{maxActive: group.MaxClientTunnels}
	}
	return p
}

func (p *path) Scope() Scope                 { return p.scope }
func (p *path) Direct() bool                 { return p.direct }
func (p *path) Limits() (int, time.Duration) { return p.maxAttempts, p.timeout }

// Called with p.mu held so selection and load updates are atomic.
func (p *path) selectSlot() int {
	best := -1
	for i, s := range p.slots {
		if (best < 0 || p.loads[i] < p.loads[best]) && s.Connected() {
			best = i
		}
	}
	if best == -1 {
		p.health.requireProbe()
	}
	return best
}

func (p *path) Open(ctx context.Context, addr netip.AddrPort, purpose Purpose, budget *Budget) (Conn, error) {
	i, epoch, err := p.beginOpen(ctx, purpose, budget)
	if err != nil {
		return nil, err
	}
	conn, err := p.dial(ctx, i, epoch, addr, purpose)
	if purpose == Client {
		budget.ReportAttempt(p.scope, addr, err)
	}
	return conn, err
}

func (p *path) dial(ctx context.Context, i int, epoch uint64, addr netip.AddrPort, purpose Purpose) (Conn, error) {
	// A direct TCP dial can be canceled without affecting other clients.
	dialCtx := p.lifetime
	if p.direct {
		direct, cancel := context.WithCancel(ctx)
		defer cancel()
		dialCtx = direct
	}

	type result struct {
		conn Conn
		err  error
	}
	// Only the owner of the unbuffered handoff can finish the pending open.
	// A canceled waiter leaves the SSH operation with its original transport.
	results := make(chan result)
	go func() {
		conn, err := p.slots[i].Dial(dialCtx, addr, epoch)
		if !p.direct && errors.Is(err, ErrTransport) {
			p.transportFailed(ctx, err)
		}
		// If Dial returned a partial connection, keep its pending place
		// through Close while the caller can still cancel the wait.
		if err != nil && conn != nil {
			conn.Close()
			conn = nil
		}
		select {
		case results <- result{conn, err}:
			return
		case <-ctx.Done():
		case <-p.lifetime.Done():
		}
		p.discard(i, purpose, conn)
	}()
	select {
	case r := <-results:
		err := ctx.Err()
		if err == nil {
			err = p.lifetime.Err()
		}
		if err != nil {
			// Cancellation raced with the handoff. A slow Close must not
			// keep the caller waiting past its deadline.
			go p.discard(i, purpose, r.conn)
			return nil, err
		}
		if r.err == nil && r.conn == nil {
			r.err = ErrUnavailable
		}
		if r.err != nil {
			p.finishOpen(i, purpose, false)
			return nil, r.err
		}
		p.finishOpen(i, purpose, true)
		return &loadedConn{Conn: r.conn, close: sync.OnceValue(func() error {
			err := r.conn.Close()
			p.mu.Lock()
			p.loads[i]--
			p.mu.Unlock()
			return err
		})}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.lifetime.Done():
		return nil, p.lifetime.Err()
	}
}

func (p *path) discard(i int, purpose Purpose, conn Conn) {
	if conn != nil {
		conn.Close()
	}
	p.finishOpen(i, purpose, false)
}

type loadedConn struct {
	Conn
	close func() error
}

func (c *loadedConn) Close() error { return c.close() }
