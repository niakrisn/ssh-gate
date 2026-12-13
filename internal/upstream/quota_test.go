package upstream

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ssh-gate/internal/config"
)

type quotaSlot struct {
	id   string
	dial func(context.Context, netip.AddrPort) (Conn, error)
}

func (s quotaSlot) Server() string      { return s.id }
func (s quotaSlot) Connected() bool     { return true }
func (s quotaSlot) OutageEpoch() uint64 { return 0 }
func (s quotaSlot) Close() error        { return nil }
func (s quotaSlot) Dial(ctx context.Context, addr netip.AddrPort, _ uint64) (Conn, error) {
	return s.dial(ctx, addr)
}

type quotaConn struct {
	net.Conn
	writesClosed bool
	closes       int
	closing      func()
}

func (c *quotaConn) CloseWrite() error {
	c.writesClosed = true
	return nil
}

func (c *quotaConn) Close() error {
	if c.closing != nil {
		c.closing()
	}
	c.closes++
	return nil
}

func quotaPath(ctx context.Context, slot quotaSlot) *path {
	u := config.Upstream{Name: "west", Resolver: "remote", Transport: "ssh", MaxAttempts: 3, Timeout: 30 * time.Second}
	server := config.Server{ID: slot.id, MaxClientTunnels: 1, MaxPendingOpens: 1, MaxPendingServiceOpens: 1}
	return newPath(ctx, u, server, []Slot{slot})
}

var quotaAddr = netip.MustParseAddrPort("192.0.2.1:443")

func TestQuota(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		answer, finishClose := make(chan struct{}), make(chan struct{})
		closing := false
		late := &quotaConn{closing: func() { closing = true; <-finishClose }}
		var clientCtx context.Context
		var calls int
		slot := quotaSlot{id: "a", dial: func(ctx context.Context, addr netip.AddrPort) (Conn, error) {
			calls++
			if calls == 1 {
				clientCtx = ctx
				<-answer
				return late, nil
			}
			return &quotaConn{}, nil
		}}
		p := quotaPath(t.Context(), slot)
		var first, second Path = p, p
		release, err := first.Reserve()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var attempts []error
		budget := NewBudget(1, func(_ Scope, _ netip.AddrPort, err error) { attempts = append(attempts, err) })
		done := make(chan error, 1)
		go func() {
			_, err := first.Open(ctx, quotaAddr, Client, budget)
			done <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		release()
		if clientCtx == nil || clientCtx.Err() != nil {
			t.Fatal("client cancellation reached transport")
		}
		release, err = second.Reserve()
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		retry := NewBudget(1, nil)
		checkBusy := func() {
			t.Helper()
			_, err := second.Open(t.Context(), quotaAddr, Client, retry)
			lateClosed := late.closes != 0
			if !errors.Is(err, ErrQuota) || lateClosed {
				t.Fatal(err)
			}
			if p.loads[0] != 1 || p.pendingClient != 1 {
				t.Fatal(p.loads, p.pendingClient)
			}
		}
		checkBusy()
		dns, err := second.Open(t.Context(), quotaAddr, DNS, nil)
		if err != nil {
			t.Fatal(err)
		}
		dns.Close()
		close(answer)
		synctest.Wait()
		if !closing {
			t.Fatal("late connection not closed")
		}
		checkBusy()
		close(finishClose)
		synctest.Wait()
		if late.closes != 1 || p.pendingClient != 0 || p.loads[0] != 0 {
			t.Fatal(late.closes, p.pendingClient, p.loads)
		}
		conn, err := second.Open(t.Context(), quotaAddr, Client, retry)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if calls != 3 || len(attempts) != 1 || !errors.Is(attempts[0], context.Canceled) {
			t.Fatal(calls, attempts)
		}
	})
}

func TestQuotaService(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lifetime, stop := context.WithCancel(t.Context())
		defer stop()
		p := quotaPath(lifetime, quotaSlot{"a", func(ctx context.Context, addr netip.AddrPort) (Conn, error) {
			if addr.Port() == 53 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return &quotaConn{}, nil
		}})
		done := make(chan error, 1)
		go func() {
			_, err := p.Open(t.Context(), netip.MustParseAddrPort("192.0.2.2:53"), DNS, nil)
			done <- err
		}()
		synctest.Wait()
		if _, err := p.Open(t.Context(), quotaAddr, Check, nil); !errors.Is(err, ErrQuota) {
			t.Fatal(err)
		}
		conn, err := p.Open(t.Context(), quotaAddr, Client, NewBudget(1, nil))
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		stop()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		synctest.Wait()
		if p.pendingService != 0 || p.serviceOpens != 1 || p.loads[0] != 0 {
			t.Fatal(p.pendingService, p.serviceOpens, p.loads)
		}
	})
}

func TestQuotaReserve(t *testing.T) {
	failure := errors.New("destination refused")
	raw := &quotaConn{}
	var calls int
	p := quotaPath(t.Context(), quotaSlot{"a", func(ctx context.Context, addr netip.AddrPort) (Conn, error) {
		calls++
		if calls == 1 {
			return nil, failure
		}
		return raw, nil
	}})
	if n, d := p.Limits(); n != 3 || d != 30*time.Second || p.Direct() {
		t.Fatal(n, d, p.Direct())
	}
	release, err := p.Reserve()
	if err != nil {
		t.Fatal(err)
	}
	var results []error
	b := NewBudget(3, func(scope Scope, addr netip.AddrPort, err error) {
		if scope != (Scope{Resolver: "remote", Group: "west", Server: "a"}) || addr != quotaAddr {
			t.Error(scope, addr)
		}
		results = append(results, err)
	})
	if _, err := p.Open(t.Context(), quotaAddr, Client, b); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if err := b.Spend(); err != nil {
		t.Fatal(err)
	}
	conn, err := p.Open(t.Context(), quotaAddr, Client, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Open(t.Context(), quotaAddr, Client, b); !errors.Is(err, ErrBudget) {
		t.Fatal(err)
	}
	if calls != 2 || len(results) != 2 || !errors.Is(results[0], failure) || results[1] != nil {
		t.Fatal(calls, results)
	}
	if err := conn.CloseWrite(); err != nil || !raw.writesClosed || raw.closes != 0 || p.loads[0] != 1 {
		t.Fatal(err, raw, p.loads)
	}
	if _, err := p.Reserve(); !errors.Is(err, ErrQuota) {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { conn.Close() })
	}
	wg.Wait()
	if raw.closes != 1 || p.loads[0] != 0 {
		t.Fatal(raw.closes, p.loads)
	}
	if _, err := p.Reserve(); !errors.Is(err, ErrQuota) {
		t.Fatal("attempt released flow", err)
	}
	release()
	next, err := p.Reserve()
	if err != nil {
		t.Fatal(err)
	}
	defer next()
	release()
	if _, err := p.Reserve(); !errors.Is(err, ErrQuota) {
		t.Fatal("duplicate release", err)
	}
}

func TestQuotaDirect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dialCtx context.Context
		slot := quotaSlot{"", func(ctx context.Context, addr netip.AddrPort) (Conn, error) {
			dialCtx = ctx
			<-ctx.Done()
			return nil, ctx.Err()
		}}
		group := config.Upstream{Name: "local", Transport: "direct", MaxClientTunnels: 1}
		p := newPath(t.Context(), group, config.Server{}, []Slot{slot})
		if !p.Direct() || p.Scope().Server != "" {
			t.Fatal(p.Scope())
		}
		release, err := p.Reserve()
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		if _, err := p.Reserve(); !errors.Is(err, ErrQuota) {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if _, err := p.Open(ctx, quotaAddr, Client, NewBudget(1, nil)); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		synctest.Wait()
		if dialCtx == nil || dialCtx.Err() == nil || p.loads[0] != 0 {
			t.Fatal("direct dial still running")
		}
		group.MaxClientTunnels = 0
		unlimited := newPath(t.Context(), group, config.Server{}, []Slot{slot})
		for range 3 {
			release, err := unlimited.Reserve()
			if err != nil {
				t.Fatal(err)
			}
			defer release()
		}
	})
}

func TestQuotaParallelBudget(t *testing.T) {
	var calls, attempts atomic.Int32
	slot := quotaSlot{"a", func(context.Context, netip.AddrPort) (Conn, error) {
		calls.Add(1)
		return &quotaConn{}, nil
	}}
	b := NewBudget(3, func(Scope, netip.AddrPort, error) { attempts.Add(1) })
	if b.Remaining() != 3 {
		t.Fatal(b.Remaining())
	}
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if left := b.Remaining(); left < 0 || left > 3 {
				t.Error(left)
			}
			// Distinct paths compete for the same flow budget.
			path := quotaPath(t.Context(), slot)
			conn, err := path.Open(t.Context(), quotaAddr, Client, b)
			if err == nil {
				conn.Close()
			} else if !errors.Is(err, ErrBudget) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if calls.Load() != 3 || attempts.Load() != 3 || b.Remaining() != 0 {
		t.Fatal(calls.Load(), attempts.Load(), b.Remaining())
	}
}

func TestQuotaCancelResultRace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for range 20 {
			ctx, cancel := context.WithCancel(t.Context())
			answer := make(chan struct{})
			raw := &quotaConn{}
			p := quotaPath(t.Context(), quotaSlot{"a", func(context.Context, netip.AddrPort) (Conn, error) {
				<-answer
				return raw, nil
			}})
			go func() {
				c, err := p.Open(ctx, quotaAddr, Client, NewBudget(1, nil))
				if err == nil {
					c.Close()
				} else if !errors.Is(err, context.Canceled) {
					t.Error(err)
				}
			}()
			synctest.Wait()
			go cancel()
			close(answer)
			synctest.Wait()
			if raw.closes != 1 || p.loads[0] != 0 || p.pendingClient != 0 {
				t.Fatal(raw.closes, p.loads, p.pendingClient)
			}
		}
	})
}

func TestQuotaPreflight(t *testing.T) {
	lifetime, stop := context.WithCancel(t.Context())
	defer stop()
	var calls, attempts int
	p := quotaPath(lifetime, quotaSlot{"a", func(context.Context, netip.AddrPort) (Conn, error) {
		calls++
		return nil, nil
	}})
	b := NewBudget(1, func(_ Scope, _ netip.AddrPort, err error) {
		attempts++
		if !errors.Is(err, ErrUnavailable) {
			t.Error(err)
		}
	})
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Open(canceled, quotaAddr, Client, b); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := p.Open(t.Context(), quotaAddr, Client, nil); !errors.Is(err, ErrBudget) {
		t.Fatal(err)
	}
	if _, err := p.Open(t.Context(), quotaAddr, Purpose(255), nil); err == nil {
		t.Fatal("invalid purpose accepted")
	}
	if conn, err := p.Open(t.Context(), quotaAddr, Client, b); conn != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatal(conn, err)
	}
	stop()
	if _, err := p.Reserve(); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := p.Open(t.Context(), quotaAddr, Check, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if calls != 1 || attempts != 1 || p.loads[0] != 0 || p.pendingClient != 0 {
		t.Fatal(calls, attempts, p.loads, p.pendingClient)
	}
}
