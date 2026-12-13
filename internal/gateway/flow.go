package gateway

import (
	"net/netip"
	"sync"

	"ssh-gate/internal/upstream"
)

type Sink interface{ Begin(Request) Flow }
type Flow interface {
	ID() uint64
	Attempt(upstream.Scope, netip.AddrPort, error)
	Connected(upstream.Scope, netip.AddrPort, string)
	Bytes(sent, received int64)
	End(error)
}

func newBudget(limit int, flow Flow) *upstream.Budget {
	if flow == nil {
		return upstream.NewBudget(limit, nil)
	}
	var mu sync.Mutex
	return upstream.NewBudget(limit, func(s upstream.Scope, a netip.AddrPort, err error) {
		mu.Lock()
		defer mu.Unlock()
		flow.Attempt(s, a, err)
	})
}

type trackedConn struct {
	upstream.Conn
	flow  Flow
	close func() error
	io    sync.RWMutex
	bytes sync.Mutex
}

func track(result Result, flow Flow, release func()) Result {
	c := &trackedConn{Conn: result.Conn, flow: flow}
	if flow != nil {
		result.ID = flow.ID()
		flow.Connected(result.Path, result.Actual, result.Reason)
	}
	c.close = sync.OnceValue(func() error {
		// Interrupt I/O before waiting for its final byte counts.
		err := c.Conn.Close()
		release()
		if flow != nil {
			c.io.Lock()
			defer c.io.Unlock()
			flow.End(err)
		}
		return err
	})
	result.Conn = c
	return result
}

func (c *trackedConn) Close() error { return c.close() }

func (c *trackedConn) Read(p []byte) (int, error) {
	c.io.RLock()
	defer c.io.RUnlock()
	n, err := c.Conn.Read(p)
	if n > 0 && c.flow != nil {
		c.bytes.Lock()
		c.flow.Bytes(0, int64(n))
		c.bytes.Unlock()
	}
	return n, err
}

func (c *trackedConn) Write(p []byte) (int, error) {
	c.io.RLock()
	defer c.io.RUnlock()
	n, err := c.Conn.Write(p)
	if n > 0 && c.flow != nil {
		c.bytes.Lock()
		c.flow.Bytes(int64(n), 0)
		c.bytes.Unlock()
	}
	return n, err
}
