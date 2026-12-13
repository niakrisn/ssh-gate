package main

import (
	"context"
	"net"
	"sync"
)

// clientRegistry owns clients from Accept until their handlers finish.
// Closing a socket cancels its work but does not declare the handler done.
type clientRegistry struct {
	mu        sync.Mutex
	clients   map[string]*clientConn
	stopping  bool
	accepting int
	done      chan struct{}
	doneOnce  sync.Once
}

func newClientRegistry() *clientRegistry {
	return &clientRegistry{clients: make(map[string]*clientConn), done: make(chan struct{})}
}

func (r *clientRegistry) add(c net.Conn) (*clientConn, bool) {
	return r.addWithKey(c, c.RemoteAddr().String())
}

// addWithKey owns the flow under an explicit key. Naming only the peer is
// enough while one peer address means one client, but an intercepted entry sees
// the same client port reaching several original destinations: those flows
// differ only by the local endpoint and must not evict each other.
func (r *clientRegistry) addWithKey(c net.Conn, key string) (*clientConn, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopping || r.clients[key] != nil {
		return nil, false
	}
	ctx, cancel := context.WithCancel(context.Background())
	owned := &clientConn{Conn: c, registry: r, ctx: ctx, cancel: cancel, key: key}
	r.clients[key] = owned
	return owned, true
}

func (r *clientRegistry) find(src string) *clientConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.clients[src]
}

func (r *clientRegistry) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopping = true
	r.finishIfDrained()
}

// An Accept may already have a socket when stop closes the listener.
// Retain it in the drain until it is registered or rejected and closed.
func (r *clientRegistry) beginAccept() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopping {
		return false
	}
	r.accepting++
	return true
}

func (r *clientRegistry) endAccept() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.accepting--
	r.finishIfDrained()
}

func (r *clientRegistry) finishIfDrained() {
	if r.stopping && r.accepting == 0 && len(r.clients) == 0 {
		r.doneOnce.Do(func() { close(r.done) })
	}
}

func (r *clientRegistry) drain(ctx context.Context) error {
	select {
	case <-r.done:
		return nil
	default:
	}
	select {
	case <-r.done:
		return nil
	case <-ctx.Done():
		select {
		case <-r.done:
			return nil
		default:
			return ctx.Err()
		}
	}
}

func (r *clientRegistry) forceClose() {
	r.mu.Lock()
	clients := make([]*clientConn, 0, len(r.clients))
	for _, c := range r.clients {
		clients = append(clients, c)
	}
	r.mu.Unlock()
	for _, c := range clients {
		c.Close()
	}
}

type clientConn struct {
	net.Conn
	registry   *clientRegistry
	ctx        context.Context
	cancel     context.CancelFunc
	key        string
	closeOnce  sync.Once
	finishOnce sync.Once
	closeErr   error
}

func (c *clientConn) Close() error {
	c.closeOnce.Do(func() { c.cancel(); c.closeErr = c.Conn.Close() })
	return c.closeErr
}

func (c *clientConn) finish() {
	c.finishOnce.Do(func() {
		c.Close()
		r := c.registry
		r.mu.Lock()
		delete(r.clients, c.key)
		r.finishIfDrained()
		r.mu.Unlock()
	})
}

func (c *clientConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *clientConn) CloseRead() error {
	if cr, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return nil
}

// transparentConnKey names a flow by both endpoints. The intercepted entry
// uses it because one client port legitimately appears against several original
// destinations at the same time. The NUL separator keeps two different
// (remote, local) pairs from producing the same string.
func transparentConnKey(c net.Conn) string {
	return c.RemoteAddr().String() + "\x00" + c.LocalAddr().String()
}

type clientListener struct {
	net.Listener
	clients *clientRegistry
	// key chooses the ownership key. nil keeps the peer-only key that the HTTP
	// and SOCKS5 entries have always used; the transparent entry sets it to
	// transparentConnKey.
	key func(net.Conn) string
}

func (l *clientListener) ownershipKey(c net.Conn) string {
	if l.key != nil {
		return l.key(c)
	}
	return c.RemoteAddr().String()
}

func (l *clientListener) Accept() (net.Conn, error) {
	for {
		if !l.clients.beginAccept() {
			return nil, net.ErrClosed
		}
		c, err := l.Listener.Accept()
		if err != nil {
			l.clients.endAccept()
			return nil, err
		}
		owned, ok := l.clients.addWithKey(c, l.ownershipKey(c))
		if ok {
			l.clients.endAccept()
			return owned, nil
		}
		// A rejected client does not close the listener. Check for shutdown
		// again before accepting another connection.
		c.Close()
		l.clients.endAccept()
	}
}
