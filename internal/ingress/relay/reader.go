package relay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"
)

type ReleaseGuard interface {
	OnRelease(func(context.Context) error) func()
}

// Each socket has one reader. It must acquire the lease for each result
// before reading again. A release wakes an idle reader and waits for it to
// finish admission and see an empty queue while the old IP is still held.
type readBarrier struct {
	socket     syscall.Conn
	wake       func(time.Time) error
	unregister func()

	mu      sync.Mutex
	pending chan struct{}
	stopped bool
}

func newReadBarrier(g ReleaseGuard, socket syscall.Conn, wake func(time.Time) error) *readBarrier {
	b := &readBarrier{socket: socket, wake: wake}
	if g != nil {
		b.unregister = g.OnRelease(b.wait)
	}
	return b
}

func (b *readBarrier) wait(ctx context.Context) error {
	b.mu.Lock()
	if b.stopped {
		b.mu.Unlock()
		return nil
	}
	// Close may already have interrupted the read. Stop will acknowledge
	// that even a successful read just before Close has been processed.
	if err := b.wake(time.Now()); err != nil && !errors.Is(err, net.ErrClosed) {
		b.mu.Unlock()
		return err
	}
	if b.pending == nil {
		b.pending = make(chan struct{})
	}
	done := b.pending
	b.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-done:
		return nil
	}
}

func (b *readBarrier) beforeRead() error {
	if b.unregister == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pending == nil {
		return nil
	}
	if err := b.wake(time.Time{}); err != nil {
		return err
	}
	empty, err := queueEmpty(b.socket)
	if err == nil && empty {
		close(b.pending)
		b.pending = nil
	}
	return err
}

func (b *readBarrier) interrupted(err error) bool {
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pending != nil
}

// Stop must run when the read loop exits, after its last admission.
// Closing the socket alone cannot confirm that admission has finished.
func (b *readBarrier) Stop() {
	if b.unregister == nil {
		return
	}
	b.unregister()
	b.mu.Lock()
	b.stopped = true
	if b.pending != nil {
		close(b.pending)
		b.pending = nil
	}
	b.mu.Unlock()
}

type TCPReader struct {
	*net.TCPListener
	*readBarrier
}

// NewTCPReader returns a listener for one serial accept loop. Defer Stop
// in the loop's caller. A nil guard is for standalone listeners.
func NewTCPReader(tcp *net.TCPListener, g ReleaseGuard) *TCPReader {
	return &TCPReader{tcp, newReadBarrier(g, tcp, tcp.SetDeadline)}
}

func (r *TCPReader) Accept() (net.Conn, error) {
	c, err := r.AcceptTCP()
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (r *TCPReader) AcceptTCP() (*net.TCPConn, error) {
	for {
		if err := r.beforeRead(); err != nil {
			return nil, err
		}
		c, err := r.TCPListener.AcceptTCP()
		if !r.interrupted(err) {
			return c, err
		}
	}
}

type UDPReader struct {
	udp       *net.UDPConn
	accepting context.Context
	*readBarrier
}

func NewUDPReader(accepting context.Context, udp *net.UDPConn, g ReleaseGuard) *UDPReader {
	return &UDPReader{udp, accepting, newReadBarrier(g, udp, udp.SetReadDeadline)}
}

func (r *UDPReader) ReadFromUDPAddrPort(buf []byte) (int, netip.AddrPort, error) {
	for {
		if err := r.beforeRead(); err != nil {
			return 0, netip.AddrPort{}, err
		}
		// StopAccept cancels before setting the final read deadline. Never
		// resume a blocking read if beforeRead just cleared that deadline.
		if err := r.accepting.Err(); err != nil {
			return 0, netip.AddrPort{}, err
		}
		n, from, err := r.udp.ReadFromUDPAddrPort(buf)
		if !r.interrupted(err) {
			return n, from, err
		}
	}
}
