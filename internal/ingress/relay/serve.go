package relay

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"

	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/upstream"
)

type server struct {
	ln        net.Listener
	accepting context.Context
	stop      func() error
	force     context.CancelFunc
	done      chan error
	drained   chan struct{}
}

// Serve takes ownership of a bound TCP listener. Canceling the generation
// stops admission. Accepted clients have until ForceClose to finish.
func Serve(ctx context.Context, ln net.Listener, handle func(context.Context, upstream.Conn)) lifecycle.Instance {
	return serve(ctx, ln, func(ctx context.Context, c upstream.Conn) func() {
		return func() { handle(ctx, c) }
	}, func() {})
}

// ServeAdmitted runs admit in the accept loop, before starting the worker.
// Returning nil rejects the client. Only the worker may perform blocking I/O.
func ServeAdmitted(ctx context.Context, ln *TCPReader, admit func(context.Context, upstream.Conn) func()) lifecycle.Instance {
	return serve(ctx, ln, admit, ln.Stop)
}

func serve(ctx context.Context, ln net.Listener, admit func(context.Context, upstream.Conn) func(), stopReader func()) lifecycle.Instance {
	accepting, stop := context.WithCancel(ctx)
	live, force := context.WithCancel(context.WithoutCancel(ctx))
	s := &server{
		ln: ln, accepting: accepting, force: force,
		done: make(chan error, 1), drained: make(chan struct{}),
		stop: sync.OnceValue(func() error {
			stop()
			err := ln.Close()
			// A listener that failed with ErrClosed is already released.
			// Done reports the failure and shutdown can confirm cleanup.
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}),
	}
	unwatch := context.AfterFunc(ctx, func() { s.StopAccept() })
	go func() {
		var clients sync.WaitGroup
		err := s.accept(live, admit, &clients)
		stopReader()
		unwatch()
		s.StopAccept()
		s.done <- err
		close(s.done)
		clients.Wait()
		force()
		close(s.drained)
	}()
	return s
}

func (s *server) Addr() net.Addr     { return s.ln.Addr() }
func (s *server) Ready() bool        { return s.accepting.Err() == nil }
func (s *server) Done() <-chan error { return s.done }
func (s *server) StopAccept() error  { return s.stop() }
func (s *server) ForceClose()        { s.Close() }

func (s *server) Close() error {
	err := s.StopAccept()
	s.force()
	return err
}

func (s *server) Drain(ctx context.Context) error {
	select {
	case <-s.drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func retryAccept(err error) bool {
	var network net.Error
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.ECONNRESET) ||
		(errors.As(err, &network) && network.Timeout())
}

func (s *server) accept(live context.Context, admit func(context.Context, upstream.Conn) func(), clients *sync.WaitGroup) error {
	const initial = 5 * time.Millisecond
	delay := initial
	for s.Ready() {
		conn, err := s.ln.Accept()
		if err != nil {
			if !s.Ready() {
				return nil
			}
			// Retry transient accept failures such as EMFILE. A permanent
			// failure must reach the supervisor even with active clients.
			if !retryAccept(err) {
				return err
			}
			select {
			case <-s.accepting.Done():
				return nil
			case <-time.After(delay):
				delay = min(2*delay, time.Second)
				continue
			}
		}
		delay = initial
		if !s.Ready() {
			conn.Close()
			return nil
		}
		c, ok := conn.(upstream.Conn)
		if !ok {
			conn.Close()
			return errors.New("TCP listener does not support half-close")
		}
		ctx, cancel := context.WithCancel(live)
		client := &clientConn{Conn: c, close: sync.OnceValue(c.Close)}
		handle := admit(ctx, client)
		if handle == nil {
			cancel()
			client.Close()
			continue
		}
		clients.Go(func() {
			defer cancel()
			defer client.Close()
			defer context.AfterFunc(ctx, func() { client.Close() })()
			if tcp, ok := c.(*net.TCPConn); ok {
				tcp.SetKeepAlive(true)
				tcp.SetKeepAlivePeriod(30 * time.Second)
			}
			handle()
		})
	}
	return nil
}

// The handler, Copy and forced shutdown can all close the same client.
type clientConn struct {
	upstream.Conn
	close func() error
}

func (c *clientConn) Close() error { return c.close() }
