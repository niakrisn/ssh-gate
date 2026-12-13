package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ssh-gate/internal/upstream"
)

type relayConn struct {
	net.Conn
	writeErr, halfErr error
	closes            atomic.Int32
	halfClosed        chan struct{}
	eof               bool
}

func (c *relayConn) Read(p []byte) (int, error) {
	if c.eof {
		return 0, io.EOF
	}
	return c.Conn.Read(p)
}

func (c *relayConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return c.Conn.Write(p)
}

func (c *relayConn) CloseWrite() error {
	if c.halfClosed != nil {
		close(c.halfClosed)
	}
	return c.halfErr
}

func (c *relayConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

// Like the client and accounting wrappers, expose neither WriterTo nor ReaderFrom.
type benchmarkConn struct {
	net.Conn
	src      bytes.Reader
	received int
}

func (c *benchmarkConn) Read(p []byte) (int, error) { return c.src.Read(p) }
func (c *benchmarkConn) Write(p []byte) (int, error) {
	c.received += len(p)
	return len(p), nil
}
func (c *benchmarkConn) CloseWrite() error { return nil }
func (c *benchmarkConn) Close() error      { return nil }

func BenchmarkCopy(b *testing.B) {
	var client, server benchmarkConn
	body := make([]byte, 256*1024)
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		server.src.Reset(body)
		client.received = 0
		if err := Copy(b.Context(), &client, &server); err != nil {
			b.Fatal(err)
		}
		if client.received != len(body) {
			b.Fatalf("copied %d bytes, want %d", client.received, len(body))
		}
	}
}

func TestCopy(t *testing.T) {
	for _, mode := range []string{"write error", "half-close error", "cancel", "cancel after EOF"} {
		t.Run(mode, func(t *testing.T) {
			client, a := net.Pipe()
			b, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			client.SetDeadline(time.Now().Add(2 * time.Second))
			server.SetDeadline(time.Now().Add(2 * time.Second))
			from, to := &relayConn{Conn: a}, &relayConn{Conn: b, halfClosed: make(chan struct{})}
			want := errors.New("socket error")
			switch mode {
			case "write error":
				to.writeErr = want
			case "half-close error":
				to.halfErr = want
			default:
				want = context.Canceled
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- Copy(ctx, from, to) }()
			switch mode {
			case "write error":
				if _, err := io.WriteString(client, "request"); err != nil {
					t.Fatal(err)
				}
			case "half-close error":
				client.Close()
			case "cancel after EOF":
				client.Close()
				select {
				case <-to.halfClosed:
				case <-time.After(2 * time.Second):
					t.Fatal("EOF not forwarded")
				}
				cancel()
			default:
				cancel()
			}
			select {
			case err := <-done:
				if !errors.Is(err, want) || from.closes.Load() != 1 || to.closes.Load() != 1 {
					t.Fatal(err, from.closes.Load(), to.closes.Load())
				}
			case <-time.After(2 * time.Second):
				t.Fatal("relay left a direction blocked")
			}
			if _, err := server.Write([]byte("late")); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatal(err)
			}
		})
	}
}

func TestCopyUpstreamHalfClose(t *testing.T) {
	client, a := net.Pipe()
	b, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	server.SetDeadline(time.Now().Add(2 * time.Second))
	from := &relayConn{Conn: a, halfClosed: make(chan struct{})}
	to := &relayConn{Conn: b, eof: true}
	done := make(chan error, 1)
	go func() { done <- Copy(t.Context(), from, to) }()
	select {
	case <-from.halfClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream EOF not forwarded")
	}
	if _, err := io.WriteString(client, "late data"); err != nil {
		t.Fatal(err)
	}
	client.Close()
	if got, err := io.ReadAll(server); err != nil || string(got) != "late data" {
		t.Fatal(string(got), err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("relay did not finish")
	}
}

type failedListener struct {
	net.Listener
	errs []error
}

func (ln *failedListener) Accept() (net.Conn, error) {
	err := ln.errs[0]
	ln.errs = ln.errs[1:]
	return nil, err
}

func TestServeFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	fatal := errors.New("listener failed")
	listener := &failedListener{ln, []error{syscall.EMFILE, &net.OpError{Op: "accept", Err: syscall.ECONNABORTED}, fatal}}
	s := Serve(t.Context(), listener, func(context.Context, upstream.Conn) { t.Error("unexpected client") })
	defer s.Close()
	select {
	case err := <-s.Done():
		if !errors.Is(err, fatal) || s.Ready() {
			t.Fatal(err, s.Ready())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("accept failure not reported")
	}
}

func TestServeCancellation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := Serve(ctx, ln, func(context.Context, upstream.Conn) { t.Error("unexpected client") })
	defer s.Close()
	cancel()
	select {
	case err := <-s.Done():
		if err != nil || s.Ready() {
			t.Fatal(err, s.Ready())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("accept did not stop")
	}
}

func TestServeUnexpectedClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := Serve(t.Context(), ln, func(context.Context, upstream.Conn) { t.Error("unexpected client") })
	ln.Close()
	select {
	case err := <-s.Done():
		if !errors.Is(err, net.ErrClosed) || s.Ready() {
			t.Fatal(err, s.Ready())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("accept failure not reported")
	}
	if err := s.Close(); err != nil {
		t.Fatal("already closed listener prevented restart", err)
	}
}
