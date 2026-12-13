package socks5

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"ssh-gate/internal/config"
	"ssh-gate/internal/gateway"
	"ssh-gate/internal/lifecycle"
)

type openFunc func(context.Context, gateway.Request) (gateway.Result, error)

func (f openFunc) Open(ctx context.Context, req gateway.Request) (gateway.Result, error) {
	return f(ctx, req)
}

func startProxy(t *testing.T, ctx context.Context, open openFunc) lifecycle.Instance {
	t.Helper()
	cfg := config.Ingress{Name: "local", Type: "socks5", Listen: "127.0.0.1:0"}
	s, err := Start(ctx, cfg, open)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.ForceClose()
		stop, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := s.Drain(stop); err != nil {
			t.Error(err)
		}
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	if !s.Ready() {
		t.Fatal("proxy not ready")
	}
	return s
}

func dialProxy(t *testing.T, s lifecycle.Instance) *net.TCPConn {
	t.Helper()
	addr := s.(interface{ Addr() net.Addr }).Addr()
	c, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return c.(*net.TCPConn)
}

func exchange(t *testing.T, c net.Conn, request []byte, n int) []byte {
	t.Helper()
	if _, err := c.Write(request); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, n)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(reply, err)
	}
	return reply
}

func greet(t *testing.T, s lifecycle.Instance) *net.TCPConn {
	t.Helper()
	c := dialProxy(t, s)
	if got := exchange(t, c, []byte{5, 2, 2, 0}, 2); got[0] != 5 || got[1] != 0 {
		t.Fatal(got)
	}
	return c
}

func TestSOCKSStart(t *testing.T) {
	open := openFunc(func(context.Context, gateway.Request) (gateway.Result, error) {
		return gateway.Result{}, errors.New("unexpected open")
	})
	cfg := config.Ingress{Name: "local", Type: "socks5", Listen: "127.0.0.1:0"}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Start(canceled, cfg, open); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := Start(t.Context(), cfg, nil); err == nil {
		t.Fatal("missing opener accepted")
	}
	s := startProxy(t, t.Context(), open)
	cfg.Listen = s.(interface{ Addr() net.Addr }).Addr().String()
	if _, err := Start(t.Context(), cfg, open); err == nil {
		t.Fatal("busy address accepted")
	}
}

func TestSOCKSRejectBeforeOpen(t *testing.T) {
	var calls atomic.Int32
	s := startProxy(t, t.Context(), func(context.Context, gateway.Request) (gateway.Result, error) {
		calls.Add(1)
		return gateway.Result{}, errors.New("unexpected open")
	})
	c := dialProxy(t, s)
	if reply := exchange(t, c, []byte{5, 1, 2}, 2); reply[1] != 255 {
		t.Fatal(reply)
	}
	for _, tt := range []struct {
		packet []byte
		code   byte
	}{
		{[]byte{5, 3, 0, 1, 127, 0, 0, 1, 0, 53}, 7}, // UDP ASSOCIATE
		{[]byte{5, 2, 0, 1, 127, 0, 0, 1, 0, 53}, 7}, // BIND
		{[]byte{5, 1, 0, 9}, 8},
		{[]byte{5, 1, 0, 3, 0, 0, 80}, 1},
		{[]byte{5, 1, 1, 1, 127, 0, 0, 1, 0, 80}, 1},
		{[]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 0}, 1},
	} {
		reply := exchange(t, greet(t, s), tt.packet, 10)
		opens := calls.Load()
		if reply[1] == 0 || opens != 0 {
			t.Fatal(reply)
		}
		if reply[1] != tt.code {
			t.Fatal(tt.packet, reply)
		}
	}
}

func TestSOCKSConnect(t *testing.T) {
	for _, tt := range []struct {
		name   string
		addr   []byte
		target gateway.Target
	}{
		{"name", append([]byte{3, 12}, "Name.invalid"...), gateway.Target{Name: "Name.invalid", Port: 443}},
		{"ipv4", []byte{1, 192, 0, 2, 9}, gateway.Target{IP: netip.MustParseAddr("192.0.2.9"), Port: 443}},
		{"ipv6", append([]byte{4}, netip.MustParseAddr("2001:db8::1").AsSlice()...), gateway.Target{IP: netip.MustParseAddr("2001:db8::1"), Port: 443}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			target, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			opened := make(chan gateway.Request, 1)
			s := startProxy(t, ctx, func(ctx context.Context, req gateway.Request) (gateway.Result, error) {
				opened <- req
				c, err := (&net.Dialer{}).DialContext(ctx, "tcp", target.Addr().String())
				if err != nil {
					return gateway.Result{}, err
				}
				return gateway.Result{Conn: c.(*net.TCPConn)}, nil
			})
			client := greet(t, s)
			packet := append([]byte{5, 1, 0}, tt.addr...)
			packet = append(packet, 1, 187)
			reply := exchange(t, client, append(packet, "early data"...), 10)
			if reply[0] != 5 || reply[1] != 0 {
				t.Fatal(reply)
			}
			source := client.LocalAddr().(*net.TCPAddr).AddrPort()
			want := gateway.Request{Ingress: "local", Protocol: "socks5", Source: source, Target: tt.target}
			if req := <-opened; req != want {
				t.Fatalf("got %+v, want %+v", req, want)
			}
			peer, err := target.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			peer.SetDeadline(time.Now().Add(3 * time.Second))
			// The supervisor cancels the generation before starting Drain.
			cancel()
			if err := s.StopAccept(); err != nil || s.Ready() {
				t.Fatal(err, s.Ready())
			}
			select {
			case err := <-s.Done():
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("accept still blocked")
			}
			if err := client.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(peer); err != nil || string(got) != "early data" {
				t.Fatal(string(got), err)
			}
			if _, err := io.WriteString(peer, "late reply"); err != nil {
				t.Fatal(err)
			}
			peer.Close()
			if got, err := io.ReadAll(client); err != nil || string(got) != "late reply" {
				t.Fatal(string(got), err)
			}
			drain, stop := context.WithTimeout(t.Context(), 2*time.Second)
			defer stop()
			if err := s.Drain(drain); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSOCKSForceClose(t *testing.T) {
	opening := make(chan struct{})
	relay, target := net.Pipe()
	defer target.Close()
	defer relay.Close()
	s := startProxy(t, t.Context(), func(ctx context.Context, req gateway.Request) (gateway.Result, error) {
		if req.Target.Port == 81 {
			return gateway.Result{Conn: &testConn{Conn: relay}}, nil
		}
		close(opening)
		<-ctx.Done()
		return gateway.Result{}, ctx.Err()
	})
	silent := greet(t, s)
	pending := greet(t, s)
	if _, err := pending.Write([]byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 80}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-opening:
	case <-time.After(2 * time.Second):
		t.Fatal("no open")
	}
	active := greet(t, s)
	if reply := exchange(t, active, []byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 81}, 10); reply[1] != 0 {
		t.Fatal(reply)
	}
	if err := s.StopAccept(); err != nil {
		t.Fatal(err)
	}
	expired, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.Drain(expired); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	s.ForceClose()
	drain, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	if err := s.Drain(drain); err != nil {
		t.Fatal(err)
	}
	target.SetDeadline(time.Now().Add(2 * time.Second))
	for _, c := range []net.Conn{silent, pending, active, target} {
		if got, err := io.ReadAll(c); err != nil || len(got) != 0 {
			t.Fatal(got, err)
		}
	}
}

func TestSOCKSHandshakeDeadline(t *testing.T) {
	t.Run("silent client", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			start := time.Now()
			if _, ok := handshake(server); ok || time.Since(start) != 30*time.Second {
				t.Fatal(ok, time.Since(start))
			}
		})
	})
	t.Run("cleared after CONNECT", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			ready := make(chan bool)
			go func() {
				_, ok := handshake(server)
				ready <- ok
			}()
			exchange(t, client, []byte{5, 1, 0}, 2)
			if _, err := client.Write([]byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 80}); err != nil {
				t.Fatal(err)
			}
			if !<-ready {
				t.Fatal("handshake failed")
			}
			time.Sleep(time.Minute)
			client.SetDeadline(time.Now().Add(time.Second))
			go io.Copy(server, server)
			if reply := exchange(t, client, []byte("ping"), 4); string(reply) != "ping" {
				t.Fatal(reply)
			}
		})
	})
}

func TestSOCKSFailure(t *testing.T) {
	for _, tt := range []struct {
		kind  string
		cause error
		want  byte
	}{
		{"denied", nil, 2},
		{"dns", nil, 4},
		{"unavailable", nil, 3},
		{"quota", nil, 1},
		{"dial", syscall.ECONNREFUSED, 5},
		{"dial", syscall.ENETUNREACH, 3},
		{"dial", syscall.EHOSTUNREACH, 4},
	} {
		t.Run(tt.kind, func(t *testing.T) {
			s := startProxy(t, t.Context(), func(context.Context, gateway.Request) (gateway.Result, error) {
				return gateway.Result{}, &gateway.Failure{Kind: tt.kind, Err: tt.cause}
			})
			if got := exchange(t, greet(t, s), []byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 80}, 10); got[1] != tt.want {
				t.Fatal(got)
			}
		})
	}
}

type testConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *testConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5555} }
func (c *testConn) CloseWrite() error    { return nil }
func (c *testConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

func TestSOCKSReplyFailure(t *testing.T) {
	for _, action := range []string{"client gone", "canceled open"} {
		t.Run(action, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			out, peer := net.Pipe()
			defer out.Close()
			defer peer.Close()
			conn := &testConn{Conn: out}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			open := openFunc(func(context.Context, gateway.Request) (gateway.Result, error) {
				if action == "client gone" {
					client.Close()
				} else {
					cancel()
				}
				return gateway.Result{Conn: conn}, nil
			})
			finished := make(chan struct{})
			go func() {
				serve(ctx, &testConn{Conn: server}, "test", open)
				close(finished)
			}()
			client.SetDeadline(time.Now().Add(2 * time.Second))
			exchange(t, client, []byte{5, 1, 0}, 2)
			if _, err := client.Write([]byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 80}); err != nil {
				t.Fatal(err)
			}
			select {
			case <-finished:
				if got := conn.closes.Load(); got != 1 {
					t.Fatal(got)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("waiting for reply after client closed")
			}
		})
	}
}
