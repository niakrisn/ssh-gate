package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xen0bit/veepin/ikev2"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/dns/dnsmessage"
)

func TestClientCloseWaitsForHandler(t *testing.T) {
	r := newClientRegistry()
	c, peer := net.Pipe()
	defer peer.Close()
	owned, ok := r.add(c)
	if !ok {
		t.Fatal("registration failed")
	}
	r.stop()
	r.forceClose()
	if !errors.Is(owned.ctx.Err(), context.Canceled) {
		t.Fatal("client work not canceled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := r.drain(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("socket close retired running handler: %v", err)
	}
	owned.finish()
	owned.finish()
	if err := r.drain(ctx); err != nil {
		t.Fatalf("completed drain must win over canceled ctx: %v", err)
	}
}

type clientConnWithAddr struct {
	net.Conn
	addr net.Addr
}

func (c clientConnWithAddr) RemoteAddr() net.Addr { return c.addr }

func TestClientListenerSkipsDuplicateRemoteAddr(t *testing.T) {
	r := newClientRegistry()
	old, oldPeer := net.Pipe()
	defer oldPeer.Close()
	owned, ok := r.add(old)
	if !ok {
		t.Fatal("registration failed")
	}
	defer owned.finish()

	duplicate, duplicatePeer := net.Pipe()
	defer duplicate.Close()
	defer duplicatePeer.Close()
	next, nextPeer := net.Pipe()
	defer next.Close()
	defer nextPeer.Close()
	distinct := clientConnWithAddr{Conn: next, addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10001}}
	l := &clientListener{
		Listener: &scriptedListener{items: []any{duplicate, distinct}},
		clients:  r,
	}

	got, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept stopped at duplicate: %v", err)
	}
	client := got.(*clientConn)
	defer client.finish()
	if got.RemoteAddr().String() != distinct.RemoteAddr().String() {
		t.Fatalf("Accept returned %s, want %s", got.RemoteAddr(), distinct.RemoteAddr())
	}
	_ = duplicatePeer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := duplicatePeer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("duplicate connection still open: %v", err)
	}
}

type pausedAcceptListener struct {
	net.Listener
	accepted chan struct{}
	release  chan struct{}
}

func (l pausedAcceptListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		close(l.accepted)
		<-l.release
	}
	return c, err
}

func TestShutdownAcceptRace(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	pause := pausedAcceptListener{ln, make(chan struct{}), make(chan struct{})}
	limit := newConnLimiter(1)
	r := newClientRegistry()
	l := &clientListener{Listener: limitConns(pause, limit), clients: r}
	done := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if c != nil {
			c.(*clientConn).finish()
		}
		done <- err
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	<-pause.accepted
	r.stop()
	ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := r.drain(ctx); !errors.Is(err, context.DeadlineExceeded) {
		close(pause.release)
		<-done
		t.Fatalf("drain ignored a socket still inside Accept: %v", err)
	}
	close(pause.release)
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("late admission: %v", err)
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("late socket not closed: %v", err)
	}
	if len(limit.slots) != 0 {
		t.Fatal("late admission retained limiter slot")
	}
	if err := r.drain(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestShutdownIdempotent(t *testing.T) {
	s, err := NewSOCKS5Server("127.0.0.1:0", &Opener{})
	if err != nil {
		t.Fatal(err)
	}
	s.Start()
	c, err := net.Dial("tcp", s.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write([]byte{5, 1, 0})
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Shutdown(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("shutdown: %v", err)
			}
		}()
	}
	wg.Wait()
	cleanup, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := s.Drain(cleanup); err != nil {
		t.Fatal(err)
	}
	s.clients.mu.Lock()
	n := len(s.clients.clients)
	s.clients.mu.Unlock()
	if n != 0 {
		t.Fatalf("retained clients: %d", n)
	}
}

func TestShutdownCountsDial(t *testing.T) {
	d, live, pending := pendingSSH(t)
	rules, err := NewRuleEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rules.Stop()
	s, err := NewSOCKS5Server("127.0.0.1:0", newTestOpener(rules, d))
	if err != nil {
		t.Fatal(err)
	}
	s.Start()
	t.Cleanup(func() { s.ForceClose(); s.Shutdown(context.Background()) })
	c, err := net.Dial("tcp", s.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write([]byte{5, 1, 0})
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	c.Write([]byte{5, 1, 0, 1, 203, 0, 113, 1, 0, 80})
	var n ssh.NewChannel
	select {
	case n = <-pending:
	case <-time.After(time.Second):
		t.Fatal("missing pending dial")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := s.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dial omitted from drain: %v", err)
	}
	cleanup, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := s.Drain(cleanup); err != nil {
		t.Fatalf("dial wait not canceled: %v", err)
	}
	ch, reqs, err := n.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	select {
	case <-reqs:
	case <-time.After(time.Second):
		t.Fatal("late dial survived shutdown")
	}
	checkSSHRelay(t, live)
}

func TestShutdownCountsHandshake(t *testing.T) {
	s, err := NewSOCKS5Server("127.0.0.1:0", &Opener{})
	if err != nil {
		t.Fatal(err)
	}
	s.handshakeTimeout = time.Hour
	limit := newConnLimiter(1)
	s.SetConnLimit(limit)
	s.Start()
	c, err := net.Dial("tcp", s.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		s.Shutdown(ctx)
	})
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write([]byte{5, 1, 0})
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := s.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("handshake omitted from drain: %v", err)
	}
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("client still open")
	} else if n, ok := err.(net.Error); ok && n.Timeout() {
		t.Fatal("shutdown left handshake socket open")
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	if err := s.Shutdown(ctx2); err != nil {
		t.Fatal(err)
	}
	if n := len(limit.slots); n != 0 {
		t.Fatalf("retained limiter slots: %d", n)
	}
}

func TestHTTPShutdownClosesClients(t *testing.T) {
	for _, phase := range []string{"headers", "http", "connect"} {
		t.Run(phase, func(t *testing.T) {
			closed := make(chan error, 1)
			addr := "127.0.0.1:9"
			if phase != "headers" {
				addr, _ = rawHTTPOrigin(t, func(c net.Conn) {
					if phase == "http" {
						if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
							closed <- err
							return
						}
						io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n")
						c.Write(make([]byte, 8192))
					}
					_, err := io.Copy(io.Discard, c)
					closed <- err
				})
			}
			rules, err := NewRuleEngine(nil)
			if err != nil {
				t.Fatal(err)
			}
			defer rules.Stop()
			s, err := NewHTTPProxyServer("127.0.0.1:0", newTestOpener(rules, testDialer{}))
			if err != nil {
				t.Fatal(err)
			}
			limit := newConnLimiter(1)
			s.SetConnLimit(limit)
			accepted := make(chan struct{})
			prev := s.srv.ConnState
			s.srv.ConnState = func(c net.Conn, state http.ConnState) {
				if prev != nil {
					prev(c, state)
				}
				if state == http.StateNew {
					close(accepted)
				}
			}
			s.Start()
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				s.Shutdown(ctx)
			})
			c, br := proxyHTTPConn(t, s)
			<-accepted
			switch phase {
			case "headers":
				io.WriteString(c, "GET ")
			case "http":
				fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
				r, err := http.ReadResponse(br, nil)
				if err != nil || r.StatusCode != 200 {
					t.Fatalf("response=%v err=%v", r, err)
				}
			case "connect":
				fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
				r, err := http.ReadResponse(br, nil)
				if err != nil || r.StatusCode != 200 {
					t.Fatalf("response=%v err=%v", r, err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
			defer cancel()
			if err := s.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("active client omitted: %v", err)
			}
			c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if _, err := io.Copy(io.Discard, br); err != nil {
				t.Fatalf("client not closed by forced shutdown: %v", err)
			}
			if phase != "headers" {
				select {
				case err := <-closed:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(time.Second):
					t.Fatal("upstream survived forced shutdown")
				}
			}
			cleanup, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			if err := s.Shutdown(cleanup); err != nil {
				t.Fatal(err)
			}
			if len(limit.slots) != 0 {
				t.Fatal("client slot retained")
			}
		})
	}
}

func TestShutdownStopsAllListenersBeforeDrain(t *testing.T) {
	addr, _ := rawHTTPOrigin(t, func(c net.Conn) { io.Copy(io.Discard, c) })
	first := startTestProxy(t, "")
	second, err := NewSOCKS5Server("127.0.0.1:0", &Opener{})
	if err != nil {
		t.Fatal(err)
	}
	second.Start()
	defer second.Shutdown(context.Background())
	health, err := NewHealthServer("127.0.0.1:0", testDialer{}, NewConnTracker(8, time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	health.Start()
	defer health.Shutdown(context.Background())
	c, br := proxyHTTPConn(t, first)
	defer c.Close()
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
	if r, err := http.ReadResponse(br, nil); err != nil || r.StatusCode != 200 {
		t.Fatalf("connect=%v err=%v", r, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan struct{})
	draining := make(chan struct{})
	var drainOnce sync.Once
	go func() {
		shutdownServers(ctx, []server{
			{Name: "http", StopAccept: first.StopAccept, Drain: func(ctx context.Context) error { drainOnce.Do(func() { close(draining) }); return first.Drain(ctx) }, ForceClose: first.ForceClose},
			{Name: "socks", StopAccept: second.StopAccept, Drain: second.Drain, ForceClose: second.ForceClose},
			{Name: "health", StopAccept: health.StopAccept, Drain: health.Drain, ForceClose: health.ForceClose},
		}, nil, testDialer{})
		close(done)
	}()
	<-draining
	// The first relay still owns the drain; every other listener must
	// already be closed, not merely scheduled to close after that relay.
	for _, target := range []string{second.ln.Addr().String(), health.ln.Addr().String()} {
		probe, err := net.DialTimeout("tcp", target, 100*time.Millisecond)
		if err == nil {
			probe.Close()
			t.Errorf("listener %s still accepts during another listener's drain", target)
		}
	}
	c.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not finish")
	}
}

type closeGateConn struct {
	net.Conn
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *closeGateConn) Close() error {
	c.once.Do(func() { close(c.entered) })
	<-c.release
	return c.Conn.Close()
}

func TestDNSStopDoesNotWaitForTransportClose(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	defer origin.Close()
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	rules, _ := NewRuleEngine(nil)
	rules.dns.dohClient = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &closeGateConn{Conn: c, entered: entered, release: release}, nil
	}}}
	r, err := rules.dns.dohClient.Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, r.Body)
	r.Body.Close()
	stopped := make(chan struct{})
	go func() { rules.Stop(); close(stopped) }()
	<-entered
	select {
	case <-stopped:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("DNS stop blocks before SSH can close the transport")
	}
	releaseOnce.Do(func() { close(release) })
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := rules.dns.waitStopped(ctx); err != nil {
		t.Fatal(err)
	}
}

type shutdownDialer struct {
	testDialer
	stopped atomic.Bool
}

func (d *shutdownDialer) stop() { d.stopped.Store(true) }

func TestShutdownPreservesInFlightPayload(t *testing.T) {
	const size = 128 << 10
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	upstreamDone := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			upstreamDone <- err
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		b, err := io.ReadAll(c)
		if err == nil && !bytes.Equal(b, bytes.Repeat([]byte("x"), size)) {
			err = fmt.Errorf("upload length=%d", len(b))
		}
		if err == nil {
			_, err = c.Write(b)
		}
		upstreamDone <- err
	}()
	rules, _ := NewRuleEngine([]string{"drain.example"})
	defer rules.Stop()
	lookup, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	rules.dns.localLookup = func(ctx context.Context, _ string) ([]net.IPAddr, error) {
		close(lookup)
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	d := &shutdownDialer{}
	s, err := NewSOCKS5Server("127.0.0.1:0", newTestOpener(rules, d))
	if err != nil {
		t.Fatal(err)
	}
	s.Start()
	c, err := net.Dial("tcp", s.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write([]byte{5, 1, 0})
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	name := "drain.example"
	port := ln.Addr().(*net.TCPAddr).Port
	request := append([]byte{5, 1, 0, 3, byte(len(name))}, name...)
	c.Write(append(request, byte(port>>8), byte(port)))
	<-lookup
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- shutdownServers(ctx, []server{{Name: "socks", StopAccept: s.StopAccept, Drain: s.Drain, ForceClose: s.ForceClose}}, rules, d)
	}()
	<-s.shutCh
	if rules.dns.ctx.Err() != nil || d.stopped.Load() {
		t.Fatal("DNS or SSH stopped before accepted request drained")
	}
	releaseOnce.Do(func() { close(release) })
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 0 {
		t.Fatalf("reply=%x err=%v", reply, err)
	}
	c.Write(bytes.Repeat([]byte("x"), size))
	c.(*net.TCPConn).CloseWrite()
	b, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(b, bytes.Repeat([]byte("x"), size)) {
		t.Fatalf("drained response length=%d err=%v", len(b), err)
	}
	if err := <-upstreamDone; err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if rules.dns.ctx.Err() == nil || !d.stopped.Load() {
		t.Fatal("owners remained active after drain")
	}
}

// dnsRelayLifecycleConfig is the smallest configuration that turns the DNS entry
// point on. Port 0 is legal for the constructor - a test must never take port 53
// - and the allowlist is the loopback range the test client connects from.
func dnsRelayLifecycleConfig(upstream string) config {
	return config{
		dnsCacheTTL: time.Minute,
		dnsRelay: &DNSRelayConfig{
			Listen:         []string{"127.0.0.1:0"},
			AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
			Upstreams:      []netip.AddrPort{netip.MustParseAddrPort(upstream)},
			HashKey:        "client_ip",
			MaxAttempts:    1,
		},
	}
}

type dnsRelayReply struct {
	packet []byte
	err    error
}

// dnsRelayUDPQuery is a real client: one datagram in, the answer datagram out.
func dnsRelayUDPQuery(endpoint string, query []byte) dnsRelayReply {
	to, err := net.ResolveUDPAddr("udp", endpoint)
	if err != nil {
		return dnsRelayReply{err: err}
	}
	c, err := net.DialUDP("udp", nil, to)
	if err != nil {
		return dnsRelayReply{err: err}
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		return dnsRelayReply{err: err}
	}
	if _, err := c.Write(query); err != nil {
		return dnsRelayReply{err: err}
	}
	buf := make([]byte, dnsRelayMaxUDPRead)
	n, err := c.Read(buf)
	if err != nil {
		return dnsRelayReply{err: err}
	}
	return dnsRelayReply{packet: buf[:n]}
}

// dnsRelayTCPQuery is the same client over the TCP endpoint of the same port.
func dnsRelayTCPQuery(endpoint string, query []byte) dnsRelayReply {
	c, err := net.DialTimeout("tcp", endpoint, 3*time.Second)
	if err != nil {
		return dnsRelayReply{err: err}
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		return dnsRelayReply{err: err}
	}
	if _, err := c.Write(relayFrame(query)); err != nil {
		return dnsRelayReply{err: err}
	}
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return dnsRelayReply{err: err}
	}
	packet := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, packet); err != nil {
		return dnsRelayReply{err: err}
	}
	return dnsRelayReply{packet: packet}
}

// relayHoldSSH is one SSH transport that keeps the resolver answer back until
// release. stop aborts the open channel, so a client that still received the
// whole answer proves the shutdown left SSH running until the relay drained.
type relayHoldSSH struct {
	framed      []byte
	release     chan struct{}
	abort       chan struct{}
	releaseOnce sync.Once
	abortOnce   sync.Once
	stopped     atomic.Bool
	opens       atomic.Int64
}

func (s *relayHoldSSH) releaseNow() { s.releaseOnce.Do(func() { close(s.release) }) }

func (s *relayHoldSSH) DialContext(context.Context, string, string) (net.Conn, error) {
	if s.stopped.Load() {
		return nil, net.ErrClosed
	}
	s.opens.Add(1)
	return &relayHoldConn{owner: s}, nil
}

func (s *relayHoldSSH) Connected() bool { return !s.stopped.Load() }

func (s *relayHoldSSH) stop() {
	s.stopped.Store(true)
	s.abortOnce.Do(func() { close(s.abort) })
}

type relayHoldConn struct {
	owner   *relayHoldSSH
	mu      sync.Mutex
	pending []byte
}

func (c *relayHoldConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.pending) > 0 {
		// The answer is already produced: it still reaches the client if stop
		// arrives while it is being read.
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	select {
	case <-c.owner.abort:
		return 0, net.ErrClosed
	case <-c.owner.release:
		c.pending = c.owner.framed
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
}

func (c *relayHoldConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *relayHoldConn) Close() error {
	select {
	case <-c.owner.abort:
		return nil
	default:
		c.owner.abortOnce.Do(func() { close(c.owner.abort) })
		return nil
	}
}
func (c *relayHoldConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
}
func (c *relayHoldConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5354}
}
func (c *relayHoldConn) SetDeadline(time.Time) error      { return nil }
func (c *relayHoldConn) SetReadDeadline(time.Time) error  { return nil }
func (c *relayHoldConn) SetWriteDeadline(time.Time) error { return nil }

// TestDNSRelayLifecycle runs the entry point the way main uses it: bound before
// the process is ready, serving real local UDP and TCP clients through a real
// direct-tcpip channel, refusing to resolve anything locally when SSH is not
// there, and finishing inside the common shutdown while SSH is still alive.
func TestDNSRelayLifecycle(t *testing.T) {
	guardLocalResolver(t)

	query := relayTestQuery(t, 0x1234, "direct.example.", dnsmessage.TypeA, false)
	answer := relayResponse(t, query, func(m *dnsmessage.Message) {
		m.Answers = []dnsmessage.Resource{doHRecord("direct.example.", 60, &dnsmessage.AResource{A: [4]byte{203, 0, 113, 5}})}
	})
	rcodeOf := func(t *testing.T, packet []byte) dnsmessage.RCode {
		t.Helper()
		var msg dnsmessage.Message
		if err := msg.Unpack(packet); err != nil {
			t.Fatalf("unpack answer %d bytes: %v", len(packet), err)
		}
		if !msg.Response || msg.ID != 0x1234 || len(msg.Questions) != 1 {
			t.Fatalf("answer is not the reply to the query: %+v", msg.Header)
		}
		return msg.RCode
	}

	t.Run("a query reaches the resolver through real direct-tcpip", func(t *testing.T) {
		resolver, seen := relayRawPeer(t, func(c net.Conn, _ []byte) { _, _ = c.Write(relayFrame(answer)) })
		forwarded := startOpenForwardingSSH(t)
		set := &sshDialerSet{pools: []*sshTransportPool{{id: "edge-a", slots: []*transportSlot{{dialer: forwarded.d}}}}}

		relay, err := startDNSRelay(dnsRelayLifecycleConfig(resolver), set, nil)
		if err != nil {
			t.Fatalf("startDNSRelay: %v", err)
		}
		if relay == nil {
			t.Fatal("dns.relay configured but no relay")
		}
		defer func() {
			_ = relay.StopAccept()
			relay.ForceClose()
		}()
		endpoint := relay.Addrs()[0]

		for _, transport := range []struct {
			name string
			send func() dnsRelayReply
		}{
			{"udp", func() dnsRelayReply { return dnsRelayUDPQuery(endpoint, query) }},
			{"tcp", func() dnsRelayReply { return dnsRelayTCPQuery(endpoint, query) }},
		} {
			got := transport.send()
			if got.err != nil {
				t.Fatalf("%s client: %v", transport.name, got.err)
			}
			// The resolver's bytes, not a rebuilt answer: this is the whole point of
			// carrying the query through SSH.
			if !bytes.Equal(got.packet, answer) {
				t.Errorf("%s answer = %x, want the resolver bytes %x", transport.name, got.packet, answer)
			}
			select {
			case <-seen:
			case <-time.After(3 * time.Second):
				t.Fatalf("%s: the resolver never saw the query", transport.name)
			}
		}
		if opens := forwarded.opens.Load(); opens != 2 {
			t.Fatalf("forwarded direct-tcpip channels = %d, want one per client transport", opens)
		}
		if relay.obs != nil {
			t.Fatal("DNS hints must stay disabled without VPN lease events")
		}
	})

	t.Run("without SSH the client gets SERVFAIL and nothing is resolved locally", func(t *testing.T) {
		var reached atomic.Int64
		resolver, _ := relayRawPeer(t, func(net.Conn, []byte) { reached.Add(1) })
		relay, err := startDNSRelay(dnsRelayLifecycleConfig(resolver), &sshDialerSet{}, nil)
		if err != nil {
			t.Fatalf("startDNSRelay without SSH: %v", err)
		}
		defer func() {
			_ = relay.StopAccept()
			relay.ForceClose()
		}()
		endpoint := relay.Addrs()[0]

		if got := dnsRelayUDPQuery(endpoint, query); got.err != nil {
			t.Fatalf("udp client: %v", got.err)
		} else if code := rcodeOf(t, got.packet); code != dnsmessage.RCodeServerFailure {
			t.Fatalf("udp rcode = %s, want SERVFAIL", code)
		}
		if got := dnsRelayTCPQuery(endpoint, query); got.err != nil {
			t.Fatalf("tcp client: %v", got.err)
		} else if code := rcodeOf(t, got.packet); code != dnsmessage.RCodeServerFailure {
			t.Fatalf("tcp rcode = %s, want SERVFAIL", code)
		}
		if n := reached.Load(); n != 0 {
			t.Fatalf("resolver connections = %d, want 0: with no SSH there is nothing to ask", n)
		}
	})

	t.Run("dns only joins the common server list and shuts down", func(t *testing.T) {
		// Load a file without a proxy section, then let the kernel choose a test
		// port directly at bind time instead of releasing a reserved port first.
		cfg, err := loadConfigFile(writeConfig(t, "dns:\n  relay:\n    listen: [\"127.0.0.1:53\"]\n    allowed_clients: [\"127.0.0.0/8\"]\n"))
		if err != nil {
			t.Fatalf("dns.relay without proxies: %v", err)
		}
		cfg.dnsRelay.Listen = []string{"127.0.0.1:0"}
		d, rules, servers, _, err := startProxies(context.Background(), cfg, NewConnTracker(10, connHistoryMaxAge), newSDStatus(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(servers) != 1 {
			t.Fatalf("got %d servers, want only the DNS relay", len(servers))
		}
		endpoint, ok := strings.CutPrefix(servers[0].Name, "DNS relay ")
		if !ok {
			t.Fatalf("server = %q, want the DNS relay", servers[0].Name)
		}
		if got := dnsRelayUDPQuery(endpoint, query); got.err != nil {
			t.Fatalf("udp client before shutdown: %v", got.err)
		} else if code := rcodeOf(t, got.packet); code != dnsmessage.RCodeServerFailure {
			t.Fatalf("rcode = %s, want SERVFAIL while no SSH server is configured", code)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := shutdownServers(ctx, servers, rules, d); err != nil {
			t.Fatalf("shutdownServers: %v", err)
		}
		if conn, err := net.DialTimeout("tcp", endpoint, time.Second); err == nil {
			conn.Close()
			t.Fatal("the relay still accepts after the common shutdown")
		}
	})

	t.Run("SSH stays alive until the accepted query is answered", func(t *testing.T) {
		ssh := &relayHoldSSH{framed: relayFrame(answer), release: make(chan struct{}), abort: make(chan struct{})}
		set := &sshDialerSet{pools: []*sshTransportPool{{id: "edge-a", slots: []*transportSlot{{dialer: ssh}}}}}
		relay, err := startDNSRelay(dnsRelayLifecycleConfig("127.0.0.1:5354"), set, nil)
		if err != nil {
			t.Fatalf("startDNSRelay: %v", err)
		}
		endpoint := relay.Addrs()[0]
		deadline := time.Now().Add(8 * time.Second)

		replies := make(chan dnsRelayReply, 1)
		go func() { replies <- dnsRelayUDPQuery(endpoint, query) }()
		for {
			if _, inflight := relay.queued(); inflight == 1 && ssh.opens.Load() == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the query never reached the SSH channel")
			}
			time.Sleep(10 * time.Millisecond)
		}

		shutdown := make(chan error, 1)
		servers := []server{{Name: "DNS relay", StopAccept: relay.StopAccept, Drain: relay.Drain, ForceClose: relay.ForceClose}}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			shutdown <- shutdownServers(ctx, servers, nil, set)
		}()
		// StopAccept has been through this endpoint once its TCP port refuses.
		for {
			conn, err := net.DialTimeout("tcp", endpoint, 500*time.Millisecond)
			if err != nil {
				break
			}
			conn.Close()
			if time.Now().After(deadline) {
				t.Fatal("the relay kept accepting after StopAccept")
			}
		}
		if ssh.stopped.Load() {
			t.Fatal("SSH stopped while a query accepted before StopAccept still owed an answer")
		}
		ssh.releaseNow()

		var got dnsRelayReply
		select {
		case got = <-replies:
		case <-time.After(8 * time.Second):
			t.Fatal("the accepted query never got its answer")
		}
		if got.err != nil {
			t.Fatalf("udp client: %v", got.err)
		}
		if !bytes.Equal(got.packet, answer) {
			t.Fatalf("answer after drain = %x, want %x", got.packet, answer)
		}
		if err := <-shutdown; err != nil {
			t.Fatalf("shutdownServers: %v", err)
		}
		if !ssh.stopped.Load() {
			t.Fatal("the common shutdown never stopped SSH")
		}
	})
}

// clientConnWithAddrs reports both endpoints explicitly. net.Pipe answers
// "pipe" for LocalAddr, so it cannot express two flows that share one client
// port and differ only by the address they were intercepted on.
type clientConnWithAddrs struct {
	net.Conn
	remote net.Addr
	local  net.Addr
}

func (c clientConnWithAddrs) RemoteAddr() net.Addr { return c.remote }
func (c clientConnWithAddrs) LocalAddr() net.Addr  { return c.local }

// TestTransparentClientRegistryUsesBothEndpoints: one VPN client reuses its
// source port towards two intercepted destinations. Both flows must be owned at
// the same time, and closing one must neither cancel nor unregister the other.
// The HTTP and SOCKS5 entries keep the RemoteAddr-only key.
func TestTransparentClientRegistryUsesBothEndpoints(t *testing.T) {
	plainRegistry := newClientRegistry()
	legacy, legacyPeer := net.Pipe()
	defer legacyPeer.Close()
	defer legacy.Close()
	legacyClient := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10001}
	ownedLegacy, ok := plainRegistry.add(clientConnWithAddrs{Conn: legacy, remote: legacyClient})
	if !ok {
		t.Fatal("registration failed")
	}
	defer ownedLegacy.finish()
	if ownedLegacy.key != legacyClient.String() {
		t.Fatalf("HTTP/SOCKS5 ownership key = %q, want %q", ownedLegacy.key, legacyClient.String())
	}

	client := &net.TCPAddr{IP: net.IPv4(10, 77, 0, 2), Port: 51000}
	destA := &net.TCPAddr{IP: net.IPv4(198, 19, 0, 1), Port: 443}
	destB := &net.TCPAddr{IP: net.IPv4(198, 19, 0, 2), Port: 443}
	newFlow := func(local *net.TCPAddr) (net.Conn, net.Conn) {
		c, peer := net.Pipe()
		t.Cleanup(func() {
			c.Close()
			peer.Close()
		})
		return clientConnWithAddrs{Conn: c, remote: client, local: local}, peer
	}
	flowA, _ := newFlow(destA)
	flowB, _ := newFlow(destB)
	duplicateA, duplicatePeer := newFlow(destA) // the very same four endpoints as flowA

	registry := newClientRegistry()
	l := &clientListener{
		Listener: &scriptedListener{items: []any{flowA, flowB, duplicateA}},
		clients:  registry,
		key:      transparentConnKey,
	}

	first, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept dropped the first destination: %v", err)
	}
	second, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept dropped the second destination: %v", err)
	}
	firstConn, secondConn := first.(*clientConn), second.(*clientConn)
	defer secondConn.finish()
	if firstConn.key != transparentConnKey(flowA) || secondConn.key != transparentConnKey(flowB) {
		t.Fatalf("keys = %q and %q, want %q and %q", firstConn.key, secondConn.key,
			transparentConnKey(flowA), transparentConnKey(flowB))
	}
	if firstConn.key == secondConn.key {
		t.Fatal("both destinations share one ownership key")
	}

	// A repeat of flowA's four endpoints is still a duplicate: closed, and the
	// script is exhausted afterwards, so Accept reports the closed listener.
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after a repeated four-tuple = %v, want %v", err, net.ErrClosed)
	}
	_ = duplicatePeer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := duplicatePeer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("repeated four-tuple stayed open: %v", err)
	}

	if err := firstConn.Close(); err != nil {
		t.Fatalf("close first flow: %v", err)
	}
	if !errors.Is(firstConn.ctx.Err(), context.Canceled) {
		t.Fatal("closed flow is not canceled")
	}
	if secondConn.ctx.Err() != nil {
		t.Fatalf("closing the first flow canceled the second: %v", secondConn.ctx.Err())
	}
	if registry.find(transparentConnKey(flowB)) == nil {
		t.Fatal("closing the first flow unregistered the second")
	}

	firstConn.finish()
	if registry.find(transparentConnKey(flowA)) != nil {
		t.Fatal("the finished flow is still registered")
	}
	if registry.find(transparentConnKey(flowB)) == nil {
		t.Fatal("finishing the first flow removed the second")
	}

	registry.stop()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := registry.drain(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("drain finished before the surviving flow: %v", err)
	}
	secondConn.finish()
	if err := registry.drain(ctx); err != nil {
		t.Fatalf("drain after both flows finished: %v", err)
	}
}

// TestListenTransparentTCPUnsupportedPlatform: off Linux the transparent entry
// must refuse instead of returning a listener that is not transparent.
func TestListenTransparentTCPUnsupportedPlatform(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("IP_TRANSPARENT is implemented on Linux; see transparent_linux_test.go")
	}
	ln, err := listenTransparentTCP("127.0.0.1:15001")
	if ln != nil {
		t.Fatalf("listener returned on an unsupported platform: %v", ln)
	}
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "linux") {
		t.Fatalf("error = %v, want it to name the missing platform", err)
	}
}

// TestShutdownClosesVPNBeforeDrain runs the shutdown list the embedded
// responder is first in: the common StopAccept walk closes the IKE sockets
// and the TUN before any Drain begins, while an accepted DNS exchange still
// finishes over the SSH transports, which shutdownServers stops only after
// the drain - the responder dying must not cut the flows it already served
// off from their answers.
func TestShutdownClosesVPNBeforeDrain(t *testing.T) {
	query := relayTestQuery(t, 0x4321, "direct.example.", dnsmessage.TypeA, false)
	answer := relayResponse(t, query, func(m *dnsmessage.Message) {
		m.Answers = []dnsmessage.Resource{doHRecord("direct.example.", 60, &dnsmessage.AResource{A: [4]byte{203, 0, 113, 5}})}
	})
	ssh := &relayHoldSSH{framed: relayFrame(answer), release: make(chan struct{}), abort: make(chan struct{})}
	set := &sshDialerSet{pools: []*sshTransportPool{{id: "edge-a", slots: []*transportSlot{{dialer: ssh}}}}}
	relay, err := startDNSRelay(dnsRelayLifecycleConfig("127.0.0.1:5354"), set, nil)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := relay.Addrs()[0]

	rt := newFakeVPNRuntime(true, nil)
	vpn, err := startVPNServer(vpnTestConfig(), nil, vpnTestFactory(rt), nil)
	if err != nil {
		t.Fatal(err)
	}
	<-rt.entered

	replies := make(chan dnsRelayReply, 1)
	go func() { replies <- dnsRelayUDPQuery(endpoint, query) }()
	deadline := time.Now().Add(8 * time.Second)
	for {
		if _, inflight := relay.queued(); inflight == 1 && ssh.opens.Load() == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the query never reached the SSH channel")
		}
		time.Sleep(10 * time.Millisecond)
	}

	var mu sync.Mutex
	var events []string
	record := func(event string) {
		mu.Lock()
		events = append(events, event)
		mu.Unlock()
	}
	vsrv := vpn.server()
	servers := []server{
		{Name: vsrv.Name,
			StopAccept: func() error { err := vsrv.StopAccept(); record("vpn-stop"); return err },
			Drain:      func(ctx context.Context) error { record("vpn-drain"); return vsrv.Drain(ctx) },
			ForceClose: vsrv.ForceClose},
		{Name: "DNS relay",
			StopAccept: func() error { err := relay.StopAccept(); record("relay-stop"); return err },
			Drain:      func(ctx context.Context) error { record("relay-drain"); return relay.Drain(ctx) },
			ForceClose: relay.ForceClose},
	}

	shutdown := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdown <- shutdownServers(ctx, servers, nil, set)
	}()

	// The walker is at the drain phase once the relay's Drain begins; the
	// responder must already be closed and SSH must still be alive.
	for {
		mu.Lock()
		draining := slices.Contains(events, "relay-drain")
		mu.Unlock()
		if draining {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("shutdown never reached the relay drain")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-rt.closed:
	default:
		t.Fatal("the responder was still serving when the drain began")
	}
	if ssh.stopped.Load() {
		t.Fatal("SSH stopped while a query accepted before StopAccept still owed an answer")
	}

	ssh.releaseNow()
	var got dnsRelayReply
	select {
	case got = <-replies:
	case <-time.After(8 * time.Second):
		t.Fatal("the accepted query never got its answer")
	}
	if got.err != nil {
		t.Fatalf("udp client: %v", got.err)
	}
	if !bytes.Equal(got.packet, answer) {
		t.Fatalf("answer after drain = %x, want %x", got.packet, answer)
	}
	if err := <-shutdown; err != nil {
		t.Fatalf("shutdownServers: %v", err)
	}
	if !ssh.stopped.Load() {
		t.Fatal("the common shutdown never stopped SSH")
	}

	mu.Lock()
	defer mu.Unlock()
	// The responder led the StopAccept walk, closed before any Drain was
	// entered, and only then did the accepted exchange finish over SSH.
	if len(events) < 4 || events[0] != "vpn-stop" || events[1] != "relay-stop" {
		t.Fatalf("events = %v, want the responder's StopAccept first, before every drain", events)
	}
	for _, event := range events[2:] {
		if event == "vpn-stop" || event == "relay-stop" {
			t.Fatalf("events = %v, a StopAccept ran after a drain began", events)
		}
	}
}

// TestVPNSharesObserverWithEntryPoints: the embedded mode creates one managed
// observer from the pool, and every consumer of lease state - the DNS relay,
// the transparent entry and the responder's lifecycle adapter - holds that
// same object. A second observer would let a hint survive the lease that
// closed it.
func TestVPNSharesObserverWithEntryPoints(t *testing.T) {
	pool := netip.MustParsePrefix("10.77.0.0/24")
	obs := mustOpenAddressReleaseState(t, t.TempDir(), pool)

	relay, err := startDNSRelay(dnsRelayLifecycleConfig("127.0.0.1:5354"), &sshDialerSet{}, obs)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = relay.StopAccept()
		relay.ForceClose()
	}()
	if relay.obs != obs {
		t.Error("the DNS relay got another observer than the pool's")
	}

	rules, err := NewRuleEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	opener := &Opener{rules: rules, d: &sshDialerSet{}, family: FamilyBoth, dialTimeout: time.Second, hashKey: "client_ip"}
	tsrv, err := NewTransparentServer(TransparentConfig{
		// The transparent entry refuses ephemeral ports in validation; the
		// constructor never binds (Start does), and this test never starts
		// it - the observer wiring is what is under test here.
		Listen:         []string{"0.0.0.0:15001"},
		AllowedClients: []netip.Prefix{pool},
	}, opener, obs)
	if err != nil {
		t.Fatal(err)
	}
	if tsrv.obs != obs {
		t.Error("the transparent entry got another observer than the pool's")
	}

	var got ikev2.AddressLifecycle
	rt := newFakeVPNRuntime(true, nil)
	v, err := startVPNServer(vpnTestConfigPool(pool), obs,
		func(_ vpnIKEv2Config, lc ikev2.AddressLifecycle) (vpnRuntime, error) {
			got = lc
			return rt, nil
		}, nil)
	if err != nil {
		t.Fatal(err)
	}
	<-rt.entered
	adapter, ok := got.(*vpnAddressLifecycle)
	if !ok || adapter.obs != obs {
		t.Errorf("the responder got %v, want the adapter over the pool's observer", got)
	}
	srv := v.server()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.StopAccept(); err != nil {
		t.Fatalf("StopAccept: %v", err)
	}
	if err := srv.Drain(ctx); err != nil {
		t.Fatalf("Drain: %v", err)
	}
}
