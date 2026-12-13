package dns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"ssh-gate/internal/config"
	ingress "ssh-gate/internal/ingress/relay"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/session"
	"ssh-gate/internal/upstream"
)

type Guard interface {
	ingress.ReleaseGuard
	Acquire(netip.Addr) (session.ID, session.Principal, session.Lease, context.Context, func(), error)
	Observe(session.Lease, []byte, []byte, time.Time)
}

const (
	maxRelayConns     = 128
	maxRelayRequests  = 128
	relayIdleTimeout  = 15 * time.Second
	relayWriteTimeout = 5 * time.Second
)

type relay struct {
	cfg      config.Ingress
	registry *Registry
	pool     *upstream.Pool
	guard    Guard

	tcp         *ingress.TCPReader
	udp         *net.UDPConn
	reader      *ingress.UDPReader
	connections chan struct{}
	requests    chan struct{}
	writer      chan struct{}

	ctx, accepting context.Context
	cancel         context.CancelFunc
	stop, closeUDP func() error
	done           chan error
	drained        chan struct{}
	workers        sync.WaitGroup
}

// StartRelay binds TCP first so port zero selects the same port for both
// transports. An offline SSH group must not delay local DNS answers.
func StartRelay(ctx context.Context, cfg config.Ingress, r *Registry, pool *upstream.Pool, guard Guard) (lifecycle.Instance, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.Pool.IsValid() != (guard != nil) {
		return nil, errors.New("DNS relay requires a guard only for managed VPN")
	}
	if r == nil || pool == nil || cfg.DNSUpstream == "" {
		return nil, errors.New("missing DNS relay upstream")
	}
	if len(cfg.AllowedClients) == 0 {
		return nil, errors.New("DNS relay allowed_clients is empty")
	}
	for _, p := range cfg.AllowedClients {
		if !p.IsValid() || !p.Addr().Is4() || p.Masked().Addr().IsUnspecified() {
			return nil, fmt.Errorf("DNS relay allowed_clients: invalid IPv4 network %s", p)
		}
	}
	ap, err := netip.ParseAddrPort(cfg.Listen)
	if err != nil || !ap.Addr().Is4() || ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() {
		return nil, fmt.Errorf("DNS relay listen %q: expected a concrete IPv4 endpoint", cfg.Listen)
	}
	tcp, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(ap))
	if err != nil {
		return nil, err
	}
	bound := tcp.Addr().(*net.TCPAddr).AddrPort()
	udp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(bound))
	if err != nil {
		tcp.Close()
		return nil, err
	}
	live, cancel := context.WithCancel(ctx)
	accepting, stop := context.WithCancel(live)
	s := &relay{
		cfg: cfg, registry: r, pool: pool, guard: guard, udp: udp,
		tcp:    ingress.NewTCPReader(tcp, guard),
		reader: ingress.NewUDPReader(accepting, udp, guard),
		ctx:    live, cancel: cancel, accepting: accepting,
		connections: make(chan struct{}, maxRelayConns), requests: make(chan struct{}, maxRelayRequests),
		writer: make(chan struct{}, 1), done: make(chan error, 1), drained: make(chan struct{}),
	}
	s.stop = sync.OnceValue(func() error {
		stop()
		// Stop reading while keeping UDP available for accepted replies.
		return errors.Join(unlessClosed(tcp.Close()), unlessClosed(udp.SetReadDeadline(time.Now())))
	})
	s.closeUDP = sync.OnceValue(func() error { return unlessClosed(udp.Close()) })
	go s.serve()
	return s, nil
}

func unlessClosed(err error) error {
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (s *relay) Addr() net.Addr     { return s.tcp.Addr() }
func (s *relay) Ready() bool        { return s.accepting.Err() == nil }
func (s *relay) Done() <-chan error { return s.done }
func (s *relay) StopAccept() error  { return s.stop() }
func (s *relay) ForceClose()        { s.Close() }

func (s *relay) Close() error {
	s.cancel()
	return errors.Join(s.StopAccept(), s.closeUDP())
}

func (s *relay) Drain(ctx context.Context) error {
	select {
	case <-s.drained:
		return s.closeUDP()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *relay) serve() {
	unwatch := context.AfterFunc(s.ctx, s.ForceClose)
	exits := make(chan error, 2)
	go func() { exits <- s.acceptTCP() }()
	go func() { exits <- s.readUDP() }()
	err := <-exits
	s.StopAccept()
	s.done <- errors.Join(err, <-exits)
	close(s.done)
	s.workers.Wait()
	unwatch()
	s.cancel()
	s.closeUDP()
	close(s.drained)
}

type relayClient struct {
	addr      netip.Addr
	lease     session.Lease
	ctx, live context.Context
	release   func()
}

// Take the lease at admission, before dispatch. A TCP connection belongs to
// the same lease for every frame, even when it waits idle between queries.
func (s *relay) acquire(ip netip.Addr) (relayClient, bool) {
	if !s.Ready() || !slices.ContainsFunc(s.cfg.AllowedClients, func(p netip.Prefix) bool { return p.Contains(ip) }) {
		return relayClient{}, false
	}
	if s.guard == nil {
		return relayClient{addr: ip, ctx: s.ctx, live: s.ctx, release: func() {}}, true
	}
	if !s.cfg.Pool.Contains(ip) {
		return relayClient{}, false
	}
	_, _, lease, live, release, err := s.guard.Acquire(ip)
	if err != nil {
		return relayClient{}, false
	}
	if lease.IP != ip || live.Err() != nil || !s.Ready() {
		release()
		return relayClient{}, false
	}
	ctx, cancel := context.WithCancel(s.ctx)
	stop := context.AfterFunc(live, cancel)
	return relayClient{addr: ip, lease: lease, ctx: ctx, live: live, release: func() {
		stop()
		cancel()
		release()
	}}, true
}

// The lease can already be revoked while its AfterFunc is still queued.
func (c relayClient) valid() bool { return c.ctx.Err() == nil && c.live.Err() == nil }

func (s *relay) observe(client relayClient, query, reply []byte) {
	if s.guard != nil && client.valid() {
		s.guard.Observe(client.lease, query, reply, time.Now())
	}
}

func takeSlot(slots chan struct{}) bool {
	select {
	case slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *relay) acceptTCP() error {
	defer s.tcp.Stop()
	for s.Ready() {
		conn, err := s.tcp.AcceptTCP()
		if err != nil {
			if !s.Ready() {
				return nil
			}
			return err
		}
		if !takeSlot(s.connections) {
			conn.Close()
			continue
		}
		client, ok := s.acquire(conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap())
		if !ok {
			conn.Close()
			<-s.connections
			continue
		}
		s.workers.Go(func() {
			defer func() { <-s.connections }()
			defer client.release()
			defer conn.Close()
			defer context.AfterFunc(client.ctx, func() { conn.Close() })()
			// Wake idle readers on StopAccept without interrupting writes.
			defer context.AfterFunc(s.accepting, func() { conn.CloseRead() })()
			s.serveTCP(client, conn)
		})
	}
	return nil
}

func (s *relay) serveTCP(client relayClient, conn *net.TCPConn) {
	for s.Ready() && client.valid() {
		if err := conn.SetReadDeadline(time.Now().Add(relayIdleTimeout)); err != nil {
			return
		}
		query, err := readFrame(conn)
		if err != nil || !s.Ready() || !client.valid() || !takeSlot(s.requests) {
			return
		}
		reply := s.answer(client.ctx, client.addr, query, false)
		if len(reply) > 0 {
			err = conn.SetWriteDeadline(time.Now().Add(relayWriteTimeout))
			if err == nil && client.valid() {
				err = writeFrame(conn, reply)
				if err == nil {
					s.observe(client, query, reply)
				}
			}
		}
		<-s.requests
		if err != nil {
			return
		}
	}
}

func (s *relay) readUDP() error {
	defer s.reader.Stop()
	buf := make([]byte, 65535)
	for s.Ready() {
		n, from, err := s.reader.ReadFromUDPAddrPort(buf)
		if err != nil {
			if !s.Ready() {
				return nil
			}
			return err
		}
		if n < 12 || !takeSlot(s.requests) {
			continue
		}
		client, ok := s.acquire(from.Addr().Unmap())
		if !ok {
			<-s.requests
			continue
		}
		query := bytes.Clone(buf[:n])
		s.workers.Go(func() {
			defer func() { <-s.requests }()
			defer client.release()
			if !client.valid() {
				return
			}
			reply := s.answer(client.ctx, client.addr, query, true)
			if len(reply) > 0 && s.writeUDP(client, from, reply) {
				s.observe(client, query, reply)
			}
		})
	}
	return nil
}

func (s *relay) writeUDP(client relayClient, to netip.AddrPort, reply []byte) bool {
	// A UDP deadline belongs to the socket, so only one writer can own it.
	select {
	case s.writer <- struct{}{}:
		defer func() { <-s.writer }()
	case <-client.ctx.Done():
		return false
	}
	if s.udp.SetWriteDeadline(time.Now().Add(relayWriteTimeout)) != nil || !client.valid() {
		return false
	}
	n, err := s.udp.WriteToUDPAddrPort(reply, to)
	return err == nil && n == len(reply)
}
