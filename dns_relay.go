package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/net/dns/dnsmessage"
)

// DNSRelay is the client-facing DNS entry point: UDP and TCP on the same
// endpoints, one query at a time per client request, and every answer carried
// by D1's DNS-over-TCP exchange. It never answers from a cache, never calls a
// local resolver and never becomes an open resolver: only addresses in
// AllowedClients are served, and everything else is refused before an SSH
// channel is opened.
//
// Limits are per instance and fixed, because this listener sits on a tunnel
// address where a burst means a phone retrying, not capacity to buy:
// dnsRelayMaxConns client TCP connections and dnsRelayMaxInflight requests in
// flight over both transports. Admission happens before a goroutine exists, so
// an overload costs a dropped UDP packet or a closed TCP connection instead of
// a queue that grows.
//
// Shutdown follows the same three steps as the other servers: StopAccept stops
// admitting and wakes silent clients, Drain waits for accepted work, ForceClose
// ends it. The UDP sockets survive StopAccept because an answer for a request
// accepted before the stop still has to go out, and the drained endpoint is handed
// back with the last of those answers - a shutdown whose Drain succeeded never
// calls ForceClose.
type DNSRelay struct {
	cfg DNSRelayConfig
	d   dialer
	obs *DNSObservations

	listeners []net.Listener
	sockets   []*dnsRelaySocket
	addrs     []string
	started   atomic.Bool

	ctx    context.Context
	cancel context.CancelFunc

	// mu guards the accounting below. StopAccept closes idle clients while
	// holding it, and a handler marks itself idle under the same lock, so a
	// client is either woken by the stop or sees the stop by itself - never
	// left waiting for its idle timeout.
	mu       sync.Mutex
	conns    map[*dnsRelayClient]struct{}
	inflight int
	pending  int
	stopping bool
	bound    bool
	done     chan struct{}
	doneOnce sync.Once
}

// dnsRelayClient is one accepted TCP client. idle and the job accounting are
// owned by DNSRelay.mu.
type dnsRelayClient struct {
	conn   net.Conn
	addr   netip.Addr
	ctx    context.Context
	cancel context.CancelFunc
	idle   bool
}

// udpSocket is the part of *net.UDPConn the relay uses, so the deadline handling
// of one reply can be checked without opening a socket.
type udpSocket interface {
	ReadFromUDP(b []byte) (int, *net.UDPAddr, error)
	SetWriteDeadline(time.Time) error
	WriteToUDP(b []byte, addr *net.UDPAddr) (int, error)
	Close() error
}

// dnsRelaySocket is one client-facing UDP endpoint. The mutex belongs to the
// socket because its write deadline does: one writer at a time may set it, so a
// worker queued behind a blocked one cannot keep extending that write's term
// instead of getting a term of its own.
type dnsRelaySocket struct {
	udpSocket
	writeMu sync.Mutex
}

// writeAnswer sends one reply under a deadline of its own. A client that stopped
// reading loses its answer when that deadline expires; the worker is not left
// holding a request slot until something else unblocks the socket.
func (pc *dnsRelaySocket) writeAnswer(answer []byte, to *net.UDPAddr, deadline time.Time) error {
	pc.writeMu.Lock()
	defer pc.writeMu.Unlock()
	if err := pc.SetWriteDeadline(deadline); err != nil {
		return err
	}
	if _, err := pc.WriteToUDP(answer, to); err != nil {
		return err
	}
	return nil
}

const (
	dnsRelayMaxConns     = 128              // live client TCP connections
	dnsRelayMaxInflight  = 128              // requests in flight, UDP and TCP together
	dnsRelayIdleTimeout  = 15 * time.Second // a client that sends nothing for this long
	dnsRelayReplyTimeout = 5 * time.Second  // writing one answer

	// dnsRelayMaxUDPPayload is the largest payload an IPv4 datagram can carry:
	// 65535 bytes in total minus a 20-byte IP and an 8-byte UDP header. The read
	// buffer is one byte larger, so a datagram is never cut in the middle and the
	// resolver sees the whole query the client sent.
	dnsRelayMaxUDPPayload = 65507
	dnsRelayMaxUDPRead    = dnsRelayMaxUDPPayload + 1

	dnsRelayMinUDPOut    = 512  // DNS UDP minimum when EDNS advertises less
	dnsRelayMaxUDPOut    = 1232 // largest UDP answer sent
	dnsRelayEDNSHeadroom = 128  // room left for IP and UDP headers above the advertised size
)

var errDNSRelayOverloaded = errors.New("DNS relay is at its request limit")

// NewDNSRelay binds every configured TCP/UDP pair before it returns. A listen
// address has to be a numeric, concrete IPv4 ip:port: nothing here may resolve a
// name, because that would put the system resolver in front of a service whose
// point is to keep DNS off this host, and a wildcard endpoint would turn the relay
// into an open resolver on every address of the machine. Port 0 stays allowed so a
// test can take an ephemeral port; TCP is bound first and UDP gets the port TCP
// chose, so both transports share one endpoint and Addrs reports the real port.
// A failure anywhere closes everything already bound: the caller either gets a
// relay with the whole listen set open or nothing at all.
func NewDNSRelay(cfg DNSRelayConfig, d dialer, observations *DNSObservations) (*DNSRelay, error) {
	switch {
	case len(cfg.Listen) == 0:
		return nil, errors.New("DNS relay: no listen address")
	case len(cfg.AllowedClients) == 0:
		return nil, errors.New("DNS relay: allowed_clients is empty, every request would be refused")
	case len(cfg.Upstreams) == 0:
		return nil, errors.New("DNS relay: no IP upstream configured")
	case d == nil:
		return nil, errors.New("DNS relay: no dialer")
	}
	// The whole configuration is checked before the first bind, so a rejected set
	// never leaves a port open behind it.
	endpoints := make([]netip.AddrPort, 0, len(cfg.Listen))
	for _, listen := range cfg.Listen {
		ap, err := dnsRelayListenEndpoint(listen)
		if err != nil {
			return nil, err
		}
		endpoints = append(endpoints, ap)
	}
	for _, p := range cfg.AllowedClients {
		// This rule decides per packet, so a prefix that restricts nothing has to
		// fail here instead of quietly serving the world.
		if !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 || p.Addr().IsUnspecified() {
			return nil, fmt.Errorf("DNS relay: allowed_clients %s is not a restricted IPv4 prefix", p)
		}
	}
	localRecords, err := normalizeDNSLocalRecords(cfg.LocalRecords, cfg.AllowedClients)
	if err != nil {
		return nil, err
	}
	cfg.LocalRecords = localRecords
	for _, up := range cfg.Upstreams {
		if !up.IsValid() || !up.Addr().Is4() || up.Addr().IsUnspecified() || up.Port() == 0 {
			return nil, fmt.Errorf("DNS relay: upstream %s is not an IPv4 address with a service port", up)
		}
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = dnsRelayDefaultAttempts
	}
	s := &DNSRelay{
		cfg:   cfg,
		d:     d,
		obs:   observations,
		conns: make(map[*dnsRelayClient]struct{}),
		done:  make(chan struct{}),
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())

	for _, ap := range endpoints {
		// keepAlive and resilience are the same wrappers the proxies use: a dead
		// client must not hold a slot forever, and a transient accept error must
		// not leave the port open but unserved.
		ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: ap.Addr().AsSlice(), Port: int(ap.Port())})
		if err != nil {
			s.closeBound()
			return nil, fmt.Errorf("DNS relay tcp %s: %w", ap, err)
		}
		bound, ok := ln.Addr().(*net.TCPAddr)
		if !ok {
			ln.Close()
			s.closeBound()
			return nil, fmt.Errorf("DNS relay %s: unexpected listen address %s", ap, ln.Addr())
		}
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: bound.IP, Port: bound.Port})
		if err != nil {
			ln.Close()
			s.closeBound()
			return nil, fmt.Errorf("DNS relay udp %s: %w", ap, err)
		}
		s.listeners = append(s.listeners, &resilientListener{Listener: keepAliveListener{Listener: ln}})
		s.sockets = append(s.sockets, &dnsRelaySocket{udpSocket: pc})
		s.addrs = append(s.addrs, bound.String())
	}
	s.bound = true
	return s, nil
}

// dnsRelayListenEndpoint parses one listen address without consulting a resolver:
// netip accepts numeric addresses only, so a hostname or an empty host fails here
// instead of becoming whatever the system resolver happens to return.
func dnsRelayListenEndpoint(listen string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(listen)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("DNS relay: listen %q is not a numeric IPv4 ip:port", listen)
	}
	if !ap.Addr().Is4() {
		return netip.AddrPort{}, fmt.Errorf("DNS relay: listen %s is not an IPv4 endpoint", ap)
	}
	if ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() {
		return netip.AddrPort{}, fmt.Errorf("DNS relay: listen %s is not a concrete address", ap)
	}
	return ap, nil
}

// Addrs reports the endpoints actually bound, with the real port when the
// configuration asked for port 0.
func (s *DNSRelay) Addrs() []string { return append([]string(nil), s.addrs...) }

// Start runs the accept and read loops. It returns immediately. Both listen sets
// are read under the mutex that guards them, because ForceClose may take them
// away at any moment, including while this is running.
func (s *DNSRelay) Start() {
	if !s.started.CompareAndSwap(false, true) {
		return
	}
	log.Info().Strs("listen", s.addrs).Int("upstreams", len(s.cfg.Upstreams)).Msg("DNS relay starting")
	s.mu.Lock()
	listeners := append([]net.Listener(nil), s.listeners...)
	sockets := append([]*dnsRelaySocket(nil), s.sockets...)
	s.mu.Unlock()
	for _, ln := range listeners {
		go s.acceptLoop(ln)
	}
	for _, pc := range sockets {
		go s.readUDP(pc)
	}
}

// queued reports live client connections and requests in flight. Tests wait on
// it instead of sleeping.
func (s *DNSRelay) queued() (conns, inflight int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns), s.inflight
}

// Exchange runs one query for client through the SSH pools. It is the same
// request a UDP packet or a TCP frame is: a foreign client is refused before it
// can cost anything, one request slot and one Drain job cover its whole duration,
// and the bytes come from the answer path both transports use.
func (s *DNSRelay) Exchange(ctx context.Context, client netip.Addr, query []byte) ([]byte, error) {
	if !s.allowed(client) {
		return nil, fmt.Errorf("%w: client %s", errDNSRelayRefused, client)
	}
	if !s.admit(true) {
		return nil, errDNSRelayOverloaded
	}
	defer s.release(true)
	// ForceClose has to end this wait as well; the caller's context stays the
	// caller's own.
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.ctx, cancel)
	defer func() { stop(); cancel() }()
	// A transport limit belongs to the transport that set it, so this entry point
	// uses the DNS-over-TCP size and leaves truncation to its caller.
	return s.answer(ctx, client, query, dnsRelayMaxMessage)
}

// StopAccept refuses new work, closes the TCP listeners and wakes every client
// that is waiting silently. Accepted requests keep running: Drain waits for
// them, and until then the UDP sockets stay open for their answers.
func (s *DNSRelay) StopAccept() error {
	s.mu.Lock()
	first := !s.stopping
	s.stopping = true
	var idle []*dnsRelayClient
	if first {
		for rc := range s.conns {
			if rc.idle {
				idle = append(idle, rc)
			}
		}
	}
	s.finishIfDrainedLocked()
	s.mu.Unlock()

	for _, rc := range idle {
		_ = rc.conn.Close() // the handler exits with a read error and reports the job done
	}
	if !first {
		return nil
	}
	return s.closeListeners()
}

// Drain waits for the requests and connections accepted before StopAccept.
func (s *DNSRelay) Drain(ctx context.Context) error {
	select {
	case <-s.done:
		return nil
	default:
	}
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		select {
		case <-s.done:
			return nil
		default:
			return ctx.Err()
		}
	}
}

// ForceClose ends everything: the listeners, the UDP sockets, the client
// connections and the context every in-flight exchange runs on. A worker waiting
// on an SSH channel is cancelled rather than left to its deadline. With no
// accepted work left it also ends Drain, so a relay that is only half started
// does not sit in shutdown forever.
func (s *DNSRelay) ForceClose() {
	s.mu.Lock()
	s.stopping = true
	s.finishIfDrainedLocked()
	clients := make([]*dnsRelayClient, 0, len(s.conns))
	for rc := range s.conns {
		clients = append(clients, rc)
	}
	s.mu.Unlock()

	s.cancel()
	s.closeListeners()
	s.closeUDP()
	for _, rc := range clients {
		_ = rc.conn.Close()
	}
}

// closeListeners is idempotent: StopAccept, ForceClose and a shutdown that
// already failed all reach it.
func (s *DNSRelay) closeListeners() error {
	s.mu.Lock()
	var ln []net.Listener
	if s.bound {
		s.bound = false
		ln = s.listeners
	}
	s.mu.Unlock()
	var errs []error
	for _, l := range ln {
		if err := l.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *DNSRelay) closeUDP() {
	s.mu.Lock()
	pc := s.sockets
	s.sockets = nil
	s.mu.Unlock()
	for _, c := range pc {
		_ = c.Close()
	}
}

// closeBound releases a partially bound listen set.
func (s *DNSRelay) closeBound() {
	s.mu.Lock()
	ln, pc := s.listeners, s.sockets
	s.listeners, s.sockets = nil, nil
	s.bound = false
	s.mu.Unlock()
	for _, l := range ln {
		_ = l.Close()
	}
	for _, c := range pc {
		_ = c.Close()
	}
	s.cancel()
}

// finishIfDrainedLocked ends the drain. The UDP sockets are handed back first and
// Drain is reported afterwards, because the common shutdown calls ForceClose only
// when Drain failed: this is where a drained endpoint becomes reusable again.
// Work that still owes an answer keeps pending above zero, so its socket is never
// closed before that answer.
func (s *DNSRelay) finishIfDrainedLocked() {
	if !s.stopping || s.pending != 0 {
		return
	}
	s.doneOnce.Do(func() {
		for _, pc := range s.sockets {
			_ = pc.Close()
		}
		s.sockets = nil
		close(s.done)
	})
}

// admit takes one of the dnsRelayMaxInflight request slots. withJob also counts
// the work as a job Drain waits for: a UDP worker owns its whole lifetime,
// while a TCP connection is already counted once for all of its requests.
// Admission is the gate in front of every goroutine.
func (s *DNSRelay) admit(withJob bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping || s.inflight >= dnsRelayMaxInflight {
		return false
	}
	s.inflight++
	if withJob {
		s.pending++
	}
	return true
}

func (s *DNSRelay) release(withJob bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inflight--
	if withJob {
		s.pending--
		s.finishIfDrainedLocked()
	}
}

func (s *DNSRelay) allowed(client netip.Addr) bool {
	if !client.IsValid() {
		return false
	}
	client = client.Unmap().WithZone("")
	for _, p := range s.cfg.AllowedClients {
		// Contains is false across address families on purpose: an IPv4 client
		// never matches an IPv6 prefix, and the first release lists IPv4 only.
		if p.Masked().Contains(client) {
			return true
		}
	}
	return false
}

func (s *DNSRelay) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			stopping := s.stopping
			s.mu.Unlock()
			if !stopping {
				log.Error().Err(err).Msg("DNS relay accept failed")
			}
			return
		}
		rc, ok := s.registerClient(conn)
		if !ok {
			_ = conn.Close() // at the connection limit, already stopping, or not an allowed client
			continue
		}
		go s.serveTCP(rc)
	}
}

// registerClient counts a connection as a job before its handler starts.
func (s *DNSRelay) registerClient(conn net.Conn) (*dnsRelayClient, bool) {
	addr, ok := dnsRelayPeerAddr(conn.RemoteAddr())
	if !ok || !s.allowed(addr) {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping || len(s.conns) >= dnsRelayMaxConns {
		return nil, false
	}
	ctx, cancel := context.WithCancel(s.ctx)
	rc := &dnsRelayClient{conn: conn, addr: addr, ctx: ctx, cancel: cancel}
	s.conns[rc] = struct{}{}
	s.pending++
	return rc, true
}

func (s *DNSRelay) finishClient(rc *dnsRelayClient) {
	rc.cancel()
	_ = rc.conn.Close()
	s.mu.Lock()
	if _, live := s.conns[rc]; live {
		delete(s.conns, rc)
		s.pending--
	}
	s.finishIfDrainedLocked()
	s.mu.Unlock()
}

// markIdle records that rc is waiting for its next frame and reports whether
// the relay is already stopping. Together with StopAccept's scan under the same
// lock this leaves no window where a client that just went idle is left
// waiting out dnsRelayIdleTimeout.
func (s *DNSRelay) markIdle(rc *dnsRelayClient) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		return false
	}
	rc.idle = true
	return true
}

func (s *DNSRelay) clearIdle(rc *dnsRelayClient) {
	s.mu.Lock()
	rc.idle = false
	s.mu.Unlock()
}

// serveTCP answers one frame at a time, including frames that arrive while the
// previous answer is still being written. Nothing is queued: a second request
// on a connection waits for the first, and a request that cannot get a slot
// closes the connection instead of accumulating.
func (s *DNSRelay) serveTCP(rc *dnsRelayClient) {
	defer s.finishClient(rc)
	for {
		if !s.markIdle(rc) {
			return
		}
		if err := rc.conn.SetReadDeadline(time.Now().Add(dnsRelayIdleTimeout)); err != nil {
			return
		}
		var size [2]byte
		if _, err := io.ReadFull(rc.conn, size[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n < 12 || n > dnsRelayMaxMessage {
			log.Debug().Str("src", rc.addr.String()).Int("frame", n).Msg("DNS relay dropped a bad TCP frame")
			return
		}
		query := make([]byte, n)
		if _, err := io.ReadFull(rc.conn, query); err != nil {
			return
		}
		s.clearIdle(rc) // the request is complete now: StopAccept must not cut it

		if !s.admit(false) {
			log.Debug().Str("src", rc.addr.String()).Msg("DNS relay at its request limit, closing connection")
			return
		}
		// The slot is held until the answer is out, so a slow reader costs a
		// request slot for the dnsRelayReplyTimeout write deadline as well and
		// "requests in flight" means the whole exchange, as it does over UDP.
		leaseID := s.obs.assignment(rc.addr)
		func() {
			defer s.release(false)
			answer, err := s.answer(rc.ctx, rc.addr, query, dnsRelayMaxMessage)
			if err != nil {
				return // nothing to send, and answer reported why
			}
			if err := rc.conn.SetWriteDeadline(time.Now().Add(dnsRelayReplyTimeout)); err != nil {
				return
			}
			if _, err := rc.conn.Write(relayFrameOf(answer)); err != nil {
				return
			}
			// Only bytes the client actually got may become a hint.
			s.obs.observeAssignment(rc.addr, leaseID, query, answer, time.Now())
		}()
	}
}

// readUDP reads packets, copies them out of the shared buffer and only then
// admits a worker. Overload drops the packet; it never builds a queue. The buffer
// holds the largest payload an IPv4 datagram can carry, so a query is never cut
// and the resolver sees exactly what the client sent.
func (s *DNSRelay) readUDP(pc *dnsRelaySocket) {
	buf := make([]byte, dnsRelayMaxUDPRead)
	for {
		n, from, err := pc.ReadFromUDP(buf)
		if err != nil {
			return // the socket was closed by ForceClose or by the end of the drain
		}
		s.mu.Lock()
		stopping := s.stopping
		s.mu.Unlock()
		if stopping {
			return // new packets are refused; accepted work still has this socket open
		}
		if n == 0 {
			continue
		}
		// The same rule answer applies, checked here as well so a foreign source
		// costs neither a request slot nor a goroutine.
		client, ok := dnsRelayPeerAddr(from)
		if !ok || !s.allowed(client) {
			continue // silence, not a reply: no SSH open and no amplification
		}
		query := make([]byte, n)
		copy(query, buf[:n])
		if !s.admit(true) {
			continue
		}
		go s.serveUDPQuery(pc, from, client, s.obs.assignment(client), query)
	}
}

func (s *DNSRelay) serveUDPQuery(pc *dnsRelaySocket, from *net.UDPAddr, client netip.Addr, leaseID uint64, query []byte) {
	defer s.release(true)
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	answer, err := s.answer(ctx, client, query, dnsRelayUDPAnswerLimit(query))
	if err != nil {
		return // nothing to send, and answer reported why
	}
	if err := pc.writeAnswer(answer, from, time.Now().Add(dnsRelayReplyTimeout)); err != nil {
		return // the client stopped reading inside its own write deadline
	}
	s.obs.observeAssignment(client, leaseID, query, answer, time.Now())
}

func (s *DNSRelay) localAnswer(query []byte, question dnsmessage.Question, maxOut int) ([]byte, bool, error) {
	for _, record := range s.cfg.LocalRecords {
		if !strings.EqualFold(question.Name.String(), record.Name) {
			continue
		}
		if question.Type != dnsmessage.TypeA && question.Type != dnsmessage.TypeAAAA {
			continue
		}
		packet := dnsRelayBuildReply(query, dnsmessage.RCodeSuccess, false, maxOut)
		if len(packet) == 0 {
			return nil, true, errors.New("DNS relay: local response does not fit the client message limit")
		}
		if question.Type == dnsmessage.TypeAAAA {
			return packet, true, nil
		}
		var response dnsmessage.Message
		if err := response.Unpack(packet); err != nil {
			return nil, true, fmt.Errorf("DNS relay: decode local response: %w", err)
		}
		response.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{
				Name:  question.Name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			},
			Body: &dnsmessage.AResource{A: record.IPv4.As4()},
		}}
		packet, err := response.Pack()
		if err != nil {
			return nil, true, fmt.Errorf("DNS relay: pack local response: %w", err)
		}
		if len(packet) > maxOut {
			return nil, true, errors.New("DNS relay: local response exceeds the client message limit")
		}
		return packet, true, nil
	}
	return nil, false, nil
}

// answer is the one path that turns a client query into the bytes to send back.
// UDP, TCP and Exchange all come through it, so the allowed-clients rule and the
// SSH exchange exist once instead of per transport. Admission is deliberately not
// here: the entry point that created the request already decided about it, and
// this is what those entry points share.
//
// A complete resolver answer is forwarded without repacking; anything too big for
// the transport becomes a rebuilt TC reply, never the hidden full answer. Client
// problems get REFUSED, resolver problems SERVFAIL, and neither is faked as
// NXDOMAIN. An error means no bytes go out; answer is the only place that knows
// why, so it puts that reason in the log as well.
func (s *DNSRelay) answer(ctx context.Context, client netip.Addr, query []byte, maxOut int) ([]byte, error) {
	if !s.allowed(client) {
		return nil, fmt.Errorf("%w: client %s", errDNSRelayRefused, client)
	}
	question, _, err := dnsRelayCheckQuery(query)
	if err != nil {
		if !errors.Is(err, errDNSRelayRefused) {
			log.Debug().Err(err).Str("src", client.String()).Msg("DNS relay dropped an unreadable query")
			return nil, err
		}
		log.Debug().Err(err).Str("src", client.String()).Msg("DNS relay refused an unsupported query")
		return dnsRelayCheckedReply(dnsRelayBuildReply(query, dnsmessage.RCodeRefused, false, maxOut), maxOut)
	}
	if response, handled, localErr := s.localAnswer(query, question, maxOut); handled {
		if localErr != nil {
			log.Debug().Err(localErr).Str("src", client.String()).Msg("DNS relay local answer failed")
			return dnsRelayCheckedReply(dnsRelayBuildReply(query, dnsmessage.RCodeServerFailure, false, maxOut), maxOut)
		}
		return response, nil
	}
	resp, err := exchangeDNSRelay(ctx, s.cfg, s.d, client, query)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr // the client is gone or ForceClose ran: no answer to send
		}
		log.Debug().Err(err).Str("src", client.String()).Msg("DNS relay upstream failed")
		return dnsRelayCheckedReply(dnsRelayBuildReply(query, dnsmessage.RCodeServerFailure, false, maxOut), maxOut)
	}
	if len(resp) <= maxOut {
		return resp, nil
	}
	return dnsRelayCheckedReply(dnsRelayTruncatedReply(query, resp, maxOut), maxOut)
}

// dnsRelayCheckedReply refuses to hand back an empty answer: a reply the
// transport cannot hold is a failure to report, not a silent drop.
func dnsRelayCheckedReply(packet []byte, maxOut int) ([]byte, error) {
	if len(packet) == 0 {
		return nil, fmt.Errorf("DNS relay: a bare reply does not fit the %d byte limit", maxOut)
	}
	return packet, nil
}

// dnsRelayUDPAnswerLimit is the largest UDP answer for this query: the EDNS
// buffer the client advertised, at least 512 and never more than one jumbo
// frame.
func dnsRelayUDPAnswerLimit(query []byte) int {
	limit := dnsRelayMinUDPOut
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err == nil {
		if size, ok := dnsRelayQueryEDNSSize(&msg); ok && size > limit {
			limit = size
		}
	}
	if limit > dnsRelayMaxUDPOut {
		limit = dnsRelayMaxUDPOut
	}
	return limit
}

func dnsRelayQueryEDNSSize(msg *dnsmessage.Message) (int, bool) {
	for _, rr := range msg.Additionals {
		if rr.Header.Type == dnsmessage.TypeOPT {
			return int(rr.Header.Class), true
		}
	}
	return 0, false
}

// dnsRelayTruncatedReply rebuilds an answer that does not fit UDP: same ID,
// same question, TC set, no records from the answer nobody asked to see.
func dnsRelayTruncatedReply(query, full []byte, maxOut int) []byte {
	rcode := dnsmessage.RCodeSuccess
	var msg dnsmessage.Message
	if err := msg.Unpack(full); err == nil {
		rcode = msg.RCode
	}
	return dnsRelayBuildReply(query, rcode, true, maxOut)
}

// dnsRelayBuildReply answers query with rcode, keeping its ID, question and
// EDNS request. AD is never set: this relay does not assert anything about
// DNSSEC. A reply that still does not fit is not sent at all.
func dnsRelayBuildReply(query []byte, rcode dnsmessage.RCode, truncated bool, maxOut int) []byte {
	var q dnsmessage.Message
	if err := q.Unpack(query); err != nil || len(q.Questions) == 0 {
		return nil
	}
	resp := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 q.ID,
			Response:           true,
			OpCode:             q.OpCode,
			RecursionDesired:   q.RecursionDesired,
			RecursionAvailable: true,
			CheckingDisabled:   q.CheckingDisabled,
			Truncated:          truncated,
			RCode:              rcode,
		},
		Questions: q.Questions,
	}
	if size, ok := dnsRelayQueryEDNSSize(&q); ok {
		// The reply advertises the client's own window, capped below the largest
		// answer we are willing to put on the wire.
		advertised := min(max(size, dnsRelayMinUDPOut), dnsRelayMaxUDPOut-dnsRelayEDNSHeadroom)
		var h dnsmessage.ResourceHeader
		if err := h.SetEDNS0(advertised, 0, false); err == nil {
			resp.Additionals = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.OPTResource{}}}
		}
	}
	packet, err := resp.Pack()
	if err != nil || len(packet) > maxOut {
		return nil
	}
	return packet
}

// relayFrameOf prefixes one message with its two-byte DNS-over-TCP length.
func relayFrameOf(packet []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
}

// dnsRelayPeerAddr reads a transport address as a netip.Addr, with IPv4-in-IPv6
// and zones normalized the way DNSObservations expects.
func dnsRelayPeerAddr(a net.Addr) (netip.Addr, bool) {
	var ip net.IP
	switch v := a.(type) {
	case *net.TCPAddr:
		ip = v.IP
	case *net.UDPAddr:
		ip = v.IP
	default:
		host, _, err := net.SplitHostPort(a.String())
		if err != nil {
			return netip.Addr{}, false
		}
		ip = net.ParseIP(host)
	}
	if ip == nil {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}
