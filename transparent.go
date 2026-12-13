package main

// The transparent TCP entry: access policy, name selection, the pinned open
// and the relay. The listener side (IP_TRANSPARENT, the original destination
// in LocalAddr, the both-endpoints ownership key) is T2's; the bounded
// ClientHello read is T1's; OpenPinned is C3's and the name hint is D4's
// DNSObservations. This file only joins them, and the joining is the policy:
//
//   - a flow is allowed only from AllowedClients and only toward a destination
//     that is IPv4 and outside the private, multicast, reserved, own-interface
//     and operator-denied networks; the check runs before any byte is read and
//     before any dial, and a name grants no exception;
//   - SNI, then exactly one fresh DNS observation of this client for this
//     destination, then no name: the name selects the route and names the
//     access log, never the address;
//   - the connection is opened with OpenPinned at the original destination and
//     the sniffed prefix is relayed to it exactly once;
//   - the relay half-closes like CONNECT, and quotas belong to the Opener:
//     closing the upstream, on every exit path, returns them. Cancelling the
//     flow closes that upstream by itself, because a write already heading to
//     the target is not interrupted by the client socket going away.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"
)

// transparentMaxConns is the one connection limit shared by all listeners of
// one TransparentServer. Every flow may buffer a 64 KiB sniff prefix before
// its route is even known, so an unbounded accept burst would become
// unbounded memory; over the limit a connection is closed at once, without
// being read, queued or dialed toward.
const transparentMaxConns = 256

var (
	transparentMulticast = netip.MustParsePrefix("224.0.0.0/4")
	transparentReserved  = netip.MustParsePrefix("240.0.0.0/4")
)

// TransparentConfig is the entry's own policy: where it listens, which
// internal clients may use it, and which destinations the operator denies
// explicitly (management networks are never implied from here).
type TransparentConfig struct {
	Listen             []string
	AllowedClients     []netip.Prefix
	DeniedDestinations []netip.Prefix
}

// TransparentServer accepts intercepted TCP flows and moves each one to its
// original destination, directly or through the SSH pools, per the shared
// classifier.
type TransparentServer struct {
	cfg     TransparentConfig
	opener  *Opener
	obs     *DNSObservations
	clients *clientRegistry
	limiter *connLimiter

	// ownNetworks is taken from the host interfaces at construction. An
	// interface address appearing or disappearing means the network setup
	// changed under the entry: that needs a restart, not a hot reload.
	ownNetworks []netip.Prefix
	// denied is cfg.DeniedDestinations plus the classifier's private ranges;
	// RuleEngine.private never changes after NewRuleEngine, so this snapshot
	// stays true for the process lifetime.
	denied []netip.Prefix

	// The sniff bound is copied at construction from the process defaults;
	// a server never widens it.
	sniffTimeout time.Duration
	sniffMaxRead int

	mu        sync.Mutex
	stopping  bool
	listeners []net.Listener
}

// NewTransparentServer validates the whole configuration before returning:
// an entry that could only ever refuse everything must not start.
func NewTransparentServer(cfg TransparentConfig, opener *Opener, observations *DNSObservations) (*TransparentServer, error) {
	switch {
	case opener == nil:
		return nil, errors.New("transparent entry: no opener")
	case len(cfg.Listen) == 0:
		return nil, errors.New("transparent entry: no listen address")
	case len(cfg.AllowedClients) == 0:
		return nil, errors.New("transparent entry: allowed_clients is empty, every flow would be refused")
	}
	for _, listen := range cfg.Listen {
		host, port, err := net.SplitHostPort(listen)
		if err != nil {
			return nil, fmt.Errorf("transparent listen %q: %w", listen, err)
		}
		if host != "" {
			addr, err := netip.ParseAddr(host)
			if err != nil || !addr.Is4() {
				return nil, fmt.Errorf("transparent listen %q: host must be an IPv4 literal or unspecified, got %q", listen, host)
			}
		}
		p, err := strconv.Atoi(port)
		if err != nil || validatePort(p) != nil {
			return nil, fmt.Errorf("transparent listen %q: bad port", listen)
		}
	}
	for _, p := range cfg.AllowedClients {
		// The rule decides per flow, so a prefix that restricts nothing has
		// to fail here instead of quietly serving the world.
		if !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 || p.Addr().IsUnspecified() {
			return nil, fmt.Errorf("transparent entry: allowed_clients %s is not a restricted IPv4 prefix", p)
		}
	}
	for _, p := range cfg.DeniedDestinations {
		if !p.IsValid() || !p.Addr().Is4() {
			return nil, fmt.Errorf("transparent entry: denied_destinations %s is not an IPv4 network", p)
		}
	}
	// Failing to enumerate the own networks must not degrade into an entry
	// that cannot refuse its own gateway.
	own, err := interfaceNetworks()
	if err != nil {
		return nil, fmt.Errorf("transparent entry: own networks: %w", err)
	}
	denied := make([]netip.Prefix, 0, len(cfg.DeniedDestinations)+len(opener.rules.private))
	denied = append(denied, cfg.DeniedDestinations...)
	denied = append(denied, opener.rules.private...)
	return &TransparentServer{
		cfg:          cfg,
		opener:       opener,
		obs:          observations,
		clients:      newClientRegistry(),
		limiter:      newConnLimiter(transparentMaxConns),
		ownNetworks:  own,
		denied:       denied,
		sniffTimeout: sniffHelloTimeout,
		sniffMaxRead: sniffHelloMaxRead,
	}, nil
}

// interfaceNetworks lists the IPv4 networks of this host's interfaces, so a
// flow addressed at the gateway itself is refused as an own destination.
func interfaceNetworks() ([]netip.Prefix, error) {
	raw, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, a := range raw {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipn.IP.To4()
		if ip == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		bits := 32 // a point-to-point or missing mask still denies this exact address
		if ones, _ := ipn.Mask.Size(); ones > 0 {
			bits = ones
		}
		out = append(out, netip.PrefixFrom(addr, bits).Masked())
	}
	if len(out) == 0 {
		return nil, errors.New("no IPv4 interface addresses found")
	}
	return out, nil
}

// Start opens every configured transparent listener synchronously and only
// then reports success: the caller must not say "ready" before it returns
// nil. A refused socket - no IP_TRANSPARENT on this platform, no privilege
// for the socket option, a port already taken - ends the attempt, and every
// socket opened during it is closed again before the error comes back. A
// half-started entry is a routing hole (some intercepted destinations reach
// no listener), so it is a startup error, never a warning next to a ready
// process.
func (s *TransparentServer) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		return errors.New("transparent entry: already stopped")
	}
	opened := make([]net.Listener, 0, len(s.cfg.Listen))
	for _, address := range s.cfg.Listen {
		ln, err := listenTransparentTCP(address)
		if err != nil {
			for _, open := range opened {
				_ = open.Close()
			}
			return err
		}
		opened = append(opened, ln)
	}
	for _, ln := range opened {
		log.Info().Str("listen", ln.Addr().String()).Msg("transparent TCP entry listening")
		go s.serve(ln)
	}
	return nil
}

// serve owns one listener's accept loop: shared limit, keepalive, resilience
// and per-flow ownership under the both-endpoints key. The order of the
// wrappers is the proxies' order: a connection over the limit is refused
// before it is registered or read.
func (s *TransparentServer) serve(raw net.Listener) {
	ln := &clientListener{
		Listener: limitConns(&resilientListener{Listener: keepAliveListener{Listener: raw}}, s.limiter),
		clients:  s.clients,
		key:      transparentConnKey,
	}
	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		_ = ln.Close()
		return
	}
	s.listeners = append(s.listeners, ln)
	s.mu.Unlock()

	for {
		c, err := ln.Accept()
		if err != nil {
			return // closed underneath or StopAccept: terminal for this entry
		}
		go s.handleConn(c.(*clientConn))
	}
}

// StopAccept stops admitting flows and closes the listeners. Flows accepted
// before the stop relay on, like CONNECT tunnels, until Drain or ForceClose.
func (s *TransparentServer) StopAccept() error {
	s.clients.stop()
	s.mu.Lock()
	s.stopping = true
	listeners := s.listeners
	s.listeners = nil
	s.mu.Unlock()
	var firstErr error
	for _, ln := range listeners {
		if err := ln.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Drain waits for the flows accepted before StopAccept.
func (s *TransparentServer) Drain(ctx context.Context) error { return s.clients.drain(ctx) }

// ForceClose ends every owned flow now: the registry closes the client socket,
// which cancels its context. That cancels a sniff or a dial in progress, ends
// both copies of an established relay and closes the upstream of a flow that
// already opened one - the only thing that reaches a write blocked toward the
// target. Closing the upstream is what returns its lease, once.
func (s *TransparentServer) ForceClose() { s.clients.forceClose() }

// handleConn runs one intercepted flow: policy, name decision, pinned open,
// relay. The flow is owned by the registry, so its context is the cancellation
// signal for everything started here.
func (s *TransparentServer) handleConn(c *clientConn) {
	defer c.finish()

	src, ok := transparentAddrPort(c.RemoteAddr())
	if !ok || !s.clientAllowed(src.Addr()) {
		log.Debug().Str("proto", "transparent").Str("src", c.RemoteAddr().String()).
			Msg("transparent: flow refused, source is not an allowed client")
		return
	}
	dst, ok := transparentAddrPort(c.LocalAddr())
	if !ok {
		log.Debug().Str("proto", "transparent").Str("src", src.String()).
			Msg("transparent: flow refused, no original destination on the socket")
		return
	}
	if err := checkTransparentDestination(dst, s.ownNetworks, s.denied); err != nil {
		log.Debug().Err(err).Str("proto", "transparent").Str("src", src.String()).
			Msg("transparent: destination refused before any read or dial")
		return
	}

	info, err := sniffTLSHello(c, s.sniffTimeout, s.sniffMaxRead)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		// A FIN ends only the request. Replay the prefix and let the normal
		// relay forward FIN while keeping the response direction open.
		info.Reason = reasonNonTLS
	} else if err != nil {
		log.Debug().Err(err).Str("proto", "transparent").Str("src", src.String()).
			Msg("transparent: flow ended during the sniff")
		return
	}

	name, source, dnsReason, didLookup := s.chooseName(src.Addr(), dst, info)
	host := name
	if host == "" {
		host = dst.Addr().String()
	}
	ci := connInfo{id: nextConnID(), proto: "transparent", src: src.String(), host: host,
		port: int(dst.Port()), family: s.opener.family}
	ev := log.Debug().Uint64("conn_id", ci.id).Str("dst", dst.String()).
		Str("sni_reason", info.Reason).Str("name_source", nameSourceTag(source))
	if didLookup {
		ev = ev.Str("dns_reason", dnsReason)
	}
	ev.Msg("transparent name decided")

	upstream, dialedIP, route, reason, err := s.opener.OpenPinned(c.ctx, src.String(), "transparent", dst, name, source)
	ci.dst, ci.route, ci.reason = dialedIP, route, reason
	if err != nil {
		ci.logFailure("dial_error", err)
		return
	}
	// The shared relay counts one read from upstream as delivered downstream
	// and merges both directions into one error, so the phone pattern - whole
	// page taken, then the client socket reset - lands in the log as
	// relay_error with bytes the client never failed to receive. This entry
	// keeps its own outcome instead: bytes_down is what the write to the
	// client accepted, and every copy failure is named by the side it
	// happened on. An upstream error stays relay_error; a client that went
	// away first is client_closed.
	out := &transparentOutcome{}
	lc := &logConn{
		Conn:         upstream,
		t0:           time.Now(),
		connInfo:     ci,
		clientGone:   out.clientGone.Load,
		downOverride: out.delivered.Load,
	}
	defer lc.Close()
	// From here the upstream belongs to the flow's cancellation and not only to
	// this handler: the client socket going away never interrupts a write that
	// is already heading to the target, so without this a target that stops
	// reading would hold the flow, its lease and its connection slot. Closing
	// lc.Conn rather than lc hands the lease back on the Close that arrives
	// first and leaves the final access counters to the deferred lc.Close.
	stopCancel := context.AfterFunc(c.ctx, func() { _ = lc.Conn.Close() })
	defer stopCancel()
	if err := c.ctx.Err(); err != nil {
		// Forced shutdown landed while the upstream was opening: hand the
		// flow back so its quota leaves now.
		lc.recordError(err)
		return
	}

	results := make(chan transparentSideErr, 2)
	go func() {
		// The sniffed bytes are the first bytes of the flow the client really
		// sent, so they go out ahead of the stream and exactly once; the copy
		// ends on a short write instead of losing what is left of it. Writing
		// them in the copy that owns the write side, rather than here, keeps a
		// target that stops reading from blocking the handler: only this
		// goroutine waits, and the cancellation above is what ends it.
		_, readErr, writeErr := transparentCopy(lc, io.MultiReader(bytes.NewReader(info.Prefix), c))
		// This copy reads the client and writes the target: a failed write is
		// the upstream's side breaking, a failed read is the client's.
		upstreamErr, clientErr := writeErr, readErr
		if readErr == nil && writeErr == nil {
			upstreamErr = lc.CloseWrite()
		}
		results <- transparentSideErr{clientErr: clientErr, upstreamErr: upstreamErr}
	}()
	go func() {
		written, readErr, writeErr := transparentCopy(c, lc)
		out.delivered.Add(written)
		// The mirror copy: a failed read is the upstream's, a failed write -
		// including the final half-close onto a reset socket - is the
		// client's.
		upstreamErr, clientErr := readErr, writeErr
		if readErr == nil && writeErr == nil {
			clientErr = c.CloseWrite()
		}
		results <- transparentSideErr{clientErr: clientErr, upstreamErr: upstreamErr}
	}()
	for range 2 {
		side := <-results
		if relayErr(side.upstreamErr) {
			lc.recordError(side.upstreamErr)
		}
		if relayErr(side.clientErr) {
			out.clientGone.Store(true)
		}
		// Any copy that ended with an error ends the whole flow now, even an
		// error too small for the log (the client socket closing under a
		// pending Read): the other direction is only guaranteed to finish
		// once the sockets go away, and the final access counters are written
		// by the deferred lc.Close, after both copies have finished.
		if side.clientErr != nil || side.upstreamErr != nil {
			c.Close()
			lc.Conn.Close()
		}
	}
}

// transparentOutcome is the entry's own verdict on how a relay ended: what
// the client really received, and whether the client's side went away while
// the upstream stayed whole. Both feed the logConn overrides, where an
// upstream error still outranks client_closed as relay_error.
type transparentOutcome struct {
	delivered  atomic.Int64
	clientGone atomic.Bool
}

// transparentSideErr separates a relay failure by the side of the flow it
// happened on; io.Copy cannot, because one error stands for both directions.
type transparentSideErr struct {
	clientErr, upstreamErr error
}

// transparentCopy moves src into dst like io.Copy, but reports the two facts
// the shared loop loses: how many bytes the write side accepted, and whether
// the failure came from reading the source or from writing the destination.
// io.EOF ends the copy cleanly, like io.Copy.
func transparentCopy(dst io.Writer, src io.Reader) (written int64, readErr, writeErr error) {
	buf := make([]byte, 32*1024)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			w, werr := dst.Write(buf[:n])
			written += int64(w)
			if werr != nil {
				return written, nil, werr
			}
			if w < n {
				return written, nil, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				rerr = nil
			}
			return written, rerr, nil
		}
	}
}

// chooseName picks the name for the route decision: an open SNI first,
// otherwise exactly one live DNS observation of this client for this
// destination, otherwise no name at all. An ECH outer name is never used;
// the reason a name is missing is reported alongside, never as a route.
func (s *TransparentServer) chooseName(client netip.Addr, dst netip.AddrPort, info TLSHelloInfo) (string, NameSource, string, bool) {
	if info.Reason == reasonSNI && info.Name != "" {
		return info.Name, NameSNI, "", false
	}
	name, reason := s.obs.Lookup(client, dst.Addr(), time.Now())
	if name != "" {
		return name, NameDNS, reason, true
	}
	return "", NameNone, reason, true
}

func nameSourceTag(source NameSource) string {
	switch source {
	case NameSNI:
		return "sni"
	case NameDNS:
		return "dns"
	default:
		return "none"
	}
}

// clientAllowed is strict about the family: a transparent entry for IPv4
// never serves an address it cannot express in its own prefixes.
func (s *TransparentServer) clientAllowed(src netip.Addr) bool {
	if !src.Is4() {
		return false
	}
	for _, p := range s.cfg.AllowedClients {
		if p.Contains(src) {
			return true
		}
	}
	return false
}

// checkTransparentDestination is the destination policy of the entry: strict
// IPv4, a real service port, and nothing that belongs to the gateway itself,
// to the private ranges, to multicast or reserved space, or to the networks
// the operator denied. No name is even in scope here, so no name can exempt
// anything.
func checkTransparentDestination(dst netip.AddrPort, ownNetworks, denied []netip.Prefix) error {
	if !dst.IsValid() {
		return errors.New("no original destination address on the socket")
	}
	if dst.Port() == 0 {
		return fmt.Errorf("destination %s: port 0 is not a service", dst.Addr())
	}
	addr := dst.Addr().Unmap().WithZone("")
	if !addr.Is4() {
		return fmt.Errorf("destination %s: the transparent entry serves IPv4 only", dst.Addr())
	}
	if transparentMulticast.Contains(addr) {
		return fmt.Errorf("destination %s: multicast is not a proxied destination", addr)
	}
	if transparentReserved.Contains(addr) {
		return fmt.Errorf("destination %s: reserved address space is not a proxied destination", addr)
	}
	for _, p := range ownNetworks {
		if p.Contains(addr) {
			return fmt.Errorf("destination %s belongs to this gateway (%s)", addr, p)
		}
	}
	for _, p := range denied {
		if p.Contains(addr) {
			return fmt.Errorf("destination %s is denied (%s)", addr, p)
		}
	}
	return nil
}

// transparentAddrPort reads a socket endpoint as a netip.AddrPort without a
// zone: the entry works in plain IPv4 numbers.
func transparentAddrPort(a net.Addr) (netip.AddrPort, bool) {
	tcp, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	addr, ok := netip.AddrFromSlice(tcp.IP)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap().WithZone(""), uint16(tcp.Port)), true
}
