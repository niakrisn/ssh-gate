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

	"golang.org/x/net/dns/dnsmessage"
)

// DNSLocalRecord is an exact DNS name answered directly by the VPN relay.
type DNSLocalRecord struct {
	Name string
	IPv4 netip.Addr
}

// DNSRelayConfig carries the explicit settings of the SSH DNS entry point.
// Upstreams are literal IP:port pairs on purpose: the relay never resolves a
// name locally, so a typo cannot quietly turn the host into a local stub or
// send the exchange through the system resolver. LocalRecords are the only
// names answered without an upstream. Listen and AllowedClients belong to the
// same contract but are consumed by the UDP/TCP server (D2); the exchange
// itself reads Upstreams, LocalRecords, HashKey and MaxAttempts.
type DNSRelayConfig struct {
	Listen         []string
	AllowedClients []netip.Prefix
	Upstreams      []netip.AddrPort
	LocalRecords   []DNSLocalRecord
	HashKey        string
	MaxAttempts    int
}

func normalizeDNSLocalRecords(records []DNSLocalRecord, allowed []netip.Prefix) ([]DNSLocalRecord, error) {
	if len(records) == 0 {
		return nil, nil
	}
	normalized := make([]DNSLocalRecord, 0, len(records))
	seen := make(map[string]struct{}, len(records))
	for i, record := range records {
		name, err := normalizeDNSLocalName(record.Name)
		if err != nil {
			return nil, fmt.Errorf("dns.relay.local_records[%d].name: %w", i, err)
		}
		if _, ok := seen[name]; ok {
			return nil, fmt.Errorf("dns.relay.local_records[%d].name %q is duplicated", i, name)
		}
		seen[name] = struct{}{}

		if !record.IPv4.IsValid() || !record.IPv4.Is4() {
			return nil, fmt.Errorf("dns.relay.local_records[%d].ipv4 must be an IPv4 address", i)
		}
		inPool := false
		for _, prefix := range allowed {
			if prefix.Contains(record.IPv4) {
				inPool = true
				break
			}
		}
		if !inPool {
			return nil, fmt.Errorf("dns.relay.local_records[%d].ipv4 %s is outside the VPN client pool", i, record.IPv4)
		}
		normalized = append(normalized, DNSLocalRecord{Name: name, IPv4: record.IPv4})
	}
	return normalized, nil
}

func normalizeDNSLocalName(name string) (string, error) {
	if name == "" || strings.TrimSpace(name) != name || strings.ContainsAny(name, "*\t\r\n") {
		return "", errors.New("must be a non-empty DNS name without whitespace or wildcards")
	}
	name = strings.ToLower(name)
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return "", errors.New("root name is not allowed")
	}
	if len(name) > 253 {
		return "", errors.New("DNS name exceeds 253 characters")
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid DNS name label")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", errors.New("invalid DNS name character")
			}
		}
	}
	fqdn := name + "."
	parsed, err := dnsmessage.NewName(fqdn)
	if err != nil {
		return "", fmt.Errorf("invalid DNS name: %w", err)
	}
	return parsed.String(), nil
}

const (
	// dnsRelayMaxMessage is the DNS-over-TCP limit: one 2-byte length prefix.
	dnsRelayMaxMessage = 65535
	// dnsRelayDeadline bounds the whole exchange - every dial, write and
	// read - like a tunnel resolver round in dns.go.
	dnsRelayDeadline = tunnelLookupTimeout
	// dnsRelayDefaultAttempts matches the Opener default when config omits it.
	dnsRelayDefaultAttempts = 3
)

// Multi-message or stateful transfer types have no place on one DNS-over-TCP
// exchange; they are refused with an error, not faked with an empty answer.
const (
	dnsRelayTypeIXFR  dnsmessage.Type = 251
	dnsRelayTypeAXFR  dnsmessage.Type = 252
	dnsRelayTypeMAILB dnsmessage.Type = 253
	dnsRelayTypeMAILA dnsmessage.Type = 254
)

var errDNSRelayRefused = errors.New("DNS relay refused the operation")

// dnsRelayCheckQuery validates the client query before any SSH open: one
// question, opcode QUERY, and none of the multi-message/stateful types.
func dnsRelayCheckQuery(query []byte) (dnsmessage.Question, uint16, error) {
	if len(query) < 12 || len(query) > dnsRelayMaxMessage {
		return dnsmessage.Question{}, 0, fmt.Errorf("%w: query length %d", errDNSRelayRefused, len(query))
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil {
		return dnsmessage.Question{}, 0, fmt.Errorf("invalid DNS query: %w", err)
	}
	if msg.Response {
		return dnsmessage.Question{}, 0, errors.New("DNS relay input is a response, not a query")
	}
	if msg.OpCode != 0 {
		return dnsmessage.Question{}, 0, fmt.Errorf("%w: opcode %d", errDNSRelayRefused, msg.OpCode)
	}
	if len(msg.Questions) != 1 {
		return dnsmessage.Question{}, 0, fmt.Errorf("%w: %d questions, want 1", errDNSRelayRefused, len(msg.Questions))
	}
	q := msg.Questions[0]
	switch q.Type {
	case dnsRelayTypeAXFR, dnsRelayTypeIXFR, dnsRelayTypeMAILA, dnsRelayTypeMAILB:
		return dnsmessage.Question{}, 0, fmt.Errorf("%w: qtype %d", errDNSRelayRefused, uint16(q.Type))
	}
	return q, msg.ID, nil
}

// exchangeDNSRelay runs one complete DNS-over-TCP exchange over an SSH
// direct-tcpip channel to a configured IP:port resolver. It is the only path
// this entry point uses: no local resolver, no cache synthesis, and a valid
// answer - including NXDOMAIN or SERVFAIL - is returned as-is instead of
// shopping for a "better" server. The response bytes are returned unpacked
// and unrepacked; the caller (D2) decides transport to the client.
//
// Attempts are bounded: ranked available pools x configured upstreams in
// order, one shared 3 s deadline, and the same sshOpenBudget the sshDialer
// itself charges per real channel open. The loop must not charge that budget
// again for an open the dialer already paid for. A service-quota rejection
// fails immediately without trying anything else. Cancellation closes the
// channel as in dnsServerLookup.
func exchangeDNSRelay(ctx context.Context, cfg DNSRelayConfig, d dialer, client netip.Addr, query []byte) ([]byte, error) {
	question, id, err := dnsRelayCheckQuery(query)
	if err != nil {
		return nil, err
	}
	if d == nil || len(cfg.Upstreams) == 0 {
		return nil, errors.New("DNS relay: no dialer or no IP upstream configured")
	}
	maxAttempts := cfg.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = dnsRelayDefaultAttempts
	}
	ctx, cancel := context.WithTimeout(ctx, dnsRelayDeadline)
	defer cancel()
	openBudget := &sshOpenBudget{limit: int64(maxAttempts)}

	type relayTarget struct {
		via  dialer
		addr netip.AddrPort
	}
	var targets []relayTarget
	if set, ok := d.(*sshDialerSet); ok {
		// Ranked, health-filtered pools; upstreams stay in configuration
		// order inside each pool.
		for _, pool := range set.rankedPools(client.String(), question.Name.String(), cfg.HashKey) {
			for _, up := range cfg.Upstreams {
				targets = append(targets, relayTarget{via: pool, addr: up})
			}
		}
	} else {
		// Single dialer (tests, future embedded use): same exchange, no pool.
		fallback := dialerForContext(ctx, d)
		for _, up := range cfg.Upstreams {
			targets = append(targets, relayTarget{via: fallback, addr: up})
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w: no eligible SSH server for DNS relay", errUnreachable)
	}

	var last error
	for _, t := range targets {
		if err := ctx.Err(); err != nil {
			last = err
			break
		}
		if openBudget.remaining() == 0 {
			last = errSSHOpenBudgetExhausted
			break
		}
		dialCtx := context.WithValue(contextWithDialer(ctxWithNoTrack(ctx), t.via), sshOpenBudgetKey{}, openBudget)
		conn, err := t.via.DialContext(dialCtx, "tcp", t.addr.String())
		if err != nil {
			if sshQuotaExhausted(err) {
				return nil, err // service quota full: refuse now, no retry
			}
			last = fmt.Errorf("%w: %w", errUnreachable, err)
			if errors.Is(err, errSSHOpenBudgetExhausted) {
				break
			}
			continue
		}
		resp, err := dnsRelayExchangeOn(ctx, conn, query, question, id)
		if err == nil {
			return resp, nil
		}
		last = err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr // caller cancel or the shared 3 s deadline wins
	}
	if last == nil {
		last = errSSHOpenBudgetExhausted
	}
	return nil, last
}

// dnsRelayExchangeOn writes one query frame, reads one response frame with
// io.ReadFull, validates it and returns the raw bytes. A write that reports
// fewer bytes than the frame is an error even without an error value.
// Cancelling ctx closes the channel immediately.
func dnsRelayExchangeOn(ctx context.Context, conn net.Conn, query []byte, want dnsmessage.Question, id uint16) ([]byte, error) {
	stopClose := context.AfterFunc(ctx, func() { conn.Close() })
	defer func() { stopClose(); conn.Close() }()

	frame := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	frame = append(frame, query...)
	if n, err := conn.Write(frame); err != nil || n != len(frame) {
		if err == nil {
			return nil, fmt.Errorf("DNS relay: partial query write %d of %d bytes", n, len(frame))
		}
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n < 12 {
		return nil, fmt.Errorf("DNS relay: response frame too short: %d", n)
	}
	packet := make([]byte, n)
	if _, err := io.ReadFull(conn, packet); err != nil {
		return nil, err
	}
	if err := dnsRelayCheckAnswer(packet, want, id); err != nil {
		return nil, err
	}
	return packet, nil
}

// dnsRelayCheckAnswer verifies QR, opcode, ID and the single question
// (name case-insensitively, class, type) before the raw response is kept.
// Any RCode is a legitimate final answer; TC on TCP is a protocol error.
func dnsRelayCheckAnswer(packet []byte, want dnsmessage.Question, id uint16) error {
	var msg dnsmessage.Message
	if err := msg.Unpack(packet); err != nil {
		return fmt.Errorf("invalid DNS response: %w", err)
	}
	if !msg.Response || msg.OpCode != 0 || msg.Truncated {
		return errors.New("DNS relay: invalid response header")
	}
	if msg.ID != id {
		return fmt.Errorf("DNS relay: response ID %d does not match query ID %d", msg.ID, id)
	}
	if len(msg.Questions) != 1 {
		return fmt.Errorf("DNS relay: response has %d questions, want 1", len(msg.Questions))
	}
	got := msg.Questions[0]
	if got.Type != want.Type || got.Class != want.Class || !strings.EqualFold(got.Name.String(), want.Name.String()) {
		return errors.New("DNS relay: response question does not match query")
	}
	return nil
}
