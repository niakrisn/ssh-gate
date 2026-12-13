package dns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"ssh-gate/internal/upstream"
)

const (
	minUDPReply = 512
	maxUDPReply = 1232
)

// Keep the original question and the client's advertised EDNS window when
// building local, error and truncated responses. Never copy DNSSEC claims.
func relayResponse(q *dnsmessage.Message, udp bool) (dnsmessage.Message, int) {
	m := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID: q.ID, Response: true, OpCode: q.OpCode,
			RecursionDesired: q.RecursionDesired, RecursionAvailable: true,
			CheckingDisabled: q.CheckingDisabled,
		},
		Questions: q.Questions,
	}
	limit := minUDPReply
	for _, rr := range q.Additionals {
		if rr.Header.Type != dnsmessage.TypeOPT {
			continue
		}
		limit = min(max(int(rr.Header.Class), minUDPReply), maxUDPReply)
		var h dnsmessage.ResourceHeader
		if h.SetEDNS0(limit, 0, false) == nil {
			m.Additionals = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.OPTResource{}}}
		}
		break
	}
	if !udp {
		limit = 65535
	}
	return m, limit
}

func (s *relay) localAnswer(m *dnsmessage.Message) bool {
	q := m.Questions[0]
	if q.Class != dnsmessage.ClassINET || q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA {
		return false
	}
	name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	ips := s.cfg.Records[name]
	vpn := s.cfg.VPN
	if s.cfg.Pool.IsValid() && vpn.StatsHost != "" && name == vpn.StatsHost {
		ips = []netip.Addr{vpn.Gateway}
	}
	if len(ips) == 0 {
		return false
	}
	// Local records are IPv4 only. An AAAA question gets NODATA.
	if q.Type == dnsmessage.TypeA {
		for _, ip := range ips {
			if !ip.Is4() {
				m.Answers = nil
				m.RCode = dnsmessage.RCodeServerFailure
				break
			}
			m.Answers = append(m.Answers, dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: 60},
				Body:   &dnsmessage.AResource{A: ip.As4()},
			})
		}
	}
	return true
}

func (s *relay) answer(ctx context.Context, client netip.Addr, query []byte, udp bool) []byte {
	var q dnsmessage.Message
	if q.Unpack(query) != nil || q.Response || len(q.Questions) == 0 {
		return nil
	}
	m, limit := relayResponse(&q, udp)
	kind := q.Questions[0].Type
	switch {
	case q.OpCode != 0 || len(q.Questions) != 1 || kind >= 251 && kind <= 254:
		// IXFR, AXFR, MAILB and MAILA do not fit one request/response.
		m.RCode = dnsmessage.RCodeRefused
	case !s.localAnswer(&m):
		reply, rcode := s.exchange(ctx, client, query, q.Questions[0], q.ID)
		if reply != nil {
			if len(reply) <= limit {
				return reply
			}
			m.Truncated = true
		}
		m.RCode = rcode
	}
	packet, err := m.Pack()
	if err == nil && len(packet) > limit && len(m.Answers) > 0 {
		m.Answers = nil
		m.Truncated = true
		packet, err = m.Pack()
	}
	if err != nil || len(packet) > limit {
		return nil
	}
	return packet
}

// The relay forwards one complete wire query. It does not use address
// lookups, cache entries or the system resolver as a fallback.
func (s *relay) exchange(ctx context.Context, client netip.Addr, query []byte, question dnsmessage.Question, id uint16) ([]byte, dnsmessage.RCode) {
	key := upstream.Key{Client: client, Destination: question.Name.String()}
	path, err := s.pool.Pick(s.cfg.DNSUpstream, key, nil)
	if err != nil {
		return nil, dnsmessage.RCodeServerFailure
	}
	attempts, timeout := path.Limits()
	if attempts <= 0 {
		attempts = 3
	}
	if timeout <= 0 || timeout > 3*time.Second {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r := s.registry
	defer context.AfterFunc(r.ctx, cancel)()
	var tried []string
	for err == nil && attempts > 0 && ctx.Err() == nil && r.ctx.Err() == nil {
		scope := path.Scope()
		cfg := r.resolvers[scope.Resolver]
		if path.Direct() || cfg.Type != "tcp" {
			break
		}
		for _, server := range cfg.Servers {
			if attempts == 0 || ctx.Err() != nil {
				break
			}
			addr, err := netip.ParseAddrPort(server)
			if err != nil || !addr.Addr().Is4() || addr.Addr().IsUnspecified() || addr.Port() == 0 {
				return nil, dnsmessage.RCodeServerFailure
			}
			ep := endpoint{scope, server}
			ok, probe := r.claim(ep, false)
			if !ok {
				continue
			}
			// Service opens have their own quota and do not spend a client budget.
			attempts--
			start := time.Now()
			reply, code, err := relayExchangeOn(ctx, path, addr, query, question, id)
			if ctx.Err() != nil {
				// Closing a canceled channel can also return an I/O error.
				err = ctx.Err()
			}
			r.record(ep, start, err, probe)
			if err == nil {
				return reply, code
			}
			if errors.Is(err, upstream.ErrQuota) {
				return nil, dnsmessage.RCodeServerFailure
			}
		}
		if attempts == 0 || ctx.Err() != nil {
			break
		}
		tried = append(tried, scope.Server)
		path, err = s.pool.Pick(s.cfg.DNSUpstream, key, tried)
	}
	return nil, dnsmessage.RCodeServerFailure
}

func relayExchangeOn(ctx context.Context, path upstream.Path, addr netip.AddrPort, query []byte, question dnsmessage.Question, id uint16) ([]byte, dnsmessage.RCode, error) {
	conn, err := path.Open(ctx, addr, upstream.DNS, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", errUnreachable, err)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer func() { stop(); conn.Close() }()
	if err := writeFrame(conn, query); err != nil {
		return nil, 0, err
	}
	packet, err := readFrame(conn)
	if err != nil {
		return nil, 0, err
	}
	m, err := checkedResponse(packet, question, id)
	if err != nil {
		return nil, 0, err
	}
	return packet, m.RCode, nil
}
