package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Fixtures are synthetic DNS messages plus an injected clock: no sockets, no
// upstream, no sleeping, no system resolver. Every case pins the Lookup
// vocabulary: a name only when the client/destination pair has exactly one
// live name, otherwise "missing", "ambiguous" or "capacity".

const (
	obsCap     = 30 * time.Second // stands in for dns.cache.positive
	obsLongCap = 5 * time.Minute  // a cap above the TTLs under test
)

func obsQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type, class dnsmessage.Class) []byte {
	t.Helper()
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qtype, Class: class}},
	}
	packet, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack query: %v", err)
	}
	return packet
}

// obsReply echoes query and applies mutate, so a response stays consistent
// with its question unless the case under test breaks that on purpose.
func obsReply(t *testing.T, query []byte, mutate func(*dnsmessage.Message)) []byte {
	t.Helper()
	var msg dnsmessage.Message
	if err := msg.Unpack(query); err != nil {
		t.Fatalf("unpack query: %v", err)
	}
	msg.Response = true
	msg.RecursionAvailable = true
	if mutate != nil {
		mutate(&msg)
	}
	packet, err := msg.Pack()
	if err != nil {
		t.Fatalf("pack response: %v", err)
	}
	return packet
}

// obsRecords builds one A record per address, all at the same name, like a
// round-robin answer.
func obsRecords(t *testing.T, name string, ttl uint32, addrs ...string) []dnsmessage.Resource {
	t.Helper()
	out := make([]dnsmessage.Resource, 0, len(addrs))
	for _, a := range addrs {
		ip := netip.MustParseAddr(a)
		if !ip.Is4() {
			t.Fatalf("%s is not IPv4", a)
		}
		out = append(out, doHRecord(name, ttl, &dnsmessage.AResource{A: ip.As4()}))
	}
	return out
}

func obsQuadA(t *testing.T, name string, ttl uint32, addr string) dnsmessage.Resource {
	t.Helper()
	ip := netip.MustParseAddr(addr)
	if !ip.Is6() || ip.Is4In6() {
		t.Fatalf("%s is not IPv6", addr)
	}
	return doHRecord(name, ttl, &dnsmessage.AAAAResource{AAAA: ip.As16()})
}

func obsCNAME(name string, ttl uint32, target string) dnsmessage.Resource {
	return doHRecord(name, ttl, &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(target)})
}

// obsRoundRobin builds a query and an answer with n distinct A records.
func obsRoundRobin(t *testing.T, id uint16, name string, n int) ([]byte, []byte) {
	t.Helper()
	query := obsQuery(t, id, name, dnsmessage.TypeA, dnsmessage.ClassINET)
	addrs := make([]string, 0, n)
	for i := range n {
		addrs = append(addrs, netip.AddrFrom4([4]byte{203, 0, byte(i>>8) + 1, byte(i)}).String())
	}
	response := obsReply(t, query, func(m *dnsmessage.Message) {
		m.Answers = obsRecords(t, name, 60, addrs...)
	})
	return query, response
}

// obsClient spreads synthetic internal client addresses over 10.77.0.0/16.
func obsClient(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{10, 77, byte(i >> 8), byte(i)})
}

func assertObsLookup(t *testing.T, o *DNSObservations, client, dest netip.Addr, when time.Time, wantName, wantReason string) {
	t.Helper()
	name, reason := o.Lookup(client, dest, when)
	if name != wantName || reason != wantReason {
		t.Fatalf("Lookup(%s, %s, %s) = (%q, %q), want (%q, %q)",
			client, dest, when.Format(time.TimeOnly), name, reason, wantName, wantReason)
	}
}

func TestManagedDNSObservationsDoNotCarryHintsAcrossAssignments(t *testing.T) {
	o := newManagedDNSObservations(obsCap, netip.MustParsePrefix("10.77.0.0/24"))
	client := netip.MustParseAddr("10.77.0.5")
	dest := netip.MustParseAddr("203.0.113.7")
	now := time.Now()
	query := obsQuery(t, 1, "first.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
	answer := obsReply(t, query, func(m *dnsmessage.Message) {
		m.Answers = obsRecords(t, "first.example.", 60, dest.String())
	})
	if o.assignment(client) != 0 || !o.assign(client, 1) {
		t.Fatal("address was not closed until first assignment")
	}
	first := o.assignment(client)
	o.observeAssignment(client, first, query, answer, now)
	assertObsLookup(t, o, client, dest, now, "first.example", "")
	if !o.releaseAssignment(client, first) || o.assignment(client) != 0 {
		t.Fatal("first release failed to close the address")
	}
	if !o.releaseAssignment(client, first) || o.assignment(client) != 0 {
		t.Fatal("release did not leave the address closed")
	}
	assertObsLookup(t, o, client, dest, now, "", reasonDNSObsMissing)
	if o.assign(client, first) || !o.assign(client, 2) {
		t.Fatal("assignment ordering not enforced")
	}
	o.observeAssignment(client, first, query, answer, now)
	assertObsLookup(t, o, client, dest, now, "", reasonDNSObsMissing)
	if o.releaseAssignment(client, first) || o.assignment(client) != 2 {
		t.Fatal("old release affected the new assignment")
	}
	query = obsQuery(t, 2, "second.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
	answer = obsReply(t, query, func(m *dnsmessage.Message) {
		m.Answers = obsRecords(t, "second.example.", 60, dest.String())
	})
	o.observeAssignment(client, o.assignment(client), query, answer, now)
	assertObsLookup(t, o, client, dest, now, "second.example", "")
}

func TestDNSObservationsIsolationAndTTL(t *testing.T) {
	guardLocalResolver(t)
	base := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	shared := netip.MustParseAddr("203.0.113.7")
	clientA := netip.MustParseAddr("10.77.0.5")
	clientB := netip.MustParseAddr("10.77.0.6")

	t.Run("one address reached through two clients", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		aQ := obsQuery(t, 0x1234, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		aR := obsReply(t, aQ, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 60, shared.String()) })
		bQ := obsQuery(t, 0x1235, "cdn.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		bR := obsReply(t, bQ, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "cdn.example.", 60, shared.String()) })
		o.Observe(clientA, aQ, aR, base)
		o.Observe(clientB, bQ, bR, base)

		assertObsLookup(t, o, clientA, shared, base, "api.example", "")
		assertObsLookup(t, o, clientB, shared, base, "cdn.example", "")
		assertObsLookup(t, o, netip.MustParseAddr("10.77.0.9"), shared, base, "", "missing")
		assertObsLookup(t, o, clientA, netip.MustParseAddr("203.0.113.8"), base, "", "missing")
	})

	t.Run("expiry is the shorter of the answer TTL and the cap", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		longQ := obsQuery(t, 1, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		longR := obsReply(t, longQ, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 3600, shared.String()) })
		o.Observe(clientA, longQ, longR, base)
		assertObsLookup(t, o, clientA, shared, base.Add(29*time.Second), "api.example", "")
		assertObsLookup(t, o, clientA, shared, base.Add(obsCap), "", "missing") // dns.cache.positive won

		short := newDNSObservations(obsCap)
		q := obsQuery(t, 2, "short.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "short.example.", 5, shared.String()) })
		short.Observe(clientA, q, r, base)
		assertObsLookup(t, short, clientA, shared, base.Add(4*time.Second), "short.example", "")
		assertObsLookup(t, short, clientA, shared, base.Add(5*time.Second), "", "missing")

		zero := newDNSObservations(obsCap)
		q = obsQuery(t, 3, "zero.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r = obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "zero.example.", 0, shared.String()) })
		zero.Observe(clientA, q, r, base)
		assertObsLookup(t, zero, clientA, shared, base, "", "missing") // TTL=0 serves this query only
	})

	t.Run("unusable messages give no hint", func(t *testing.T) {
		q := obsQuery(t, 0x3000, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		answer := func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 60, shared.String()) }
		chaosQ := obsQuery(t, 0x3001, "api.example.", dnsmessage.TypeA, dnsmessage.ClassCHAOS)
		chaosR := obsReply(t, chaosQ, func(m *dnsmessage.Message) {
			m.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("api.example."), Class: dnsmessage.ClassCHAOS, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 113, 7}},
			}}
		})
		httpsQ := obsQuery(t, 0x3002, "api.example.", dnsmessage.TypeHTTPS, dnsmessage.ClassINET)
		httpsR := obsReply(t, httpsQ, answer)
		twoQ := obsQuery(t, 0x3003, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		var twoMsg dnsmessage.Message
		if err := twoMsg.Unpack(twoQ); err != nil {
			t.Fatal(err)
		}
		twoMsg.Questions = append(twoMsg.Questions, twoMsg.Questions[0])
		twoPacked, err := twoMsg.Pack()
		if err != nil {
			t.Fatal(err)
		}

		cases := []struct {
			name     string
			query    []byte
			response []byte
		}{
			{"truncated", q, obsReply(t, q, func(m *dnsmessage.Message) { m.Truncated = true; answer(m) })},
			{"nxdomain", q, obsReply(t, q, func(m *dnsmessage.Message) {
				m.RCode = dnsmessage.RCodeNameError
				m.Authorities = []dnsmessage.Resource{doHSOA("example.", 30, 30)}
			})},
			{"nxdomainWithA", q, obsReply(t, q, func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeNameError; answer(m) })},
			{"servfail", q, obsReply(t, q, func(m *dnsmessage.Message) { m.RCode = dnsmessage.RCodeServerFailure; answer(m) })},
			{"wrongID", q, obsReply(t, q, func(m *dnsmessage.Message) { m.ID = 0x9999; answer(m) })},
			{"otherQuestionName", q, obsReply(t, q, func(m *dnsmessage.Message) {
				m.Questions[0].Name = dnsmessage.MustNewName("other.example.")
				answer(m)
			})},
			{"otherQuestionType", q, obsReply(t, q, func(m *dnsmessage.Message) { m.Questions[0].Type = dnsmessage.TypeAAAA; answer(m) })},
			{"otherQuestionClass", q, obsReply(t, q, func(m *dnsmessage.Message) { m.Questions[0].Class = dnsmessage.ClassCHAOS; answer(m) })},
			{"twoQuestions", twoPacked, obsReply(t, twoPacked, answer)},
			{"requestEchoedAsAnswer", q, q},
			{"garbageBody", q, bytes.Repeat([]byte{0xff}, 24)},
			{"nonINQuestion", chaosQ, chaosR},
			{"httpsQuestionWithA", httpsQ, httpsR},
			{"axfrQuery", obsQuery(t, 0x3004, "example.", dnsmessage.Type(252), dnsmessage.ClassINET), obsReply(t, q, answer)},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				o := newDNSObservations(obsCap)
				o.Observe(clientA, tc.query, tc.response, base)
				assertObsLookup(t, o, clientA, shared, base, "", "missing")
			})
		}
	})

	t.Run("nil observer and unusable inputs are inert", func(t *testing.T) {
		q := obsQuery(t, 1, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 60, shared.String()) })
		var disabled *DNSObservations
		disabled.Observe(clientA, q, r, base)
		disabled.ForgetClient(clientA)
		assertObsLookup(t, disabled, clientA, shared, base, "", "missing")

		o := newDNSObservations(obsCap)
		o.Observe(netip.Addr{}, q, r, base)
		o.ForgetClient(netip.Addr{})
		assertObsLookup(t, o, netip.Addr{}, shared, base, "", "missing")
		assertObsLookup(t, o, clientA, netip.Addr{}, base, "", "missing")

		noCap := newDNSObservations(0)
		noCap.Observe(clientA, q, r, base)
		assertObsLookup(t, noCap, clientA, shared, base, "", "missing")
	})
}

func TestDNSObservationsCNAME(t *testing.T) {
	base := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	client := netip.MustParseAddr("10.77.0.5")

	t.Run("alias credits the original question name", func(t *testing.T) {
		o := newDNSObservations(obsLongCap) // the chain TTL, not the cap, governs here
		q := obsQuery(t, 0x4000, "www.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append(
				[]dnsmessage.Resource{obsCNAME("www.example.", 300, "cdn.example.")},
				obsRecords(t, "cdn.example.", 60, "203.0.113.1")...)
		})
		o.Observe(client, q, r, base)
		dest := netip.MustParseAddr("203.0.113.1")
		assertObsLookup(t, o, client, dest, base, "www.example", "")
		assertObsLookup(t, o, client, dest, base.Add(59*time.Second), "www.example", "")
		assertObsLookup(t, o, client, dest, base.Add(61*time.Second), "", "missing") // shortest TTL on the path
	})

	t.Run("names are normalized for rules", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		q := obsQuery(t, 0x4001, "WWW.Example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append(
				[]dnsmessage.Resource{obsCNAME("WWW.EXAMPLE.", 300, "CDN.Example.")},
				obsRecords(t, "cdn.example.", 60, "203.0.113.1")...)
		})
		o.Observe(client, q, r, base)
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.1"), base, "www.example", "")
	})

	t.Run("chain length bound", func(t *testing.T) {
		build := func(hops int) ([]byte, []byte) {
			q := obsQuery(t, 0x4100, "h0.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
			r := obsReply(t, q, func(m *dnsmessage.Message) {
				recs := make([]dnsmessage.Resource, 0, hops+1)
				for i := range hops {
					recs = append(recs, obsCNAME(fmt.Sprintf("h%d.example.", i), 300, fmt.Sprintf("h%d.example.", i+1)))
				}
				recs = append(recs, obsRecords(t, fmt.Sprintf("h%d.example.", hops), 60, "203.0.113.2")...)
				m.Answers = recs
			})
			return q, r
		}
		dest := netip.MustParseAddr("203.0.113.2")

		bounded := newDNSObservations(obsCap)
		q, r := build(dnsObsMaxCNAMEHops)
		bounded.Observe(client, q, r, base)
		assertObsLookup(t, bounded, client, dest, base, "h0.example", "")

		tooDeep := newDNSObservations(obsCap)
		q, r = build(dnsObsMaxCNAMEHops + 1)
		tooDeep.Observe(client, q, r, base)
		assertObsLookup(t, tooDeep, client, dest, base, "", "missing")
	})

	t.Run("conflicting aliases give nothing", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		q := obsQuery(t, 0x4200, "www.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append([]dnsmessage.Resource{
				obsCNAME("www.example.", 300, "one.example."),
				obsCNAME("www.example.", 300, "two.example."),
			}, append(obsRecords(t, "one.example.", 60, "203.0.113.3"), obsRecords(t, "two.example.", 60, "203.0.113.4")...)...)
		})
		o.Observe(client, q, r, base)
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.3"), base, "", "missing")
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.4"), base, "", "missing")
	})

	t.Run("repeated identical alias uses the shortest TTL", func(t *testing.T) {
		o := newDNSObservations(obsLongCap) // the chain TTL, not the cap, governs here
		q := obsQuery(t, 0x4500, "www.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append([]dnsmessage.Resource{
				obsCNAME("www.example.", 20, "cdn.example."),
				obsCNAME("www.example.", 300, "cdn.example."), // duplicate of the same link
			}, obsRecords(t, "cdn.example.", 60, "203.0.113.1")...)
		})
		o.Observe(client, q, r, base)
		dest := netip.MustParseAddr("203.0.113.1")
		assertObsLookup(t, o, client, dest, base, "www.example", "")
		assertObsLookup(t, o, client, dest, base.Add(19*time.Second), "www.example", "")
		assertObsLookup(t, o, client, dest, base.Add(21*time.Second), "", "missing") // shortest of the duplicates
	})

	t.Run("conflicting alias outside the walked path is ignored", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		q := obsQuery(t, 0x4501, "www.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append([]dnsmessage.Resource{
				obsCNAME("www.example.", 300, "cdn.example."),
				obsCNAME("elsewhere.example.", 300, "a.example."),
				obsCNAME("elsewhere.example.", 300, "b.example."), // unreachable from the question
			}, append(obsRecords(t, "cdn.example.", 60, "203.0.113.1"), obsRecords(t, "a.example.", 60, "203.0.113.2")...)...)
		})
		o.Observe(client, q, r, base)
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.1"), base, "www.example", "")
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.2"), base, "", "missing")
	})

	t.Run("alias loop gives nothing", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		q := obsQuery(t, 0x4201, "www.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append([]dnsmessage.Resource{
				obsCNAME("www.example.", 300, "loop.example."),
				obsCNAME("loop.example.", 300, "www.example."),
			}, obsRecords(t, "www.example.", 60, "203.0.113.5")...)
		})
		o.Observe(client, q, r, base)
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.5"), base, "", "missing")
	})

	t.Run("alias and data at one name give nothing", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		q := obsQuery(t, 0x4202, "www.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append(append(
				[]dnsmessage.Resource{obsCNAME("www.example.", 300, "cdn.example.")},
				obsRecords(t, "www.example.", 60, "203.0.113.5")...),
				obsRecords(t, "cdn.example.", 60, "203.0.113.6")...)
		})
		o.Observe(client, q, r, base)
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.5"), base, "", "missing")
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.6"), base, "", "missing")
	})

	t.Run("records outside the chain are ignored", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		q := obsQuery(t, 0x4300, "www.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append(append(
				[]dnsmessage.Resource{obsCNAME("www.example.", 300, "cdn.example.")},
				obsRecords(t, "cdn.example.", 60, "203.0.113.1")...),
				append(obsRecords(t, "unrelated.example.", 60, "203.0.113.9"),
					obsQuadA(t, "cdn.example.", 60, "2001:db8::1"))...)
		})
		o.Observe(client, q, r, base)
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.1"), base, "www.example", "")
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.9"), base, "", "missing")
		assertObsLookup(t, o, client, netip.MustParseAddr("2001:db8::1"), base, "", "missing") // not the question type
	})

	t.Run("AAAA question follows its own family", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		q := obsQuery(t, 0x4301, "www.example.", dnsmessage.TypeAAAA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append(append(
				[]dnsmessage.Resource{obsCNAME("www.example.", 300, "cdn.example.")},
				obsRecords(t, "cdn.example.", 60, "203.0.113.1")...),
				obsQuadA(t, "cdn.example.", 60, "2001:db8::1"))
		})
		o.Observe(client, q, r, base)
		assertObsLookup(t, o, client, netip.MustParseAddr("2001:db8::1"), base, "www.example", "")
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.1"), base, "", "missing")
	})

	t.Run("alias without an answer gives nothing", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		q := obsQuery(t, 0x4302, "www.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = []dnsmessage.Resource{obsCNAME("www.example.", 300, "gone.example.")}
		})
		o.Observe(client, q, r, base)
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.1"), base, "", "missing")
	})
}

func TestDNSObservationsAmbiguityAndCapacity(t *testing.T) {
	base := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	client := netip.MustParseAddr("10.77.0.5")
	dest := netip.MustParseAddr("203.0.113.7")

	t.Run("two live names for one address", func(t *testing.T) {
		o := newDNSObservations(obsLongCap) // so the 300s name outlives the 30s one
		xQ := obsQuery(t, 1, "x.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		xR := obsReply(t, xQ, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "x.example.", 30, dest.String()) })
		yQ := obsQuery(t, 2, "y.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		yR := obsReply(t, yQ, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "y.example.", 300, dest.String()) })
		o.Observe(client, xQ, xR, base)
		o.Observe(client, yQ, yR, base)
		assertObsLookup(t, o, client, dest, base, "", "ambiguous")
		assertObsLookup(t, o, client, dest, base.Add(31*time.Second), "y.example", "")
		assertObsLookup(t, o, client, dest, base.Add(301*time.Second), "", "missing")
	})

	t.Run("repeating one delivery is not ambiguous", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		q := obsQuery(t, 3, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = obsRecords(t, "api.example.", 60, dest.String(), "203.0.113.8")
		})
		o.Observe(client, q, r, base)
		o.Observe(client, q, r, base)
		o.Observe(client, q, r, base.Add(time.Second))
		assertObsLookup(t, o, client, dest, base, "api.example", "")
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.8"), base, "api.example", "")
	})

	t.Run("zero TTL rebinding of a live name suppresses that client", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		other := netip.MustParseAddr("10.77.0.6")
		q := obsQuery(t, 11, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 60, dest.String()) })
		o.Observe(client, q, r, base)
		o.Observe(other, q, r, base)
		assertObsLookup(t, o, client, dest, base, "api.example", "")

		// The same client is handed this address under another name with TTL=0. That
		// answer serves this query only, so it must not become a hint, but it does
		// contradict the live name: keeping that name alone would be a confident
		// answer about a pair known to be in motion.
		zeroQ := obsQuery(t, 12, "rebind.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		zeroR := obsReply(t, zeroQ, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "rebind.example.", 0, dest.String()) })
		o.Observe(client, zeroQ, zeroR, base)

		assertObsLookup(t, o, client, dest, base, "", "capacity")
		assertObsLookup(t, o, other, dest, base, "api.example", "") // only this client lost trust
		// Suppression must outlive every hint this client can still hold, otherwise
		// the contradicted name returns as a brand new coincidence.
		assertObsLookup(t, o, client, dest, base.Add(obsCap-time.Second), "", "capacity")
		assertObsLookup(t, o, client, dest, base.Add(obsCap+time.Second), "", "missing")
	})

	t.Run("zero TTL without a contradiction changes nothing", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		otherDest := netip.MustParseAddr("203.0.113.8")
		q := obsQuery(t, 13, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 60, dest.String()) })
		o.Observe(client, q, r, base)

		// TTL=0 for an address with no live name: nothing to contradict, so neither a
		// hint nor suppression for the client.
		freeQ := obsQuery(t, 14, "free.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		freeR := obsReply(t, freeQ, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "free.example.", 0, otherDest.String()) })
		o.Observe(client, freeQ, freeR, base)
		assertObsLookup(t, o, client, dest, base, "api.example", "")
		assertObsLookup(t, o, client, otherDest, base, "", "missing")

		// Re-delivering the name that is already live is not a contradiction either.
		sameQ := obsQuery(t, 15, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		sameR := obsReply(t, sameQ, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 0, otherDest.String()) })
		o.Observe(client, sameQ, sameR, base)
		assertObsLookup(t, o, client, dest, base, "api.example", "")
		assertObsLookup(t, o, client, otherDest, base, "", "missing")
	})

	t.Run("client overflow clears and suppresses that client", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		other := netip.MustParseAddr("10.77.0.6")
		q := obsQuery(t, 4, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 60, dest.String()) })
		o.Observe(client, q, r, base)
		o.Observe(other, q, r, base)
		assertObsLookup(t, o, client, dest, base, "api.example", "")

		bulkQ, bulkR := obsRoundRobin(t, 5, "rr.example.", dnsObsMaxPerClient+2)
		o.Observe(client, bulkQ, bulkR, base)
		// The single name that was there before must not survive the overflow.
		assertObsLookup(t, o, client, dest, base, "", "capacity")
		assertObsLookup(t, o, other, dest, base, "api.example", "")
		assertObsLookup(t, o, client, dest, base.Add(obsCap+time.Second), "", "missing")
	})

	t.Run("global overflow clears and suppresses only the overflowing client", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		// Exactly the per-client limit each time, so only the total can overflow.
		q, r := obsRoundRobin(t, 6, "bulk.example.", dnsObsMaxPerClient)
		clients := dnsObsMaxRelations/dnsObsMaxPerClient + 1
		for i := range clients {
			o.Observe(obsClient(i), q, r, base)
		}
		first, last := obsClient(0), obsClient(clients-1)
		dest0 := netip.MustParseAddr("203.0.1.0")
		// Losing room is one client's problem: it is the one cleared and suppressed.
		assertObsLookup(t, o, last, dest0, base, "", "capacity")
		// Clients that stayed inside the budget keep the hints they already had.
		assertObsLookup(t, o, first, dest0, base, "bulk.example", "")
		assertObsLookup(t, o, obsClient(clients-2), dest0, base, "bulk.example", "")

		// The freed room is usable again as soon as that window closes.
		later := base.Add(obsCap + time.Second)
		o.Observe(last, q, r, later)
		assertObsLookup(t, o, last, dest0, later, "bulk.example", "")
	})

	t.Run("suppression markers are bounded too", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		steady := netip.MustParseAddr("10.99.0.1")
		stableDest := netip.MustParseAddr("203.0.113.77")
		sq := obsQuery(t, 7, "stable.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		sr := obsReply(t, sq, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "stable.example.", 60, stableDest.String()) })
		o.Observe(steady, sq, sr, base)
		assertObsLookup(t, o, steady, stableDest, base, "stable.example", "")

		bulkQ, bulkR := obsRoundRobin(t, 8, "rr.example.", dnsObsMaxPerClient+2)
		for i := range dnsObsMaxSuppressed + 1 {
			o.Observe(obsClient(i), bulkQ, bulkR, base)
			if i == dnsObsMaxSuppressed-1 {
				// Markers belong to the clients that overflowed, nobody else.
				assertObsLookup(t, o, steady, stableDest, base, "stable.example", "")
			}
		}
		// The marker budget ran out, so one global marker replaced the whole set.
		assertObsLookup(t, o, steady, stableDest, base, "", "capacity")
		assertObsLookup(t, o, steady, stableDest, base.Add(obsCap+time.Second), "", "missing")
	})
}

func TestDNSObservationsForgetClient(t *testing.T) {
	base := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	client := netip.MustParseAddr("10.77.0.5")
	dest := netip.MustParseAddr("203.0.113.7")

	observeName := func(t *testing.T, o *DNSObservations, id uint16, name string, at time.Time) {
		t.Helper()
		q := obsQuery(t, id, name, dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, name, 60, dest.String()) })
		o.Observe(client, q, r, at)
	}

	t.Run("drops only this client", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		other := netip.MustParseAddr("10.77.0.6")
		observeName(t, o, 1, "api.example.", base)
		q := obsQuery(t, 2, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 60, dest.String()) })
		o.Observe(other, q, r, base)

		o.ForgetClient(client)
		assertObsLookup(t, o, client, dest, base, "", "missing")
		assertObsLookup(t, o, other, dest, base, "api.example", "")
	})

	t.Run("reused client address stops inheriting the old owner", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		observeName(t, o, 3, "old-device.example.", base)
		observeName(t, o, 4, "new-device.example.", base)
		// Same inner address, two owners: never a confident single answer.
		assertObsLookup(t, o, client, dest, base, "", "ambiguous")

		o.ForgetClient(client)
		assertObsLookup(t, o, client, dest, base, "", "missing")
		observeName(t, o, 5, "new-device.example.", base)
		assertObsLookup(t, o, client, dest, base, "new-device.example", "")
	})

	t.Run("lifts the suppression window", func(t *testing.T) {
		o := newDNSObservations(obsCap)
		observeName(t, o, 6, "api.example.", base)
		bulkQ, bulkR := obsRoundRobin(t, 7, "rr.example.", dnsObsMaxPerClient+2)
		o.Observe(client, bulkQ, bulkR, base)
		assertObsLookup(t, o, client, dest, base, "", "capacity")

		o.ForgetClient(client)
		assertObsLookup(t, o, client, dest, base, "", "missing")
		observeName(t, o, 8, "api.example.", base)
		assertObsLookup(t, o, client, dest, base, "api.example", "")
	})
}
