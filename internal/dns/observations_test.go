package dns

import (
	"bytes"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"ssh-gate/internal/session"
)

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

func obsClient(i int) session.Lease {
	return session.Lease{Epoch: 1, Number: uint64(i + 1), IP: netip.AddrFrom4([4]byte{10, 77, byte(i >> 8), byte(i)})}
}

func assertObsLookup(t *testing.T, o *Observations, client session.Lease, dest netip.Addr, when time.Time, want string) {
	t.Helper()
	if got := o.Lookup(client, dest, when); got != want {
		t.Fatalf("Lookup(%v, %s, %s) = %q, want %q", client, dest, when.Format(time.TimeOnly), got, want)
	}
}

func TestObservationsLeaseKey(t *testing.T) {
	o := NewObservations(obsCap)
	now := time.Now()
	dst := netip.MustParseAddr("203.0.113.7")
	first := obsClient(5)
	next := first
	next.Number++
	other := first
	other.IP = other.IP.Next()
	future := first
	future.Epoch++
	q := obsQuery(t, 1, "name.test.", dnsmessage.TypeA, dnsmessage.ClassINET)
	a := obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "name.test.", 60, dst.String()) })
	o.Observe(first, q, a, now)
	for _, l := range []session.Lease{next, other, future} {
		assertObsLookup(t, o, l, dst, now, "")
		o.Observe(l, q, a, now)
	}
	o.Forget(first)
	assertObsLookup(t, o, first, dst, now, "")
	for _, l := range []session.Lease{next, other, future} {
		assertObsLookup(t, o, l, dst, now, "name.test")
	}
}

func TestObservationsIsolationAndTTL(t *testing.T) {
	base := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	shared := netip.MustParseAddr("203.0.113.7")
	clientA := obsClient(5)
	clientB := obsClient(6)

	t.Run("one address reached through two clients", func(t *testing.T) {
		o := NewObservations(obsCap)
		aQ := obsQuery(t, 0x1234, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		aR := obsReply(t, aQ, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 60, shared.String()) })
		bQ := obsQuery(t, 0x1235, "cdn.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		bR := obsReply(t, bQ, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "cdn.example.", 60, shared.String()) })
		o.Observe(clientA, aQ, aR, base)
		o.Observe(clientB, bQ, bR, base)

		assertObsLookup(t, o, clientA, shared, base, "api.example")
		assertObsLookup(t, o, clientB, shared, base, "cdn.example")
		assertObsLookup(t, o, obsClient(9), shared, base, "")
		assertObsLookup(t, o, clientA, netip.MustParseAddr("203.0.113.8"), base, "")
	})

	t.Run("expiry is the shorter of the answer TTL and the cap", func(t *testing.T) {
		o := NewObservations(obsCap)
		longQ := obsQuery(t, 1, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		longR := obsReply(t, longQ, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 3600, shared.String()) })
		o.Observe(clientA, longQ, longR, base)
		assertObsLookup(t, o, clientA, shared, base.Add(29*time.Second), "api.example")
		assertObsLookup(t, o, clientA, shared, base.Add(obsCap), "") // dns.cache.positive won

		short := NewObservations(obsCap)
		q := obsQuery(t, 2, "short.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "short.example.", 5, shared.String()) })
		short.Observe(clientA, q, r, base)
		assertObsLookup(t, short, clientA, shared, base.Add(4*time.Second), "short.example")
		assertObsLookup(t, short, clientA, shared, base.Add(5*time.Second), "")

		zero := NewObservations(obsCap)
		q = obsQuery(t, 3, "zero.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r = obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "zero.example.", 0, shared.String()) })
		zero.Observe(clientA, q, r, base)
		assertObsLookup(t, zero, clientA, shared, base, "") // TTL=0 serves this query only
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
			{"oversizeQuery", append(q, make([]byte, 65536)...), obsReply(t, q, answer)},
			{"oversizeAnswer", q, append(obsReply(t, q, answer), make([]byte, 65536)...)},
			{"nonINQuestion", chaosQ, chaosR},
			{"httpsQuestionWithA", httpsQ, httpsR},
			{"axfrQuery", obsQuery(t, 0x3004, "example.", dnsmessage.Type(252), dnsmessage.ClassINET), obsReply(t, q, answer)},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				o := NewObservations(obsCap)
				o.Observe(clientA, tc.query, tc.response, base)
				assertObsLookup(t, o, clientA, shared, base, "")
			})
		}
	})

	t.Run("nil observer and unusable inputs are inert", func(t *testing.T) {
		q := obsQuery(t, 1, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 60, shared.String()) })
		var disabled *Observations
		disabled.Observe(clientA, q, r, base)
		disabled.Forget(clientA)
		assertObsLookup(t, disabled, clientA, shared, base, "")

		o := NewObservations(obsCap)
		o.Observe(session.Lease{}, q, r, base)
		o.Forget(session.Lease{})
		assertObsLookup(t, o, session.Lease{}, shared, base, "")
		assertObsLookup(t, o, clientA, netip.Addr{}, base, "")

		noCap := NewObservations(0)
		noCap.Observe(clientA, q, r, base)
		assertObsLookup(t, noCap, clientA, shared, base, "")
	})
}

func TestObservationsCNAME(t *testing.T) {
	base := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	client := obsClient(5)

	t.Run("alias credits the original question name", func(t *testing.T) {
		o := NewObservations(obsLongCap) // the chain TTL, not the cap, governs here
		q := obsQuery(t, 0x4000, "www.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append(
				[]dnsmessage.Resource{obsCNAME("www.example.", 300, "cdn.example.")},
				obsRecords(t, "cdn.example.", 60, "203.0.113.1")...)
		})
		o.Observe(client, q, r, base)
		dest := netip.MustParseAddr("203.0.113.1")
		assertObsLookup(t, o, client, dest, base, "www.example")
		assertObsLookup(t, o, client, dest, base.Add(59*time.Second), "www.example")
		assertObsLookup(t, o, client, dest, base.Add(61*time.Second), "") // shortest TTL on the path
	})

	t.Run("names are normalized for rules", func(t *testing.T) {
		o := NewObservations(obsCap)
		q := obsQuery(t, 0x4001, "WWW.Example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append(
				[]dnsmessage.Resource{obsCNAME("WWW.EXAMPLE.", 300, "CDN.Example.")},
				obsRecords(t, "cdn.example.", 60, "203.0.113.1")...)
		})
		o.Observe(client, q, r, base)
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.1"), base, "www.example")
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

		bounded := NewObservations(obsCap)
		q, r := build(dnsObsMaxCNAMEHops)
		bounded.Observe(client, q, r, base)
		assertObsLookup(t, bounded, client, dest, base, "h0.example")

		tooDeep := NewObservations(obsCap)
		q, r = build(dnsObsMaxCNAMEHops + 1)
		tooDeep.Observe(client, q, r, base)
		assertObsLookup(t, tooDeep, client, dest, base, "")
	})

	t.Run("conflicting aliases give nothing", func(t *testing.T) {
		o := NewObservations(obsCap)
		q := obsQuery(t, 0x4200, "www.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append([]dnsmessage.Resource{
				obsCNAME("www.example.", 300, "one.example."),
				obsCNAME("www.example.", 300, "two.example."),
			}, append(obsRecords(t, "one.example.", 60, "203.0.113.3"), obsRecords(t, "two.example.", 60, "203.0.113.4")...)...)
		})
		o.Observe(client, q, r, base)
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.3"), base, "")
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.4"), base, "")
	})

	t.Run("repeated identical alias uses the shortest TTL", func(t *testing.T) {
		o := NewObservations(obsLongCap) // the chain TTL, not the cap, governs here
		q := obsQuery(t, 0x4500, "www.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append([]dnsmessage.Resource{
				obsCNAME("www.example.", 20, "cdn.example."),
				obsCNAME("www.example.", 300, "cdn.example."), // duplicate of the same link
			}, obsRecords(t, "cdn.example.", 60, "203.0.113.1")...)
		})
		o.Observe(client, q, r, base)
		dest := netip.MustParseAddr("203.0.113.1")
		assertObsLookup(t, o, client, dest, base, "www.example")
		assertObsLookup(t, o, client, dest, base.Add(19*time.Second), "www.example")
		assertObsLookup(t, o, client, dest, base.Add(21*time.Second), "") // shortest of the duplicates
	})

	t.Run("conflicting alias outside the walked path is ignored", func(t *testing.T) {
		o := NewObservations(obsCap)
		q := obsQuery(t, 0x4501, "www.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append([]dnsmessage.Resource{
				obsCNAME("www.example.", 300, "cdn.example."),
				obsCNAME("elsewhere.example.", 300, "a.example."),
				obsCNAME("elsewhere.example.", 300, "b.example."), // unreachable from the question
			}, append(obsRecords(t, "cdn.example.", 60, "203.0.113.1"), obsRecords(t, "a.example.", 60, "203.0.113.2")...)...)
		})
		o.Observe(client, q, r, base)
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.1"), base, "www.example")
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.2"), base, "")
	})

	t.Run("alias loop gives nothing", func(t *testing.T) {
		o := NewObservations(obsCap)
		q := obsQuery(t, 0x4201, "www.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append([]dnsmessage.Resource{
				obsCNAME("www.example.", 300, "loop.example."),
				obsCNAME("loop.example.", 300, "www.example."),
			}, obsRecords(t, "www.example.", 60, "203.0.113.5")...)
		})
		o.Observe(client, q, r, base)
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.5"), base, "")
	})

	t.Run("alias and data at one name give nothing", func(t *testing.T) {
		o := NewObservations(obsCap)
		q := obsQuery(t, 0x4202, "www.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append(append(
				[]dnsmessage.Resource{obsCNAME("www.example.", 300, "cdn.example.")},
				obsRecords(t, "www.example.", 60, "203.0.113.5")...),
				obsRecords(t, "cdn.example.", 60, "203.0.113.6")...)
		})
		o.Observe(client, q, r, base)
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.5"), base, "")
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.6"), base, "")
	})

	t.Run("records outside the chain are ignored", func(t *testing.T) {
		o := NewObservations(obsCap)
		q := obsQuery(t, 0x4300, "www.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append(append(
				[]dnsmessage.Resource{obsCNAME("www.example.", 300, "cdn.example.")},
				obsRecords(t, "cdn.example.", 60, "203.0.113.1")...),
				append(obsRecords(t, "unrelated.example.", 60, "203.0.113.9"),
					obsQuadA(t, "cdn.example.", 60, "2001:db8::1"))...)
		})
		o.Observe(client, q, r, base)
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.1"), base, "www.example")
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.9"), base, "")
		assertObsLookup(t, o, client, netip.MustParseAddr("2001:db8::1"), base, "") // not the question type
	})

	t.Run("AAAA question follows its own family", func(t *testing.T) {
		o := NewObservations(obsCap)
		q := obsQuery(t, 0x4301, "www.example.", dnsmessage.TypeAAAA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = append(append(
				[]dnsmessage.Resource{obsCNAME("www.example.", 300, "cdn.example.")},
				obsRecords(t, "cdn.example.", 60, "203.0.113.1")...),
				obsQuadA(t, "cdn.example.", 60, "2001:db8::1"))
		})
		o.Observe(client, q, r, base)
		assertObsLookup(t, o, client, netip.MustParseAddr("2001:db8::1"), base, "www.example")
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.1"), base, "")
	})

	t.Run("alias without an answer gives nothing", func(t *testing.T) {
		o := NewObservations(obsCap)
		q := obsQuery(t, 0x4302, "www.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = []dnsmessage.Resource{obsCNAME("www.example.", 300, "gone.example.")}
		})
		o.Observe(client, q, r, base)
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.1"), base, "")
	})
}

func TestObservationsAmbiguityAndCapacity(t *testing.T) {
	base := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	client := obsClient(5)
	dest := netip.MustParseAddr("203.0.113.7")

	t.Run("two live names for one address", func(t *testing.T) {
		o := NewObservations(obsLongCap) // so the 300s name outlives the 30s one
		xQ := obsQuery(t, 1, "x.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		xR := obsReply(t, xQ, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "x.example.", 30, dest.String()) })
		yQ := obsQuery(t, 2, "y.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		yR := obsReply(t, yQ, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "y.example.", 300, dest.String()) })
		o.Observe(client, xQ, xR, base)
		o.Observe(client, yQ, yR, base)
		assertObsLookup(t, o, client, dest, base, "")
		assertObsLookup(t, o, client, dest, base.Add(31*time.Second), "y.example")
		assertObsLookup(t, o, client, dest, base.Add(301*time.Second), "")
	})

	t.Run("repeating one delivery is not ambiguous", func(t *testing.T) {
		o := NewObservations(obsCap)
		q := obsQuery(t, 3, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = obsRecords(t, "api.example.", 60, dest.String(), "203.0.113.8")
		})
		o.Observe(client, q, r, base)
		o.Observe(client, q, r, base)
		o.Observe(client, q, r, base.Add(time.Second))
		assertObsLookup(t, o, client, dest, base, "api.example")
		assertObsLookup(t, o, client, netip.MustParseAddr("203.0.113.8"), base, "api.example")
	})

	t.Run("zero TTL rebinding of a live name suppresses that client", func(t *testing.T) {
		o := NewObservations(obsCap)
		other := obsClient(6)
		q := obsQuery(t, 11, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 60, dest.String()) })
		o.Observe(client, q, r, base)
		o.Observe(other, q, r, base)
		assertObsLookup(t, o, client, dest, base, "api.example")

		// The same client is handed this address under another name with TTL=0. That
		// answer serves this query only, so it must not become a hint, but it does
		// contradict the live name: keeping that name alone would be a confident
		// answer about a pair known to be in motion.
		zeroQ := obsQuery(t, 12, "rebind.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		zeroR := obsReply(t, zeroQ, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "rebind.example.", 0, dest.String()) })
		o.Observe(client, zeroQ, zeroR, base)

		assertObsLookup(t, o, client, dest, base, "")
		assertObsLookup(t, o, other, dest, base, "api.example") // only this client lost trust
		// Suppression must outlive every hint this client can still hold, otherwise
		// the contradicted name returns as a brand new coincidence.
		o.Observe(client, q, r, base.Add(obsCap-time.Second))
		assertObsLookup(t, o, client, dest, base.Add(obsCap-time.Second), "")
		assertObsLookup(t, o, client, dest, base.Add(obsCap+time.Second), "")
	})

	t.Run("zero TTL without a contradiction changes nothing", func(t *testing.T) {
		o := NewObservations(obsCap)
		otherDest := netip.MustParseAddr("203.0.113.8")
		q := obsQuery(t, 13, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 60, dest.String()) })
		o.Observe(client, q, r, base)

		// TTL=0 for an address with no live name: nothing to contradict, so neither a
		// hint nor suppression for the client.
		freeQ := obsQuery(t, 14, "free.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		freeR := obsReply(t, freeQ, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "free.example.", 0, otherDest.String()) })
		o.Observe(client, freeQ, freeR, base)
		assertObsLookup(t, o, client, dest, base, "api.example")
		assertObsLookup(t, o, client, otherDest, base, "")

		// Re-delivering the name that is already live is not a contradiction either.
		sameQ := obsQuery(t, 15, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		sameR := obsReply(t, sameQ, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 0, otherDest.String()) })
		o.Observe(client, sameQ, sameR, base)
		assertObsLookup(t, o, client, dest, base, "api.example")
		assertObsLookup(t, o, client, otherDest, base, "")
	})

	t.Run("client overflow clears and suppresses that client", func(t *testing.T) {
		o := NewObservations(obsCap)
		other := obsClient(6)
		q := obsQuery(t, 4, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 60, dest.String()) })
		o.Observe(client, q, r, base)
		o.Observe(other, q, r, base)
		assertObsLookup(t, o, client, dest, base, "api.example")

		bulkQ, bulkR := obsRoundRobin(t, 5, "rr.example.", dnsObsMaxPerClient+2)
		o.Observe(client, bulkQ, bulkR, base)
		assertObsLookup(t, o, client, dest, base, "")
		assertObsLookup(t, o, other, dest, base, "api.example")
		// Do not accept fresh hints until the overflow window ends.
		o.Observe(client, q, r, base.Add(time.Second))
		assertObsLookup(t, o, client, dest, base.Add(time.Second), "")
		assertObsLookup(t, o, client, dest, base.Add(obsCap+time.Second), "")
	})

	t.Run("global overflow clears and suppresses only the overflowing client", func(t *testing.T) {
		o := NewObservations(obsCap)
		// Exactly the per-client limit each time, so only the total can overflow.
		q, r := obsRoundRobin(t, 6, "bulk.example.", dnsObsMaxPerClient)
		clients := dnsObsMaxRelations/dnsObsMaxPerClient + 1
		for i := range clients {
			o.Observe(obsClient(i), q, r, base)
		}
		first, last := obsClient(0), obsClient(clients-1)
		dest0 := netip.MustParseAddr("203.0.1.0")
		// Losing room is one client's problem: it is the one cleared and suppressed.
		assertObsLookup(t, o, last, dest0, base, "")
		// Clients that stayed inside the budget keep the hints they already had.
		assertObsLookup(t, o, first, dest0, base, "bulk.example")
		assertObsLookup(t, o, obsClient(clients-2), dest0, base, "bulk.example")

		// The freed room is usable again as soon as that window closes.
		later := base.Add(obsCap + time.Second)
		o.Observe(last, q, r, later)
		assertObsLookup(t, o, last, dest0, later, "bulk.example")
	})

	t.Run("suppression markers are bounded too", func(t *testing.T) {
		o := NewObservations(obsCap)
		steady := obsClient(4096)
		stableDest := netip.MustParseAddr("203.0.113.77")
		sq := obsQuery(t, 7, "stable.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		sr := obsReply(t, sq, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "stable.example.", 60, stableDest.String()) })
		o.Observe(steady, sq, sr, base)
		assertObsLookup(t, o, steady, stableDest, base, "stable.example")

		bulkQ, bulkR := obsRoundRobin(t, 8, "rr.example.", dnsObsMaxPerClient+2)
		for i := range dnsObsMaxSuppressed + 1 {
			o.Observe(obsClient(i), bulkQ, bulkR, base)
			if i == dnsObsMaxSuppressed-1 {
				// Markers belong to the clients that overflowed, nobody else.
				assertObsLookup(t, o, steady, stableDest, base, "stable.example")
			}
		}
		// The marker budget ran out, so one global marker replaced the whole set.
		o.Observe(steady, sq, sr, base)
		assertObsLookup(t, o, steady, stableDest, base, "")
		assertObsLookup(t, o, steady, stableDest, base.Add(obsCap+time.Second), "")
	})
}

func TestObservationsSuppressedTTL(t *testing.T) {
	base := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	client := obsClient(4096)
	dst := netip.MustParseAddr("203.0.113.7")
	for _, scope := range []string{"lease", "global"} {
		t.Run(scope, func(t *testing.T) {
			o := NewObservations(obsCap)
			if scope == "lease" {
				o.suppress(client, base)
			} else {
				for i := range dnsObsMaxSuppressed + 1 {
					o.suppress(obsClient(i), base)
				}
			}
			observe := func(name string, ttl uint32, seconds int) {
				t.Helper()
				q := obsQuery(t, 1, name+".", dnsmessage.TypeA, dnsmessage.ClassINET)
				r := obsReply(t, q, func(m *dnsmessage.Message) {
					m.Answers = obsRecords(t, name+".", ttl, dst.String())
				})
				o.Observe(client, q, r, base.Add(time.Duration(seconds)*time.Second))
			}

			// A is still live for 29 seconds after the initial window.
			observe("a.example", 30, 29)
			observe("b.example", 30, 31)
			assertObsLookup(t, o, client, dst, base.Add(31*time.Second), "")
			// B was also skipped. A shorter answer must neither shorten
			// its window nor restart suppression for the full TTL cap.
			observe("c.example", 1, 58)
			observe("d.example", 1, 60)
			assertObsLookup(t, o, client, dst, base.Add(60*time.Second), "")
			observe("fresh.example", 30, 61)
			assertObsLookup(t, o, client, dst, base.Add(61*time.Second), "fresh.example")
		})
	}
}

func TestObservationsSuppressionIsolation(t *testing.T) {
	base := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	at := func(seconds int) time.Time { return base.Add(time.Duration(seconds) * time.Second) }
	busy, other := obsClient(4096), obsClient(4097)
	dst := netip.MustParseAddr("203.0.113.7")
	q := obsQuery(t, 1, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
	answer := func(ttl uint32) []byte {
		return obsReply(t, q, func(m *dnsmessage.Message) {
			m.Answers = obsRecords(t, "api.example.", ttl, dst.String())
		})
	}
	r := answer(30)
	overflow := func() *Observations {
		o := NewObservations(obsCap)
		for i := range dnsObsMaxSuppressed + 1 {
			o.suppress(obsClient(i), base)
		}
		return o
	}

	t.Run("one busy lease", func(t *testing.T) {
		o := overflow()
		o.Observe(busy, q, r, at(20))
		o.Observe(other, q, r, at(30))
		assertObsLookup(t, o, other, dst, at(30), "api.example")
		for _, sec := range []int{40, 60, 80} {
			o.Observe(busy, q, r, at(sec))
			o.Observe(other, q, r, at(sec))
			assertObsLookup(t, o, busy, dst, at(sec), "")
			assertObsLookup(t, o, other, dst, at(sec), "api.example")
		}
		o.Observe(busy, q, r, at(110))
		assertObsLookup(t, o, busy, dst, at(110), "api.example")
	})

	t.Run("reuse a freed marker", func(t *testing.T) {
		o := overflow()
		for i := range dnsObsMaxSuppressed {
			o.Observe(obsClient(i), q, r, at(20))
		}
		// With no free marker, the short answer must be covered globally.
		o.Observe(busy, q, answer(10), at(25))
		if len(o.suppressed) > dnsObsMaxSuppressed {
			t.Fatal("marker budget exceeded")
		}
		o.Forget(obsClient(0))
		o.Observe(busy, q, r, at(29))
		o.Observe(other, q, answer(1), at(34))
		assertObsLookup(t, o, other, dst, at(34), "")
		o.Observe(other, q, r, at(35))
		assertObsLookup(t, o, other, dst, at(35), "api.example")
		o.Observe(obsClient(1), q, answer(1), at(35))
		assertObsLookup(t, o, obsClient(1), dst, at(35), "")
		o.Observe(busy, q, answer(1), at(58))
		assertObsLookup(t, o, busy, dst, at(58), "")
		o.Observe(busy, q, r, at(59))
		assertObsLookup(t, o, busy, dst, at(59), "api.example")
	})

	t.Run("reuse markers covered by the global deadline", func(t *testing.T) {
		o := overflow()
		short := answer(11)
		for i := range dnsObsMaxSuppressed {
			o.Observe(obsClient(i), q, short, at(20))
		}
		// At 21s the full budget forces a global deadline of 51s.
		// It covers every 31s marker, so the next reply can use one.
		o.Observe(busy, q, r, at(21))
		o.Observe(busy, q, r, at(22))
		o.Observe(other, q, r, at(51))
		assertObsLookup(t, o, other, dst, at(51), "api.example")
		o.Observe(busy, q, answer(1), at(51))
		assertObsLookup(t, o, busy, dst, at(51), "")
		o.Observe(busy, q, r, at(52))
		assertObsLookup(t, o, busy, dst, at(52), "api.example")
	})
}

func TestObservationsForget(t *testing.T) {
	base := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	client := obsClient(5)
	dest := netip.MustParseAddr("203.0.113.7")

	observeName := func(t *testing.T, o *Observations, id uint16, name string, at time.Time) {
		t.Helper()
		q := obsQuery(t, id, name, dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, name, 60, dest.String()) })
		o.Observe(client, q, r, at)
	}

	t.Run("drops only this client", func(t *testing.T) {
		o := NewObservations(obsCap)
		other := obsClient(6)
		observeName(t, o, 1, "api.example.", base)
		q := obsQuery(t, 2, "api.example.", dnsmessage.TypeA, dnsmessage.ClassINET)
		r := obsReply(t, q, func(m *dnsmessage.Message) { m.Answers = obsRecords(t, "api.example.", 60, dest.String()) })
		o.Observe(other, q, r, base)

		o.Forget(client)
		assertObsLookup(t, o, client, dest, base, "")
		assertObsLookup(t, o, other, dest, base, "api.example")
	})

	t.Run("reused client address stops inheriting the old owner", func(t *testing.T) {
		o := NewObservations(obsCap)
		observeName(t, o, 3, "old-device.example.", base)
		observeName(t, o, 4, "new-device.example.", base)
		// Same inner address, two owners: never a confident single answer.
		assertObsLookup(t, o, client, dest, base, "")

		o.Forget(client)
		assertObsLookup(t, o, client, dest, base, "")
		observeName(t, o, 5, "new-device.example.", base)
		assertObsLookup(t, o, client, dest, base, "new-device.example")
	})

	t.Run("lifts the suppression window", func(t *testing.T) {
		o := NewObservations(obsCap)
		observeName(t, o, 6, "api.example.", base)
		bulkQ, bulkR := obsRoundRobin(t, 7, "rr.example.", dnsObsMaxPerClient+2)
		o.Observe(client, bulkQ, bulkR, base)
		assertObsLookup(t, o, client, dest, base, "")

		o.Forget(client)
		assertObsLookup(t, o, client, dest, base, "")
		observeName(t, o, 8, "api.example.", base)
		assertObsLookup(t, o, client, dest, base, "api.example")
	})
}
