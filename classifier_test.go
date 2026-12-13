package main

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"sync/atomic"
	"testing"
)

// TestClassifierFacts: Classify decides from the facts and the rules only.
// A name from any source feeds the domain rules, an original IP feeds
// private and ip:, and the two never impersonate each other: a private
// resolver answer is not the original private IP, and a domain rule written
// as IP text never fires for a nameless transparent destination (the packet
// address is not turned into a name).
func TestClassifierFacts(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.7")
	private := netip.MustParseAddr("10.1.2.3")
	cases := []struct {
		rules []string
		facts DestinationFacts
		want  RouteDecision
	}{
		{[]string{"example.com"}, DestinationFacts{Name: "EXAMPLE.COM.", Source: NameRequest}, RouteDecision{RouteDirect, "direct:example.com"}},
		{[]string{"example.com"}, DestinationFacts{Name: "example.com", Source: NameSNI, OriginalIP: ip}, RouteDecision{RouteDirect, "direct:example.com"}},
		{[]string{"ip:203.0.113.0/24"}, DestinationFacts{OriginalIP: ip}, RouteDecision{RouteDirect, "direct:ip:203.0.113.0/24"}},
		{nil, DestinationFacts{Name: "example.com", Source: NameRequest, ResolvedIPs: []netip.Addr{private}}, RouteDecision{RouteTunnel, "fallback"}},
		{nil, DestinationFacts{OriginalIP: private}, RouteDecision{RouteDirect, "private"}},
		{[]string{"203.0.113.7"}, DestinationFacts{OriginalIP: ip}, RouteDecision{RouteTunnel, "fallback"}},
		// A hint that only spells an IP literal is not a name (validated by
		// the entry upstream, double-checked here).
		{[]string{"203.0.113.7"}, DestinationFacts{Name: "203.0.113.7", Source: NameSNI, OriginalIP: ip}, RouteDecision{RouteTunnel, "fallback"}},
		// An unknown source carries no usable name.
		{[]string{"example.com"}, DestinationFacts{Name: "example.com", Source: NameSource(9), OriginalIP: ip}, RouteDecision{RouteTunnel, "fallback"}},
		// Only the original destination can match a CIDR for transparent traffic.
		{[]string{"ip:10.0.0.0/8"}, DestinationFacts{Name: "example.com", Source: NameSNI, OriginalIP: ip, ResolvedIPs: []netip.Addr{private}}, RouteDecision{RouteTunnel, "fallback"}},
		{[]string{"ip:10.0.0.0/8"}, DestinationFacts{Name: "example.com", Source: NameDNS, OriginalIP: ip, ResolvedIPs: []netip.Addr{private}}, RouteDecision{RouteTunnel, "fallback"}},
		// For transparent facts the private reason outranks a domain match.
		{[]string{"example.com"}, DestinationFacts{Name: "example.com", Source: NameDNS, OriginalIP: private}, RouteDecision{RouteDirect, "private"}},
	}
	for _, tc := range cases {
		rules, err := NewRuleEngine(tc.rules)
		if err != nil {
			t.Fatal(err)
		}
		if got := rules.Classify(tc.facts); got != tc.want {
			t.Fatalf("Classify(%+v) = %+v; want %+v", tc.facts, got, tc.want)
		}
	}
}

// TestClassifierDoesNotResolve: Classify is a pure decision. Both resolvers
// are wired to fail the test on contact, the same facts decide identically
// for every name source, the decision is repeatable, and the caller's
// address slice is never mutated.
func TestClassifierDoesNotResolve(t *testing.T) {
	var dohReqs atomic.Int64
	srv := startFakeDoHServer(t, func(name, _ string) dohAnswer {
		dohReqs.Add(1)
		t.Errorf("remote resolver asked for %s", name)
		return dohAnswer{status: 3}
	})
	rules, err := NewRuleEngine([]string{"example.com"})
	if err != nil {
		t.Fatal(err)
	}
	d, b := setBootstrap(t, srv)
	rules.SetDOH(b.addr, d)
	rules.dns.dohClient.Transport.(*http.Transport).TLSClientConfig = b.tls
	rules.dns.localLookup = func(context.Context, string) ([]net.IPAddr, error) {
		t.Error("local resolver called by Classify")
		return nil, nil
	}

	want := RouteDecision{RouteDirect, "direct:example.com"}
	for _, src := range []NameSource{NameRequest, NameSNI, NameDNS} {
		f := DestinationFacts{Name: "EXAMPLE.com.", Source: src}
		for i := 0; i < 2; i++ {
			if got := rules.Classify(f); got != want {
				t.Fatalf("Classify(%+v) = %+v, want %+v", f, got, want)
			}
		}
	}

	// ResolvedIPs only ever feed ip: rules; the caller's slice must survive
	// intact, whatever normalization the decision needs internally.
	resolved := []netip.Addr{netip.MustParseAddr("::ffff:203.0.113.9"), netip.MustParseAddr("2001:db8::1")}
	before := append([]netip.Addr(nil), resolved...)
	rules.Classify(DestinationFacts{Name: "other.example", Source: NameRequest, ResolvedIPs: resolved})
	if !reflect.DeepEqual(resolved, before) {
		t.Fatalf("Classify mutated ResolvedIPs: %v, want %v", resolved, before)
	}

	if n := dohReqs.Load(); n != 0 {
		t.Fatalf("DoH requests = %d, want 0", n)
	}
	if n := rules.dns.lookups.Load(); n != 0 {
		t.Fatalf("resolver lookups = %d, want 0", n)
	}
}
