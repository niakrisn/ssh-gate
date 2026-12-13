package routing_test

import (
	"net/netip"
	"strings"
	"testing"

	"ssh-gate/internal/access"
	"ssh-gate/internal/config"
	"ssh-gate/internal/matcher"
	"ssh-gate/internal/routing"
	"ssh-gate/internal/session"
)

func TestPolicy(t *testing.T) {
	v4 := netip.MustParsePrefix("192.0.2.0/24")
	v6 := netip.MustParsePrefix("2001:db8::/32")
	aRecord := netip.MustParseAddr("::ffff:192.0.2.7")
	aaaaRecord := netip.MustParseAddr("2001:db8::7")
	server := config.Match{Domain: "example.org"}

	t.Run("access before and after DNS", func(t *testing.T) {
		f := matcher.Facts{Name: "www.example.org"}
		a := config.Access{
			Rules: []config.AccessRule{
				{Match: config.Match{Destination: v4}, Action: "allow"},
				{Action: "deny"},
			},
			Default: "allow",
		}
		if access.Decide(a, f) != matcher.Unknown {
			t.Fatal(f)
		}
		f.IP = aRecord
		if access.Decide(a, f) != matcher.Yes {
			t.Fatal("allowed candidate rejected")
		}
		f.IP = aaaaRecord
		if access.Decide(a, f) != matcher.No {
			t.Fatal("denied candidate allowed")
		}

		f.IP = netip.Addr{}
		a.Rules[0].Action = "deny"
		if access.Decide(a, f) != matcher.No {
			t.Fatal("all applicable rules deny")
		}
		a.Rules = a.Rules[:1]
		if access.Decide(a, f) != matcher.Unknown {
			t.Fatal("IP deny before default allow must be deferred")
		}
		a.Rules[0].Match.Protocol = "http"
		f.Protocol = "socks5"
		if access.Decide(a, f) != matcher.Yes {
			t.Fatal("irrelevant network condition deferred the decision")
		}
	})

	t.Run("only reachable network rules can change access", func(t *testing.T) {
		f := matcher.Facts{Name: "www.example.org"}
		a := config.Access{
			Rules: []config.AccessRule{
				{Match: config.Match{Destination: netip.MustParsePrefix("192.0.2.0/25")}, Action: "deny"},
				{Match: config.Match{Destination: netip.MustParsePrefix("192.0.2.128/25")}, Action: "deny"},
				{Match: config.Match{Destination: v4}, Action: "allow"},
			},
			Default: "deny",
		}
		if got := access.Decide(a, f); got != matcher.No {
			t.Fatalf("unreachable allow rule caused DNS lookup: %v", got)
		}
		a.Rules[1] = a.Rules[0]
		if got := access.Decide(a, f); got != matcher.Unknown {
			t.Fatalf("duplicate prefix hid a reachable allow rule: %v", got)
		}
		a.Rules[0].Match.Destination = netip.MustParsePrefix("0.0.0.0/0")
		a.Rules[1].Match.Destination = netip.MustParsePrefix("::/0")
		a.Default = "allow"
		if got := access.Decide(a, f); got != matcher.No {
			t.Fatalf("unreachable default changed access: %v", got)
		}

		// The second half of this /95 is IPv4-mapped. Such addresses
		// are matched only against IPv4 rules.
		a = config.Access{
			Rules: []config.AccessRule{
				{Match: config.Match{Destination: netip.MustParsePrefix("::fffe:0:0/96")}, Action: "deny"},
				{Match: config.Match{Destination: netip.MustParsePrefix("::fffe:0:0/95")}, Action: "allow"},
			},
			Default: "deny",
		}
		if got := access.Decide(a, f); got != matcher.No {
			t.Fatalf("IPv4-mapped answers treated as IPv6: %v", got)
		}
	})

	t.Run("all conditions", func(t *testing.T) {
		m := config.Match{
			Ingress: "vpn", Protocol: "transparent", Source: v4,
			User: "company/ann", Group: "company/staff", PortFrom: 443, PortTo: 445,
			Destination: v6,
		}
		f := matcher.Facts{
			Ingress: "vpn", Protocol: "transparent", Source: aRecord, Port: 443, IP: aaaaRecord,
			Principal: &session.Principal{Provider: "company", User: "ann", Groups: []string{"dev", "staff"}},
		}
		for _, tc := range []struct {
			name   string
			change func(*matcher.Facts)
			want   matcher.Verdict
		}{
			{"lower port", func(*matcher.Facts) {}, matcher.Yes},
			{"upper port", func(f *matcher.Facts) { f.Port = 445 }, matcher.Yes},
			{"below range", func(f *matcher.Facts) { f.Port = 442 }, matcher.No},
			{"above range", func(f *matcher.Facts) { f.Port = 446 }, matcher.No},
			{"wrong ingress", func(f *matcher.Facts) { f.Ingress = "office" }, matcher.No},
			{"wrong protocol", func(f *matcher.Facts) { f.Protocol = "http" }, matcher.No},
			{"wrong source", func(f *matcher.Facts) { f.Source = aaaaRecord }, matcher.No},
			{"IPv6 zone", func(f *matcher.Facts) { f.IP = aaaaRecord.WithZone("en0") }, matcher.Yes},
			{"missing principal", func(f *matcher.Facts) { f.Principal = nil }, matcher.No},
			{"unknown destination", func(f *matcher.Facts) { f.IP = netip.Addr{} }, matcher.Unknown},
			{"wrong destination", func(f *matcher.Facts) { f.IP = aRecord }, matcher.No},
		} {
			other := f
			tc.change(&other)
			if got := matcher.Match(m, other); got != tc.want {
				t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
			}
		}
		for _, mismatch := range []config.Match{
			{User: "other/ann"}, {User: "company/bob"}, {Group: "other/staff"}, {Group: "company/ops"},
		} {
			if matcher.Match(mismatch, f) != matcher.No {
				t.Errorf("wrong identity matched %+v", mismatch)
			}
		}
		if matcher.Match(config.Match{User: "company/ann"}, matcher.Facts{}) != matcher.No {
			t.Fatal("missing user matched")
		}
	})

	t.Run("canonical domain and label boundary", func(t *testing.T) {
		for _, tc := range []struct {
			domain, name string
			want         matcher.Verdict
		}{
			{"Example.ORG.", "example.org", matcher.Yes},
			{"example.org", "A.B.EXAMPLE.org.", matcher.Yes},
			{"example.org", "ab--test.example.org", matcher.Yes},
			{"example.org", "_vpn.example.org", matcher.Yes},
			{"example.org", "host\u3002EXAMPLE.org\u3002", matcher.Yes},
			{"example.org", "otherexample.org", matcher.No},
			{"example.org", "example.org.evil", matcher.No},
			{"example.org", "bad..example.org", matcher.No},
			{"example.org", "bad-.example.org", matcher.No},
			{"example.org", strings.Repeat("x.", 128) + "example.org", matcher.No},
			{"example.org", "bad/example.org", matcher.No},
			{"example.org", "example.org..", matcher.No},
			{"example.org", "\u200d.example.org", matcher.No},
			{"example.org", "", matcher.No},
			{"xn--bcher-kva.example", "www.B\u00dcCHER.example.", matcher.Yes},
		} {
			if got := matcher.Match(config.Match{Domain: tc.domain}, matcher.Facts{Name: tc.name}); got != tc.want {
				t.Errorf("domain %q, name %q: got %v, want %v", tc.domain, tc.name, got, tc.want)
			}
		}
	})

	t.Run("hint is only for routing", func(t *testing.T) {
		f := matcher.Facts{Protocol: "transparent", Hint: "www.EXAMPLE.org.", IP: aRecord}
		for _, tc := range []struct {
			action, fallback string
			want             matcher.Verdict
		}{
			{"allow", "deny", matcher.No},
			{"deny", "allow", matcher.Yes},
		} {
			a := config.Access{Rules: []config.AccessRule{{Match: server, Action: tc.action}}, Default: tc.fallback}
			if got := access.Decide(a, f); got != tc.want {
				t.Errorf("hint affected %s: got %v", tc.action, got)
			}
			transparent := f
			transparent.Name = f.Hint
			if got := access.Decide(a, transparent); got != tc.want {
				t.Errorf("transparent name affected %s: got %v", tc.action, got)
			}
			explicit := transparent
			explicit.Protocol = "http"
			if got := access.Decide(a, explicit); got == tc.want || got == matcher.Unknown {
				t.Errorf("explicit name ignored for %s: got %v", tc.action, got)
			}
		}
		r := config.Routing{Rules: []config.RouteRule{{Match: server, Upstream: "hint"}}, Default: "other"}
		if group, reason := routing.Select(r, f, nil); group != "hint" || reason == "" {
			t.Fatalf("hint: %q %q", group, reason)
		}
		f.Protocol, f.Name = "http", "example.net"
		if group, reason := routing.Select(r, f, nil); group != "other" || reason == "" {
			t.Fatalf("explicit name: %q %q", group, reason)
		}
		f.Name = ""
		f.Hint = "192.0.2.7"
		r.Rules[0].Match.Domain = f.Hint
		if group, _ := routing.Select(r, f, nil); group != "other" {
			t.Fatal("IP literal used as a name hint")
		}
	})

	t.Run("rule order before answer order", func(t *testing.T) {
		f := matcher.Facts{Name: "www.example.org"}
		r := config.Routing{
			Rules: []config.RouteRule{
				{Match: config.Match{Destination: v6}, Upstream: "first"},
				{Match: config.Match{Destination: v4}, Upstream: "second"},
				{Match: server, Upstream: "initial"},
			},
			Default: "other",
		}
		if group, _ := routing.Select(r, f, nil); group != "initial" {
			t.Fatalf("before DNS: %q", group)
		}
		for _, answers := range [][]netip.Addr{{aRecord, aaaaRecord}, {aaaaRecord, aRecord}} {
			if group, _ := routing.Select(r, f, answers); group != "first" {
				t.Errorf("answers %v: got %q", answers, group)
			}
		}
		f.IP = aRecord
		if group, _ := routing.Select(r, f, nil); group != "second" {
			t.Fatalf("known IP: %q", group)
		}
	})
}
