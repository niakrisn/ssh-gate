package main

import "net/netip"

// NameSource tells Classify where DestinationFacts.Name came from. The
// source, not the text, decides whether the name may match domain rules: an
// explicit request keeps the legacy text semantics (an IP literal stays
// plain text for old rules), SNI and DNS answers carry DNS names validated
// by the collecting entry, and NameNone carries no name at all.
type NameSource uint8

const (
	NameNone NameSource = iota
	NameRequest
	NameSNI
	NameDNS
)

// DestinationFacts is everything Classify may look at. OriginalIP is the
// known packet destination, never a name lookup result. ResolvedIPs carries
// only the addresses an explicit proxy prepared for its own connection.
// Adapters must not mix the two fields.
type DestinationFacts struct {
	Name        string
	Source      NameSource
	OriginalIP  netip.Addr
	ResolvedIPs []netip.Addr
}

// RouteDecision is the chosen Route plus a reason compatible with the
// existing access log: "private", "direct:<rule>" or "fallback".
type RouteDecision struct {
	Route  Route
	Reason string
}

// Classify applies the shared rule order to known facts. It is pure: no
// resolution, no dialing, no clock; pool choice, quotas and the DNS policy
// stay in the Opener. A private address in ResolvedIPs never produces the
// "private" reason - only OriginalIP or an explicit-request literal can -
// so a tunnel DNS answer inside a private range cannot fake the private
// shortcut (ip: rules still match it).
func (e *RuleEngine) Classify(f DestinationFacts) RouteDecision {
	host := normalizeHost(f.Name)

	if f.Source == NameRequest {
		// Legacy decideHost order for a literal: private, ip:, then the
		// text rules, so "203.0.113.7" and re:^203[.]... keep matching.
		if host != "" {
			if ip, err := netip.ParseAddr(host); err == nil {
				if e.isPrivate(ip) {
					return RouteDecision{Route: RouteDirect, Reason: "private"}
				}
				if reason := e.matchCIDR([]netip.Addr{ip}); reason != "" {
					return RouteDecision{Route: RouteDirect, Reason: reason}
				}
			}
		}
		// An explicit name: rules first, then ip: over the answers the
		// proxy itself prepared.
		if reason := e.matchText(host); reason != "" {
			return RouteDecision{Route: RouteDirect, Reason: reason}
		}
		if reason := e.matchCIDR(f.ResolvedIPs); reason != "" {
			return RouteDecision{Route: RouteDirect, Reason: reason}
		}
		return RouteDecision{Route: RouteTunnel, Reason: "fallback"}
	}

	// Transparent facts: the packet destination is the target. A name hint
	// may select a domain rule but never replaces the address, and the IP
	// text in a hint is not a name. Unknown sources carry no usable name.
	if f.OriginalIP.IsValid() && e.isPrivate(f.OriginalIP) {
		return RouteDecision{Route: RouteDirect, Reason: "private"}
	}
	if f.Source == NameSNI || f.Source == NameDNS {
		if host != "" {
			if _, err := netip.ParseAddr(host); err != nil {
				if reason := e.matchText(host); reason != "" {
					return RouteDecision{Route: RouteDirect, Reason: reason}
				}
			}
		}
	}
	if f.OriginalIP.IsValid() {
		if reason := e.matchCIDR([]netip.Addr{f.OriginalIP}); reason != "" {
			return RouteDecision{Route: RouteDirect, Reason: reason}
		}
	}
	return RouteDecision{Route: RouteTunnel, Reason: "fallback"}
}

// matchText reports the first domain or regex rule matching the normalized
// host. ip: rules are skipped by matchesHost itself (no pattern, no domain).
// The empty host reaches the regex rules as the old decideHost did; domain
// rules can never match it because parseRuleEntry rejects empty domains.
func (e *RuleEngine) matchText(host string) string {
	for _, r := range e.rules {
		if r.matchesHost(host) {
			return "direct:" + r.raw
		}
	}
	return ""
}
