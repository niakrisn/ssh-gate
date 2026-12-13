// Package routing selects an upstream group from known request facts.
package routing

import (
	"net/netip"
	"strconv"

	"ssh-gate/internal/config"
	"ssh-gate/internal/matcher"
)

// Select tries each rule against all allowed candidates before moving to
// the next rule. Without answers, it uses the original facts, including IP.
func Select(r config.Routing, f matcher.Facts, candidates []netip.Addr) (group, reason string) {
	if f.Name == "" {
		f.Name = f.Hint
	}
	if len(candidates) == 0 {
		candidates = []netip.Addr{f.IP}
	}
	for i, rule := range r.Rules {
		for _, ip := range candidates {
			f.IP = ip
			if matcher.Match(rule.Match, f) == matcher.Yes {
				return rule.Upstream, "routing.rules[" + strconv.Itoa(i) + "]"
			}
		}
	}
	return r.Default, "routing.default"
}
