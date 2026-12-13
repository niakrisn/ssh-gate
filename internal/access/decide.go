// Package access decides whether a request may reach its destination.
package access

import (
	"net/netip"

	"ssh-gate/internal/config"
	"ssh-gate/internal/matcher"
)

func action(s string) matcher.Verdict {
	if s == "allow" {
		return matcher.Yes
	}
	return matcher.No
}

// Decide returns Unknown before DNS only if different answers can lead to
// different decisions. Call it again for each actual destination IP.
func Decide(a config.Access, f matcher.Facts) matcher.Verdict {
	if f.Protocol == "transparent" {
		f.Name = ""
	}
	fallback := action(a.Default)
	pending := matcher.Unknown
	var covered networks
rules:
	for _, rule := range a.Rules {
		switch matcher.Match(rule.Match, f) {
		case matcher.Yes:
			fallback = action(rule.Action)
			break rules
		case matcher.Unknown:
			prefix := rule.Match.Destination.Masked()
			if pending == matcher.Unknown {
				pending = action(rule.Action)
				covered = make(networks)
				// Match unmaps IPv4, so IPv6 rules cannot see this range.
				covered.add(mappedIPv4)
			}
			if pending != action(rule.Action) {
				if !covered.contains(prefix) {
					return matcher.Unknown
				}
				continue
			}
			covered.add(prefix)
			if covered[allIPv4] && covered[allIPv6] {
				return pending
			}
		}
	}
	if pending != matcher.Unknown && pending != fallback {
		return matcher.Unknown
	}
	return fallback
}

var (
	allIPv4    = netip.MustParsePrefix("0.0.0.0/0")
	allIPv6    = netip.MustParsePrefix("::/0")
	mappedIPv4 = netip.MustParsePrefix("::ffff:0:0/96")
)

// A true entry covers the entire prefix. A false entry marks a parent
// with just one covered half. Two complete halves also cover the parent.
type networks map[netip.Prefix]bool

func (n networks) add(p netip.Prefix) {
	for !n[p] {
		n[p] = true
		if p.Bits() == 0 {
			return
		}
		p = netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked()
		if _, seen := n[p]; !seen {
			n[p] = false
			return
		}
	}
}

func (n networks) contains(p netip.Prefix) bool {
	for bits := p.Bits(); bits >= 0; bits-- {
		if n[netip.PrefixFrom(p.Addr(), bits).Masked()] {
			return true
		}
	}
	return false
}
