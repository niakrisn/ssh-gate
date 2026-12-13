// Package matcher checks the conditions shared by access and routing.
package matcher

import (
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/idna"

	"ssh-gate/internal/config"
	"ssh-gate/internal/session"
)

type Facts struct {
	Ingress, Protocol string
	Name, Hint        string // Explicit request and untrusted routing hint.
	Source, IP        netip.Addr
	Port              uint16
	Principal         *session.Principal
}

type Verdict uint8

const (
	No Verdict = iota
	Yes
	Unknown
)

// Match ignores Hint. A missing destination IP can only defer the result
// after every other condition matches.
func Match(m config.Match, f Facts) Verdict {
	if m.Ingress != "" && m.Ingress != f.Ingress || m.Protocol != "" && m.Protocol != f.Protocol {
		return No
	}
	if m.PortFrom != 0 && (f.Port < m.PortFrom || f.Port > m.PortTo) {
		return No
	}
	if m.Source.IsValid() && !m.Source.Contains(f.Source.Unmap().WithZone("")) {
		return No
	}
	if m.User != "" || m.Group != "" {
		p := f.Principal
		if p == nil || m.User != "" && m.User != p.Provider+"/"+p.User {
			return No
		}
		if m.Group != "" {
			provider, group, ok := strings.Cut(m.Group, "/")
			if !ok || provider != p.Provider || !slices.Contains(p.Groups, group) {
				return No
			}
		}
	}
	if m.Domain != "" && !matchesDomain(m.Domain, f.Name) {
		return No
	}
	if m.Destination.IsValid() {
		if !f.IP.IsValid() {
			return Unknown
		}
		if !m.Destination.Contains(f.IP.Unmap().WithZone("")) {
			return No
		}
	}
	return Yes
}

func matchesDomain(domain, name string) bool {
	host := strings.TrimSuffix(CanonicalName(name), ".")
	if host == "" {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	suffix := strings.TrimSuffix(CanonicalName(domain), ".")
	return suffix != "" && (host == suffix || strings.HasSuffix(host, "."+suffix))
}

// CanonicalName returns lowercase ASCII or "" for an invalid name.
// Keep the root dot for system DNS and allow ASCII labels containing '_'.
func CanonicalName(name string) string {
	if strings.IndexFunc(name, func(r rune) bool { return r > 127 }) >= 0 {
		ascii, err := idna.Lookup.ToASCII(name)
		if err != nil {
			return ""
		}
		name = ascii
	}
	name = strings.ToLower(name)
	host := strings.TrimSuffix(name, ".")
	if len(host) > 253 {
		return ""
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return ""
			}
		}
	}
	return name
}
