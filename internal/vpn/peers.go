package vpn

import (
	"net/netip"
	"slices"

	"ssh-gate/internal/session"
)

// Peer describes a live lease. Only administrators may read these fields.
type Peer struct {
	ID      session.ID `json:"id"`
	User    string     `json:"user"`
	Device  string     `json:"device"`
	Address netip.Addr `json:"address"`
}

// Peers excludes canceled leases and non-VPN sessions in the registry.
func (g *Guard) Peers() []Peer {
	g.mu.RLock()
	out := make([]Peer, 0, len(g.owners))
	for ip := range g.owners {
		if o := g.active(ip); o != nil {
			out = append(out, Peer{ID: o.id, User: o.principal.User, Device: o.principal.Device, Address: ip})
		}
	}
	g.mu.RUnlock()
	slices.SortFunc(out, func(a, b Peer) int { return a.Address.Compare(b.Address) })
	return out
}
