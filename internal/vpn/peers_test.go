package vpn

import (
	"context"
	"net/netip"
	"testing"

	"ssh-gate/internal/session"
)

func TestLeasePeers(t *testing.T) {
	r := session.NewRegistry()
	p := session.Principal{Provider: "office", User: "sam", Device: "tablet"}
	r.Publish("office", []session.Principal{p})
	g := NewGuard(3, netip.MustParsePrefix("10.21.7.0/24"), r)
	if peers := g.Peers(); peers == nil || len(peers) != 0 {
		t.Fatal(peers)
	}
	stop := func(context.Context) error { return nil }
	if err := r.Register("tls", p, stop); err != nil {
		t.Fatal(err)
	}
	defer r.End("tls")
	lease := session.Lease{Epoch: 3, Number: 1, IP: netip.MustParseAddr("10.21.7.8")}
	if err := g.Bind(lease, "device", p, stop); err != nil {
		t.Fatal(err)
	}
	peers := g.Peers()
	if len(peers) != 1 || peers[0].ID != "device" || peers[0].Address != lease.IP || peers[0].User != p.User || peers[0].Device != p.Device {
		t.Fatal(peers)
	}
	g.Cancel(lease)
	if peers := g.Peers(); len(peers) != 0 {
		t.Fatal(peers)
	}
	if err := g.Release(t.Context(), lease); err != nil {
		t.Fatal(err)
	}
}
