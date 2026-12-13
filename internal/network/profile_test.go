package network

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ssh-gate/internal/config"
)

func TestProfile(t *testing.T) {
	plan, err := config.Load("../config/testdata/full.yaml")
	if err != nil {
		t.Fatal(err)
	}
	in := plan.Ingresses["employees"]
	p, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if p.Relay.Listen != "10.77.0.1:53" || p.Transparent.Listen != "0.0.0.0:15001" || p.Stats.Listen != "" {
		t.Fatal(p)
	}
	if p.Pool != netip.MustParsePrefix("10.77.0.0/24") || p.VPN != (config.VPN{
		Gateway: netip.MustParseAddr("10.77.0.1"), TUN: "veepvpn", MTU: config.DefaultVPNMTU, Port: 15001, Mark: 1, Table: 100, Pref: 100,
	}) {
		t.Fatal(p)
	}

	t.Run("custom pool and statistics", func(t *testing.T) {
		custom := in
		custom.Pool = netip.MustParsePrefix("10.78.2.32/30")
		custom.VPN = config.VPN{
			Gateway: netip.MustParseAddr("10.78.2.33"), StatsHost: "stats.vpn.example.org",
			TUN: "vpn-1", MTU: 1320, Port: 18080, Mark: 2, Table: 101, Pref: 0,
		}
		custom.DeniedDestinations = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		custom.Records = map[string][]netip.Addr{"host.example.org": {netip.MustParseAddr("10.78.2.34")}}
		p, err := Build(custom)
		if err != nil {
			t.Fatal(err)
		}
		if p.Pool != custom.Pool || p.VPN != custom.VPN || p.Relay.Listen != "10.78.2.33:53" ||
			p.Transparent.Listen != "0.0.0.0:18080" || p.Stats.Listen != "10.78.2.33:443" {
			t.Fatal(p)
		}
		for kind, got := range map[string]config.Ingress{"transparent": p.Transparent, "dns": p.Relay, "stats": p.Stats} {
			want := custom
			want.Type, want.Listen = kind, got.Listen
			want.AllowedClients = []netip.Prefix{custom.Pool}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s ingress = %+v, want %+v", kind, got, want)
			}
		}
		if !slices.Equal(custom.AllowedClients, []netip.Prefix{in.Pool}) {
			t.Fatal("changed the original client networks")
		}
		p.Transparent.AllowedClients[0] = netip.Prefix{}
		p.Transparent.DeniedDestinations[0] = netip.Prefix{}
		p.Relay.Records["host.example.org"][0] = netip.Addr{}
		if p.Relay.AllowedClients[0] != custom.Pool || p.Stats.AllowedClients[0] != custom.Pool ||
			!custom.Records["host.example.org"][0].IsValid() || !custom.DeniedDestinations[0].IsValid() {
			t.Fatal("profile shares mutable data with the plan or another listener")
		}
	})

	for name, change := range map[string]func(*config.Ingress){
		"standalone":        func(i *config.Ingress) { i.Type = "dns" },
		"gateway":           func(i *config.Ingress) { i.VPN.Gateway = i.VPN.Gateway.Next() },
		"no gateway":        func(i *config.Ingress) { i.VPN.Gateway = netip.Addr{} },
		"invalid pool":      func(i *config.Ingress) { i.Pool = netip.Prefix{} },
		"IPv6":              func(i *config.Ingress) { i.Pool = netip.MustParsePrefix("fd00::/64") },
		"host bits":         func(i *config.Ingress) { i.Pool = netip.MustParsePrefix("10.77.0.1/24") },
		"small pool":        func(i *config.Ingress) { i.Pool = netip.MustParsePrefix("10.77.0.0/31") },
		"unrestricted":      func(i *config.Ingress) { i.Pool = netip.MustParsePrefix("0.0.0.0/0") },
		"no DNS upstream":   func(i *config.Ingress) { i.DNSUpstream = "" },
		"invalid TUN":       func(i *config.Ingress) { i.VPN.TUN = "bad@name" },
		"missing MTU":       func(i *config.Ingress) { i.VPN.MTU = 0 },
		"small MTU":         func(i *config.Ingress) { i.VPN.MTU = 1279 },
		"large MTU":         func(i *config.Ingress) { i.VPN.MTU = 1501 },
		"zero port":         func(i *config.Ingress) { i.VPN.Port = 0 },
		"DNS conflict":      func(i *config.Ingress) { i.VPN.Port = 53 },
		"stats conflict":    func(i *config.Ingress) { i.VPN.Port, i.VPN.StatsHost = 443, "stats.example.org" },
		"zero mark":         func(i *config.Ingress) { i.VPN.Mark = 0 },
		"reserved table":    func(i *config.Ingress) { i.VPN.Table = 253 },
		"reserved priority": func(i *config.Ingress) { i.VPN.Pref = 32766 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := in
			change(&bad)
			if bad.Pool != in.Pool && bad.Pool.IsValid() {
				bad.VPN.Gateway = bad.Pool.Addr().Next()
			}
			if p, err := Build(bad); err == nil {
				t.Fatalf("accepted invalid profile %+v", p)
			}
		})
	}
}
