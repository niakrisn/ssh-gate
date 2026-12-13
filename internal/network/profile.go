package network

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"ssh-gate/internal/config"
)

type Profile struct {
	VPN                       config.VPN
	Pool                      netip.Prefix
	Transparent, Relay, Stats config.Ingress
}

// Build derives the managed listeners from one validated IKEv2 ingress.
func Build(in config.Ingress) (Profile, error) {
	v := in.VPN
	if in.Type != "ikev2" || in.DNSUpstream == "" {
		return Profile{}, errors.New("VPN requires an IKEv2 ingress with a DNS upstream")
	}
	if !config.ValidTUNName(v.TUN) {
		return Profile{}, fmt.Errorf("invalid VPN interface name %q", v.TUN)
	}
	if !v.ValidMTU() {
		return Profile{}, fmt.Errorf("invalid VPN MTU %d", v.MTU)
	}
	if !v.ValidPolicyRule() {
		return Profile{}, errors.New("invalid VPN routing mark, table or priority")
	}
	if !config.ValidVPNPool(in.Pool) {
		return Profile{}, fmt.Errorf("invalid VPN client pool %s", in.Pool)
	}
	// IKEv2 announces Gateway as the DNS server.
	if gateway := in.Pool.Addr().Next(); v.Gateway != gateway {
		return Profile{}, fmt.Errorf("VPN gateway and announced DNS must equal %s", gateway)
	}
	if v.Port == 0 || v.Port == 53 || v.Port == 443 && v.StatsHost != "" {
		return Profile{}, fmt.Errorf("invalid or conflicting VPN transparent port %d", v.Port)
	}

	listener := func(kind string, addr netip.Addr, port uint16) config.Ingress {
		out := in
		out.Type = kind
		out.Listen = netip.AddrPortFrom(addr, port).String()
		out.AllowedClients = []netip.Prefix{in.Pool}
		out.DeniedDestinations = slices.Clone(in.DeniedDestinations)
		out.Records = maps.Clone(in.Records)
		for host, ips := range out.Records {
			out.Records[host] = slices.Clone(ips)
		}
		return out
	}
	p := Profile{
		VPN:         v,
		Pool:        in.Pool,
		Transparent: listener("transparent", netip.IPv4Unspecified(), v.Port),
		Relay:       listener("dns", v.Gateway, 53),
	}
	if v.StatsHost != "" {
		p.Stats = listener("stats", v.Gateway, 443)
	}
	return p, nil
}
