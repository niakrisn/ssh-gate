package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

type vpnNetworkSpec struct {
	tun     string
	pool    netip.Prefix
	gateway netip.Prefix
	port    uint16
	rule    policyRuleSpec
}

func buildVPNNetworkSpec(cfg config) (*vpnNetworkSpec, error) {
	if cfg.vpn == nil {
		return nil, nil
	}
	if cfg.dnsRelay == nil || cfg.transparent == nil {
		return nil, errors.New("VPN requires DNS relay and transparent proxy")
	}
	if !vpnInterfacePattern.MatchString(cfg.vpn.tun) {
		return nil, fmt.Errorf("invalid VPN interface name %q", cfg.vpn.tun)
	}
	pool := cfg.vpn.pool
	if !pool.IsValid() || !pool.Addr().Is4() || pool != pool.Masked() || pool.Bits() > 30 {
		return nil, fmt.Errorf("VPN pool %s must have at least four IPv4 addresses", pool)
	}
	gateway := pool.Addr().Next()
	if len(cfg.dnsRelay.AllowedClients) != 1 || cfg.dnsRelay.AllowedClients[0].Masked() != pool || len(cfg.transparent.AllowedClients) != 1 || cfg.transparent.AllowedClients[0].Masked() != pool {
		return nil, errors.New("VPN pool must match DNS and transparent allowed clients")
	}
	if len(cfg.dnsRelay.Listen) == 0 {
		return nil, errors.New("VPN DNS relay listen is missing")
	}
	for _, listen := range cfg.dnsRelay.Listen {
		ap, err := dnsRelayListenEndpoint(listen)
		if err != nil || ap.Addr() != gateway || ap.Port() != 53 {
			return nil, fmt.Errorf("VPN DNS relay %q must listen on %s:53", listen, gateway)
		}
	}
	if len(cfg.vpn.dns) != 1 || cfg.vpn.dns[0] != gateway {
		return nil, fmt.Errorf("VPN announced DNS must equal relay address %s", gateway)
	}
	if cfg.stats != nil {
		host, _, err := net.SplitHostPort(cfg.stats.listen)
		if err != nil || host != gateway.String() {
			return nil, fmt.Errorf("VPN stats must listen on %s", gateway)
		}
	}
	var port uint64
	for _, listen := range cfg.transparent.Listen {
		_, rawPort, err := net.SplitHostPort(listen)
		if err != nil {
			return nil, fmt.Errorf("VPN transparent listener %q: %w", listen, err)
		}
		p, err := strconv.ParseUint(rawPort, 10, 16)
		if err != nil || p == 0 || (port != 0 && port != p) {
			return nil, errors.New("VPN transparent listeners must share one nonzero port")
		}
		port = p
	}
	if port == 0 {
		return nil, errors.New("VPN transparent listener is missing")
	}
	return &vpnNetworkSpec{tun: cfg.vpn.tun, pool: pool, gateway: netip.PrefixFrom(gateway, pool.Bits()), port: uint16(port), rule: cfg.vpn.rule}, nil
}
