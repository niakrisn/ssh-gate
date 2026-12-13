package main

import (
	"net/netip"
	"strings"
	"testing"
)

func TestVPNNetworkSpecDefaults(t *testing.T) {
	cfg, err := loadConfigFile(writeConfig(t, vpnConfigBase+vpnBlock(vpnEntries...)))
	if err != nil {
		t.Fatal(err)
	}
	spec, err := buildVPNNetworkSpec(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if spec == nil {
		t.Fatal("VPN network spec missing")
	}
	if spec.tun != "veepvpn" || spec.pool != netip.MustParsePrefix("10.77.0.0/24") || spec.gateway != netip.MustParsePrefix("10.77.0.1/24") || spec.port != 15001 || spec.rule != (policyRuleSpec{mark: 1, table: 100, pref: 100}) {
		t.Fatalf("unexpected VPN network settings: %+v", spec)
	}
}

func TestVPNNetworkSpecCustomReservations(t *testing.T) {
	body := vpnConfigBase + strings.Replace(vpnBlock(vpnEntries...), "    tun: veepvpn\n", "    tun: veepvpn\n    mark: 2\n    table: 101\n    pref: 200\n", 1)
	cfg, err := loadConfigFile(writeConfig(t, body))
	if err != nil {
		t.Fatal(err)
	}
	spec, err := buildVPNNetworkSpec(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if spec.rule != (policyRuleSpec{mark: 2, table: 101, pref: 200}) {
		t.Fatalf("rule = %+v", spec.rule)
	}
}

func TestVPNNetworkSpecDisabled(t *testing.T) {
	spec, err := buildVPNNetworkSpec(config{})
	if err != nil || spec != nil {
		t.Fatalf("disabled VPN network = %+v, %v", spec, err)
	}
}

func TestVPNNetworkSpecRejectsMismatch(t *testing.T) {
	for _, tc := range []struct{ name, base, vpn string }{
		{"DNS listen outside gateway", strings.Replace(vpnConfigBase, "10.77.0.1:53", "10.77.0.2:53", 1), vpnBlock(vpnEntries...)},
		{"announced DNS outside gateway", vpnConfigBase, vpnBlockReplaced("dns", "[10.77.0.2]")},
		{"multiple proxy ports", strings.Replace(vpnConfigBase, `"0.0.0.0:15001"`, `"0.0.0.0:15001", "0.0.0.0:15002"`, 1), vpnBlock(vpnEntries...)},
		{"mismatched pool", vpnConfigBase, vpnBlockReplaced("pool", "10.78.0.0/24")},
		{"unsupported interface name", vpnConfigBase, vpnBlockReplaced("tun", "bad@name")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadConfigFile(writeConfig(t, tc.base+tc.vpn))
			if err == nil {
				_, err = buildVPNNetworkSpec(cfg)
			}
			if err == nil {
				t.Fatal("inconsistent VPN configuration accepted")
			}
		})
	}
}

func TestVPNNetworkSpecInvalidReservations(t *testing.T) {
	for _, field := range []string{"mark: 0", "table: 0", "table: 253", "pref: 4294967295", "pref: 32766", "pref: 40000"} {
		t.Run(field, func(t *testing.T) {
			body := vpnConfigBase + strings.Replace(vpnBlock(vpnEntries...), "    tun: veepvpn\n", "    tun: veepvpn\n    "+field+"\n", 1)
			if _, err := loadConfigFile(writeConfig(t, body)); err == nil {
				t.Fatalf("accepted %s", field)
			}
		})
	}
}

func TestVPNStartupRejectsSeparateNetworkConfig(t *testing.T) {
	configPath := writeConfig(t, vpnConfigBase+vpnBlock(vpnEntries...))
	if _, err := loadStartupConfig(configPath, writeConfig(t, policyRuleNetworkConfig)); err == nil || !strings.Contains(err.Error(), "separate VPN network config") {
		t.Fatalf("got %v, want explicit separate VPN network config error", err)
	}
}

func TestVPNDisabledRejectsSeparateNetworkConfig(t *testing.T) {
	configPath := writeConfig(t, policyRuleTransparentYAML)
	_, err := loadStartupConfig(configPath, writeConfig(t, policyRuleNetworkConfig))
	if err == nil || !strings.Contains(err.Error(), "separate VPN network config") {
		t.Fatalf("got %v, want explicit unsupported separate VPN network config error", err)
	}
}
