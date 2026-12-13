//go:build linux

package main

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

func vpnTableRules(spec vpnNetworkSpec) (string, error) {
	if !vpnInterfacePattern.MatchString(spec.tun) || !spec.pool.IsValid() || !spec.pool.Addr().Is4() || !spec.gateway.IsValid() || !spec.gateway.Addr().Is4() || !spec.pool.Contains(spec.gateway.Addr()) || spec.port == 0 || spec.rule.mark == 0 {
		return "", fmt.Errorf("invalid VPN network settings")
	}
	gateway := spec.gateway.Addr()
	return fmt.Sprintf(`table inet ssh_gate_vpn {
 chain prerouting {
  type filter hook prerouting priority mangle; policy accept;
  iifname %q ip daddr %s meta l4proto { tcp, udp } th dport 53 counter return
  iifname %q ip saddr %s ip daddr %s tcp dport 443 counter return
  iifname %q ip saddr %s meta l4proto tcp counter meta mark set %#x tproxy ip to 0.0.0.0:%d accept
 }
 chain input {
  type filter hook input priority filter; policy accept;
  iifname %q ip saddr %s ip daddr %s tcp dport 53 counter accept
  iifname %q ip saddr %s ip daddr %s udp dport 53 counter accept
  iifname %q ip saddr %s ip daddr %s tcp dport 443 counter accept
  ip daddr %s tcp dport 443 counter drop
  iifname %q ip saddr %s meta l4proto tcp meta mark & %#x == %#x counter accept
  tcp dport %d meta mark & %#x != %#x counter drop
  iifname %q counter drop
 }
 chain forward {
  type filter hook forward priority filter; policy accept;
  iifname %q counter drop
 }
}
`, spec.tun, gateway, spec.tun, spec.pool, gateway, spec.tun, spec.pool, spec.rule.mark, spec.port,
		spec.tun, spec.pool, gateway, spec.tun, spec.pool, gateway, spec.tun, spec.pool, gateway, gateway,
		spec.tun, spec.pool, spec.rule.mark, spec.rule.mark, spec.port, spec.rule.mark, spec.rule.mark, spec.tun, spec.tun), nil
}

func replaceVPNTable(ctx context.Context, spec vpnNetworkSpec) error {
	rules, err := vpnTableRules(spec)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	list := exec.CommandContext(ctx, "nft", "list", "tables")
	out, err := list.CombinedOutput()
	if err != nil {
		return fmt.Errorf("list nftables tables: %w: %s", err, strings.TrimSpace(string(out)))
	}
	exists := false
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == "table inet ssh_gate_vpn" {
			exists = true
			break
		}
	}
	if exists {
		rules = "delete table inet ssh_gate_vpn\n" + rules
	}
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	out, err = cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("replace nftables table inet ssh_gate_vpn: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func removeVPNTable(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "delete", "table", "inet", "ssh_gate_vpn")
	out, err := cmd.CombinedOutput()
	if err != nil {
		list, listErr := exec.CommandContext(ctx, "nft", "list", "tables").CombinedOutput()
		if listErr == nil {
			found := false
			for _, line := range strings.Split(string(list), "\n") {
				if strings.TrimSpace(line) == "table inet ssh_gate_vpn" {
					found = true
					break
				}
			}
			if !found {
				return nil
			}
		}
		return fmt.Errorf("remove nftables table inet ssh_gate_vpn: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

var nftCounterListing = regexp.MustCompile(`counter packets [0-9]+ bytes [0-9]+`)
var nftLeadingZero = regexp.MustCompile(`0x0+`)

func normalizeVPNTable(s string) string {
	s = nftCounterListing.ReplaceAllString(s, "counter")
	s = nftLeadingZero.ReplaceAllString(s, "0x")
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		fields := strings.Fields(line)
		out := fields[:0]
		for _, field := range fields {
			if field != "counter" {
				out = append(out, field)
			}
		}
		normalized := strings.Join(out, " ")
		normalized = strings.ReplaceAll(normalized, "meta l4proto { tcp, udp }", "meta l4proto { 6, 17 }")
		normalized = strings.ReplaceAll(normalized, "meta l4proto tcp ", "meta l4proto 6 ")
		if strings.HasSuffix(normalized, "meta l4proto tcp") {
			normalized = strings.TrimSuffix(normalized, "tcp") + "6"
		}
		if normalized != "" {
			lines = append(lines, normalized)
		}
	}
	return strings.Join(lines, "\n")
}

func vpnTableMatches(ctx context.Context, spec vpnNetworkSpec) (bool, error) {
	expected, err := vpnTableRules(spec)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	list, err := exec.CommandContext(ctx, "nft", "list", "tables").CombinedOutput()
	if err != nil {
		return false, fmt.Errorf("list nftables tables: %w: %s", err, strings.TrimSpace(string(list)))
	}
	found := false
	for _, line := range strings.Split(string(list), "\n") {
		if strings.TrimSpace(line) == "table inet ssh_gate_vpn" {
			found = true
			break
		}
	}
	if !found {
		return false, nil
	}
	out, err := exec.CommandContext(ctx, "nft", "list", "table", "inet", "ssh_gate_vpn").CombinedOutput()
	if err != nil {
		return false, fmt.Errorf("inspect nftables table inet ssh_gate_vpn: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return normalizeVPNTable(string(out)) == normalizeVPNTable(expected), nil
}
