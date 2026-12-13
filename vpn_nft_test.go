//go:build linux

package main

import "testing"

func TestNormalizeVPNTableProtocolNames(t *testing.T) {
	named := `meta l4proto { tcp, udp } th dport 53 meta l4proto tcp`
	numeric := `meta l4proto { 6, 17 } th dport 53 meta l4proto 6`
	if normalizeVPNTable(named) != normalizeVPNTable(numeric) {
		t.Fatalf("protocol names and numbers differ: %q vs %q", normalizeVPNTable(named), normalizeVPNTable(numeric))
	}
}

func TestNormalizeVPNTablePreservesRuleBoundaries(t *testing.T) {
	one := "chain forward {\n iifname \"veepvpn\" counter drop\n}"
	two := "chain forward {\n iifname \"veepvpn\" counter\n drop\n}"
	if normalizeVPNTable(one) == normalizeVPNTable(two) {
		t.Fatal("different rules normalize equally")
	}
}
