//go:build linux && rule_netns

package main

import (
	"context"
	"os/exec"
	"strings"
	"testing"
)

func nftTest(t *testing.T, args ...string) string {
	t.Helper()
	isolated(t)
	out, err := exec.Command("nft", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("nft %v: %s: %v", args, out, err)
	}
	return string(out)
}

func TestVPNNetworkNftAtomicReplace(t *testing.T) {
	isolated(t)
	nftTest(t, "add", "table", "inet", "unrelated")
	spec := networkTestSpec()
	if err := replaceVPNTable(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	before := nftTest(t, "list", "table", "inet", "ssh_gate_vpn")
	t.Logf("table listing:\n%s", before)
	for _, want := range []string{"sgtesttun0", "10.77.0.0/24", "10.77.0.1", "15001", "chain prerouting", "chain input", "chain forward"} {
		if !strings.Contains(before, want) {
			t.Fatalf("missing %s: %s", want, before)
		}
	}
	spec.port = 15002
	if err := replaceVPNTable(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	after := nftTest(t, "list", "table", "inet", "ssh_gate_vpn")
	if !strings.Contains(after, "15002") || strings.Contains(after, "15001") {
		t.Fatalf("replacement wrong: %s", after)
	}
	nftTest(t, "list", "table", "inet", "unrelated")
}

func TestVPNNetworkNftFailurePreservesTable(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	if err := replaceVPNTable(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	before := nftTest(t, "list", "table", "inet", "ssh_gate_vpn")
	spec.tun = "bad\"; flush ruleset; #"
	if err := replaceVPNTable(context.Background(), spec); err == nil {
		t.Fatal("invalid interface accepted")
	}
	after := nftTest(t, "list", "table", "inet", "ssh_gate_vpn")
	if before != after {
		t.Fatalf("table changed after failed replacement: %s", after)
	}
}

func TestVPNNetworkReconcileRouteRule(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	spec.rule = policyRuleSpec{mark: 0xa5, table: 101, pref: 456}
	n, err := openVPNNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if err := n.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	routes := stringMust(t, exec.Command("ip", "-4", "route", "show", "table", "101"))
	if !strings.Contains(routes, "local default dev lo") {
		t.Fatalf("missing route: %s", routes)
	}
	rules := stringMust(t, exec.Command("ip", "-4", "-N", "rule", "show"))
	if !strings.Contains(rules, "456:") || !strings.Contains(rules, "0xa5") {
		t.Fatalf("missing rule: %s", rules)
	}
	if !n.ready.Load() || n.Ready() {
		t.Fatal("reconciled network must wait for subscriptions before readiness")
	}
}

func TestVPNNetworkRejectsRouteRuleConflict(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	spec.rule = policyRuleSpec{mark: 0xa5, table: 101, pref: 456}
	stringMust(t, exec.Command("ip", "-4", "route", "add", "blackhole", "192.0.2.0/24", "table", "101"))
	n, err := openVPNNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if err := n.Reconcile(context.Background()); err == nil {
		t.Fatal("accepted foreign route")
	}
	routes := stringMust(t, exec.Command("ip", "-4", "route", "show", "table", "101"))
	if !strings.Contains(routes, "blackhole 192.0.2.0/24") {
		t.Fatalf("foreign route changed: %s", routes)
	}
}

func stringMust(t *testing.T, cmd *exec.Cmd) string {
	t.Helper()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s: %v", cmd.Args, out, err)
	}
	return string(out)
}

func TestVPNNetworkNftMatchesAndDetectsChange(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	matches, err := vpnTableMatches(context.Background(), spec)
	if err != nil || matches {
		t.Fatalf("missing table: %v, %v", matches, err)
	}
	if err := replaceVPNTable(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	matches, err = vpnTableMatches(context.Background(), spec)
	if err != nil || !matches {
		t.Fatalf("matching table: %v, %v", matches, err)
	}
	nftTest(t, "add", "chain", "inet", "ssh_gate_vpn", "extra")
	matches, err = vpnTableMatches(context.Background(), spec)
	if err != nil || matches {
		t.Fatalf("changed table: %v, %v", matches, err)
	}
}

func TestVPNNetworkRepairsAddressAndTable(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	spec.rule = policyRuleSpec{mark: 0xa5, table: 101, pref: 456}
	n, err := openVPNNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if err = n.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	stringMust(t, exec.Command("ip", "addr", "del", "10.77.0.1/24", "dev", spec.tun))
	nftTest(t, "delete", "table", "inet", "ssh_gate_vpn")
	if err = n.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	addr := stringMust(t, exec.Command("ip", "-4", "addr", "show", "dev", spec.tun))
	if !strings.Contains(addr, "10.77.0.1/24") {
		t.Fatalf("address was not restored: %s", addr)
	}
	matches, err := vpnTableMatches(context.Background(), spec)
	if err != nil || !matches {
		t.Fatalf("table not restored: %v, %v", matches, err)
	}
}

func TestVPNNetworkCloseAfterTableRemoval(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	spec.rule = policyRuleSpec{mark: 0xa5, table: 101, pref: 456}
	n, err := openVPNNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err = n.Reconcile(context.Background()); err != nil {
		n.Close()
		t.Fatal(err)
	}
	nftTest(t, "delete", "table", "inet", "ssh_gate_vpn")
	if err = n.Close(); err != nil {
		t.Fatalf("close after table removal: %v", err)
	}
}

func TestVPNNetworkRejectsUnexpectedInterfaceAddress(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	spec.rule = policyRuleSpec{mark: 0xa5, table: 101, pref: 456}
	n, err := openVPNNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if err = n.Reconcile(context.Background()); err != nil {
		t.Fatal(err)
	}
	stringMust(t, exec.Command("ip", "addr", "add", "198.51.100.2/24", "dev", spec.tun))
	if err = n.Reconcile(context.Background()); err == nil {
		t.Fatal("accepted foreign interface address")
	}
	addr := stringMust(t, exec.Command("ip", "addr", "show", "dev", spec.tun))
	if !strings.Contains(addr, "198.51.100.2/24") {
		t.Fatal("foreign address was removed")
	}
}

func TestVPNNetworkRejectsForeignRuleUsingTable(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	spec.rule = policyRuleSpec{mark: 0xa5, table: 101, pref: 456}
	stringMust(t, exec.Command("ip", "-4", "rule", "add", "pref", "201", "lookup", "101"))
	n, err := openVPNNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if err = n.Reconcile(context.Background()); err == nil {
		t.Fatal("accepted foreign rule that uses reserved table")
	}
	exists, err := inspectVPNRoute(context.Background(), 101)
	if err != nil || exists {
		t.Fatalf("changed route table despite foreign rule: exists=%v err=%v", exists, err)
	}
	rules := stringMust(t, exec.Command("ip", "-4", "-N", "rule", "show"))
	if !strings.Contains(rules, "201:") || !strings.Contains(rules, "lookup 101") {
		t.Fatalf("foreign rule removed: %s", rules)
	}
}

func TestVPNNetworkRejectsEarlierUnmarkedRule(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	spec.rule = policyRuleSpec{mark: 0xa5, table: 101, pref: 456}
	stringMust(t, exec.Command("ip", "-4", "rule", "add", "pref", "200", "lookup", "main"))
	n, err := openVPNNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if err = n.Reconcile(context.Background()); err == nil {
		t.Fatal("accepted earlier unmarked main-table rule")
	}
}

func TestVPNNetworkNftKernelTransactionRollback(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	if err := replaceVPNTable(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	before := nftTest(t, "list", "table", "inet", "ssh_gate_vpn")
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader("delete table inet ssh_gate_vpn\nadd rule inet absent missing drop\n")
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("invalid transaction unexpectedly succeeded: %s", out)
	}
	after := nftTest(t, "list", "table", "inet", "ssh_gate_vpn")
	if before != after {
		t.Fatal("kernel applied part of failed nft transaction")
	}
}
