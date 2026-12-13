//go:build linux && rule_netns

package main

import (
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/xen0bit/veepin/dataplane"
	"github.com/xen0bit/veepin/ikev2"
)

func networkTestSpec() vpnNetworkSpec {
	return vpnNetworkSpec{tun: "sgtesttun0", pool: netip.MustParsePrefix("10.77.0.0/24"), gateway: netip.MustParsePrefix("10.77.0.1/24"), port: 15001, rule: policyRuleSpec{mark: 1, table: 100, pref: 100}}
}

func TestVPNNetworkExclusiveTUN(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	if out, err := exec.Command("ip", "link", "add", spec.tun, "type", "dummy").CombinedOutput(); err != nil {
		t.Fatalf("create dummy: %s: %v", out, err)
	}
	defer exec.Command("ip", "link", "delete", spec.tun).Run()
	if n, err := openVPNNetwork(spec); err == nil {
		n.Close()
		t.Fatal("accepted foreign dummy")
	} else if !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("collision error does not identify occupied name: %v", err)
	}
	if err := exec.Command("ip", "link", "show", "dev", spec.tun).Run(); err != nil {
		t.Fatal("foreign dummy deleted")
	}
}

func TestVPNNetworkNameRace(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	var wg sync.WaitGroup
	results := make(chan *vpnNetwork, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := openVPNNetwork(spec)
			if err == nil {
				results <- n
			}
		}()
	}
	wg.Wait()
	close(results)
	var owners []*vpnNetwork
	for n := range results {
		owners = append(owners, n)
	}
	defer func() {
		for _, n := range owners {
			n.Close()
		}
	}()
	if len(owners) != 1 {
		t.Fatalf("got %d owners, want exactly one", len(owners))
	}
}

func TestVPNNetworkCloseRemovesLink(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	n, err := openVPNNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ip", "-4", "addr", "show", "dev", spec.tun).CombinedOutput(); err != nil || !containsLineAddress(string(out), "10.77.0.1/24") {
		n.Close()
		t.Fatalf("gateway missing: %s: %v", out, err)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("ip", "link", "show", "dev", spec.tun).Run(); err == nil {
		t.Fatal("TUN survived closing")
	}
}

func containsLineAddress(out, addr string) bool { return strings.Contains(out, addr) }

func TestVPNNetworkExistingTUN(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	owner, err := openVPNNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if n, err := openVPNNetwork(spec); err == nil {
		n.Close()
		t.Fatal("accepted an existing TUN")
	}
	if err := exec.Command("ip", "link", "show", "dev", spec.tun).Run(); err != nil {
		t.Fatal("existing TUN was removed")
	}
}

func TestVPNNetworkFailureClosesTUN(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	spec.gateway = netip.Prefix{}
	if n, err := openVPNNetwork(spec); err == nil {
		n.Close()
		t.Fatal("accepted invalid address")
	}
	if err := exec.Command("ip", "link", "show", "dev", spec.tun).Run(); err == nil {
		t.Fatal("TUN leaked after error")
	}
}

func TestVPNNetworkSuppliedTUNOwnership(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	n, err := openVPNNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	bad := ikev2.ServerConfig{PSK: "test-secret", LocalID: "vpn.example.test", TUN: n.tun, TUNName: spec.tun, ListenIP: "not-an-ip"}
	if srv, err := ikev2.NewServer(bad); err == nil {
		srv.Close()
		t.Fatal("invalid listen address accepted")
	}
	if err := exec.Command("ip", "link", "show", "dev", spec.tun).Run(); err != nil {
		t.Fatal("failed constructor closed caller TUN")
	}
	good := ikev2.ServerConfig{PSK: "test-secret", LocalID: "vpn.example.test", TUN: n.tun, TUNName: spec.tun, ListenIP: "127.0.0.1", Port500: 11500, Port4500: 14500}
	srv, err := ikev2.NewServer(good)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("ip", "link", "show", "dev", spec.tun).Run(); err == nil {
		t.Fatal("TUN survived server close")
	}
}

func TestVPNNetworkRenameDoesNotConfigureReplacement(t *testing.T) {
	isolated(t)
	spec := networkTestSpec()
	const index = 2000000001
	tun, err := dataplane.OpenTUNExclusive(spec.tun, index)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	stringMust(t, exec.Command("ip", "link", "set", spec.tun, "name", "sgmoved0"))
	stringMust(t, exec.Command("ip", "link", "add", spec.tun, "type", "dummy"))
	defer exec.Command("ip", "link", "delete", spec.tun).Run()
	if err = configureVPNInterface(index, spec); err != nil {
		t.Fatal(err)
	}
	moved := stringMust(t, exec.Command("ip", "-4", "addr", "show", "dev", "sgmoved0"))
	replacement := stringMust(t, exec.Command("ip", "-4", "addr", "show", "dev", spec.tun))
	if !strings.Contains(moved, "10.77.0.1/24") || strings.Contains(replacement, "10.77.0.1/24") {
		t.Fatalf("address moved=%s replacement=%s", moved, replacement)
	}
}

func TestVPNNetworkRejectsOccupiedInterfaceIndex(t *testing.T) {
	isolated(t)
	stringMust(t, exec.Command("ip", "link", "add", "occupied0", "index", "2000000001", "type", "dummy"))
	defer exec.Command("ip", "link", "delete", "occupied0").Run()
	tun, err := dataplane.OpenTUNExclusive("sgtesttun0", 2000000001)
	if err == nil {
		tun.Close()
		t.Fatal("accepted occupied interface index")
	}
	if err := exec.Command("ip", "link", "show", "dev", "occupied0").Run(); err != nil {
		t.Fatal("existing interface changed")
	}
	if err := exec.Command("ip", "link", "show", "dev", "sgtesttun0").Run(); err == nil {
		t.Fatal("partial TUN left behind")
	}
}
