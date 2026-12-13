//go:build linux && rule_netns

package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestVPNNetworkReadyDuringHealthyReconcile(t *testing.T) {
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
	n.subscribed.Store(true)
	realIP, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	started, release := filepath.Join(dir, "started"), filepath.Join(dir, "release")
	script := "#!/bin/sh\ntouch \"$VPN_TEST_STARTED\"\nwhile [ ! -e \"$VPN_TEST_RELEASE\" ]; do sleep .01; done\nexec \"$VPN_TEST_REAL_IP\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("VPN_TEST_STARTED", started)
	t.Setenv("VPN_TEST_RELEASE", release)
	t.Setenv("VPN_TEST_REAL_IP", realIP)
	defer os.WriteFile(release, nil, 0600)
	done := make(chan error, 1)
	go func() { done <- n.Reconcile(context.Background()) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("route inspection did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !n.Ready() {
		t.Error("healthy VPN reported unready during a routine check")
	}
	if err := os.WriteFile(release, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("reconcile: %v", err)
	}
}

func TestVPNNetworkConflictClearsReadiness(t *testing.T) {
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
	n.subscribed.Store(true)
	ipRule(t, "add pref 456 fwmark 0x42 table 102")
	defer ipRule(t, "del pref 456 fwmark 0x42 table 102")
	if err := n.Reconcile(context.Background()); err == nil {
		t.Fatal("conflicting rule accepted")
	}
	if n.Ready() {
		t.Fatal("VPN reported ready after a conflicting rule")
	}
}

func TestVPNNetworkWatchRestoresTable(t *testing.T) {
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fatal := make(chan error, 1)
	go n.Watch(ctx, fatal)
	time.Sleep(250 * time.Millisecond)
	nftTest(t, "delete", "table", "inet", "ssh_gate_vpn")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-fatal:
			t.Fatalf("watch failed: %v", err)
		default:
		}
		matches, err := vpnTableMatches(ctx, spec)
		if err == nil && matches {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("deleted table was not restored")
}

func TestVPNNetworkWatchStopsOnInterfaceLoss(t *testing.T) {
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fatal := make(chan error, 1)
	go n.Watch(ctx, fatal)
	time.Sleep(250 * time.Millisecond)
	if out, err := exec.Command("ip", "link", "delete", spec.tun).CombinedOutput(); err != nil {
		t.Fatalf("delete tun: %s: %v", out, err)
	}
	select {
	case err := <-fatal:
		if !strings.Contains(err.Error(), spec.tun) {
			t.Fatalf("missing interface in error: %v", err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("loss not reported")
	}
}

func TestVPNNetworkSubscriptionLossIsNotDropped(t *testing.T) {
	isolated(t)
	sub, err := openVPNSubscription(unix.NETLINK_ROUTE, unix.RTMGRP_LINK)
	if err != nil {
		t.Fatal(err)
	}
	sub.Close()
	events := make(chan struct{}, 1)
	events <- struct{}{}
	lost := make(chan error, 1)
	vpnSubscriptionReader(context.Background(), sub, unix.NETLINK_ROUTE, events, lost, nil)
	select {
	case err := <-lost:
		if err == nil {
			t.Fatal("nil loss")
		}
	default:
		t.Fatal("subscription loss dropped behind pending event")
	}
}

func TestVPNNetworkWatchRestoresAddressAndRoute(t *testing.T) {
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fatal := make(chan error, 1)
	go n.Watch(ctx, fatal)
	time.Sleep(250 * time.Millisecond)
	stringMust(t, exec.Command("ip", "addr", "del", "10.77.0.1/24", "dev", spec.tun))
	stringMust(t, exec.Command("ip", "-4", "route", "del", "local", "default", "dev", "lo", "table", "101"))
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-fatal:
			t.Fatalf("watch failed: %v", err)
		default:
		}
		addr, _ := exec.Command("ip", "-4", "addr", "show", "dev", spec.tun).CombinedOutput()
		found, err := inspectVPNRoute(ctx, 101)
		if err == nil && found && strings.Contains(string(addr), "10.77.0.1/24") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("address or route was not restored")
}

func TestVPNNetworkWatchFlappingStops(t *testing.T) {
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fatal := make(chan error, 1)
	go n.Watch(ctx, fatal)
	time.Sleep(250 * time.Millisecond)
	for i := 0; i < 4; i++ {
		nftTest(t, "delete", "table", "inet", "ssh_gate_vpn")
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case err := <-fatal:
				if i < 3 {
					t.Fatalf("stopped after %d changes: %v", i+1, err)
				}
				return
			default:
			}
			matches, _ := vpnTableMatches(ctx, spec)
			if matches {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	select {
	case <-fatal:
	case <-time.After(7 * time.Second):
		t.Fatal("repeated external deletion did not stop VPN")
	}
}

func TestVPNNetworkEventLossResync(t *testing.T) {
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	subs := make(chan *os.File, 4)
	opener := func(protocol int, groups uint32) (*os.File, error) {
		f, err := openVPNSubscription(protocol, groups)
		if err == nil && protocol == unix.NETLINK_NETFILTER {
			subs <- f
		}
		return f, err
	}
	fatal := make(chan error, 1)
	go n.watch(ctx, fatal, opener, 100*time.Millisecond)
	var first *os.File
	select {
	case first = <-subs:
	case <-time.After(4 * time.Second):
		t.Fatal("no first subscription")
	}
	<-n.watchReady
	first.Close()
	select {
	case <-subs:
	case <-time.After(6 * time.Second):
		t.Fatal("subscription was not re-established")
	}
	nftTest(t, "delete", "table", "inet", "ssh_gate_vpn")
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-fatal:
			t.Fatal(err)
		default:
		}
		if ok, _ := vpnTableMatches(ctx, spec); ok {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("table not restored after subscription loss")
}

func TestVPNNetworkPeriodicResync(t *testing.T) {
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	subs := make(chan *os.File, 1)
	opener := func(protocol int, groups uint32) (*os.File, error) {
		f, err := openVPNSubscription(protocol, groups)
		if err == nil && protocol == unix.NETLINK_NETFILTER {
			subs <- f
		}
		return f, err
	}
	fatal := make(chan error, 1)
	go n.watch(ctx, fatal, opener, 200*time.Millisecond)
	var filter *os.File
	select {
	case filter = <-subs:
	case <-time.After(4 * time.Second):
		t.Fatal("no subscription")
	}
	<-n.watchReady
	raw, err := filter.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var dropErr error
	if err := raw.Control(func(fd uintptr) {
		dropErr = unix.SetsockoptInt(int(fd), unix.SOL_NETLINK, unix.NETLINK_DROP_MEMBERSHIP, unix.NFNLGRP_NFTABLES)
	}); err != nil || dropErr != nil {
		t.Fatalf("drop membership: %v / %v", err, dropErr)
	}
	time.Sleep(300 * time.Millisecond)
	nftTest(t, "delete", "table", "inet", "ssh_gate_vpn")
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-fatal:
			t.Fatal(err)
		default:
		}
		if ok, _ := vpnTableMatches(ctx, spec); ok {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("periodic check failed to recover unseen table change")
}

func TestVPNNetworkWatchRepeatedLinkDownStops(t *testing.T) {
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fatal := make(chan error, 1)
	go n.Watch(ctx, fatal)
	<-n.watchReady
	for i := 0; i < 4; i++ {
		stringMust(t, exec.Command("ip", "link", "set", spec.tun, "down"))
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case <-fatal:
				if i < 3 {
					t.Fatalf("early stop after %d changes", i+1)
				}
				return
			default:
			}
			iface, e := net.InterfaceByName(spec.tun)
			if e == nil && iface.Flags&net.FlagUp != 0 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	select {
	case <-fatal:
	case <-time.After(7 * time.Second):
		t.Fatal("repeated link changes did not stop VPN")
	}
}

func TestVPNNetworkReconcileRestoresDeletedRule(t *testing.T) {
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
	ipRule(t, "del "+exactArgs)
	if err := n.Reconcile(context.Background()); err != nil {
		t.Fatalf("reconcile after rule deletion: %v", err)
	}
	state, err := spec.rule.inspect()
	if err != nil || state.exact != 1 {
		t.Fatalf("rule not restored: state=%+v err=%v", state, err)
	}
}

func TestVPNNetworkWatchRepeatedRuleDeletionStops(t *testing.T) {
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fatal := make(chan error, 1)
	go n.Watch(ctx, fatal)
	<-n.watchReady
	for i := 0; i < 4; i++ {
		ipRule(t, "del "+exactArgs)
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case <-fatal:
				if i < 3 {
					t.Fatalf("early stop after %d deletions", i+1)
				}
				return
			default:
			}
			state, e := spec.rule.inspect()
			if e == nil && state.exact == 1 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	select {
	case <-fatal:
	case <-time.After(7 * time.Second):
		t.Fatal("repeated rule deletions did not stop VPN")
	}
}

func TestVPNNetworkRepeatedSubscriptionLossStops(t *testing.T) {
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opener := func(protocol int, groups uint32) (*os.File, error) {
		f, err := openVPNSubscription(protocol, groups)
		if err == nil && protocol == unix.NETLINK_NETFILTER {
			f.Close()
		}
		return f, err
	}
	fatal := make(chan error, 1)
	go n.watch(ctx, fatal, opener, 200*time.Millisecond)
	select {
	case <-n.watchReady:
		t.Fatal("reported ready with failed subscription")
	case err := <-fatal:
		if !strings.Contains(err.Error(), "subscription") {
			t.Fatal(err)
		}
	case <-time.After(9 * time.Second):
		t.Fatal("repeated subscription loss did not stop VPN")
	}
	if n.Ready() {
		t.Fatal("ready after subscription failure")
	}
}
