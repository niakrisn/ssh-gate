//go:build linux && rule_netns

package linux

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xen0bit/veepin/dataplane"
	"golang.org/x/sys/unix"

	"ssh-gate/internal/network"
)

var netnsFlag = flag.String("rule-netns", "", "network namespace created by the integration harness")
var netnsSpec = policyRuleSpec{mark: 0xa5, table: 101, pref: 456}

const exactArgs = "pref 456 fwmark 0xa5 table 101"

func isolated(t *testing.T) {
	t.Helper()
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil || *netnsFlag == "" || ns != *netnsFlag {
		t.Fatal("requires the isolated namespace harness")
	}
}

func ipRule(t *testing.T, args string) string {
	t.Helper()
	isolated(t)
	b, e := exec.Command("ip", append([]string{"-4", "-N", "-o", "-d", "rule"}, strings.Fields(args)...)...).CombinedOutput()
	if e != nil {
		t.Fatalf("ip rule %s: %s: %v", args, b, e)
	}
	return string(b)
}

func rejectUnchanged(t *testing.T) {
	t.Helper()
	before := ipRule(t, "show")
	state, err := netnsSpec.inspect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := state.conflict(); err == nil {
		t.Fatal("expected conflicting policy rule")
	}
	if after := ipRule(t, "show"); after != before {
		t.Fatalf("conflict check changed rules:\n%s\n%s", before, after)
	}
}

func TestPolicyRuleFailedReadbackCleanup(t *testing.T) {
	baseline := ipRule(t, "show")
	if err := ruleRequest(t.Context(), unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, netnsSpec.payload(), nil); err != nil {
		t.Fatal(err)
	}
	if err := netnsSpec.cleanupUnverifiedCreation(); err != nil {
		t.Fatal(err)
	}
	if ipRule(t, "show") != baseline {
		t.Fatal("confirmed rule left after cleanup")
	}
	if err := ruleRequest(t.Context(), unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, netnsSpec.payload(), nil); err != nil {
		t.Fatal(err)
	}
	const foreign = "pref 456 fwmark 0x42 table 102"
	ipRule(t, "add "+foreign)
	if err := netnsSpec.cleanupUnverifiedCreation(); err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("cleanup must report the remaining conflict: %v", err)
	}
	st, err := netnsSpec.inspect(t.Context())
	if err != nil || st.exact != 0 || st.foreign != 1 {
		t.Fatalf("safe rollback must keep foreign rule only: %+v, %v", st, err)
	}
	ipRule(t, "del "+foreign)
	if err := ruleRequest(t.Context(), unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, netnsSpec.payload(), nil); err != nil {
		t.Fatal(err)
	}
	duplicate(t)
	before := ipRule(t, "show")
	if err := netnsSpec.cleanupUnverifiedCreation(); err == nil || ipRule(t, "show") != before {
		t.Fatalf("cleanup changed ambiguous duplicates: %v", err)
	}
}

func TestPolicyRuleRejectsPriorityCollision(t *testing.T) {
	for _, arg := range []string{"pref 456 table 102", exactArgs + " from 192.0.2.0/24", exactArgs + " to 192.0.2.0/24", exactArgs + " tos 4", exactArgs + " iif lo", exactArgs + " uidrange 7-7", exactArgs + " ipproto tcp", exactArgs + " suppress_prefixlength 0", exactArgs + " protocol static", exactArgs + " protocol boot", "not " + exactArgs, "pref 456 fwmark 0xa5 blackhole", "pref 456 fwmark 0xa5/0xff table 101"} {
		t.Run(arg, func(t *testing.T) { ipRule(t, "add "+arg); defer ipRule(t, "del "+arg); rejectUnchanged(t) })
	}
}

func TestPolicyRuleRejectsMarkOverlap(t *testing.T) {
	for _, arg := range []string{"pref 457 fwmark 0xa0/0xf0 table 102", "pref 457 fwmark 0xe5 table 102", "pref 457 not fwmark 0x01 table 102", "pref 457 not from 192.0.2.0/24 fwmark 0xa0/0xf0 table 102"} {
		ipRule(t, "add "+arg)
		rejectUnchanged(t)
		ipRule(t, "del "+arg)
	}
	ipRule(t, "add pref 457 fwmark 0xb0/0xf0 table 102")
	baseline := ipRule(t, "show")
	state, err := netnsSpec.inspect(t.Context())
	if err != nil || state.conflict() != nil {
		t.Fatalf("disjoint rule rejected: state=%+v err=%v", state, err)
	}
	if err = netnsSpec.createAndVerify(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err = netnsSpec.remove(t.Context()); err != nil || ipRule(t, "show") != baseline {
		t.Fatalf("disjoint rule changed: %v", err)
	}
}

// ip rule add requests EXCL. For duplicate fixtures explicitly request CREATE without EXCL.
func duplicate(t *testing.T) {
	t.Helper()
	isolated(t)
	if err := ruleRequest(t.Context(), unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_ACK, netnsSpec.payload(), nil); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyRuleRejectsDuplicate(t *testing.T) {
	ipRule(t, "add "+exactArgs)
	duplicate(t)
	if strings.Count(ipRule(t, "show"), "456:") != 2 {
		t.Fatal("missing duplicate fixture")
	}
	rejectUnchanged(t)
}

func TestPolicyRuleCreateRace(t *testing.T) {
	// Schedule a foreign writer at the transaction boundary between successful
	// preflight and CREATE. All writes, ACKs and both readbacks are from Linux.
	for _, tc := range []struct {
		name, foreign string
		exactAfter    int
		conflict      bool
	}{
		{"different tuple", "pref 456 fwmark 0x42 table 102", 0, true},
		{"ambiguous delete", exactArgs + " iif lo", 1, true},
		{"EEXIST exact", exactArgs, 1, false},
		{"EEXIST with collision", exactArgs, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolated(t)
			st, err := netnsSpec.inspect(t.Context())
			if err != nil || st.exact != 0 || st.foreign != 0 {
				t.Fatalf("preflight: %+v, %v", st, err)
			}
			ipRule(t, "add "+tc.foreign)
			if tc.name == "EEXIST with collision" {
				ipRule(t, "add pref 456 fwmark 0x42 table 102")
			}
			before := ipRule(t, "show")
			err = netnsSpec.createAndVerify(t.Context())
			if err == nil || tc.conflict != strings.Contains(err.Error(), "conflict") ||
				strings.HasPrefix(tc.name, "EEXIST") && !errors.Is(err, unix.EEXIST) {
				t.Fatalf("unexpected result %v", err)
			}
			after := ipRule(t, "show")
			for _, line := range strings.Split(strings.TrimSpace(before), "\n") {
				if !strings.Contains(after, strings.TrimSpace(line)) {
					t.Fatalf("lost original: %s\n%s", line, after)
				}
			}
			st, err = netnsSpec.inspect(t.Context())
			if err != nil || tc.exactAfter >= 0 && st.exact != tc.exactAfter {
				t.Fatalf("after: %+v, %v", st, err)
			}
			if tc.name == "EEXIST with collision" {
				ipRule(t, "del pref 456 fwmark 0x42 table 102")
			}
			ipRule(t, "del "+tc.foreign)
			if tc.name == "ambiguous delete" {
				ipRule(t, "del "+exactArgs)
			}
		})
	}
}

func TestPolicyRuleFamilyAndFullDump(t *testing.T) {
	isolated(t)
	v6 := func(args string) string {
		b, err := exec.Command("ip", append([]string{"-6", "-N", "-o", "-d", "rule"}, strings.Fields(args)...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("IPv6 fixture: %s: %v", b, err)
		}
		return string(b)
	}
	v6("add " + exactArgs)
	want6 := v6("show")
	ipRule(t, "add "+exactArgs)
	state, err := netnsSpec.inspect(t.Context())
	if err != nil || state.exact != 1 || state.conflict() != nil {
		t.Fatalf("IPv4 inspection: state=%+v err=%v", state, err)
	}
	if err := netnsSpec.remove(t.Context()); err != nil || v6("show") != want6 {
		t.Fatalf("IPv6 rule changed during removal: %v", err)
	}
	var batch strings.Builder
	for i := 0; i < 1200; i++ {
		fmt.Fprintf(&batch, "rule add pref %d fwmark 0x42 table 102\n", 2000+i)
	}
	cmd := exec.Command("ip", "-4", "-batch", "-")
	cmd.Stdin = strings.NewReader(batch.String())
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("multipart fixture: %s: %v", b, e)
	}
	ipRule(t, "add pref 31000 fwmark 0xa0/0xf0 table 102")
	rejectUnchanged(t)
}

func sendTestRuleDump(t *testing.T, f *os.File) {
	t.Helper()
	b := make([]byte, 28)
	ruleOrder.PutUint32(b, 28)
	ruleOrder.PutUint16(b[4:], unix.RTM_GETRULE)
	ruleOrder.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	ruleOrder.PutUint32(b[8:], 1)
	b[16] = unix.AF_INET
	raw, err := f.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var sendErr error
	if err = raw.Control(func(fd uintptr) { sendErr = unix.Sendto(int(fd), b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) }); err != nil || sendErr != nil {
		t.Fatalf("send dump: %v/%v", err, sendErr)
	}
}

func TestPolicyRuleIncompleteDump(t *testing.T) {
	isolated(t)
	f, err := openRuleSocket()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sendTestRuleDump(t, f)
	if err = f.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = receiveRulePacket(f, make([]byte, 16)); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("accepted truncated kernel dump: %v", err)
	}
}

func TestPolicyRuleInvertedGoto(t *testing.T) {
	const foreign = "pref 457 not fwmark 0xa0/0xf0 goto 32766"
	ipRule(t, "add "+foreign)
	before := ipRule(t, "show")
	state, err := netnsSpec.inspect(t.Context())
	if err != nil || state.conflict() != nil {
		t.Fatalf("disjoint goto rejected: state=%+v err=%v", state, err)
	}
	if err = netnsSpec.createAndVerify(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err = netnsSpec.remove(t.Context()); err != nil || ipRule(t, "show") != before {
		t.Fatalf("changed disjoint goto: %v", err)
	}
}

func ip(t *testing.T, args string) string {
	t.Helper()
	isolated(t)
	out, err := exec.Command("ip", strings.Fields(args)...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %s: %s: %v", args, out, err)
	}
	return string(out)
}

func nftTest(t *testing.T, args ...string) string {
	t.Helper()
	isolated(t)
	out, err := exec.Command("nft", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("nft %v: %s: %v", args, out, err)
	}
	return string(out)
}

func wantState(t *testing.T, obj network.Object, p network.Profile, index int, want network.State) {
	t.Helper()
	isolated(t)
	got, err := obj.Inspect(t.Context(), p, index)
	if err != nil || got != want {
		t.Fatalf("%T state %d, want %d: %v", obj, got, want, err)
	}
}

func openNetwork(t *testing.T, p network.Profile) *network.Manager {
	t.Helper()
	isolated(t)
	m := network.New(p, NewProviders(), time.Now)
	if _, err := m.Open(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func TestVPNNetworkExclusiveTUN(t *testing.T) {
	isolated(t)
	p := testProfile(t, false)
	v := NewProviders()
	wantState(t, v.Address, p, 0, network.Missing)
	ip(t, "link add "+p.VPN.TUN+" type dummy")
	wantState(t, v.Address, p, 0, network.Conflict)
	if dev, _, err := v.Link.Create(t.Context(), p); err == nil {
		dev.Close()
		t.Fatal("accepted foreign dummy")
	} else if !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("collision does not identify occupied name: %v", err)
	}
	ip(t, "link show dev "+p.VPN.TUN)
}

func TestVPNNetworkNameRace(t *testing.T) {
	isolated(t)
	l := NewProviders().Link
	p := testProfile(t, false)
	results := make(chan network.Device, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if dev, _, err := l.Create(t.Context(), p); err == nil {
				results <- dev
			}
		})
	}
	wg.Wait()
	close(results)
	count := 0
	for dev := range results {
		count++
		defer dev.Close()
	}
	if count != 1 {
		t.Fatalf("%d owners, want exactly one", count)
	}
}

func TestVPNNetworkExistingTUN(t *testing.T) {
	isolated(t)
	p := testProfile(t, false)
	l := NewProviders().Link
	owner, index, err := l.Create(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if dev, _, err := l.Create(t.Context(), p); err == nil {
		dev.Close()
		t.Fatal("accepted existing TUN")
	}
	if err = l.Check(t.Context(), p.VPN.TUN, index); err != nil {
		t.Fatal(err)
	}
}

func TestVPNNetworkRejectsOccupiedInterfaceIndex(t *testing.T) {
	isolated(t)
	ip(t, "link add occupied0 index 2000000001 type dummy")
	tun, err := dataplane.OpenTUNExclusive("sgtesttun0", 2000000001)
	if err == nil {
		tun.Close()
		t.Fatal("accepted occupied interface index")
	}
	ip(t, "link show dev occupied0")
	if err := exec.Command("ip", "link", "show", "dev", "sgtesttun0").Run(); err == nil {
		t.Fatal("partial TUN left behind")
	}
}

func TestVPNNetworkRenameDoesNotConfigureReplacement(t *testing.T) {
	isolated(t)
	p := testProfile(t, false)
	v := NewProviders()
	dev, index, err := v.Link.Create(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	ip(t, "link set "+p.VPN.TUN+" name sgmoved0")
	wantState(t, v.Address, p, index, network.Conflict)
	ip(t, "link add "+p.VPN.TUN+" type dummy")
	if err := v.Link.Check(t.Context(), p.VPN.TUN, index); err == nil {
		t.Fatal("accepted replacement")
	}
	if err := v.Address.Apply(t.Context(), p, index); err == nil {
		t.Fatal("configured replacement")
	}
	for _, name := range []string{"sgmoved0", p.VPN.TUN} {
		if out := ip(t, "-4 addr show dev "+name); strings.Contains(out, "10.77.0.1/24") {
			t.Fatalf("unexpected address: %s", out)
		}
	}
	if err := dev.Close(); err != nil {
		t.Fatal(err)
	}
	wantState(t, v.Address, p, index, network.Conflict)
	ip(t, "link del "+p.VPN.TUN)
	wantState(t, v.Address, p, index, network.Missing)
}

func TestVPNNetworkCloseRemovesLink(t *testing.T) {
	isolated(t)
	p := testProfile(t, false)
	v := NewProviders()
	m := openNetwork(t, p)
	if addr := ip(t, "-4 addr show dev "+p.VPN.TUN); !strings.Contains(addr, "10.77.0.1/24") {
		t.Fatalf("missing gateway: %s", addr)
	}
	for range 2 {
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for _, obj := range []network.Object{v.Address, v.Route, v.Rule, v.Firewall} {
		wantState(t, obj, p, 0, network.Missing)
	}
}

func TestVPNNetworkNftAtomicReplace(t *testing.T) {
	isolated(t)
	nftTest(t, "add", "table", "inet", "unrelated")
	p := testProfile(t, false)
	f := NewProviders().Firewall
	wantState(t, f, p, 0, network.Missing)
	if err := f.Apply(t.Context(), p, 1); err != nil {
		t.Fatal(err)
	}
	wantState(t, f, p, 0, network.Exact)
	before := nftTest(t, "list", "table", "inet", "ssh_gate_vpn")
	for _, want := range []string{"sgtesttun0", "10.77.0.0/24", "10.77.0.1", "15001", "chain prerouting", "chain input", "chain forward"} {
		if !strings.Contains(before, want) {
			t.Fatalf("missing %s: %s", want, before)
		}
	}
	p = testProfile(t, true)
	p.VPN.Port = 15002
	wantState(t, f, p, 0, network.Repairable)
	if err := f.Apply(t.Context(), p, 1); err != nil {
		t.Fatal(err)
	}
	wantState(t, f, p, 0, network.Exact)
	after := nftTest(t, "list", "table", "inet", "ssh_gate_vpn")
	if !strings.Contains(after, "15002") || strings.Contains(after, "15001") {
		t.Fatalf("bad replacement: %s", after)
	}
	nftTest(t, "add", "chain", "inet", "ssh_gate_vpn", "extra")
	wantState(t, f, p, 0, network.Repairable)
	if err := f.Remove(t.Context(), p, 1); err != nil {
		t.Fatal(err)
	}
	nftTest(t, "list", "table", "inet", "unrelated")
}

func TestVPNNetworkNftFailurePreservesTable(t *testing.T) {
	isolated(t)
	p := testProfile(t, false)
	f := NewProviders().Firewall
	if err := f.Apply(t.Context(), p, 1); err != nil {
		t.Fatal(err)
	}
	before := nftTest(t, "list", "table", "inet", "ssh_gate_vpn")
	p.VPN.TUN = `bad"; flush ruleset; #`
	if err := f.Apply(t.Context(), p, 1); err == nil {
		t.Fatal("invalid interface accepted")
	}
	if after := nftTest(t, "list", "table", "inet", "ssh_gate_vpn"); before != after {
		t.Fatalf("table changed: %s", after)
	}
}

func TestVPNNetworkNftKernelTransactionRollback(t *testing.T) {
	isolated(t)
	p := testProfile(t, false)
	if err := NewProviders().Firewall.Apply(t.Context(), p, 1); err != nil {
		t.Fatal(err)
	}
	before := nftTest(t, "list", "table", "inet", "ssh_gate_vpn")
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader("delete table inet ssh_gate_vpn\nadd rule inet absent missing drop\n")
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("invalid transaction succeeded: %s", out)
	}
	if after := nftTest(t, "list", "table", "inet", "ssh_gate_vpn"); before != after {
		t.Fatal("partial nft transaction")
	}
}

func TestVPNNetworkReconcileRouteRule(t *testing.T) {
	isolated(t)
	p := testProfile(t, false)
	m := openNetwork(t, p)
	ipRule(t, "del "+exactArgs)
	ip(t, "-4 route del local default dev lo table 101")
	if err := m.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if routes := ip(t, "-4 route show table 101"); !strings.Contains(routes, "local default dev lo") {
		t.Fatalf("missing route: %s", routes)
	}
	if rules := ipRule(t, "show"); !strings.Contains(rules, "456:") || !strings.Contains(rules, "0xa5") {
		t.Fatalf("missing rule: %s", rules)
	}
}

func TestVPNNetworkRejectsRouteRuleConflict(t *testing.T) {
	isolated(t)
	p := testProfile(t, false)
	ip(t, "-4 route add blackhole 192.0.2.0/24 table 101")
	m := network.New(p, NewProviders(), time.Now)
	if _, err := m.Open(t.Context()); err == nil {
		m.Close()
		t.Fatal("foreign route accepted")
	}
	if routes := ip(t, "-4 route show table 101"); !strings.Contains(routes, "blackhole 192.0.2.0/24") {
		t.Fatalf("foreign route changed: %s", routes)
	}
	wantState(t, NewProviders().Address, p, 0, network.Missing)
}

func TestVPNNetworkPreservesExistingRouteAndRule(t *testing.T) {
	isolated(t)
	p := testProfile(t, false)
	v := NewProviders()
	ip(t, "-4 route add local default dev lo table 101")
	ipRule(t, "add "+exactArgs)
	for _, obj := range []network.Object{v.Route, v.Rule} {
		wantState(t, obj, p, 0, network.Exact)
		if err := obj.Apply(t.Context(), p, 1); !errors.Is(err, unix.EEXIST) {
			t.Fatalf("%T claimed foreign object: %v", obj, err)
		}
	}
	m := openNetwork(t, p)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	wantState(t, v.Route, p, 0, network.Exact)
	wantState(t, v.Rule, p, 0, network.Exact)
}

func TestVPNNetworkRepairsAddressAndTable(t *testing.T) {
	isolated(t)
	p := testProfile(t, false)
	m := openNetwork(t, p)
	ip(t, "addr del 10.77.0.1/24 dev "+p.VPN.TUN)
	nftTest(t, "delete", "table", "inet", "ssh_gate_vpn")
	if err := m.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if addr := ip(t, "-4 addr show dev "+p.VPN.TUN); !strings.Contains(addr, "10.77.0.1/24") {
		t.Fatalf("missing gateway: %s", addr)
	}
	wantState(t, NewProviders().Firewall, p, 0, network.Exact)
	ip(t, "link set "+p.VPN.TUN+" down")
	if err := m.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	if out := ip(t, "link show dev "+p.VPN.TUN); !strings.Contains(out, "UP") {
		t.Fatalf("link still down: %s", out)
	}
	nftTest(t, "delete", "table", "inet", "ssh_gate_vpn")
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestVPNNetworkRepairsMTU(t *testing.T) {
	isolated(t)
	p := testProfile(t, false)
	m := openNetwork(t, p)
	check := func() {
		t.Helper()
		if out := ip(t, "link show dev "+p.VPN.TUN); !strings.Contains(out, fmt.Sprintf(" mtu %d ", p.VPN.MTU)) {
			t.Fatalf("wrong TUN MTU: %s", out)
		}
	}
	check()
	ip(t, "link set dev "+p.VPN.TUN+" mtu 1500")
	if err := m.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	check()
	ip(t, "link set dev "+p.VPN.TUN+" down mtu 1280")
	ip(t, "addr del 10.77.0.1/24 dev "+p.VPN.TUN)
	if err := m.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestVPNNetworkRejectsUnexpectedInterfaceAddress(t *testing.T) {
	isolated(t)
	p := testProfile(t, false)
	m := openNetwork(t, p)
	ip(t, "addr add 198.51.100.2/24 dev "+p.VPN.TUN)
	if err := m.Reconcile(t.Context()); err == nil {
		t.Fatal("foreign address accepted")
	}
	if out := ip(t, "addr show dev "+p.VPN.TUN); !strings.Contains(out, "198.51.100.2/24") {
		t.Fatal("foreign address removed")
	}
}

func TestVPNNetworkRejectsForeignRuleUsingTable(t *testing.T) {
	isolated(t)
	p := testProfile(t, false)
	for _, rule := range []string{"pref 457 lookup 101", "pref 200 lookup main"} {
		ipRule(t, "add "+rule)
		before := ipRule(t, "show")
		m := network.New(p, NewProviders(), time.Now)
		if _, err := m.Open(t.Context()); err == nil {
			m.Close()
			t.Fatalf("accepted foreign rule: %s", rule)
		}
		wantState(t, NewProviders().Route, p, 0, network.Missing)
		if ipRule(t, "show") != before {
			t.Fatalf("changed foreign rule: %s", rule)
		}
		ipRule(t, "del "+rule)
	}
}

// Fail the actual nft batch after route and rule creation. The failed
// transaction must leave the previous table intact while Open rolls back.
func TestVPNStartupRollback(t *testing.T) {
	isolated(t)
	p := testProfile(t, false)
	v := NewProviders()
	nftTest(t, "add", "table", "inet", "ssh_gate_vpn")
	nftTest(t, "add", "chain", "inet", "ssh_gate_vpn", "previous")
	before := nftTest(t, "list", "table", "inet", "ssh_gate_vpn")
	realNFT, err := exec.LookPath("nft")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("REAL_NFT", realNFT)
	fakeCommand(t, "nft", `
if [ "$*" = "-f -" ]; then
    { cat; echo "add rule inet absent missing drop"; } | "$REAL_NFT" -f - || { echo failed-batch >&2; exit 1; }
    exit 0
fi
exec "$REAL_NFT" "$@"`)
	m := network.New(p, v, time.Now)
	if _, err := m.Open(t.Context()); err == nil || !strings.Contains(err.Error(), "failed-batch") {
		m.Close()
		t.Fatalf("expected nft failure, got %v", err)
	}
	for _, obj := range []network.Object{v.Address, v.Route, v.Rule} {
		wantState(t, obj, p, 0, network.Missing)
	}
	if after := nftTest(t, "list", "table", "inet", "ssh_gate_vpn"); before != after {
		t.Fatal("failed startup changed table")
	}
}

func failRouteReadback(t *testing.T, mode string) string {
	t.Helper()
	isolated(t)
	p := testProfile(t, false)
	realIP, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("REAL_IP", realIP)
	t.Setenv("FAILED", t.TempDir()+"/failed")
	t.Setenv("MODE", mode)
	fakeCommand(t, "ip", `
if [ ! -e "$FAILED" ]; then
    if "$REAL_IP" -4 route show table 101 2>/dev/null | grep -q 'local default dev lo'; then
        touch "$FAILED"
        if [ "$MODE" = foreign-route ]; then
            "$REAL_IP" -4 route add blackhole 192.0.2.0/24 table 101 || exit 3
        fi
        echo readback-failed >&2
        exit 1
    fi
elif [ "$MODE" = inspection-error ]; then
    echo cleanup-failed >&2
    exit 1
fi
exec "$REAL_IP" "$@"`)
	m := network.New(p, NewProviders(), time.Now)
	if _, err = m.Open(t.Context()); err == nil || !strings.Contains(err.Error(), "readback-failed") {
		m.Close()
		t.Fatalf("expected route readback failure, got %v", err)
	}
	return err.Error()
}

func TestVPNStartupRemovesRouteAfterReadbackFailure(t *testing.T) {
	isolated(t)
	failRouteReadback(t, "")
	wantState(t, NewProviders().Route, testProfile(t, false), 0, network.Missing)
}

func TestVPNStartupReportsRouteCleanupFailure(t *testing.T) {
	isolated(t)
	for _, mode := range []string{"inspection-error", "foreign-route"} {
		t.Run(mode, func(t *testing.T) {
			isolated(t)
			realIP, err := exec.LookPath("ip")
			if err != nil {
				t.Fatal(err)
			}
			defer exec.Command(realIP, "-4", "route", "del", "local", "default", "dev", "lo", "table", "101").Run()
			result := failRouteReadback(t, mode)
			want := "cleanup-failed"
			if mode == "foreign-route" {
				want = "route conflict"
			}
			if !strings.Contains(result, want) {
				t.Fatalf("missing cleanup error: %s", result)
			}
			out, err := exec.Command(realIP, "-4", "route", "show", "table", "101").CombinedOutput()
			if err != nil || !strings.Contains(string(out), "local default dev lo") {
				t.Fatalf("unverified route changed: %s: %v", out, err)
			}
			if mode == "foreign-route" && !strings.Contains(string(out), "blackhole 192.0.2.0/24") {
				t.Fatal("foreign route removed")
			}
		})
	}
}
