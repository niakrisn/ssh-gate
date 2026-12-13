//go:build linux && rule_netns

package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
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
	state, err := netnsSpec.inspect()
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
	if err := ruleRequest(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, netnsSpec.payload(), nil); err != nil {
		t.Fatal(err)
	}
	if err := netnsSpec.cleanupUnverifiedCreation(); err != nil {
		t.Fatal(err)
	}
	if ipRule(t, "show") != baseline {
		t.Fatal("confirmed rule left after cleanup")
	}
	if err := ruleRequest(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, netnsSpec.payload(), nil); err != nil {
		t.Fatal(err)
	}
	const foreign = "pref 456 fwmark 0x42 table 102"
	ipRule(t, "add "+foreign)
	if err := netnsSpec.cleanupUnverifiedCreation(); err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("cleanup must report the remaining conflict: %v", err)
	}
	st, err := netnsSpec.inspect()
	if err != nil || st.exact != 0 || st.foreign != 1 {
		t.Fatalf("safe rollback must keep foreign rule only: %+v, %v", st, err)
	}
	ipRule(t, "del "+foreign)
	if err := ruleRequest(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, netnsSpec.payload(), nil); err != nil {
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
	state, err := netnsSpec.inspect()
	if err != nil || state.conflict() != nil {
		t.Fatalf("disjoint rule rejected: state=%+v err=%v", state, err)
	}
	if err = netnsSpec.createAndVerify(); err != nil {
		t.Fatal(err)
	}
	if err = netnsSpec.remove(); err != nil || ipRule(t, "show") != baseline {
		t.Fatalf("disjoint rule changed: %v", err)
	}
}

// ip rule add requests EXCL. For duplicate fixtures explicitly request CREATE without EXCL.
func duplicate(t *testing.T) {
	t.Helper()
	isolated(t)
	const prog = `import socket,struct
p=lambda f,*v:struct.pack('='+f,*v)
a=lambda k,v:p('HHI',8,k,v)
b=p('BBBBBBBBI',2,0,0,0,101,0,0,1,0)+a(6,456)+a(10,0xa5)+a(16,0xffffffff)
s=socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,0);s.settimeout(2)
s.send(p('IHHII',16+len(b),32,1029,1,0)+b);r=s.recv(4096);assert struct.unpack_from('=H',r,4)[0]==2 and struct.unpack_from('=i',r,16)[0]==0,r.hex()`
	b, e := exec.Command("python3", "-c", prog).CombinedOutput()
	if e != nil {
		t.Fatalf("duplicate fixture: %s: %v", b, e)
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
			st, err := netnsSpec.inspect()
			if err != nil || st.exact != 0 || st.foreign != 0 {
				t.Fatalf("preflight: %+v, %v", st, err)
			}
			ipRule(t, "add "+tc.foreign)
			if tc.name == "EEXIST with collision" {
				ipRule(t, "add pref 456 fwmark 0x42 table 102")
			}
			before := ipRule(t, "show")
			err = netnsSpec.createAndVerify()
			if (err != nil) != tc.conflict || err != nil && !strings.Contains(err.Error(), "conflict") {
				t.Fatalf("unexpected result %v", err)
			}
			after := ipRule(t, "show")
			for _, line := range strings.Split(strings.TrimSpace(before), "\n") {
				if !strings.Contains(after, strings.TrimSpace(line)) {
					t.Fatalf("lost original: %s\n%s", line, after)
				}
			}
			st, err = netnsSpec.inspect()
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

// the temporary netns fd returned by SIOCGSKNS. Limit only this test process.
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
	state, err := netnsSpec.inspect()
	if err != nil || state.exact != 1 || state.conflict() != nil {
		t.Fatalf("IPv4 inspection: state=%+v err=%v", state, err)
	}
	if err := netnsSpec.remove(); err != nil || v6("show") != want6 {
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
	// DUMP_INTR can be set on data or DONE. Wire fixtures test the decoder,
	// not a claim that this kernel sets that flag for a concurrent rule change.
	for _, tc := range []struct {
		typ, flags  uint16
		seq, status uint32
	}{{unix.RTM_NEWRULE, unix.NLM_F_MULTI | unix.NLM_F_DUMP_INTR, 1, 0}, {unix.NLMSG_DONE, unix.NLM_F_MULTI | unix.NLM_F_DUMP_INTR, 1, 0}, {unix.NLMSG_DONE, unix.NLM_F_MULTI, 2, 0}, {unix.NLMSG_DONE, unix.NLM_F_MULTI, 1, 0xffffffff}, {unix.NLMSG_OVERRUN, 0, 1, 0}} {
		r := ruleReply{kind: unix.RTM_GETRULE}
		p := make([]byte, 20)
		ruleOrder.PutUint32(p, 20)
		ruleOrder.PutUint16(p[4:], tc.typ)
		ruleOrder.PutUint16(p[6:], tc.flags)
		ruleOrder.PutUint32(p[8:], tc.seq)
		ruleOrder.PutUint32(p[16:], tc.status)
		if e := r.packet(p); e == nil || r.done {
			t.Fatalf("accepted incomplete dump: %x", p)
		}
	}
}
func TestPolicyRuleInvertedGoto(t *testing.T) {
	const foreign = "pref 457 not fwmark 0xa0/0xf0 goto 32766"
	ipRule(t, "add "+foreign)
	before := ipRule(t, "show")
	state, err := netnsSpec.inspect()
	if err != nil || state.conflict() != nil {
		t.Fatalf("disjoint goto rejected: state=%+v err=%v", state, err)
	}
	if err = netnsSpec.createAndVerify(); err != nil {
		t.Fatal(err)
	}
	if err = netnsSpec.remove(); err != nil || ipRule(t, "show") != before {
		t.Fatalf("changed disjoint goto: %v", err)
	}
}
