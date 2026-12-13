package linux

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ssh-gate/internal/config"
	"ssh-gate/internal/network"
)

func testProfile(t *testing.T, stats bool) network.Profile {
	t.Helper()
	in := config.Ingress{
		Type: "ikev2", DNSUpstream: "test", Pool: netip.MustParsePrefix("10.77.0.0/24"),
		VPN: config.VPN{TUN: "sgtesttun0", MTU: 1320, Gateway: netip.MustParseAddr("10.77.0.1"), Mark: 0xa5, Table: 101, Pref: 456, Port: 15001},
	}
	if stats {
		in.VPN.StatsHost = "stats.example.org"
	}
	p, err := network.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLinuxProviders(t *testing.T) {
	t.Run("firewall", testFirewall)
	t.Run("firewall-cancel", testFirewallCancellation)
	t.Run("firewall-timeout", testFirewallTimeout)
	t.Run("route", testRoute)
	t.Run("policy", testPolicy)
	t.Run("identity", testIdentity)
	t.Run("dump", testDump)
	t.Run("cancel", func(t *testing.T) {
		p := testProfile(t, false)
		v := NewProviders()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, _, err := v.Link.Create(ctx, p); !errors.Is(err, context.Canceled) {
			t.Fatalf("create: %v", err)
		}
		if err := v.Link.Check(ctx, p.VPN.TUN, 7); !errors.Is(err, context.Canceled) {
			t.Fatalf("check: %v", err)
		}
		for _, o := range []network.Object{v.Address, v.Route, v.Rule, v.Firewall} {
			if _, err := o.Inspect(ctx, p, 7); !errors.Is(err, context.Canceled) {
				t.Fatalf("%T inspect: %v", o, err)
			}
			if err := o.Apply(ctx, p, 7); !errors.Is(err, context.Canceled) {
				t.Fatalf("%T apply: %v", o, err)
			}
			if err := o.Remove(ctx, p, 7); !errors.Is(err, context.Canceled) {
				t.Fatalf("%T remove: %v", o, err)
			}
		}
	})
}

func fakeCommand(t *testing.T, name, script string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nset -eu\n"+script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
}

func cancelAfterNFTWrite(t *testing.T, p network.Profile, write func(context.Context, network.Profile, int) error) error {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "committed")
	t.Setenv("COMMITTED", marker)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- write(ctx, p, 7) }()
	// Cancel once the batch has committed, with the exit status pending.
	for {
		if _, err := os.Stat(marker); err == nil {
			cancel()
			return <-result
		}
		select {
		case err := <-result:
			t.Fatalf("nft exited before cancellation: %v", err)
		case <-time.After(time.Millisecond):
		}
	}
}

func testFirewallCancellation(t *testing.T) {
	p := testProfile(t, false)
	f := NewProviders().Firewall
	fakeCommand(t, "nft", `
case "$*" in
    "list tables") exit 0;;
    "-f -") cat >/dev/null;;
    "delete table inet ssh_gate_vpn") ;;
    *) exit 2;;
esac
: > "$COMMITTED"
exec sleep 0.2`)
	for _, tc := range []struct {
		name  string
		write func(context.Context, network.Profile, int) error
	}{{"apply", f.Apply}, {"remove", f.Remove}} {
		t.Run(tc.name, func(t *testing.T) {
			if err := cancelAfterNFTWrite(t, p, tc.write); err != nil {
				t.Fatalf("lost committed nft result: %v", err)
			}
		})
	}
}

func testFirewallTimeout(t *testing.T) {
	p := testProfile(t, false)
	rules, err := vpnTableRules(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("RULES", rules)
	fakeCommand(t, "nft", `
case "$*" in
    "list tables")
        [ -e "$COMMITTED" ] || exit 0
        case "$MODE" in
            remove) exit 0;;
            read-error) echo readback-failed >&2; exit 1;;
        esac
        echo "table inet ssh_gate_vpn"
        exit 0;;
    "list table inet ssh_gate_vpn")
        [ "$MODE" != mismatch ] || { echo changed; exit 0; }
        printf '%s\n' "$RULES"
        exit 0;;
    "-f -") cat >/dev/null;;
    "delete table inet ssh_gate_vpn") ;;
    *) exit 2;;
esac
: > "$COMMITTED"
if [ "$MODE" = collision ]; then echo "File exists" >&2; exit 1; fi
exec sleep 10`)
	f := firewall{writeTimeout: 300 * time.Millisecond}
	t.Run("collision", func(t *testing.T) {
		t.Setenv("MODE", "collision")
		t.Setenv("COMMITTED", filepath.Join(t.TempDir(), "committed"))
		if err := f.Apply(t.Context(), p, 7); err == nil || !strings.Contains(err.Error(), "File exists") || errors.Is(err, network.ErrWriteUnconfirmed) {
			t.Fatalf("lost competing create error: %v", err)
		}
	})
	for _, tc := range []struct {
		mode    string
		write   func(context.Context, network.Profile, int) error
		wantErr error
	}{
		{"apply", f.Apply, nil},
		{"remove", f.Remove, nil},
		{"mismatch", f.Apply, context.DeadlineExceeded},
		{"read-error", f.Apply, context.DeadlineExceeded},
		{"present", f.Remove, context.DeadlineExceeded},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Setenv("MODE", tc.mode)
			err := cancelAfterNFTWrite(t, p, tc.write)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("write: %v, want %v", err, tc.wantErr)
			}
			if errors.Is(err, network.ErrWriteUnconfirmed) != (tc.wantErr != nil) {
				t.Fatalf("wrong write status: %v", err)
			}
			if tc.mode == "read-error" && !strings.Contains(err.Error(), "readback-failed") {
				t.Fatalf("missing readback error: %v", err)
			}
		})
	}
}

func testFirewall(t *testing.T) {
	p := testProfile(t, false)
	rules, err := vpnTableRules(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rules, "tcp dport 443 counter drop") || strings.Contains(rules, "tcp dport 443 counter accept") {
		t.Fatal(rules)
	}
	pre, _, ok := strings.Cut(rules, "tproxy ip to 0.0.0.0:15001 accept")
	if !ok || !strings.Contains(pre, `iifname "sgtesttun0" ip daddr 10.77.0.1 tcp dport 443 counter drop`) ||
		strings.Contains(pre, "tcp dport 443 counter return") || strings.Contains(rules, "redirect") ||
		!strings.Contains(pre, "ip daddr 10.77.0.1 meta l4proto { tcp, udp } th dport 53 counter return") ||
		!strings.Contains(pre, "ip saddr 10.77.0.0/24 meta l4proto tcp counter meta mark set 0xa5") ||
		!strings.Contains(rules, "hook forward priority filter; policy accept;\n  iifname \"sgtesttun0\" counter drop") {
		t.Fatal(rules)
	}
	enabled, err := vpnTableRules(testProfile(t, true))
	if err != nil {
		t.Fatal(err)
	}
	local := `iifname "sgtesttun0" ip saddr 10.77.0.0/24 ip daddr 10.77.0.1 tcp dport 443 counter `
	pre, input, ok := strings.Cut(enabled, "tproxy")
	if !ok || !strings.Contains(pre, local+"return") || !strings.Contains(input, local+"accept") ||
		!strings.Contains(input, "ip daddr 10.77.0.1 tcp dport 443 counter drop") ||
		strings.Index(input, local+"accept") > strings.Index(input, "tcp dport 443 counter drop") {
		t.Fatal(enabled)
	}

	f := NewProviders().Firewall
	t.Setenv("SCRIPT", filepath.Join(t.TempDir(), "nft.batch"))
	fakeCommand(t, "nft", `
case "$*" in
    "list tables") printf '%s\n' "$TABLES";;
    "list table inet ssh_gate_vpn") printf '%s\n' "$RULES";;
    "-f -") cat > "$SCRIPT";;
    "delete table inet ssh_gate_vpn") exit 0;;
    *) exit 2;;
esac`)
	t.Setenv("TABLES", "table ip ssh_gate_vpn\ntable inet ssh_gate_vpn_other")
	check := func(want network.State) {
		t.Helper()
		if state, err := f.Inspect(t.Context(), p, 0); err != nil || state != want {
			t.Fatalf("state=%d want=%d err=%v", state, want, err)
		}
	}
	check(network.Missing)
	if err := f.Apply(t.Context(), p, 7); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(os.Getenv("SCRIPT")); err != nil || string(b) != "create table inet ssh_gate_vpn\n"+rules {
		t.Fatalf("unexpected initial batch: %s %v", b, err)
	}
	t.Setenv("TABLES", "table inet unrelated\ntable inet ssh_gate_vpn")
	t.Setenv("RULES", enabled)
	check(network.Repairable)
	listing := strings.NewReplacer("counter", "counter packets 3 bytes 132", "0xa5", "0x000000a5", "{ tcp, udp }", "{ 6, 17 }", "meta l4proto tcp", "meta l4proto 6").Replace(rules)
	t.Setenv("RULES", listing)
	check(network.Exact)
	t.Setenv("RULES", strings.Replace(rules, "counter drop", "counter\n drop", 1))
	check(network.Repairable)
	if err := f.Apply(t.Context(), p, 7); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(os.Getenv("SCRIPT")); err != nil || string(b) != "delete table inet ssh_gate_vpn\n"+rules {
		t.Fatalf("unexpected batch: %s %v", b, err)
	}
	if err := f.Remove(t.Context(), p, 7); err != nil {
		t.Fatal(err)
	}
	p.VPN.TUN = `tun"; flush ruleset; #`
	if err := f.Apply(t.Context(), p, 7); err == nil {
		t.Fatal("invalid interface accepted")
	}
}

func testRoute(t *testing.T) {
	p := testProfile(t, false)
	r := NewProviders().Route
	fakeCommand(t, "ip", `
[ "$*" = "-j -4 -N route show table 101" ] && [ "$LC_ALL" = C ] || exit 3
printf '%s\n' "$ROUTES"
if [ -n "$FAIL" ]; then printf '%s\n' "$FAIL" >&2; exit 2; fi`)
	const missing = "Error: ipv4: FIB table does not exist.\nDump terminated"
	const local = `{"type":"2","dst":"default","dev":"lo","scope":"254","table":"101","flags":[]}`
	for _, tc := range []struct {
		data, fail string
		want       network.State
	}{
		{"[]", missing, network.Missing}, {"[", missing, network.Missing}, {"[]", "permission denied", 0},
		{"[]", "", network.Missing}, {"[" + local + "]", "", network.Exact},
		{"[" + local + "," + local + "]", "", network.Conflict},
		{`[{"type":"6","dst":"192.0.2.0/24"}]`, "", network.Conflict},
		{"[" + strings.Replace(local, "[]", `["linkdown"]`, 1) + "]", "", network.Conflict},
		{"null", "", 0}, {"[", "", 0},
	} {
		t.Setenv("ROUTES", tc.data)
		t.Setenv("FAIL", tc.fail)
		s, err := r.Inspect(t.Context(), p, 0)
		if s != tc.want || (err != nil) != (tc.want == 0) {
			t.Fatalf("%s %q: state=%d want=%d err=%v", tc.data, tc.fail, s, tc.want, err)
		}
	}
}

func testPolicy(t *testing.T) {
	spec := policyRuleSpec{mark: 0xa5, table: 101, pref: 456}
	for _, tc := range []struct {
		mark, mask, flags uint32
		want              network.State
	}{
		{0xa0, 0xf0, 0, network.Conflict}, {0xe5, 0xffffffff, 0, network.Conflict},
		{0xb0, 0xf0, 0, network.Missing}, {1, 0xffffffff, unix.FIB_RULE_INVERT, network.Conflict},
	} {
		data := []byte{unix.AF_INET, 0, 0, 0, 102, 0, 0, unix.FR_ACT_TO_TBL}
		data = binary.NativeEndian.AppendUint32(data, tc.flags)
		data = putRuleAttr(data, unix.FRA_PRIORITY, 457)
		data = putRuleAttr(data, unix.FRA_FWMARK, tc.mark)
		data = putRuleAttr(data, unix.FRA_FWMASK, tc.mask)
		var st ruleState
		if err := st.count(spec, data); err != nil || st.state() != tc.want {
			t.Fatalf("%+v: %+v %v", tc, st, err)
		}
	}
	var st ruleState
	for _, want := range []network.State{network.Exact, network.Conflict} {
		if err := st.count(spec, spec.payload()); err != nil || st.state() != want {
			t.Fatalf("duplicate: %+v %v", st, err)
		}
	}
	for _, conflict := range []ruleState{st, {exact: 1, foreign: 1, ambiguousDelete: true}} {
		if err := spec.rollbackCreation(conflict); !errors.Is(err, network.ErrWriteUnconfirmed) {
			t.Fatalf("ambiguous rollback: %v", err)
		}
	}
	for _, broken := range [][]byte{{unix.AF_INET}, spec.payload()[:15], putRuleAttr(spec.payload(), unix.FRA_PRIORITY, 1)} {
		if err := st.count(spec, broken); err == nil {
			t.Fatalf("accepted malformed rule %x", broken)
		}
	}
}

func testIdentity(t *testing.T) {
	order := binary.NativeEndian
	link := make([]byte, unix.SizeofIfInfomsg)
	order.PutUint32(link[4:], 7)
	order.PutUint32(link[8:], unix.IFF_UP)
	link = order.AppendUint16(link, 8)
	link = order.AppendUint16(link, unix.IFLA_IFNAME)
	link = append(link, 'v', 'p', 'n', 0)
	nameOnly := link
	link = putRuleAttr(link, unix.IFLA_MTU, 1360)
	for _, tc := range []struct {
		name string
		id   int
		want network.State
	}{
		{"vpn", 7, network.Exact},
		{"vpn", 0, network.Conflict},
		{"vpn", 8, network.Conflict},
		{"other", 7, network.Conflict},
		{"other", 0, network.Missing},
		{"other", 8, network.Missing},
	} {
		s := linkState{state: network.Missing}
		if err := s.observe(tc.name, tc.id, link); err != nil || s.state != tc.want || s.up != (tc.want == network.Exact) {
			t.Fatalf("%+v: %+v %v", tc, s, err)
		}
		if tc.want == network.Exact && s.mtu != 1360 {
			t.Fatalf("MTU = %d, want 1360", s.mtu)
		}
	}
	var invalid linkState
	if invalid.observe("vpn", 7, link[:len(link)-1]) == nil {
		t.Fatal("truncated interface accepted")
	}
	short := order.AppendUint16(append([]byte(nil), nameOnly...), 4)
	short = order.AppendUint16(short, unix.IFLA_MTU)
	for name, bad := range map[string][]byte{
		"missing": nameOnly, "short": short, "duplicate": putRuleAttr(link, unix.IFLA_MTU, 1280),
	} {
		s := linkState{state: network.Missing}
		if s.observe("vpn", 7, bad) == nil {
			t.Errorf("accepted %s MTU attribute", name)
		}
	}
	addr := order.AppendUint16(nil, 8)
	addr = order.AppendUint16(addr, unix.IFA_LOCAL)
	addr = append(addr, 10, 77, 0, 1)
	if got, err := localAddress(addr); err != nil || got != netip.MustParseAddr("10.77.0.1") {
		t.Fatalf("address %s: %v", got, err)
	}
	for _, b := range [][]byte{nil, addr[:7], append(addr, addr...)} {
		if _, err := localAddress(b); err == nil {
			t.Fatalf("invalid address attributes accepted: %x", b)
		}
	}
}

func testDump(t *testing.T) {
	order := binary.NativeEndian
	message := func(kind, flags uint16, payload []byte) []byte {
		b := make([]byte, 16)
		order.PutUint32(b, uint32(16+len(payload)))
		order.PutUint16(b[4:], kind)
		order.PutUint16(b[6:], flags)
		order.PutUint32(b[8:], 1)
		return append(b, payload...)
	}
	spec := policy(testProfile(t, false))
	var state ruleState
	r := ruleReply{kind: unix.RTM_GETRULE, onData: func(b []byte) error { return state.count(spec, b) }}
	data := message(unix.RTM_NEWRULE, unix.NLM_F_MULTI, spec.payload())
	done := message(unix.NLMSG_DONE, unix.NLM_F_MULTI, nil)
	if err := r.packet(data); err != nil || r.done || state.state() != network.Exact {
		t.Fatalf("data: %+v %v", r, err)
	}
	if err := r.packet(done); err != nil || !r.done {
		t.Fatalf("end: %+v %v", r, err)
	}
	if err := r.packet(data); err == nil {
		t.Fatal("accepted data after DONE")
	}
	ack := ruleReply{kind: unix.RTM_NEWRULE}
	if err := ack.packet(message(unix.NLMSG_ERROR, 0, append(make([]byte, 4), data[:16]...))); err != nil || !ack.done {
		t.Fatalf("ACK: %+v %v", ack, err)
	}
	for _, kind := range []uint16{unix.RTM_NEWRULE, unix.RTM_NEWROUTE, unix.RTM_NEWADDR, unix.RTM_DELRULE, unix.RTM_DELROUTE, unix.RTM_DELADDR, unix.RTM_NEWLINK} {
		request := message(kind, unix.NLM_F_ACK, nil)
		nack := ruleOrder.AppendUint32(nil, ^uint32(unix.EEXIST-1))
		nack = message(unix.NLMSG_ERROR, 0, append(nack, request...))
		for _, tc := range []struct {
			packet      []byte
			readErr     error
			wantErr     error
			unconfirmed bool
		}{
			{nil, os.ErrDeadlineExceeded, os.ErrDeadlineExceeded, true},
			{nil, unix.ENOBUFS, unix.ENOBUFS, true},
			{nack[:10], nil, network.ErrWriteUnconfirmed, true},
			{nack, nil, unix.EEXIST, false},
		} {
			reply := ruleReply{kind: kind}
			err := reply.read(t.Context(), time.Now().Add(time.Second), func(buf []byte) (int, error) {
				return copy(buf, tc.packet), tc.readErr
			})
			if !errors.Is(err, tc.wantErr) || errors.Is(err, network.ErrWriteUnconfirmed) != tc.unconfirmed {
				t.Fatalf("kind %d: %v, want %v (unconfirmed=%t)", kind, err, tc.wantErr, tc.unconfirmed)
			}
		}
	}
	dump := ruleReply{kind: unix.RTM_GETRULE, onData: r.onData}
	if err := dump.read(t.Context(), time.Now().Add(-time.Second), nil); !errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, network.ErrWriteUnconfirmed) {
		t.Fatalf("dump marked as write: %v", err)
	}
	for _, tc := range []struct {
		typ, flags  uint16
		seq, status uint32
	}{
		{unix.RTM_NEWRULE, unix.NLM_F_MULTI | unix.NLM_F_DUMP_INTR, 1, 0},
		{unix.NLMSG_DONE, unix.NLM_F_MULTI | unix.NLM_F_DUMP_INTR, 1, 0},
		{unix.NLMSG_DONE, unix.NLM_F_MULTI, 2, 0},
		{unix.NLMSG_DONE, unix.NLM_F_MULTI, 1, 0xffffffff},
		{unix.NLMSG_OVERRUN, 0, 1, 0},
		{unix.NLMSG_ERROR, 0, 1, 0},
	} {
		r := ruleReply{kind: unix.RTM_GETRULE}
		b := make([]byte, 20)
		binary.NativeEndian.PutUint32(b, 20)
		binary.NativeEndian.PutUint16(b[4:], tc.typ)
		binary.NativeEndian.PutUint16(b[6:], tc.flags)
		binary.NativeEndian.PutUint32(b[8:], tc.seq)
		binary.NativeEndian.PutUint32(b[16:], tc.status)
		if err := r.packet(b); err == nil || r.done {
			t.Fatalf("accepted incomplete dump: %x", b)
		}
	}
}
