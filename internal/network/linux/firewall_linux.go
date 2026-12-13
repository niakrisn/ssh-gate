package linux

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"ssh-gate/internal/config"
	"ssh-gate/internal/network"
)

type firewall struct {
	writeTimeout time.Duration
}

const nftTimeout = 3 * time.Second

func vpnTableRules(p network.Profile) (string, error) {
	v := p.VPN
	if !config.ValidTUNName(v.TUN) || !config.ValidVPNPool(p.Pool) || v.Gateway != p.Pool.Addr().Next() || v.Port == 0 || !v.ValidPolicyRule() {
		return "", fmt.Errorf("invalid VPN network settings")
	}
	local := fmt.Sprintf("iifname %q ip saddr %s ip daddr %s", v.TUN, p.Pool, v.Gateway)
	https := fmt.Sprintf("iifname %q ip daddr %s tcp dport 443 counter drop", v.TUN, v.Gateway)
	var stats string
	if v.StatsHost != "" {
		https = local + " tcp dport 443 counter return"
		stats = local + " tcp dport 443 counter accept\n  "
	}
	return fmt.Sprintf(`table inet ssh_gate_vpn {
 chain prerouting {
  type filter hook prerouting priority mangle; policy accept;
  iifname %[1]q ip daddr %[2]s meta l4proto { tcp, udp } th dport 53 counter return
  %[3]s
  iifname %[1]q ip daddr %[2]s counter drop
  iifname %[1]q ip saddr %[4]s meta l4proto tcp counter meta mark set %#[5]x tproxy ip to 0.0.0.0:%[6]d accept
 }
 chain input {
  type filter hook input priority filter; policy accept;
  %[7]s tcp dport 53 counter accept
  %[7]s udp dport 53 counter accept
  %[8]sip daddr %[2]s tcp dport 443 counter drop
  iifname %[1]q ip saddr %[4]s meta l4proto tcp meta mark & %#[5]x == %#[5]x counter accept
  tcp dport %[6]d meta mark & %#[5]x != %#[5]x counter drop
  iifname %[1]q counter drop
 }
 chain forward {
  type filter hook forward priority filter; policy accept;
  iifname %[1]q counter drop
 }
}
`, v.TUN, v.Gateway, https, p.Pool, v.Mark, v.Port, local, stats), nil
}

func nft(ctx context.Context, input string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "nft", args...)
	cmd.WaitDelay = time.Second
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil && (cmd.ProcessState == nil || !cmd.ProcessState.Exited()) {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (f firewall) write(ctx context.Context, p network.Profile, want network.State, input string, args ...string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Once submitted, the kernel may commit before nft exits. Wait for
	// the result so the manager knows which writes it must roll back.
	timeout := f.writeTimeout
	if timeout == 0 {
		timeout = nftTimeout
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	_, err := nft(writeCtx, input, args...)
	// A definite create failure (including EEXIST) grants no ownership.
	// Deletion is idempotent and can also race another deletion.
	var exit *exec.ExitError
	uncertain := errors.Is(err, context.DeadlineExceeded) || errors.Is(err, exec.ErrWaitDelay) ||
		errors.As(err, &exit) && !exit.Exited()
	if err == nil || want == network.Exact && !uncertain {
		return err
	}
	checkCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer stop()
	state, checkErr := f.Inspect(checkCtx, p, 0)
	if checkErr == nil && state == want {
		return nil
	}
	if uncertain && (checkErr != nil || state != network.Missing) {
		return errors.Join(network.ErrWriteUnconfirmed, err, checkErr)
	}
	return errors.Join(err, checkErr)
}

func vpnTableExists(ctx context.Context) (bool, error) {
	tables, err := nft(ctx, "", "list", "tables")
	if err != nil {
		return false, err
	}
	for line := range strings.SplitSeq(tables, "\n") {
		if strings.TrimSpace(line) == "table inet ssh_gate_vpn" {
			return true, nil
		}
	}
	return false, nil
}

func (firewall) Inspect(ctx context.Context, p network.Profile, _ int) (network.State, error) {
	expected, err := vpnTableRules(p)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, nftTimeout)
	defer cancel()
	found, err := vpnTableExists(ctx)
	if err != nil {
		return 0, err
	}
	if !found {
		return network.Missing, nil
	}
	out, err := nft(ctx, "", "list", "table", "inet", "ssh_gate_vpn")
	if err != nil {
		return 0, err
	}
	if normalizeVPNTable(out) != normalizeVPNTable(expected) {
		return network.Repairable, nil
	}
	return network.Exact, nil
}

func (f firewall) Apply(ctx context.Context, p network.Profile, _ int) error {
	rules, err := vpnTableRules(p)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, nftTimeout)
	defer cancel()
	found, err := vpnTableExists(ctx)
	if err != nil {
		return err
	}
	if found {
		rules = "delete table inet ssh_gate_vpn\n" + rules
	} else {
		// Fail instead of appending to a table created since the listing.
		rules = "create table inet ssh_gate_vpn\n" + rules
	}
	return f.write(ctx, p, network.Exact, rules, "-f", "-")
}

func (f firewall) Remove(ctx context.Context, p network.Profile, _ int) error {
	return f.write(ctx, p, network.Missing, "", "delete", "table", "inet", "ssh_gate_vpn")
}

var nftCounterListing = regexp.MustCompile(`counter packets [0-9]+ bytes [0-9]+`)
var nftLeadingZero = regexp.MustCompile(` 0x0+([[:xdigit:]]+)\b`)

func normalizeVPNTable(s string) string {
	s = nftCounterListing.ReplaceAllString(s, "counter")
	s = nftLeadingZero.ReplaceAllString(s, " 0x$1")
	var lines []string
	for line := range strings.SplitSeq(s, "\n") {
		normalized := strings.Join(strings.Fields(line), " ")
		normalized = strings.ReplaceAll(normalized, "meta l4proto { tcp, udp }", "meta l4proto { 6, 17 }")
		normalized = strings.ReplaceAll(normalized, "meta l4proto tcp", "meta l4proto 6")
		if normalized != "" {
			lines = append(lines, normalized)
		}
	}
	return strings.Join(lines, "\n")
}
