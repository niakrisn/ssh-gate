package linux

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"ssh-gate/internal/network"
)

type route struct{}

func (route) Inspect(ctx context.Context, p network.Profile, _ int) (network.State, error) {
	table := p.VPN.Table
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ip", "-j", "-4", "-N", "route", "show", "table", strconv.FormatUint(uint64(table), 10))
	cmd.WaitDelay = time.Second
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			message := strings.TrimSpace(string(exit.Stderr))
			output := strings.TrimSpace(string(out))
			if exit.ExitCode() == 2 && (output == "[]" || output == "[") && message == "Error: ipv4: FIB table does not exist.\nDump terminated" {
				return network.Missing, nil
			}
			return 0, fmt.Errorf("inspect routing table %d: %w: %s", table, err, message)
		}
		return 0, fmt.Errorf("inspect routing table %d: %w", table, err)
	}
	var routes []map[string]json.RawMessage
	if err := json.Unmarshal(out, &routes); err != nil {
		return 0, fmt.Errorf("decode routing table %d: %w", table, err)
	}
	if routes == nil {
		return 0, errors.New("missing route dump")
	}
	if len(routes) == 0 {
		return network.Missing, nil
	}
	if len(routes) > 1 {
		return network.Conflict, nil
	}
	// Numeric ip output omits "table" on some releases for a scoped dump.
	r := routes[0]
	want := map[string]string{"type": "2", "dst": "default", "dev": "lo", "scope": "254"}
	if _, ok := r["table"]; ok {
		want["table"] = strconv.FormatUint(uint64(table), 10)
	}
	for k, value := range want {
		var actual string
		if err := json.Unmarshal(r[k], &actual); err != nil || value != actual {
			return network.Conflict, nil
		}
	}
	for k, v := range r {
		if k == "flags" && string(v) == "[]" {
			continue
		}
		if _, ok := want[k]; !ok {
			return network.Conflict, nil
		}
	}
	return network.Exact, nil
}

func (route) Apply(ctx context.Context, p network.Profile, _ int) error {
	return modifyVPNRoute(ctx, p.VPN.Table, true)
}

func (route) Remove(ctx context.Context, p network.Profile, _ int) error {
	return modifyVPNRoute(ctx, p.VPN.Table, false)
}

func modifyVPNRoute(ctx context.Context, table uint32, add bool) error {
	payload := []byte{unix.AF_INET, 0, 0, 0, 0, unix.RTPROT_BOOT, unix.RT_SCOPE_HOST, unix.RTN_LOCAL, 0, 0, 0, 0}
	payload = putRuleAttr(payload, unix.RTA_TABLE, table)
	payload = putRuleAttr(payload, unix.RTA_OIF, 1)
	kind := uint16(unix.RTM_DELROUTE)
	flags := uint16(unix.NLM_F_ACK)
	if add {
		kind = unix.RTM_NEWROUTE
		flags |= unix.NLM_F_CREATE | unix.NLM_F_EXCL
	}
	if err := ruleRequest(ctx, kind, flags, payload, nil); err != nil {
		return fmt.Errorf("change VPN local route table %d: %w", table, err)
	}
	return nil
}
