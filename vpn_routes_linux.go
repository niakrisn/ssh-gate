//go:build linux

package main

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
)

func inspectVPNRoute(ctx context.Context, table uint32) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ip", "-j", "-4", "-N", "route", "show", "table", strconv.FormatUint(uint64(table), 10))
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			message := strings.TrimSpace(string(exit.Stderr))
			output := strings.TrimSpace(string(out))
			if exit.ExitCode() == 2 && (output == "[]" || output == "[") && message == "Error: ipv4: FIB table does not exist.\nDump terminated" {
				return false, nil
			}
			return false, fmt.Errorf("inspect routing table %d: %w: %s", table, err, message)
		}
		return false, fmt.Errorf("inspect routing table %d: %w", table, err)
	}
	var routes []map[string]json.RawMessage
	if err := json.Unmarshal(out, &routes); err != nil {
		return false, fmt.Errorf("decode routing table %d: %w", table, err)
	}
	exact := 0
	for _, route := range routes {
		tbl := strconv.FormatUint(uint64(table), 10)
		if data, ok := route["table"]; ok {
			var actual string
			if err := json.Unmarshal(data, &actual); err != nil {
				return false, fmt.Errorf("invalid route table: %w", err)
			}
			if actual != tbl {
				return false, fmt.Errorf("unexpected route table %s", actual)
			}
		}
		expected := map[string]string{"type": "2", "dst": "default", "dev": "lo", "scope": "254"}
		if _, ok := route["table"]; ok {
			expected["table"] = tbl
		}
		for key, want := range expected {
			var got string
			if err := json.Unmarshal(route[key], &got); err != nil || got != want {
				return false, fmt.Errorf("routing table %d has a conflicting route", table)
			}
		}
		for key, value := range route {
			if key == "flags" && string(value) == "[]" {
				continue
			}
			if _, ok := expected[key]; !ok {
				return false, fmt.Errorf("routing table %d has unexpected route attribute %s", table, key)
			}
		}
		exact++
	}
	if exact > 1 {
		return false, fmt.Errorf("routing table %d has duplicate local routes", table)
	}
	return exact == 1, nil
}

func modifyVPNRoute(table uint32, add bool) error {
	payload := []byte{unix.AF_INET, 0, 0, 0, 0, unix.RTPROT_BOOT, unix.RT_SCOPE_HOST, unix.RTN_LOCAL, 0, 0, 0, 0}
	payload = putRuleAttr(payload, unix.RTA_TABLE, table)
	payload = putRuleAttr(payload, unix.RTA_OIF, 1)
	kind := uint16(unix.RTM_DELROUTE)
	flags := uint16(unix.NLM_F_ACK)
	if add {
		kind = unix.RTM_NEWROUTE
		flags |= unix.NLM_F_CREATE | unix.NLM_F_EXCL
	}
	if err := ruleRequest(kind, flags, payload, nil); err != nil {
		return fmt.Errorf("change VPN local route table %d: %w", table, err)
	}
	return nil
}
