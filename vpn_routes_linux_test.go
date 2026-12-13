//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// An unrelated large routing table must not delay inspection of the VPN table.
func TestInspectVPNRouteDoesNotWaitForOtherTables(t *testing.T) {
	dir := t.TempDir()
	ip := "#!/bin/sh\ncase \"$*\" in *'table all'*) sleep 1 ;; esac\nprintf '%s\\n' '[]'\n"
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(ip), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if found, err := inspectVPNRoute(ctx, 101); err != nil || found {
		t.Fatalf("empty VPN table: found=%v err=%v", found, err)
	}
}

func TestInspectVPNRouteTreatsMissingTableAsEmpty(t *testing.T) {
	dir := t.TempDir()
	ip := "#!/bin/sh\nprintf '%s\\n' '[]'\nprintf '%s\\n' 'Error: ipv4: FIB table does not exist.' 'Dump terminated' >&2\nexit 2\n"
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(ip), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	if found, err := inspectVPNRoute(context.Background(), 101); err != nil || found {
		t.Fatalf("missing VPN table: found=%v err=%v", found, err)
	}
}

func TestInspectVPNRouteTreatsOlderIPMissingTableAsEmpty(t *testing.T) {
	dir := t.TempDir()
	ip := "#!/bin/sh\nprintf '['\nprintf '%s\\n' 'Error: ipv4: FIB table does not exist.' 'Dump terminated' >&2\nexit 2\n"
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(ip), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	if found, err := inspectVPNRoute(context.Background(), 101); err != nil || found {
		t.Fatalf("missing VPN table: found=%v err=%v", found, err)
	}
}

func TestInspectVPNRouteRejectsUnexpectedIPFailure(t *testing.T) {
	dir := t.TempDir()
	ip := "#!/bin/sh\nprintf '%s\\n' '[]'\nprintf '%s\\n' 'permission denied' >&2\nexit 2\n"
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(ip), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	if _, err := inspectVPNRoute(context.Background(), 101); err == nil {
		t.Fatal("unexpected ip failure treated as an empty routing table")
	}
}
