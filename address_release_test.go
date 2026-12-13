package main

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestAddressReleaseRestoresAssignmentAndReleaseAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	pool := netip.MustParsePrefix("10.77.0.0/24")
	ip := netip.MustParseAddr("10.77.0.4")
	open := func() *DNSObservations {
		t.Helper()
		o, err := openAddressReleaseState(dir, time.Minute, pool)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	if !open().assign(ip, 1) {
		t.Fatal("assignment was rejected")
	}
	if o := open(); o.assignment(ip) != 1 || !o.releaseAssignment(ip, 1) {
		t.Fatal("release of restored assignment was rejected")
	}
	o := open()
	if o.assignment(ip) != 0 || o.assign(ip, 1) || !o.releaseAssignment(ip, 1) || !o.assign(ip, 2) {
		t.Fatal("released assignment was not restored as inactive")
	}
	if !o.resetAssignments(pool) || !open().assign(ip, 1) {
		t.Fatal("pool reset did not clear persisted assignments")
	}
}

func TestAddressReleaseRejectsUnsavedAssignment(t *testing.T) {
	pool := netip.MustParsePrefix("10.77.0.0/24")
	ip := netip.MustParseAddr("10.77.0.4")
	o, err := openAddressReleaseState(filepath.Join(t.TempDir(), "missing"), time.Minute, pool)
	if err != nil {
		t.Fatal(err)
	}
	if o.assign(ip, 1) || o.assignment(ip) != 0 {
		t.Fatal("assignment accepted despite failure to save it")
	}
}
