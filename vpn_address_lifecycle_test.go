package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestVPNAddressLifecycleResetPoolClearsSavedAssignments(t *testing.T) {
	dir := t.TempDir()
	pool := netip.MustParsePrefix("10.77.0.0/24")
	obs := mustOpenAddressReleaseState(t, dir, pool)
	vpn := newVPNAddressLifecycle(obs)
	ip := netip.MustParseAddr("10.77.0.4")
	if err := vpn.Assign(ip, 7); err != nil {
		t.Fatalf("assign: %v", err)
	}
	dest := vpnAddHint(t, obs, ip, "one.waviot.ru")

	// Only the pool's own prefix owns these leases; any other prefix must not
	// clear what this pool saved.
	for _, foreign := range []netip.Prefix{{}, netip.MustParsePrefix("10.78.0.0/24")} {
		if err := vpn.ResetPool(foreign); err == nil {
			t.Fatalf("reset with prefix %s accepted", foreign)
		}
		if got := obs.assignment(ip); got != 7 {
			t.Fatalf("reset with prefix %s dropped the lease: id = %d", foreign, got)
		}
		assertObsLookup(t, obs, ip, dest, time.Now(), "one.waviot.ru", "")
	}
	if err := vpn.ResetPool(pool); err != nil {
		t.Fatalf("reset with the pool prefix: %v", err)
	}
	if got := obs.assignment(ip); got != 0 {
		t.Fatalf("lease survived the reset: id = %d", got)
	}
	assertObsLookup(t, obs, ip, dest, time.Now(), "", reasonDNSObsMissing)
	if n := activeLeasesInStateFile(t, obs.leaseStatePath); n != 0 {
		t.Fatalf("state file still reports %d active owner(s) after the reset", n)
	}
	// The reset cleared the saved ids, so the numbering starts over.
	if err := vpn.Assign(ip, 1); err != nil {
		t.Fatalf("assign after reset: %v", err)
	}
	if got := obs.assignment(ip); got != 1 {
		t.Fatalf("lease after reset = %d, want 1", got)
	}
}

func TestVPNAddressLifecycleResetPoolAfterRestartDropsSavedOwner(t *testing.T) {
	dir := t.TempDir()
	pool := netip.MustParsePrefix("10.77.0.0/24")
	ip := netip.MustParseAddr("10.77.0.4")
	first := mustOpenAddressReleaseState(t, dir, pool)
	if err := newVPNAddressLifecycle(first).Assign(ip, 9); err != nil {
		t.Fatalf("assign: %v", err)
	}

	// A restart reopens the saved file with the old owner in it; the reset must
	// drop those records before anything new is assigned.
	second := mustOpenAddressReleaseState(t, dir, pool)
	vpn := newVPNAddressLifecycle(second)
	if got := second.assignment(ip); got != 9 {
		t.Fatalf("restored lease = %d, want 9", got)
	}
	if err := vpn.ResetPool(pool); err != nil {
		t.Fatalf("reset after restart: %v", err)
	}
	if got := second.assignment(ip); got != 0 {
		t.Fatalf("lease survived the reset: id = %d", got)
	}
	if n := activeLeasesInStateFile(t, second.leaseStatePath); n != 0 {
		t.Fatalf("state file still reports %d active owner(s) after the reset", n)
	}

	// The saved watermark was dropped with the records, so numbering starts
	// over, and a restart after the reset must not resurrect the old owner.
	if err := vpn.Assign(ip, 1); err != nil {
		t.Fatalf("assign id 1 after reset: %v", err)
	}
	third := mustOpenAddressReleaseState(t, dir, pool)
	if got := third.assignment(ip); got != 1 {
		t.Fatalf("lease after restart = %d, want 1", got)
	}
}

func TestVPNAddressLifecycleResetPoolFailsClosedOnSaveError(t *testing.T) {
	dir := t.TempDir()
	pool := netip.MustParsePrefix("10.77.0.0/24")
	obs := mustOpenAddressReleaseState(t, dir, pool)
	vpn := newVPNAddressLifecycle(obs)
	ip := netip.MustParseAddr("10.77.0.4")
	if err := vpn.Assign(ip, 3); err != nil {
		t.Fatalf("assign: %v", err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := vpn.ResetPool(pool); err == nil {
		t.Fatal("reset accepted despite failure to save it")
	}
	// An unconfirmed reset must not quietly drop the leases it was meant to keep.
	if got := obs.assignment(ip); got != 3 {
		t.Fatalf("reset dropped the lease it could not save: id = %d", got)
	}
}

func TestVPNAddressLifecycleAssign(t *testing.T) {
	obs := mustOpenAddressReleaseState(t, t.TempDir(), netip.MustParsePrefix("10.77.0.0/24"))
	vpn := newVPNAddressLifecycle(obs)
	ip := netip.MustParseAddr("10.77.0.4")

	if err := vpn.Assign(ip, 5); err != nil {
		t.Fatalf("assign inside the pool: %v", err)
	}
	if got := obs.assignment(ip); got != 5 {
		t.Fatalf("lease = %d, want 5", got)
	}
	if err := vpn.Assign(ip, 5); err != nil {
		t.Fatalf("repeated assign of the same id: %v", err)
	}
	if got := obs.assignment(ip); got != 5 {
		t.Fatalf("lease after repeated assign = %d, want 5", got)
	}

	outside := netip.MustParseAddr("10.78.0.4")
	v6 := netip.MustParseAddr("fd00::4")
	for _, bad := range []struct {
		ip netip.Addr
		id uint64
	}{
		{ip, 0}, // id zero is never a lease
		{outside, 6},
		{v6, 6}, // an IPv6-only lease is not this pool's to report
		{netip.Addr{}, 6},
		{ip, 4}, // an id below the live one cannot take the address
	} {
		if err := vpn.Assign(bad.ip, bad.id); err == nil {
			t.Fatalf("assign(%s, %d) accepted", bad.ip, bad.id)
		}
	}
	if got := obs.assignment(ip); got != 5 {
		t.Fatalf("a refused assign changed the lease: id = %d", got)
	}
	for _, other := range []netip.Addr{outside, v6} {
		if got := obs.assignment(other); got != 0 {
			t.Fatalf("a refused assign opened a lease on %s: id = %d", other, got)
		}
	}
}

func TestVPNAddressLifecycleAssignFailsClosedOnSaveError(t *testing.T) {
	obs, err := openAddressReleaseState(filepath.Join(t.TempDir(), "missing"), time.Minute,
		netip.MustParsePrefix("10.77.0.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	vpn := newVPNAddressLifecycle(obs)
	ip := netip.MustParseAddr("10.77.0.4")
	if err := vpn.Assign(ip, 1); err == nil {
		t.Fatal("assign accepted despite failure to save it")
	}
	if got := obs.assignment(ip); got != 0 {
		t.Fatalf("unsaved assign went live: id = %d", got)
	}
}

func TestVPNAddressLifecycleReleaseKeepsNewerOwner(t *testing.T) {
	obs := mustOpenAddressReleaseState(t, t.TempDir(), netip.MustParsePrefix("10.77.0.0/24"))
	vpn := newVPNAddressLifecycle(obs)
	ip := netip.MustParseAddr("10.77.0.4")
	if err := vpn.Assign(ip, 1); err != nil {
		t.Fatalf("assign: %v", err)
	}
	// A dual-stack client reaches one name over both families while the pool
	// hands out only the IPv4 address, so both hints belong to this one lease.
	dest := vpnAddHint(t, obs, ip, "one.waviot.ru")
	dest6 := vpnAddAAAAHint(t, obs, ip, "one.waviot.ru")

	// Nothing the pool does not hold as this lease may confirm, and nothing that
	// does not match the lease may disturb it or the hints of its owner.
	for _, bad := range []struct {
		ip netip.Addr
		id uint64
	}{
		{ip, 9}, // an id this address never carried
		{ip, 0},
		{netip.MustParseAddr("10.78.0.4"), 1},
		{netip.MustParseAddr("fd00::4"), 1},
	} {
		if err := vpn.Release(bad.ip, bad.id); err == nil {
			t.Fatalf("release(%s, %d) accepted", bad.ip, bad.id)
		}
		if got := obs.assignment(ip); got != 1 {
			t.Fatalf("release(%s, %d) changed the lease: id = %d", bad.ip, bad.id, got)
		}
		assertObsLookup(t, obs, ip, dest, time.Now(), "one.waviot.ru", "")
		assertObsLookup(t, obs, ip, dest6, time.Now(), "one.waviot.ru", "")
	}

	if err := vpn.Release(ip, 1); err != nil {
		t.Fatalf("release of the current id: %v", err)
	}
	if got := obs.assignment(ip); got != 0 {
		t.Fatalf("lease survived the release: id = %d", got)
	}
	// The one confirmed IPv4 release closes both address families of the client,
	// because the hints are keyed by the pool address this lease owns.
	assertObsLookup(t, obs, ip, dest, time.Now(), "", reasonDNSObsMissing)
	assertObsLookup(t, obs, ip, dest6, time.Now(), "", reasonDNSObsMissing)
	if err := vpn.Release(ip, 1); err != nil {
		t.Fatalf("repeated release of the same id: %v", err)
	}

	// The released id stays a watermark: a late event carrying it must neither
	// reopen the old lease nor touch the owner that replaced it.
	if err := vpn.Assign(ip, 1); err == nil {
		t.Fatal("release watermark did not refuse the old id")
	}
	if err := vpn.Assign(ip, 2); err != nil {
		t.Fatalf("assign with a newer id: %v", err)
	}
	if err := vpn.Release(ip, 1); err == nil {
		t.Fatal("release of a superseded id accepted")
	}
	if got := obs.assignment(ip); got != 2 {
		t.Fatalf("superseded release changed the active lease: id = %d", got)
	}
}

func TestVPNAddressLifecycleReleaseFailsClosedOnSaveError(t *testing.T) {
	dir := t.TempDir()
	pool := netip.MustParsePrefix("10.77.0.0/24")
	obs := mustOpenAddressReleaseState(t, dir, pool)
	vpn := newVPNAddressLifecycle(obs)
	ip := netip.MustParseAddr("10.77.0.4")
	if err := vpn.Assign(ip, 2); err != nil {
		t.Fatalf("assign: %v", err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := vpn.Release(ip, 2); err == nil {
		t.Fatal("release accepted despite failure to save it")
	}
	// An unconfirmed release keeps the address reserved instead of losing it.
	if got := obs.assignment(ip); got != 2 {
		t.Fatalf("release dropped the lease it could not save: id = %d", got)
	}
}

// TestVPNAddressLifecycleReleaseAfterFailedAssign pins the retry path of a
// release the caller could otherwise never confirm: the assign never reached
// the file and rolled the map back, so the pool saved no record of the id the
// caller still holds. Refusing that release forever would keep the address
// reserved until Close.
func TestVPNAddressLifecycleReleaseAfterFailedAssign(t *testing.T) {
	dir := t.TempDir()
	pool := netip.MustParsePrefix("10.77.0.0/24")
	obs := mustOpenAddressReleaseState(t, dir, pool)
	vpn := newVPNAddressLifecycle(obs)
	ip := netip.MustParseAddr("10.77.0.4")

	if err := os.RemoveAll(dir); err != nil { // storage down
		t.Fatal(err)
	}
	if err := vpn.Assign(ip, 4); err == nil {
		t.Fatal("assign accepted despite failure to save it")
	}
	if got := obs.assignment(ip); got != 0 {
		t.Fatalf("unsaved assign went live: id = %d", got)
	}
	// With storage still down there is nothing to record the release in, so it
	// stays unconfirmed rather than acknowledged.
	if err := vpn.Release(ip, 4); err == nil {
		t.Fatal("release of an unsaved assign acknowledged while storage is down")
	}

	if err := os.Mkdir(dir, 0o755); err != nil { // storage recovered
		t.Fatal(err)
	}
	if err := vpn.Release(ip, 4); err != nil {
		t.Fatalf("release of the id the caller still holds: %v", err)
	}
	if got := obs.assignment(ip); got != 0 {
		t.Fatalf("release left an active owner: id = %d", got)
	}
	if n := activeLeasesInStateFile(t, obs.leaseStatePath); n != 0 {
		t.Fatalf("state file reports %d active owner(s) after the release", n)
	}
	// The acknowledged release left a watermark on disk, so the id cannot come
	// back as an assignment, not even through a restart.
	restarted := mustOpenAddressReleaseState(t, dir, pool)
	if err := newVPNAddressLifecycle(restarted).Assign(ip, 4); err == nil {
		t.Fatal("released id reopened the lease after a restart")
	}
	// Stale reuse stays blocked: the released id and anything older than it.
	for _, stale := range []uint64{4, 3} {
		if err := vpn.Assign(ip, stale); err == nil {
			t.Fatalf("assign id %d reopened the released lease", stale)
		}
		if got := obs.assignment(ip); got != 0 {
			t.Fatalf("stale assign id %d opened a lease: id = %d", stale, got)
		}
	}
	if err := vpn.Assign(ip, 5); err != nil {
		t.Fatalf("assign with a newer id: %v", err)
	}
	if got := obs.assignment(ip); got != 5 {
		t.Fatalf("lease after a newer assign = %d, want 5", got)
	}
}

func TestVPNAddressLifecycleRejectsUnmanagedObserver(t *testing.T) {
	pool := netip.MustParsePrefix("10.77.0.0/24")
	ip := netip.MustParseAddr("10.77.0.4")
	// An observer without a lease set owns no addresses, so it can confirm
	// nothing about the lifecycle.
	for _, obs := range []*DNSObservations{nil, newDNSObservations(time.Minute)} {
		vpn := newVPNAddressLifecycle(obs)
		if err := vpn.Assign(ip, 1); err == nil {
			t.Fatal("assign accepted by an observer that owns no leases")
		}
		if err := vpn.Release(ip, 1); err == nil {
			t.Fatal("release accepted by an observer that owns no leases")
		}
		if err := vpn.ResetPool(pool); err == nil {
			t.Fatal("reset accepted by an observer that owns no leases")
		}
	}
}

// mustOpenAddressReleaseState opens lease state over dir, which must exist.
func mustOpenAddressReleaseState(t *testing.T, dir string, pool netip.Prefix) *DNSObservations {
	t.Helper()
	o, err := openAddressReleaseState(dir, time.Minute, pool)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// vpnAddHint records one name for ip under its current lease and returns the
// address it was delivered for, so a test can tell "this owner's hints are
// gone" from "this owner's lease is gone". The lease must already be assigned.
func vpnAddHint(t *testing.T, o *DNSObservations, ip netip.Addr, name string) netip.Addr {
	t.Helper()
	dest := netip.MustParseAddr("203.0.113.7")
	query := obsQuery(t, 1, name+".", dnsmessage.TypeA, dnsmessage.ClassINET)
	answer := obsReply(t, query, func(m *dnsmessage.Message) {
		m.Answers = obsRecords(t, name+".", 60, dest.String())
	})
	now := time.Now()
	o.observeAssignment(ip, o.assignment(ip), query, answer, now)
	assertObsLookup(t, o, ip, dest, now, name, "")
	return dest
}

// vpnAddAAAAHint records the IPv6 half of the same name for ip under its live
// lease and returns the IPv6 destination. The pool hands out only the IPv4
// address, so this is the hint a confirmed IPv4 release must close too.
func vpnAddAAAAHint(t *testing.T, o *DNSObservations, ip netip.Addr, name string) netip.Addr {
	t.Helper()
	dest := netip.MustParseAddr("2001:db8::7")
	query := obsQuery(t, 2, name+".", dnsmessage.TypeAAAA, dnsmessage.ClassINET)
	answer := obsReply(t, query, func(m *dnsmessage.Message) {
		m.Answers = []dnsmessage.Resource{obsQuadA(t, name+".", 60, dest.String())}
	})
	now := time.Now()
	o.observeAssignment(ip, o.assignment(ip), query, answer, now)
	assertObsLookup(t, o, ip, dest, now, name, "")
	return dest
}

// activeLeasesInStateFile counts the owners the saved state reports as active.
func activeLeasesInStateFile(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var state addressReleaseState
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	if state.Version != 1 {
		t.Fatalf("state file version = %d, want 1", state.Version)
	}
	n := 0
	for _, lease := range state.Leases {
		if lease.Active {
			n++
		}
	}
	return n
}
