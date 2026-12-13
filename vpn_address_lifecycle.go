package main

import (
	"fmt"
	"net/netip"
)

// vpnAddressLifecycle adapts the VPN address lifecycle callbacks to the pool
// observer so DNS hints follow actual address ownership. It owns no state of
// its own: the observer holds the leases, their saved ids, and the hints a
// release closes.
//
// Only IPv4 assignments are reported here. The observer keys hints by the
// client address this IPv4 pool hands out, so one confirmed IPv4 release
// closes both address families of a dual-stack client; an IPv6-only address
// carries no lease in this pool and stays internal to the VPN.
//
// Every method reports failure instead of acknowledging: an operation the
// observer refuses and a state write that did not reach the file both return
// an error, so the caller keeps the address reserved rather than acting on a
// change that was never saved.
type vpnAddressLifecycle struct {
	obs *DNSObservations
}

// newVPNAddressLifecycle binds the callbacks to an observer that already owns
// the pool's lease set. An observer without one - nil, or one built without a
// pool - holds no addresses and can confirm nothing about the lifecycle.
func newVPNAddressLifecycle(obs *DNSObservations) *vpnAddressLifecycle {
	return &vpnAddressLifecycle{obs: obs}
}

func (v *vpnAddressLifecycle) observer(op string) (*DNSObservations, error) {
	if v.obs == nil || v.obs.leases == nil {
		return nil, fmt.Errorf("vpn address %s: observer owns no pool leases", op)
	}
	return v.obs, nil
}

// ResetPool drops every saved assignment of prefix. A prefix this observer
// does not own leaves the leases untouched, which is an error for the caller,
// not a silent no-op.
func (v *vpnAddressLifecycle) ResetPool(prefix netip.Prefix) error {
	obs, err := v.observer("pool reset")
	if err != nil {
		return err
	}
	if !obs.resetAssignments(prefix) {
		return fmt.Errorf("vpn address pool reset refused or not saved: prefix %s", prefix)
	}
	return nil
}

// Assign records ip as held by id. Re-assigning the live id to the same
// address is idempotent; an id at or below a released watermark never
// reopens the old lease.
func (v *vpnAddressLifecycle) Assign(ip netip.Addr, id uint64) error {
	obs, err := v.observer("assign")
	if err != nil {
		return err
	}
	ip = normalizeObsAddr(ip)
	if !ip.Is4() {
		return fmt.Errorf("vpn address assign %s id %d: not an IPv4 pool address", ip, id)
	}
	if !obs.assign(ip, id) {
		return fmt.Errorf("vpn address assign %s id %d refused or not saved", ip, id)
	}
	return nil
}

// Release confirms that ip is no longer held by id, closing its owner's hints,
// and is idempotent for the id that was last live. A superseded id confirms
// nothing and must not disturb the current owner. An id the pool never recorded
// as live - one whose assign failed to save - is confirmed once it can be saved
// as a released watermark, so a retry of this release can end instead of
// holding the address until Close.
func (v *vpnAddressLifecycle) Release(ip netip.Addr, id uint64) error {
	obs, err := v.observer("release")
	if err != nil {
		return err
	}
	ip = normalizeObsAddr(ip)
	if !ip.Is4() {
		return fmt.Errorf("vpn address release %s id %d: not an IPv4 pool address", ip, id)
	}
	if !obs.releaseAssignment(ip, id) {
		return fmt.Errorf("vpn address release %s id %d refused or not saved", ip, id)
	}
	return nil
}
