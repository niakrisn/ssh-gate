package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/rs/zerolog/log"
)

// The observer mutex serializes state writes and hides uncommitted changes.
func (o *DNSObservations) setLeaseLocked(ip netip.Addr, lease dnsObservationLease) bool {
	previous, exists := o.leases[ip]
	o.leases[ip] = lease
	if o.persistLeasesLocked(o.leases) {
		return true
	}
	if exists {
		o.leases[ip] = previous
	} else {
		delete(o.leases, ip)
	}
	return false
}

func (o *DNSObservations) persistLeasesLocked(leases map[netip.Addr]dnsObservationLease) bool {
	if o.leaseStatePath == "" {
		return true
	}
	if err := writeAddressReleaseState(o.leaseStatePath, addressReleaseState{Version: 1, Pool: o.pool, Leases: leases}); err != nil {
		log.Error().Err(err).Msg("save VPN address state")
		return false
	}
	return true
}

const addressReleaseStateLimit = 8 << 20

type addressReleaseState struct {
	Version int                                `json:"version"`
	Pool    netip.Prefix                       `json:"pool"`
	Leases  map[netip.Addr]dnsObservationLease `json:"leases"`
}

func openAddressReleaseState(dir string, ttl time.Duration, pool netip.Prefix) (*DNSObservations, error) {
	o := newManagedDNSObservations(ttl, pool)
	o.leaseStatePath = filepath.Join(dir, "vpn-addresses.json")
	f, err := os.Open(o.leaseStatePath)
	if os.IsNotExist(err) {
		return o, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, addressReleaseStateLimit+1))
	if err != nil {
		return nil, err
	}
	var state addressReleaseState
	if len(data) > addressReleaseStateLimit || json.Unmarshal(data, &state) != nil || state.Version != 1 || state.Pool != o.pool {
		return nil, fmt.Errorf("invalid VPN address state or pool mismatch: %s", o.leaseStatePath)
	}
	for ip, lease := range state.Leases {
		if !ip.Is4() || !o.pool.Contains(ip) || lease.ID == 0 {
			return nil, fmt.Errorf("invalid lease record in %s", o.leaseStatePath)
		}
		o.leases[ip] = lease
	}
	return o, nil
}

func writeAddressReleaseState(path string, state addressReleaseState) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if len(data) > addressReleaseStateLimit {
		return fmt.Errorf("VPN address state exceeds %d bytes", addressReleaseStateLimit)
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	f, err := os.CreateTemp(filepath.Dir(path), ".vpn-addresses-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return dir.Sync()
}
