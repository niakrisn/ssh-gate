// Package session defines the identity and address lease of a connected device.
package session

import "net/netip"

type ID string

type Principal struct {
	Provider, User, Device string
	Fingerprint            [32]byte
	Groups                 []string
	Admin                  bool
}

type Lease struct {
	Epoch, Number uint64
	IP            netip.Addr
}
