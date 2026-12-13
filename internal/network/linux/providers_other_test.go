//go:build !linux

package linux

import (
	"errors"
	"testing"
	"time"

	"ssh-gate/internal/network"
)

func TestManagedVPNRequiresLinux(t *testing.T) {
	m := network.New(network.Profile{}, NewProviders(), time.Now)
	if dev, err := m.Open(t.Context()); dev != nil || !errors.Is(err, errUnsupported) {
		t.Fatalf("unexpected VPN startup: %v %v", dev, err)
	}
}
