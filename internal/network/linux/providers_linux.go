package linux

import (
	"time"

	"ssh-gate/internal/network"
)

const rollbackTimeout = 5 * time.Second

// NewProviders does not open any devices or sockets.
func NewProviders() network.Providers {
	return network.Providers{
		Link: link{}, Address: address{}, Route: route{}, Rule: rule{}, Firewall: firewall{},
		Observer: observer(openSubscription),
	}
}
