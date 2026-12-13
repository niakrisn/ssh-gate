//go:build !linux

package linux

import (
	"context"
	"errors"

	"ssh-gate/internal/network"
)

type unsupported struct{}

var errUnsupported = errors.New("managed VPN requires Linux")

func NewProviders() network.Providers {
	u := unsupported{}
	return network.Providers{Link: u, Address: u, Route: u, Rule: u, Firewall: u, Observer: u}
}

func (unsupported) Subscribe(context.Context) (<-chan error, error) { return nil, errUnsupported }

func (unsupported) Create(context.Context, network.Profile) (network.Device, int, error) {
	return nil, 0, errUnsupported
}
func (unsupported) Check(context.Context, string, int) error { return errUnsupported }
func (unsupported) Inspect(context.Context, network.Profile, int) (network.State, error) {
	return 0, errUnsupported
}
func (unsupported) Apply(context.Context, network.Profile, int) error  { return errUnsupported }
func (unsupported) Remove(context.Context, network.Profile, int) error { return errUnsupported }
