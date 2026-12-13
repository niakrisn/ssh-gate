//go:build !linux

package main

import (
	"context"
	"errors"
	"github.com/xen0bit/veepin/dataplane"
)

type vpnNetwork struct{ tun *dataplane.TUN }

func startManagedVPNNetwork(_ context.Context, cfg *config, _ chan<- error) (*vpnNetwork, error) {
	if cfg.vpn == nil {
		return nil, nil
	}
	return nil, errors.New("managed VPN network requires Linux")
}
func (*vpnNetwork) Ready() bool  { return false }
func (*vpnNetwork) Close() error { return nil }
