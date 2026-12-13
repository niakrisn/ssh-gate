//go:build !linux

package main

import (
	"fmt"
	"net"
)

// listenTransparentTCP has no implementation off Linux. IP_TRANSPARENT is a
// Linux socket option, and a listener without it would accept only what the host
// already owns - a transparent entry that silently stops being transparent is a
// routing hole, so the request is rejected before any listener is opened.
func listenTransparentTCP(address string) (net.Listener, error) {
	return nil, fmt.Errorf("transparent listen %q: this platform has no IP_TRANSPARENT, the transparent TCP entry needs Linux", address)
}
