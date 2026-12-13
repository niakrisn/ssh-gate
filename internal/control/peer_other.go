//go:build !linux

package control

import "net"

const supported = false

func peerUID(net.Conn) (uint32, error) { return 0, errUnsupported }
