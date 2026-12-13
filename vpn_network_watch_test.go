//go:build linux

package main

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
)

func TestVPNNotificationRejectsTruncatedPayload(t *testing.T) {
	for _, kind := range []uint16{unix.RTM_NEWLINK, unix.RTM_NEWADDR, unix.RTM_NEWROUTE, unix.RTM_NEWRULE} {
		packet := make([]byte, 16)
		binary.NativeEndian.PutUint32(packet, 16)
		binary.NativeEndian.PutUint16(packet[4:], kind)
		if err := validateVPNNotification(packet, unix.NETLINK_ROUTE); err == nil {
			t.Fatalf("accepted short message %d", kind)
		}
	}
	packet := make([]byte, 16)
	binary.NativeEndian.PutUint32(packet, 16)
	binary.NativeEndian.PutUint16(packet[4:], uint16(unix.NFNL_SUBSYS_NFTABLES<<8|1))
	if err := validateVPNNotification(packet, unix.NETLINK_NETFILTER); err == nil {
		t.Fatal("accepted short nft message")
	}
}
