package linux

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestWatchNotifications(t *testing.T) {
	packet := func(kind, flags uint16, size int) []byte {
		b := make([]byte, 16+size)
		ruleOrder.PutUint32(b, uint32(len(b)))
		ruleOrder.PutUint16(b[4:], kind)
		ruleOrder.PutUint16(b[6:], flags)
		return b
	}
	nft := uint16(unix.NFNL_SUBSYS_NFTABLES << 8)
	route := packet(unix.RTM_NEWROUTE, 0, 12)
	for _, sample := range []struct {
		protocol int
		packet   []byte
	}{
		{unix.NETLINK_ROUTE, append(packet(unix.RTM_DELLINK, 0, 16), route...)},
		{unix.NETLINK_ROUTE, packet(unix.RTM_DELADDR, 0, 8)},
		{unix.NETLINK_ROUTE, packet(unix.RTM_DELRULE, 0, 12)},
		{unix.NETLINK_NETFILTER, packet(nft, 0, 4)},
	} {
		if err := validateNotification(sample.packet, sample.protocol); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range [][]byte{
		nil, {1}, packet(unix.RTM_NEWLINK, 0, 12), packet(unix.RTM_NEWADDR, 0, 4),
		packet(unix.RTM_NEWRULE, 0, 8), packet(unix.RTM_GETRULE, 0, 12),
		packet(unix.RTM_NEWROUTE, unix.NLM_F_DUMP_INTR, 12),
		append(route, packet(unix.NLMSG_OVERRUN, 0, 0)...), packet(unix.NLMSG_ERROR, 0, 20),
	} {
		if validateNotification(bad, unix.NETLINK_ROUTE) == nil {
			t.Fatalf("accepted invalid route notification %x", bad)
		}
	}
	if validateNotification(packet(nft, 0, 0), unix.NETLINK_NETFILTER) == nil ||
		validateNotification(route, unix.NETLINK_NETFILTER) == nil {
		t.Fatal("accepted invalid nftables notification")
	}
}

func TestWatchSockets(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if events, err := NewProviders().Observer.Subscribe(ctx); !errors.Is(err, context.Canceled) || events != nil {
		t.Fatal("canceled subscription", err)
	}
	for _, scenario := range []string{"partial bind", "cancel", "loss"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var sockets []*os.File
			bindErr := errors.New("bind")
			open := func(protocol int, groups uint32) (*os.File, error) {
				if len(sockets) == 0 {
					if protocol != unix.NETLINK_ROUTE || groups != unix.RTMGRP_LINK|unix.RTMGRP_IPV4_IFADDR|unix.RTMGRP_IPV4_ROUTE|unix.RTMGRP_IPV4_RULE {
						t.Fatal("route groups", protocol, groups)
					}
				} else {
					if protocol != unix.NETLINK_NETFILTER || groups != 1<<(unix.NFNLGRP_NFTABLES-1) {
						t.Fatal("nftables groups", protocol, groups)
					}
					if scenario == "partial bind" {
						return nil, bindErr
					}
				}
				pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { unix.Close(pair[1]) })
				f := os.NewFile(uintptr(pair[0]), "test-notifications")
				sockets = append(sockets, f)
				return f, nil
			}
			events, err := observer(open).Subscribe(ctx)
			if scenario == "partial bind" {
				if !errors.Is(err, bindErr) || events != nil {
					t.Fatal(err)
				}
			} else {
				if err != nil || len(sockets) != 2 {
					t.Fatal(err, len(sockets))
				}
				if scenario == "cancel" {
					cancel()
				} else {
					sockets[1].Close()
					select {
					case err := <-events:
						if err == nil {
							t.Fatal("missing read error")
						}
					case <-time.After(2 * time.Second):
						t.Fatal("reader stuck")
					}
				}
				select {
				case _, ok := <-events:
					if ok {
						t.Fatal("subscription still open")
					}
				case <-time.After(2 * time.Second):
					t.Fatal("readers did not terminate")
				}
			}
			for _, f := range sockets {
				if _, err := f.Stat(); !errors.Is(err, os.ErrClosed) {
					t.Fatal("socket still open", err)
				}
			}
		})
	}
}
