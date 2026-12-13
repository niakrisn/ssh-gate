package linux

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

type observer func(int, uint32) (*os.File, error)

func openSubscription(protocol int, groups uint32) (*os.File, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, protocol)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "vpn-netlink"), nil
}

func (open observer) Subscribe(ctx context.Context) (<-chan error, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	route, err := open(unix.NETLINK_ROUTE, unix.RTMGRP_LINK|unix.RTMGRP_IPV4_IFADDR|unix.RTMGRP_IPV4_ROUTE|unix.RTMGRP_IPV4_RULE)
	if err != nil {
		return nil, fmt.Errorf("subscribe to routes: %w", err)
	}
	filter, err := open(unix.NETLINK_NETFILTER, 1<<(unix.NFNLGRP_NFTABLES-1))
	if err != nil {
		route.Close()
		return nil, fmt.Errorf("subscribe to nftables: %w", err)
	}

	// Either reader can stop the pair. Keep the first error separate from
	// the coalesced events so a burst cannot hide a lost subscription.
	readCtx, stop := context.WithCancelCause(ctx)
	events := make(chan error, 1)
	var readers sync.WaitGroup
	readers.Go(func() { stop(readNotifications(route, unix.NETLINK_ROUTE, events)) })
	readers.Go(func() { stop(readNotifications(filter, unix.NETLINK_NETFILTER, events)) })
	go func() {
		defer close(events)
		<-readCtx.Done()
		route.Close()
		filter.Close()
		readers.Wait()
		if ctx.Err() == nil {
			select {
			case events <- context.Cause(readCtx):
			case <-ctx.Done():
			}
		}
	}()
	return events, nil
}

func readNotifications(f *os.File, protocol int, events chan<- error) error {
	buf := make([]byte, 64<<10)
	for {
		n, err := receiveRulePacket(f, buf)
		if err != nil {
			return fmt.Errorf("receive netlink protocol %d: %w", protocol, err)
		}
		if err := validateNotification(buf[:n], protocol); err != nil {
			return err
		}
		select {
		case events <- nil:
		default:
		}
	}
}

func validateNotification(data []byte, protocol int) error {
	if len(data) == 0 {
		return errors.New("empty netlink notification")
	}
	for len(data) > 0 {
		msg, rest, err := splitRuleMessage(data)
		if err != nil {
			return err
		}
		kind := ruleOrder.Uint16(msg[4:])
		flags := ruleOrder.Uint16(msg[6:])
		if kind == unix.NLMSG_ERROR || kind == unix.NLMSG_OVERRUN || flags&unix.NLM_F_DUMP_INTR != 0 {
			return fmt.Errorf("invalid netlink notification %d flags %#x", kind, flags)
		}
		var minimum int
		switch protocol {
		case unix.NETLINK_ROUTE:
			switch kind {
			case unix.RTM_NEWLINK, unix.RTM_DELLINK:
				minimum = unix.SizeofIfInfomsg
			case unix.RTM_NEWADDR, unix.RTM_DELADDR:
				minimum = unix.SizeofIfAddrmsg
			case unix.RTM_NEWROUTE, unix.RTM_DELROUTE, unix.RTM_NEWRULE, unix.RTM_DELRULE:
				minimum = unix.SizeofRtMsg
			default:
				return fmt.Errorf("unexpected route notification %d", kind)
			}
		case unix.NETLINK_NETFILTER:
			if kind>>8 != unix.NFNL_SUBSYS_NFTABLES {
				return fmt.Errorf("unexpected netfilter notification %d", kind)
			}
			minimum = 4 // nfgenmsg
		default:
			return fmt.Errorf("unexpected netlink protocol %d", protocol)
		}
		if len(msg) < unix.NLMSG_HDRLEN+minimum {
			return fmt.Errorf("short netlink notification %d", kind)
		}
		data = rest
	}
	return nil
}
