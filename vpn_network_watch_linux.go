//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

const vpnResyncInterval = 15 * time.Second

func openVPNSubscription(protocol int, groups uint32) (*os.File, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, protocol)
	if err != nil {
		return nil, err
	}
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "vpn-netlink"), nil
}

func vpnSubscriptionReader(ctx context.Context, f *os.File, protocol int, events chan<- struct{}, lost chan<- error, onLoss func()) {
	defer f.Close()
	buf := make([]byte, 64<<10)
	for {
		if err := ctx.Err(); err != nil {
			return
		}
		if err := f.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			if onLoss != nil {
				onLoss()
			}
			signalVPNLoss(lost, err)
			return
		}
		count, err := receiveRulePacket(f, buf)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			if onLoss != nil {
				onLoss()
			}
			signalVPNLoss(lost, err)
			return
		}
		if err := validateVPNNotification(buf[:count], protocol); err != nil {
			if onLoss != nil {
				onLoss()
			}
			signalVPNLoss(lost, err)
			return
		}
		signalVPNEvent(events)
	}
}

func validateVPNNotification(data []byte, protocol int) error {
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
		minimum := 0
		switch protocol {
		case unix.NETLINK_ROUTE:
			switch kind {
			case unix.RTM_NEWLINK, unix.RTM_DELLINK:
				minimum = 16
			case unix.RTM_NEWADDR, unix.RTM_DELADDR:
				minimum = 8
			case unix.RTM_NEWROUTE, unix.RTM_DELROUTE, unix.RTM_NEWRULE, unix.RTM_DELRULE:
				minimum = 12
			default:
				return fmt.Errorf("unexpected route notification %d", kind)
			}
		case unix.NETLINK_NETFILTER:
			if kind>>8 != unix.NFNL_SUBSYS_NFTABLES {
				return fmt.Errorf("unexpected netfilter notification %d", kind)
			}
			minimum = 4
		default:
			return fmt.Errorf("unexpected netlink protocol %d", protocol)
		}
		if len(msg) < 16+minimum {
			return fmt.Errorf("short netlink notification %d", kind)
		}
		data = rest
	}
	return nil
}

func signalVPNEvent(events chan<- struct{}) {
	select {
	case events <- struct{}{}:
	default:
	}
}

func signalVPNLoss(lost chan<- error, err error) {
	select {
	case lost <- err:
	default:
	}
}

// Watch re-subscribes before taking a fresh snapshot after any socket failure.
func (n *vpnNetwork) Watch(ctx context.Context, fatal chan<- error) {
	n.watch(ctx, fatal, openVPNSubscription, vpnResyncInterval)
}

func (n *vpnNetwork) watch(ctx context.Context, fatal chan<- error, open func(int, uint32) (*os.File, error), interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	failures := 0
	for ctx.Err() == nil {
		route, err := open(unix.NETLINK_ROUTE, unix.RTMGRP_LINK|unix.RTMGRP_IPV4_IFADDR|unix.RTMGRP_IPV4_ROUTE|unix.RTMGRP_IPV4_RULE)
		if err == nil {
			var filter *os.File
			filter, err = open(unix.NETLINK_NETFILTER, 1<<(unix.NFNLGRP_NFTABLES-1))
			if err == nil {
				subCtx, cancel := context.WithCancel(ctx)
				events := make(chan struct{}, 1)
				lost := make(chan error, 2)
				n.subscribed.Store(true)
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					vpnSubscriptionReader(subCtx, route, unix.NETLINK_ROUTE, events, lost, func() { n.subscribed.Store(false); n.ready.Store(false) })
				}()
				go func() {
					defer wg.Done()
					vpnSubscriptionReader(subCtx, filter, unix.NETLINK_NETFILTER, events, lost, func() { n.subscribed.Store(false); n.ready.Store(false) })
				}()
				// Snapshot after subscribing, so a change between initial setup and the
				// subscription cannot go unnoticed.
				err = n.Reconcile(subCtx)
				if err == nil {
					select {
					case eventErr := <-lost:
						err = fmt.Errorf("VPN netlink subscription: %w", eventErr)
						n.ready.Store(false)
					default:
					}
				}
				healthySince := time.Now()
				if err == nil {
					n.watchReadyOnce.Do(func() { close(n.watchReady) })
				}
				for err == nil {
					select {
					case <-ctx.Done():
						n.subscribed.Store(false)
						n.ready.Store(false)
						cancel()
						wg.Wait()
						return
					case eventErr := <-lost:
						n.ready.Store(false)
						err = fmt.Errorf("VPN netlink subscription: %w", eventErr)
					case <-events:
						err = n.Reconcile(subCtx)
					case <-ticker.C:
						err = n.Reconcile(subCtx)
					}
					if err == nil && time.Since(healthySince) >= vpnResyncInterval {
						failures = 0
					}
				}
				n.subscribed.Store(false)
				cancel()
				wg.Wait()
			} else {
				route.Close()
			}
		}
		if ctx.Err() != nil {
			return
		}
		n.subscribed.Store(false)
		n.ready.Store(false)
		failures++
		log.Warn().Err(err).Int("attempt", failures).Msg("VPN network recovery failed")
		if failures >= 3 {
			select {
			case fatal <- fmt.Errorf("VPN network recovery failed after %d attempts: %w", failures, err):
			default:
			}
			return
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
