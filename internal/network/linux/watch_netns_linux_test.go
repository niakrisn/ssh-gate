//go:build linux && rule_netns

package linux

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ssh-gate/internal/network"
)

func TestWatchNetns(t *testing.T) {
	isolated(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := testProfile(t, false)
	v := NewProviders()
	filters := make(chan *os.File, 3)
	v.Observer = observer(func(protocol int, groups uint32) (*os.File, error) {
		f, err := openSubscription(protocol, groups)
		if err == nil && protocol == unix.NETLINK_NETFILTER {
			select {
			case filters <- f:
			case <-ctx.Done():
			}
		}
		return f, err
	})
	m := network.New(p, v, time.Now)
	if _, err := m.Open(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	tun, err := net.InterfaceByName(p.VPN.TUN)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- m.Watch(ctx) }()
	waitSubscription := func() *os.File {
		t.Helper()
		select {
		case f := <-filters:
			return f
		case err := <-done:
			t.Fatal(err)
		case <-time.After(5 * time.Second):
			t.Fatal("no netfilter subscription")
		}
		return nil
	}
	waitReady := func(obj network.Object) {
		t.Helper()
		// A periodic snapshot cannot satisfy this deadline.
		deadline := time.After(5 * time.Second)
		for {
			state, err := obj.Inspect(ctx, p, tun.Index)
			if err != nil {
				t.Fatal(err)
			}
			if state == network.Exact && m.Ready() {
				return
			}
			select {
			case err := <-done:
				t.Fatal(err)
			case <-deadline:
				t.Fatalf("no recovery for %T, state %d, ready %t", obj, state, m.Ready())
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	filter := waitSubscription()
	waitReady(v.Rule)
	ip(t, "link set dev "+p.VPN.TUN+" mtu 1500")
	waitReady(v.Address)
	ipRule(t, "del "+exactArgs)
	waitReady(v.Rule)
	if err := filter.Close(); err != nil {
		t.Fatal(err)
	}
	waitSubscription()
	waitReady(v.Firewall)
	nftTest(t, "delete", "table", "inet", "ssh_gate_vpn")
	waitReady(v.Firewall)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || m.Ready() {
			t.Fatal("shutdown", err, m.Ready())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("watcher did not stop")
	}
}
