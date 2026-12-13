//go:build linux && rule_netns

package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xen0bit/veepin/ikev2"
	"time"
)

func TestVPNStartupRemovesRouteAfterReadbackFailure(t *testing.T) {
	isolated(t)
	cfg, err := loadConfigFile(writeConfig(t, vpnConfigBase+vpnBlock(vpnEntries...)))
	if err != nil {
		t.Fatal(err)
	}
	cfg.vpn.tun = "sgtesttun0"
	cfg.vpn.rule = policyRuleSpec{mark: 0xa5, table: 101, pref: 456}
	realIP, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	defer exec.Command(realIP, "-4", "route", "del", "local", "default", "dev", "lo", "table", "101").Run()
	dir := t.TempDir()
	script := "#!/bin/sh\nif [ -e \"$VPN_TEST_SEEN\" ] && [ ! -e \"$VPN_TEST_FAILED\" ]; then touch \"$VPN_TEST_FAILED\"; echo readback-failed >&2; exit 1; fi\ntouch \"$VPN_TEST_SEEN\"\nexec \"$VPN_TEST_REAL_IP\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("VPN_TEST_SEEN", filepath.Join(dir, "seen"))
	t.Setenv("VPN_TEST_FAILED", filepath.Join(dir, "failed"))
	t.Setenv("VPN_TEST_REAL_IP", realIP)
	if n, err := startManagedVPNNetwork(context.Background(), &cfg, make(chan error, 1)); err == nil {
		n.Close()
		t.Fatal("startup succeeded despite failed route readback")
	} else if !strings.Contains(err.Error(), "readback-failed") {
		t.Fatalf("startup omitted readback error: %v", err)
	}
	if exists, err := inspectVPNRoute(context.Background(), 101); err != nil || exists {
		t.Fatalf("route left after failed startup: exists=%v err=%v", exists, err)
	}
}

func TestVPNStartupReportsRouteCleanupFailure(t *testing.T) {
	for _, mode := range []string{"inspection-error", "foreign-route"} {
		t.Run(mode, func(t *testing.T) {
			isolated(t)
			cfg, err := loadConfigFile(writeConfig(t, vpnConfigBase+vpnBlock(vpnEntries...)))
			if err != nil {
				t.Fatal(err)
			}
			cfg.vpn.tun = "sgtesttun0"
			cfg.vpn.rule = policyRuleSpec{mark: 0xa5, table: 101, pref: 456}
			realIP, err := exec.LookPath("ip")
			if err != nil {
				t.Fatal(err)
			}
			defer exec.Command(realIP, "-4", "route", "del", "local", "default", "dev", "lo", "table", "101").Run()
			defer exec.Command(realIP, "-4", "route", "del", "blackhole", "192.0.2.0/24", "table", "101").Run()
			dir := t.TempDir()
			script := `#!/bin/sh
if [ ! -e "$VPN_TEST_SEEN" ]; then
  touch "$VPN_TEST_SEEN"
  exec "$VPN_TEST_REAL_IP" "$@"
fi
if [ ! -e "$VPN_TEST_FAILED" ]; then
  touch "$VPN_TEST_FAILED"
  if [ "$VPN_TEST_MODE" = foreign-route ]; then
    "$VPN_TEST_REAL_IP" -4 route add blackhole 192.0.2.0/24 table 101 || exit 3
  fi
  echo readback-failed >&2
  exit 1
fi
if [ "$VPN_TEST_MODE" = inspection-error ]; then
  echo cleanup-failed >&2
  exit 1
fi
exec "$VPN_TEST_REAL_IP" "$@"
`
			if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(script), 0755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			t.Setenv("VPN_TEST_SEEN", filepath.Join(dir, "seen"))
			t.Setenv("VPN_TEST_FAILED", filepath.Join(dir, "failed"))
			t.Setenv("VPN_TEST_REAL_IP", realIP)
			t.Setenv("VPN_TEST_MODE", mode)
			if n, err := startManagedVPNNetwork(context.Background(), &cfg, make(chan error, 1)); err == nil {
				n.Close()
				t.Fatal("startup succeeded despite failed readback")
			} else {
				want := "cleanup-failed"
				if mode == "foreign-route" {
					want = "conflicting route"
				}
				if !strings.Contains(err.Error(), "readback-failed") || !strings.Contains(err.Error(), want) {
					t.Fatalf("startup did not report both errors: %v", err)
				}
			}
			out, err := exec.Command(realIP, "-4", "route", "show", "table", "101").CombinedOutput()
			if err != nil || !strings.Contains(string(out), "local default dev lo") {
				t.Fatalf("unverified route was removed: %s: %v", out, err)
			}
			if mode == "foreign-route" && !strings.Contains(string(out), "blackhole 192.0.2.0/24") {
				t.Fatalf("foreign route was removed: %s", out)
			}
		})
	}
}

func TestVPNStartsNetworkBeforeDNS(t *testing.T) {
	isolated(t)
	cfg, err := loadConfigFile(writeConfig(t, vpnConfigBase+vpnBlock(vpnEntries...)))
	if err != nil {
		t.Fatal(err)
	}
	cfg.vpn.tun = "sgtesttun0"
	cfg.vpn.rule = policyRuleSpec{mark: 0xa5, table: 101, pref: 456}
	ctx, cancel := context.WithCancel(context.Background())
	n, err := startManagedVPNNetwork(ctx, &cfg, make(chan error, 1))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer n.Close()
	defer cancel()
	if n == nil || !n.Ready() || cfg.vpn.tunDevice != n.tun {
		t.Fatal("VPN network or TUN was not prepared")
	}
	l, err := net.Listen("tcp", "10.77.0.1:0")
	if err != nil {
		t.Fatalf("bind gateway: %v", err)
	}
	l.Close()
}

func TestVPNStartupRollback(t *testing.T) {
	isolated(t)
	cfg, err := loadConfigFile(writeConfig(t, vpnConfigBase+vpnBlock(vpnEntries...)))
	if err != nil {
		t.Fatal(err)
	}
	cfg.vpn.tun = "sgtesttun0"
	cfg.vpn.rule = policyRuleSpec{mark: 0xa5, table: 101, pref: 456}
	stringMust(t, exec.Command("ip", "-4", "route", "add", "blackhole", "192.0.2.0/24", "table", "101"))
	if n, err := startManagedVPNNetwork(context.Background(), &cfg, make(chan error, 1)); err == nil {
		n.Close()
		t.Fatal("conflicting route accepted")
	}
	if err := exec.Command("ip", "link", "show", "dev", cfg.vpn.tun).Run(); err == nil {
		t.Fatal("TUN leaked after startup failure")
	}
	if got := stringMust(t, exec.Command("ip", "-4", "route", "show", "table", "101")); !strings.Contains(got, "blackhole 192.0.2.0/24") {
		t.Fatalf("foreign route changed: %s", got)
	}
}

func TestVPNWaitsForNetworkReadiness(t *testing.T) {
	n := &vpnNetwork{}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if err := waitVPNNetworkReady(ctx, n); err == nil {
		t.Fatal("unready network accepted")
	}
	n.ready.Store(true)
	n.subscribed.Store(true)
	if err := waitVPNNetworkReady(context.Background(), n); err != nil {
		t.Fatal(err)
	}
}

func TestVPNNetworkRequiresHealthySubscriptionsForReadiness(t *testing.T) {
	n := &vpnNetwork{}
	n.ready.Store(true)
	n.subscribed.Store(false)
	if n.Ready() {
		t.Fatal("ready with lost subscriptions")
	}
	n.subscribed.Store(true)
	if !n.Ready() {
		t.Fatal("healthy and reconciled network not ready")
	}
}

func TestVPNDoesNotStartIKEUntilNetworkReady(t *testing.T) {
	isolated(t)
	cfg, err := loadConfigFile(writeConfig(t, vpnConfigBase+vpnBlock(vpnEntries...)))
	if err != nil {
		t.Fatal(err)
	}
	cfg.dataDir = t.TempDir()
	cfg.vpn.tun = "sgtesttun0"
	cfg.vpn.rule = policyRuleSpec{mark: 0xa5, table: 101, pref: 456}
	n, err := openVPNNetwork(*mustVPNNetworkSpec(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	cfg.vpn.network = n
	var calls atomic.Int32
	previous := vpnFactory
	vpnFactory = func(vpnIKEv2Config, ikev2.AddressLifecycle) (vpnRuntime, error) {
		calls.Add(1)
		return newFakeVPNRuntime(true, nil), nil
	}
	defer func() { vpnFactory = previous }()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, _, _, _, err = startProxies(ctx, cfg, NewConnTracker(1, time.Minute), newSDStatus(), make(chan error, 1))
	if err == nil || calls.Load() != 0 {
		t.Fatalf("unready network started IKE: err=%v calls=%d", err, calls.Load())
	}
}

func mustVPNNetworkSpec(t *testing.T, cfg config) *vpnNetworkSpec {
	t.Helper()
	spec, err := buildVPNNetworkSpec(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return spec
}
