//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xen0bit/veepin/dataplane"
	"golang.org/x/sys/unix"
)

type vpnNetwork struct {
	spec           vpnNetworkSpec
	index          int
	tun            *dataplane.TUN
	mu             sync.Mutex
	ruleOwned      bool
	closed         bool
	repairMu       sync.Mutex
	repairs        map[string][]time.Time
	routeOwned     bool
	tableOwned     bool
	ready          atomic.Bool
	subscribed     atomic.Bool
	watchCancel    context.CancelFunc
	watchDone      chan struct{}
	watchReady     chan struct{}
	watchReadyOnce sync.Once
	closeOnce      sync.Once
	closeErr       error
}

func openVPNNetwork(spec vpnNetworkSpec) (*vpnNetwork, error) {
	var tun *dataplane.TUN
	var index int
	var err error
	for attempt := 0; attempt < 8; attempt++ {
		var b [4]byte
		if _, err = rand.Read(b[:]); err != nil {
			return nil, fmt.Errorf("choose VPN interface index: %w", err)
		}
		index = int(binary.BigEndian.Uint32(b[:]) & 0x7fffffff)
		if index == 0 {
			continue
		}
		tun, err = dataplane.OpenTUNExclusive(spec.tun, index)
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		break
	}
	if tun == nil {
		if err == nil {
			err = errors.New("unable to reserve interface index")
		}
		if errors.Is(err, unix.EBUSY) {
			return nil, fmt.Errorf("create VPN interface %s: already exists: %w", spec.tun, err)
		}
		return nil, fmt.Errorf("create VPN interface %s: %w", spec.tun, err)
	}
	n := &vpnNetwork{spec: spec, tun: tun, index: index, watchReady: make(chan struct{})}
	if err = configureVPNInterface(index, spec); err != nil {
		_ = n.Close()
		return nil, fmt.Errorf("configure VPN interface %s: %w", spec.tun, err)
	}
	return n, nil
}

func configureVPNInterface(index int, spec vpnNetworkSpec) error {
	if !spec.gateway.IsValid() || !spec.gateway.Addr().Is4() {
		return fmt.Errorf("invalid VPN gateway %s", spec.gateway)
	}
	addr := []byte{unix.AF_INET, byte(spec.gateway.Bits()), 0, unix.RT_SCOPE_UNIVERSE}
	addr = ruleOrder.AppendUint32(addr, uint32(index))
	addr = ruleOrder.AppendUint16(addr, 8)
	addr = ruleOrder.AppendUint16(addr, unix.IFA_LOCAL)
	ip := spec.gateway.Addr().As4()
	addr = append(addr, ip[:]...)
	if err := ruleRequest(unix.RTM_NEWADDR, unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL, addr, nil); err != nil {
		return fmt.Errorf("add gateway %s: %w", spec.gateway, err)
	}
	link := make([]byte, 16)
	link[0] = unix.AF_UNSPEC
	ruleOrder.PutUint32(link[4:8], uint32(index))
	ruleOrder.PutUint32(link[8:12], unix.IFF_UP)
	ruleOrder.PutUint32(link[12:16], unix.IFF_UP)
	if err := ruleRequest(unix.RTM_NEWLINK, unix.NLM_F_ACK, link, nil); err != nil {
		return fmt.Errorf("bring link up: %w", err)
	}
	return nil
}

func (n *vpnNetwork) Close() error {
	n.closeOnce.Do(func() {
		if n.watchCancel != nil {
			n.watchCancel()
		}
		if n.watchDone != nil {
			<-n.watchDone
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		n.closed = true
		n.subscribed.Store(false)
		n.ready.Store(false)
		n.closeErr = n.releaseNetwork(context.Background())
		if n.tun != nil {
			n.closeErr = errors.Join(n.closeErr, n.tun.Close())
		}
	})
	return n.closeErr
}

func (n *vpnNetwork) Ready() bool { return n.ready.Load() && n.subscribed.Load() }

func (n *vpnNetwork) Reconcile(ctx context.Context) (err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	defer func() {
		if err != nil {
			n.ready.Store(false)
		}
	}()
	if n.closed {
		return errors.New("VPN network is closed")
	}
	state, err := n.spec.rule.inspect()
	if err != nil {
		return fmt.Errorf("inspect VPN policy rules before route: %w", err)
	}
	if err = state.conflict(); err != nil {
		return fmt.Errorf("VPN policy rule: %w", err)
	}
	if err := n.ensureInterface(); err != nil {
		return err
	}
	exists, err := inspectVPNRoute(ctx, n.spec.rule.table)
	if err != nil {
		return err
	}
	if !exists {
		n.ready.Store(false)
		if n.routeOwned {
			if err := n.recordRepair("local route"); err != nil {
				return err
			}
		}
		if err := modifyVPNRoute(n.spec.rule.table, true); err != nil {
			return err
		}
		// The ACK confirms creation even if the following readback fails.
		n.routeOwned = true
		exists, err = inspectVPNRoute(ctx, n.spec.rule.table)
		if err != nil {
			return fmt.Errorf("verify VPN local route: %w", err)
		}
		if !exists {
			return errors.New("VPN local route missing after creation")
		}
	}
	n.routeOwned = true
	state, err = n.spec.rule.inspect()
	if err != nil {
		return fmt.Errorf("inspect VPN policy rule: %w", err)
	}
	if err = state.conflict(); err != nil {
		return fmt.Errorf("VPN policy rule: %w", err)
	}
	if state.exact == 0 {
		n.ready.Store(false)
		if n.ruleOwned {
			if err := n.recordRepair("VPN policy rule"); err != nil {
				return err
			}
		}
		if err := n.spec.rule.createAndVerify(); err != nil {
			return fmt.Errorf("restore VPN policy rule: %w", err)
		}
	}
	n.ruleOwned = true
	matches, err := vpnTableMatches(ctx, n.spec)
	if err != nil {
		return err
	}
	if !matches {
		n.ready.Store(false)
		if n.tableOwned {
			if err := n.recordRepair("nftables table inet ssh_gate_vpn"); err != nil {
				return err
			}
		}
		if err = replaceVPNTable(ctx, n.spec); err != nil {
			return err
		}
	}

	n.tableOwned = true
	n.ready.Store(true)
	return nil
}

func (n *vpnNetwork) releaseNetwork(ctx context.Context) error {
	var errs []error
	if n.ruleOwned {
		errs = append(errs, n.spec.rule.remove())
		n.ruleOwned = false
	}
	if n.routeOwned {
		exists, err := inspectVPNRoute(ctx, n.spec.rule.table)
		if err != nil {
			errs = append(errs, err)
		} else if exists {
			errs = append(errs, modifyVPNRoute(n.spec.rule.table, false))
		}
		n.routeOwned = false
	}
	if n.tableOwned {
		errs = append(errs, removeVPNTable(ctx))
		n.tableOwned = false
	}
	return errors.Join(errs...)
}

func (n *vpnNetwork) ensureInterface() error {
	iface, err := net.InterfaceByName(n.spec.tun)
	if err != nil || iface.Index != n.index {
		return fmt.Errorf("VPN interface %s disappeared or was replaced", n.spec.tun)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return fmt.Errorf("inspect VPN interface address: %w", err)
	}
	found := false
	for _, addr := range addrs {
		prefix, parseErr := netip.ParsePrefix(addr.String())
		if parseErr != nil {
			return fmt.Errorf("inspect VPN interface address %q: %w", addr, parseErr)
		}
		if !prefix.Addr().Is4() {
			continue
		}
		if prefix == n.spec.gateway {
			found = true
			continue
		}
		return fmt.Errorf("VPN interface %s has unexpected address %s", n.spec.tun, prefix)
	}
	if !found {
		n.ready.Store(false)
		if err := n.recordRepair("VPN gateway address"); err != nil {
			return err
		}
		addr := []byte{unix.AF_INET, byte(n.spec.gateway.Bits()), 0, unix.RT_SCOPE_UNIVERSE}
		addr = ruleOrder.AppendUint32(addr, uint32(n.index))
		addr = ruleOrder.AppendUint16(addr, 8)
		addr = ruleOrder.AppendUint16(addr, unix.IFA_LOCAL)
		ip := n.spec.gateway.Addr().As4()
		addr = append(addr, ip[:]...)
		if err := ruleRequest(unix.RTM_NEWADDR, unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL, addr, nil); err != nil {
			return fmt.Errorf("restore VPN gateway %s: %w", n.spec.gateway, err)
		}
	}
	if iface.Flags&net.FlagUp == 0 {
		n.ready.Store(false)
		if err := n.recordRepair("VPN interface link state"); err != nil {
			return err
		}
		link := make([]byte, 16)
		link[0] = unix.AF_UNSPEC
		ruleOrder.PutUint32(link[4:8], uint32(n.index))
		ruleOrder.PutUint32(link[8:12], unix.IFF_UP)
		ruleOrder.PutUint32(link[12:16], unix.IFF_UP)
		if err := ruleRequest(unix.RTM_NEWLINK, unix.NLM_F_ACK, link, nil); err != nil {
			return fmt.Errorf("restore VPN interface state: %w", err)
		}
	}
	return nil
}

func startManagedVPNNetwork(ctx context.Context, cfg *config, fatal chan<- error) (*vpnNetwork, error) {
	spec, err := buildVPNNetworkSpec(*cfg)
	if err != nil || spec == nil {
		return nil, err
	}
	n, err := openVPNNetwork(*spec)
	if err != nil {
		return nil, err
	}
	if err = n.Reconcile(ctx); err != nil {
		return nil, errors.Join(err, n.Close())
	}
	watchCtx, cancel := context.WithCancel(ctx)
	n.watchCancel = cancel
	n.watchDone = make(chan struct{})
	watchFatal := make(chan error, 1)
	go func() { defer close(n.watchDone); n.Watch(watchCtx, watchFatal) }()
	select {
	case <-n.watchReady:
	case err = <-watchFatal:
		return nil, errors.Join(err, n.Close())
	case <-ctx.Done():
		return nil, errors.Join(ctx.Err(), n.Close())
	}
	cfg.vpn.tunDevice = n.tun
	cfg.vpn.network = n
	go func() {
		select {
		case err := <-watchFatal:
			select {
			case fatal <- err:
			default:
			}
		case <-watchCtx.Done():
		}
	}()
	return n, nil
}

func (n *vpnNetwork) recordRepair(object string) error {
	n.repairMu.Lock()
	defer n.repairMu.Unlock()
	if n.repairs == nil {
		n.repairs = make(map[string][]time.Time)
	}
	now := time.Now()
	previous := n.repairs[object]
	kept := previous[:0]
	for _, when := range previous {
		if now.Sub(when) < time.Minute {
			kept = append(kept, when)
		}
	}
	if len(kept) >= 3 {
		n.repairs[object] = kept
		return fmt.Errorf("%s changed repeatedly; recovery limit reached", object)
	}
	n.repairs[object] = append(kept, now)
	return nil
}
