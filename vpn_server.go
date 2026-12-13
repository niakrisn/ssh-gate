package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"

	"github.com/xen0bit/veepin/client"
	"github.com/xen0bit/veepin/ikev2"
)

// Compile-time proof that the lease adapter satisfies the public interface
// the embedded responder drives. A signature drift on either side is a
// compile error here, not a server silently running without lease events.
var _ ikev2.AddressLifecycle = (*vpnAddressLifecycle)(nil)

// vpnRuntime is the part of the embedded responder this process drives: the
// blocking serve loop and the immediate teardown. *ikev2.Server is the
// production implementation; tests substitute a fake so startup and shutdown
// run without a TUN device or root.
type vpnRuntime interface {
	ListenAndServe() error
	Close() error
}

// vpnServerFactory builds the responder synchronously. The production
// factory supplies the managed TUN, resets the address pool through the
// lifecycle adapter and binds the IKE sockets inside ikev2.NewServer, so its
// error is a startup error and never a ready process missing its VPN.
type vpnServerFactory func(cfg vpnIKEv2Config, lifecycle ikev2.AddressLifecycle) (vpnRuntime, error)

// newEmbeddedVPNServer is the production vpnServerFactory.
func newEmbeddedVPNServer(cfg vpnIKEv2Config, lifecycle ikev2.AddressLifecycle) (vpnRuntime, error) {
	dns := make([]net.IP, 0, len(cfg.dns))
	for _, addr := range cfg.dns {
		dns = append(dns, addr.AsSlice())
	}
	var public net.IP
	if cfg.publicIP.IsValid() {
		public = cfg.publicIP.AsSlice()
	}
	srv, err := ikev2.NewServer(ikev2.ServerConfig{
		ListenIP:         cfg.listen.String(),
		PublicIP:         public,
		LocalID:          cfg.id,
		CertFile:         cfg.certFile,
		KeyFile:          cfg.keyFile,
		ClientCAFile:     cfg.clientCAFile,
		Pool:             cfg.pool.String(),
		DisableIPv6:      true,
		Logger:           slog.New(slog.NewJSONHandler(os.Stderr, nil)),
		AddressLifecycle: lifecycle,
		DNS:              dns,
		TUNName:          cfg.tun,
		TUN:              cfg.tunDevice,
	})
	if err != nil {
		return nil, err
	}
	return srv, nil
}

// vpnFactory is the seam startProxies calls; only tests replace it.
var vpnFactory vpnServerFactory = newEmbeddedVPNServer

// vpnServer wraps a vpnRuntime as a member of the shutdown list. StopAccept
// closes the IKE sockets and the TUN synchronously - the responder accepts no
// new negotiation the moment it returns - and Drain waits for the serve
// goroutine to unwind. A serve loop that ends while nobody asked for
// shutdown means the responder died, and onFatal carries that to main, which
// ends the process with a non-zero status.
type vpnServer struct {
	name      string
	rt        vpnRuntime
	done      chan struct{}
	closing   atomic.Bool
	closeOnce sync.Once
	closeErr  error
	onFatal   func(error)
}

type vpnPeerStats struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Address       string `json:"address"`
	State         string `json:"state"`
	LastHandshake string `json:"last_handshake"`
	LastSeen      string `json:"last_seen"`
	RxBytes       uint64 `json:"rx_bytes"`
	TxBytes       uint64 `json:"tx_bytes"`
	RxPackets     uint64 `json:"rx_packets"`
	TxPackets     uint64 `json:"tx_packets"`
}

// PeerStats reads an optional peer description without expanding vpnRuntime;
// test runtimes and protocols that do not expose peers remain valid.
func (v *vpnServer) PeerStats() []vpnPeerStats {
	if v == nil || v.rt == nil {
		return nil
	}
	describer, ok := v.rt.(interface{ Peers() []client.PeerInfo })
	if !ok {
		return nil
	}
	peers := describer.Peers()
	stats := make([]vpnPeerStats, 0, len(peers))
	for _, peer := range peers {
		stats = append(stats, vpnPeerStats{
			ID: peer.ID, Name: peer.Name, Address: peer.Address, State: peer.State,
			LastHandshake: peer.LastHandshake, LastSeen: peer.LastSeen,
			RxBytes: peer.RxBytes, TxBytes: peer.TxBytes,
			RxPackets: peer.RxPackets, TxPackets: peer.TxPackets,
		})
	}
	return stats
}

// startVPNServer builds the responder through factory - synchronously, so a
// TUN or bind failure returns here before this process calls itself ready -
// and starts the serve loop in the background. onFatal, when set, fires at
// most once, only for a loop that ended without a Close.
func startVPNServer(cfg vpnIKEv2Config, obs *DNSObservations, factory vpnServerFactory, onFatal func(error)) (*vpnServer, error) {
	rt, err := factory(cfg, newVPNAddressLifecycle(obs))
	if err != nil {
		return nil, fmt.Errorf("IKEv2 VPN on %s: %w", cfg.listen, err)
	}
	v := &vpnServer{
		name:    fmt.Sprintf("IKEv2 VPN %s", cfg.listen),
		rt:      rt,
		done:    make(chan struct{}),
		onFatal: onFatal,
	}
	go func() {
		defer close(v.done)
		err := rt.ListenAndServe()
		if v.closing.Load() {
			// The serve loop ends on Close; that is the shutdown this
			// process asked for, not an accident to report.
			return
		}
		if err == nil {
			err = fmt.Errorf("IKEv2 serve loop ended without an error")
		}
		if v.onFatal != nil {
			v.onFatal(err)
		}
	}()
	return v, nil
}

func (v *vpnServer) server() server {
	return server{Name: v.name, StopAccept: v.StopAccept, Drain: v.Drain, ForceClose: v.ForceClose}
}

// StopAccept tears the responder down immediately: IKE sockets and TUN close
// before the common walker reaches any Drain.
func (v *vpnServer) StopAccept() error {
	v.closing.Store(true)
	v.closeOnce.Do(func() { v.closeErr = v.rt.Close() })
	return v.closeErr
}

// Drain waits for the serve goroutine to return, so the responder's own
// teardown finished before shutdownServers moves on to stopping DNS and SSH,
// the transports already-accepted flows still run over.
func (v *vpnServer) Drain(ctx context.Context) error {
	select {
	case <-v.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ForceClose is idempotent: the common shutdown may call it after StopAccept
// or after a failed Drain, and the responder is torn down exactly once.
func (v *vpnServer) ForceClose() { _ = v.StopAccept() }
