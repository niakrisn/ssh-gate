package main

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xen0bit/veepin/ikev2"
)

// vpnTestConfig is the parsed shape of the documented block, the way
// loadConfigFile hands it to the runtime.
func vpnTestConfig() vpnIKEv2Config {
	return vpnTestConfigPool(netip.MustParsePrefix("10.77.0.0/24"))
}

func vpnTestConfigPool(pool netip.Prefix) vpnIKEv2Config {
	return vpnIKEv2Config{
		listen:   netip.MustParseAddr("192.0.2.10"),
		id:       "vpn.example.test",
		certFile: "/etc/ssh-gate/vpn/server.crt",
		keyFile:  "/etc/ssh-gate/vpn/server.key",
		pool:     pool,
		dns:      []netip.Addr{netip.MustParseAddr("10.77.0.1")},
		tun:      "veepvpn",
	}
}

// fakeVPNRuntime stands in for veepin's *ikev2.Server, which needs a TUN
// device and root. block mirrors the real serve loop: it runs until Close.
// Without block, ListenAndServe returns serveErr immediately - a peer-side
// or socket failure that no shutdown asked for.
type fakeVPNRuntime struct {
	block      bool
	serveErr   error
	entered    chan struct{}
	closed     chan struct{}
	closeOnce  sync.Once
	closeCalls atomic.Int64
}

func newFakeVPNRuntime(block bool, serveErr error) *fakeVPNRuntime {
	return &fakeVPNRuntime{
		block:    block,
		serveErr: serveErr,
		entered:  make(chan struct{}),
		closed:   make(chan struct{}),
	}
}

func (f *fakeVPNRuntime) ListenAndServe() error {
	close(f.entered)
	if f.block {
		<-f.closed
		return nil
	}
	return f.serveErr
}

func (f *fakeVPNRuntime) Close() error {
	f.closeCalls.Add(1)
	f.closeOnce.Do(func() { close(f.closed) })
	return nil
}

func vpnTestFactory(rt vpnRuntime) vpnServerFactory {
	return func(vpnIKEv2Config, ikev2.AddressLifecycle) (vpnRuntime, error) { return rt, nil }
}

// A responder that cannot open its TUN or bind its sockets must fail while
// the process is still starting; a ready process serving everything except
// the VPN is the worst possible outcome of a bind error.
func TestVPNServerBindFailureDoesNotBecomeReady(t *testing.T) {
	obs := mustOpenAddressReleaseState(t, t.TempDir(), netip.MustParsePrefix("10.77.0.0/24"))
	fatal := make(chan error, 1)
	bindErr := errors.New("ike: bind :500: permission denied")
	v, err := startVPNServer(vpnTestConfig(), obs,
		func(cfg vpnIKEv2Config, lc ikev2.AddressLifecycle) (vpnRuntime, error) {
			// The factory is the embedded constructor: it must receive the
			// adapter bound to the one observer, ready to reset the pool.
			adapter, ok := lc.(*vpnAddressLifecycle)
			if !ok || adapter.obs != obs {
				t.Errorf("factory lifecycle = %#v, want the adapter over this observer", lc)
			}
			if cfg.pool != netip.MustParsePrefix("10.77.0.0/24") {
				t.Errorf("factory pool = %s", cfg.pool)
			}
			return nil, bindErr
		}, func(err error) { fatal <- err })
	if err == nil {
		t.Fatal("startVPNServer accepted a responder that failed to bind")
	}
	if !errors.Is(err, bindErr) {
		t.Fatalf("error %v does not carry the bind failure", err)
	}
	if v != nil {
		t.Fatal("a failed start returned a server")
	}
	select {
	case e := <-fatal:
		t.Fatalf("startup failure reported as a runtime exit: %v", e)
	default:
	}
}

// StopAccept closes the responder synchronously (IKE sockets and TUN are
// gone the moment it returns), Drain waits for the serve goroutine, and a
// serve loop that ends after Close is the normal shutdown, not a fatal.
func TestVPNServerStopAcceptClosesAndDrainWaits(t *testing.T) {
	rt := newFakeVPNRuntime(true, nil)
	fatal := make(chan error, 1)
	v, err := startVPNServer(vpnTestConfig(), nil, vpnTestFactory(rt), func(err error) { fatal <- err })
	if err != nil {
		t.Fatal(err)
	}
	<-rt.entered

	srv := v.server()
	shortCtx, cancelShort := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelShort()
	if err := srv.Drain(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Drain returned %v while the serve loop was still running", err)
	}
	select {
	case <-rt.closed:
		t.Fatal("the responder was closed before StopAccept")
	default:
	}

	if err := srv.StopAccept(); err != nil {
		t.Fatalf("StopAccept: %v", err)
	}
	select {
	case <-rt.closed:
	default:
		t.Fatal("StopAccept returned before the responder was closed")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Drain(ctx); err != nil {
		t.Fatalf("Drain after Close: %v", err)
	}
	select {
	case e := <-fatal:
		t.Fatalf("normal shutdown reported as a fatal exit: %v", e)
	default:
	}

	// ForceClose is idempotent: the responder is closed exactly once even
	// though the common shutdown calls it after a failed Drain.
	srv.ForceClose()
	srv.ForceClose()
	if n := rt.closeCalls.Load(); n != 1 {
		t.Fatalf("runtime Close calls = %d, want 1", n)
	}
}

// A serve loop that ends while nobody asked for shutdown means the VPN died;
// the process must learn about it instead of staying ready without it.
func TestVPNServerUnexpectedExitTriggersProcessShutdown(t *testing.T) {
	serveErr := errors.New("ike: socket read: network is down")
	rt := newFakeVPNRuntime(false, serveErr)
	fatal := make(chan error, 1)
	if _, err := startVPNServer(vpnTestConfig(), nil, vpnTestFactory(rt), func(err error) { fatal <- err }); err != nil {
		t.Fatal(err)
	}
	<-rt.entered
	select {
	case got := <-fatal:
		if !errors.Is(got, serveErr) {
			t.Fatalf("fatal error = %v, want %v", got, serveErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("an unexpected serve-loop exit was not reported")
	}
}

// A serve loop that returns nil without being closed still carries no
// service: silence is not a reason to stay up.
func TestVPNServerCleanEarlyReturnIsStillFatal(t *testing.T) {
	rt := newFakeVPNRuntime(false, nil)
	fatal := make(chan error, 1)
	if _, err := startVPNServer(vpnTestConfig(), nil, vpnTestFactory(rt), func(err error) { fatal <- err }); err != nil {
		t.Fatal(err)
	}
	<-rt.entered
	select {
	case <-fatal:
	case <-time.After(2 * time.Second):
		t.Fatal("a serve loop that returned without Close was not reported")
	}
}
