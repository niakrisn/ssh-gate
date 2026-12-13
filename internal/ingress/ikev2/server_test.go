package ikev2

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	veepin "github.com/xen0bit/veepin/ikev2"

	"ssh-gate/internal/auth"
	"ssh-gate/internal/config"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/session"
	"ssh-gate/internal/vpn"
)

type fakeTUN struct{ closes int }

func (*fakeTUN) Name() string                { return "testvpn" }
func (*fakeTUN) Read([]byte) (int, error)    { return 0, io.EOF }
func (*fakeTUN) Write(b []byte) (int, error) { return len(b), nil }
func (d *fakeTUN) Close() error              { d.closes++; return nil }

type fakeResponder struct {
	cfg        veepin.ServerConfig
	exit       chan error
	waitLoop   <-chan struct{}
	disconnect func(context.Context, uint64) error
	release    func() error
}

func (r *fakeResponder) new(cfg veepin.ServerConfig) (responder, error) {
	r.cfg = cfg
	return r, nil
}

func (r *fakeResponder) ListenAndServe() error {
	err := <-r.exit
	if r.waitLoop != nil {
		<-r.waitLoop
	}
	return err
}

func (r *fakeResponder) Disconnect(ctx context.Context, n uint64) error {
	return r.disconnect(ctx, n)
}

func (r *fakeResponder) Close() error {
	close(r.exit)
	if err := r.cfg.TUN.Close(); err != nil {
		return err
	}
	if r.release != nil {
		return r.release()
	}
	return nil
}

func TestResponder(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	pkiDir := t.TempDir()
	cfg := config.Ingress{
		Name: "vpn", Listen: "127.0.0.1", ID: "vpn.example", Authentication: "company",
		Pool: netip.MustParsePrefix("10.7.0.0/24"),
		VPN:  config.VPN{TUN: "testvpn", Gateway: netip.MustParseAddr("10.7.0.1")},
	}
	ip := netip.MustParseAddr("10.7.0.2")
	leaf := &x509.Certificate{Raw: []byte("active")}
	registry := session.NewRegistry()
	provider := auth.New(config.Provider{Name: cfg.Authentication}, registry)
	registry.Publish(cfg.Authentication, []session.Principal{{
		Provider: cfg.Authentication, User: "alice", Device: "phone", Fingerprint: sha256.Sum256(leaf.Raw),
	}})
	guard := vpn.NewGuard(42, cfg.Pool, registry)

	t.Run("constructor failure", func(t *testing.T) {
		tun := &fakeTUN{}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := Start(ctx, cfg, tun, guard, provider, pkiDir, log); !errors.Is(err, context.Canceled) {
			t.Fatal("canceled start", err)
		}
		if _, err := Start(t.Context(), cfg, nil, guard, provider, pkiDir, log); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatal("missing TUN", err)
		}
		s, err := Start(t.Context(), cfg, tun, guard, provider, pkiDir, log)
		if !errors.Is(err, os.ErrNotExist) || s != nil {
			t.Fatalf("missing PKI: %v, %v", s, err)
		}
		if tun.closes != 0 {
			t.Fatal("caller owns TUN")
		}
	})

	t.Run("generation canceled with pending loop", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		waitLoop := make(chan struct{})
		closing := make(chan struct{})
		closeErr := errors.New("close failed")
		r := &fakeResponder{
			exit: make(chan error), waitLoop: waitLoop,
			release: func() error {
				close(closing)
				return closeErr
			},
		}
		s, err := start(ctx, cfg, &fakeTUN{}, guard, provider, pkiDir, log, r.new)
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		select {
		case <-closing:
		case <-time.After(time.Second):
			t.Fatal("generation cancellation did not stop IKE")
		}
		if err := r.cfg.VerifiedSessions.Assign(leaf, ip, 1); !errors.Is(err, context.Canceled) {
			t.Fatal("late assignment", err)
		}
		if err := s.Drain(ctx); !errors.Is(err, context.Canceled) {
			t.Fatal("drain confirmed before loop ended", err)
		}
		close(waitLoop)
		wait, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		if err := s.Drain(wait); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); !errors.Is(err, closeErr) {
			t.Fatal("lost close error", err)
		}
	})

	launch := func(t *testing.T, c config.Ingress, r *fakeResponder) lifecycle.Instance {
		t.Helper()
		r.exit = make(chan error, 1)
		s, err := start(t.Context(), c, &fakeTUN{}, guard, provider, pkiDir, log, r.new)
		if err != nil {
			t.Fatal(err)
		}
		if !s.Ready() {
			t.Fatal("not ready")
		}
		return s
	}
	drain := func(t *testing.T, s lifecycle.Instance, r *fakeResponder) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := s.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		tun := r.cfg.TUN.(*fakeTUN)
		if tun.closes != 1 {
			t.Fatal(tun.closes)
		}
	}
	t.Run("transfer and double stop", func(t *testing.T) {
		r := &fakeResponder{}
		c := cfg
		c.VPN.PublicIP = netip.MustParseAddr("192.0.2.1")
		s := launch(t, c, r)
		got := r.cfg
		dir := filepath.Join(pkiDir, c.Authentication, "server")
		if got.ClientCAFile != filepath.Join(dir, "ca.crt") || got.CertFile != filepath.Join(dir, "ike.crt") ||
			got.KeyFile != filepath.Join(dir, "ike.key") || got.LocalID != c.ID || got.ListenIP != c.Listen ||
			got.TUNName != c.VPN.TUN || got.Pool != c.Pool.String() || !got.DisableIPv6 ||
			got.PublicIP.String() != c.VPN.PublicIP.String() || len(got.DNS) != 1 ||
			got.DNS[0].String() != c.VPN.Gateway.String() || got.VerifiedSessions == nil || got.OnHandshake == nil || got.Logger != nil {
			t.Fatal("wrong IKE configuration")
		}
		for range 2 {
			if err := s.StopAccept(); err != nil || s.Ready() {
				t.Fatal("stop", err)
			}
		}
		s.ForceClose()
		drain(t, s, r)
		if err := <-s.Done(); err != nil {
			t.Fatal(err)
		}
	})

	for _, failure := range []error{nil, errors.New("serve failed")} {
		t.Run("unexpected exit", func(t *testing.T) {
			r := &fakeResponder{}
			s := launch(t, cfg, r)
			if r.cfg.PublicIP != nil {
				t.Fatal("unexpected public IP")
			}
			r.exit <- failure
			select {
			case err := <-s.Done():
				if err == nil || failure != nil && !errors.Is(err, failure) || s.Ready() {
					t.Fatal("lost failure", err)
				}
			case <-time.After(time.Second):
				t.Fatal("no exit signal")
			}
			drain(t, s, r)
		})
	}

	t.Run("verified session and disconnect retry", func(t *testing.T) {
		r := &fakeResponder{}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		retry := errors.New("retry")
		calls := 0
		r.disconnect = func(got context.Context, number uint64) error {
			calls++
			if got != ctx || number != 8 {
				return errors.New("wrong disconnect target or context")
			}
			if calls == 1 {
				return retry
			}
			return r.cfg.VerifiedSessions.Release(got, ip, number)
		}
		s := launch(t, cfg, r)
		hooks := r.cfg.VerifiedSessions
		if err := hooks.Assign(&x509.Certificate{Raw: []byte("unknown")}, ip, 7); err == nil || len(registry.List()) != 0 {
			t.Fatal("unknown certificate accepted")
		}
		// veepin rolls back a failed assignment with the same number.
		if err := hooks.Release(ctx, ip, 7); err != nil {
			t.Fatal(err)
		}
		if err := hooks.Assign(leaf, ip, 7); err == nil {
			t.Fatal("stale assignment accepted")
		}
		if err := hooks.Assign(leaf, ip, 8); err != nil {
			t.Fatal(err)
		}
		id, who, lease, _, done, err := guard.Acquire(ip)
		if err != nil || id != "ike/42/8" || who.User != "alice" || lease != (session.Lease{Epoch: 42, IP: ip, Number: 8}) {
			t.Fatal(id, who, lease, err)
		}
		done()
		if err := registry.Terminate(ctx, id); !errors.Is(err, retry) {
			t.Fatal("disconnect failure", err)
		}
		for range 2 {
			if err := registry.Terminate(ctx, id); err != nil {
				t.Fatal(err)
			}
		}
		if calls != 2 || len(registry.List()) != 0 {
			t.Fatal("disconnect calls", calls, registry.List())
		}
		s.ForceClose()
		drain(t, s, r)
	})

	t.Run("release past drain deadline", func(t *testing.T) {
		r := &fakeResponder{}
		r.release = func() error { return r.cfg.VerifiedSessions.Release(context.Background(), ip, 9) }
		s := launch(t, cfg, r)
		if err := r.cfg.VerifiedSessions.Assign(leaf, ip, 9); err != nil {
			t.Fatal(err)
		}
		_, _, _, live, done, err := guard.Acquire(ip)
		if err != nil {
			t.Fatal(err)
		}
		defer done()
		stopped := make(chan error, 1)
		go func() { stopped <- s.StopAccept() }()
		select {
		case err := <-stopped:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("StopAccept blocked on Release")
		}
		select {
		case <-live.Done():
		case <-time.After(time.Second):
			t.Fatal("Release did not cancel work")
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		if err := s.Drain(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("drain confirmed before release", err)
		}
		s.ForceClose()
		done()
		drain(t, s, r)
	})

	t.Run("cancel work before blocked disconnect", func(t *testing.T) {
		r := &fakeResponder{}
		s := launch(t, cfg, r)
		defer s.Close()
		hooks := r.cfg.VerifiedSessions
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		entered, resume := make(chan struct{}), make(chan struct{})
		retry := errors.New("disconnect failed")
		calls := 0
		r.disconnect = func(ctx context.Context, number uint64) error {
			calls++
			if calls == 1 {
				close(entered)
				select {
				case <-resume:
					return retry
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return hooks.Release(ctx, ip, number)
		}
		if err := hooks.Assign(leaf, ip, 10); err != nil {
			t.Fatal(err)
		}
		id, _, _, live, done, err := guard.Acquire(ip)
		if err != nil {
			t.Fatal(err)
		}
		defer done()
		stopped := make(chan error, 1)
		go func() { stopped <- registry.Terminate(ctx, id) }()
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if live.Err() == nil {
			t.Error("Disconnect started with work still running")
		}
		done()
		if hooks.Assign(leaf, ip, 11) == nil || len(registry.List()) != 1 {
			t.Error("address or registration released before IKE confirmation")
		}
		close(resume)
		if err := <-stopped; !errors.Is(err, retry) || len(registry.List()) != 1 {
			t.Fatal("lost failed disconnect", err, registry.List())
		}
		if err := registry.Terminate(ctx, id); err != nil || len(registry.List()) != 0 || calls != 2 {
			t.Fatal("retry", err, registry.List(), calls)
		}
		if err := hooks.Assign(leaf, ip, 11); err != nil {
			t.Fatal(err)
		}
		if err := hooks.Release(ctx, ip, 11); err != nil {
			t.Fatal(err)
		}
	})
}
