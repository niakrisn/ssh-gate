// Package ikev2 connects the IKE responder to one managed VPN generation.
package ikev2

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"

	veepin "github.com/xen0bit/veepin/ikev2"

	"ssh-gate/internal/auth"
	"ssh-gate/internal/config"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/network"
	"ssh-gate/internal/session"
	"ssh-gate/internal/vpn"
)

type responder interface {
	ListenAndServe() error
	Disconnect(context.Context, uint64) error
	Close() error
}

type server struct {
	rt        responder
	guard     *vpn.Guard
	provider  *auth.Provider
	accepting context.Context
	stop      context.CancelFunc
	done      chan error
	drained   chan struct{}
	closeErr  error
}

// Start transfers the TUN to the responder only on successful construction.
func Start(ctx context.Context, cfg config.Ingress, dev network.Device, guard *vpn.Guard, provider *auth.Provider, pkiDir string, log *slog.Logger) (lifecycle.Instance, error) {
	return start(ctx, cfg, dev, guard, provider, pkiDir, log, func(c veepin.ServerConfig) (responder, error) {
		return veepin.NewServer(c)
	})
}

func start(ctx context.Context, cfg config.Ingress, dev network.Device, guard *vpn.Guard, provider *auth.Provider, pkiDir string, log *slog.Logger, create func(veepin.ServerConfig) (responder, error)) (lifecycle.Instance, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if dev == nil || guard == nil || provider == nil {
		return nil, errors.New("IKEv2 requires a managed TUN, guard and provider")
	}
	s := &server{
		guard: guard, provider: provider,
		done: make(chan error, 1), drained: make(chan struct{}),
	}
	dir := filepath.Join(pkiDir, cfg.Authentication, "server")
	rt, err := create(veepin.ServerConfig{
		ListenIP:         cfg.Listen,
		LocalID:          cfg.ID,
		PublicIP:         cfg.VPN.PublicIP.AsSlice(),
		CertFile:         filepath.Join(dir, "ike.crt"),
		KeyFile:          filepath.Join(dir, "ike.key"),
		ClientCAFile:     filepath.Join(dir, "ca.crt"),
		Pool:             cfg.Pool.String(),
		DisableIPv6:      true,
		DNS:              []net.IP{cfg.VPN.Gateway.AsSlice()},
		TUNName:          cfg.VPN.TUN,
		TUN:              dev,
		VerifiedSessions: s,
		OnHandshake:      newHandshakeLog(log, cfg.Name, guard.Epoch()).record,
	})
	if err != nil {
		return nil, fmt.Errorf("IKEv2 on %s: %w", cfg.Listen, err)
	}
	s.rt = rt
	s.accepting, s.stop = context.WithCancel(ctx)
	// Close stops I/O, then waits for every Release. Start it once without
	// blocking StopAccept while other listeners still hold leases.
	closed := make(chan struct{})
	context.AfterFunc(s.accepting, func() {
		s.closeErr = rt.Close()
		close(closed)
	})
	go func() {
		err := rt.ListenAndServe()
		if !s.Ready() {
			err = nil
		} else if err == nil {
			err = errors.New("IKEv2 serve loop exited unexpectedly")
		}
		s.stop()
		s.done <- err
		close(s.done)
		<-closed
		close(s.drained)
	}()
	return s, nil
}

func sessionID(epoch, number uint64) session.ID {
	return session.ID(fmt.Sprintf("ike/%d/%d", epoch, number))
}

func (s *server) Assign(leaf *x509.Certificate, ip netip.Addr, number uint64) error {
	if err := s.accepting.Err(); err != nil {
		return err
	}
	p, err := s.provider.Verify(leaf)
	if err != nil {
		return err
	}
	lease := session.Lease{Epoch: s.guard.Epoch(), IP: ip, Number: number}
	id := sessionID(lease.Epoch, number)
	return s.guard.Bind(lease, id, p, func(ctx context.Context) error {
		s.guard.Cancel(lease)
		return s.rt.Disconnect(ctx, number)
	})
}

// veepin also calls Release on failed Assign before reusing the IP.
func (s *server) Release(ctx context.Context, ip netip.Addr, number uint64) error {
	return s.guard.Release(ctx, session.Lease{Epoch: s.guard.Epoch(), IP: ip, Number: number})
}

func (s *server) Ready() bool        { return s.accepting.Err() == nil }
func (s *server) Done() <-chan error { return s.done }
func (s *server) StopAccept() error  { s.stop(); return nil }
func (s *server) ForceClose()        { s.stop() }

func (s *server) Drain(ctx context.Context) error {
	select {
	case <-s.drained:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *server) Close() error {
	s.stop()
	<-s.drained
	return s.closeErr
}
