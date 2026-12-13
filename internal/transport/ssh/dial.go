package ssh

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"ssh-gate/internal/config"
	"ssh-gate/internal/upstream"
)

const (
	handshakeTimeout = 10 * time.Second
	keepalivePeriod  = 10 * time.Second
)

// The server lock covers both the published clients and the transition
// to zero connections, even when recovery completes between two probes.
type server struct {
	mu          sync.Mutex
	online      int
	epoch       uint64
	id, address string
	cfg         *gossh.ClientConfig
}

type slot struct {
	server *server
	ctx    context.Context
	stop   context.CancelFunc
	done   chan struct{}
	client *gossh.Client
}

func Start(ctx context.Context, group config.Upstream) ([]upstream.Slot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if group.KeyDir == "" || group.Name == "" || filepath.Base(group.Name) != group.Name {
		return nil, errors.New("invalid SSH group or key directory")
	}
	if !group.KeyDirExplicit {
		if err := os.MkdirAll(group.KeyDir, 0700); err != nil {
			return nil, err
		}
	}
	hosts, err := loadHostKeys(filepath.Join(group.KeyDir, "ssh_known_hosts."+group.Name))
	if err != nil {
		return nil, err
	}
	signer, err := loadSigner(group.KeyDir)
	if err != nil {
		return nil, err
	}
	var slots []upstream.Slot
	for _, spec := range group.Servers {
		srv := &server{
			id: spec.ID, address: spec.Address,
			cfg: &gossh.ClientConfig{
				User: spec.User,
				Auth: []gossh.AuthMethod{gossh.PublicKeys(signer)},
				HostKeyCallback: func(_ string, _ net.Addr, key gossh.PublicKey) error {
					return hosts.verify(spec.ID, key)
				},
			},
		}
		for i := range spec.Transports {
			lifetime, stop := context.WithCancel(ctx)
			s := &slot{server: srv, ctx: lifetime, stop: stop, done: make(chan struct{})}
			slots = append(slots, s)
			go s.monitor(slog.With("group", group.Name, "server", spec.ID, "slot", i))
		}
	}
	return slots, nil
}

func (s *slot) Server() string { return s.server.id }

func (s *slot) OutageEpoch() uint64 {
	s.server.mu.Lock()
	defer s.server.mu.Unlock()
	return s.server.epoch
}

// Read the client and its epoch together. Dial keeps this exact client
// even if the slot reconnects after we release the server lock.
func (s *slot) current() (*gossh.Client, uint64) {
	s.server.mu.Lock()
	defer s.server.mu.Unlock()
	if s.ctx.Err() != nil {
		return nil, s.server.epoch
	}
	return s.client, s.server.epoch
}

func (s *slot) Connected() bool {
	client, _ := s.current()
	return client != nil
}

func (s *slot) Dial(ctx context.Context, dst netip.AddrPort, epoch uint64) (upstream.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !dst.IsValid() || dst.Port() == 0 || dst.Addr().Zone() != "" {
		return nil, errors.New("invalid SSH destination")
	}
	client, current := s.current()
	if current != epoch {
		return nil, upstream.ErrUnavailable
	}
	if client == nil {
		return nil, upstream.ErrTransport
	}
	// The pool owns the caller's wait and pending quota. It passes its
	// lifetime here so canceling a flow cannot tear down the SSH client.
	c, err := client.DialContext(ctx, "tcp", dst.String())
	if err != nil {
		var refusal *gossh.OpenChannelError
		if errors.As(err, &refusal) || ctx.Err() != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %w", upstream.ErrTransport, err)
	}
	return c.(upstream.Conn), nil
}

func (s *slot) Close() error {
	s.stop()
	<-s.done
	return nil
}

func (s *slot) monitor(log *slog.Logger) {
	defer close(s.done)
	backoff := time.Second
	for s.ctx.Err() == nil {
		client, err := s.server.connect(s.ctx)
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			backoff = min(2*backoff, time.Minute)
			delay := backoff + rand.N(500*time.Millisecond)
			log.Warn("SSH connect failed", "error", err, "retry", delay)
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(delay):
				continue
			}
		}
		backoff = time.Second
		err = s.watch(client)
		if s.ctx.Err() == nil {
			log.Warn("SSH connection lost", "error", err)
		}
	}
}

func (srv *server) connect(ctx context.Context) (*gossh.Client, error) {
	d := net.Dialer{
		Timeout:         handshakeTimeout,
		KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: keepalivePeriod, Interval: time.Second, Count: 5},
	}
	// Only the SSH server itself may need local name resolution.
	raw, err := d.DialContext(ctx, "tcp4", srv.address)
	if err != nil {
		return nil, err
	}
	defer context.AfterFunc(ctx, func() { raw.Close() })()
	if err := raw.SetDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		raw.Close()
		return nil, err
	}
	conn, ch, reqs, err := gossh.NewClientConn(raw, srv.address, srv.cfg)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		raw.Close()
		return nil, err
	}
	return gossh.NewClient(conn, ch, reqs), nil
}

func (s *slot) watch(client *gossh.Client) error {
	defer context.AfterFunc(s.ctx, func() { client.Close() })()
	s.server.mu.Lock()
	if err := s.ctx.Err(); err != nil {
		s.server.mu.Unlock()
		client.Close()
		return err
	}
	s.client = client
	s.server.online++
	s.server.mu.Unlock()

	ctx, cancel := context.WithCancel(s.ctx)
	var wg sync.WaitGroup
	wg.Go(func() { keepalive(ctx, client, keepalivePeriod) })
	err := client.Wait()

	s.server.mu.Lock()
	s.client = nil
	s.server.online--
	if s.server.online == 0 {
		s.server.epoch++
	}
	s.server.mu.Unlock()
	cancel()
	client.Close()
	wg.Wait()
	return err
}

func keepalive(ctx context.Context, client *gossh.Client, period time.Duration) {
	tick := time.NewTicker(period)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		// Either a positive or a negative reply proves liveness. Closing
		// the socket also interrupts a blocked write of the request.
		timeout := time.AfterFunc(period, func() { client.Close() })
		_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
		if !timeout.Stop() || err != nil {
			client.Close()
			return
		}
	}
}
