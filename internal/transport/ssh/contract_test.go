package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"ssh-gate/internal/config"
	"ssh-gate/internal/transport/direct"
	"ssh-gate/internal/upstream"
)

func listen(t *testing.T, serve func(net.Conn)) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	workers.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			workers.Go(func() {
				defer c.Close()
				defer context.AfterFunc(t.Context(), func() { c.Close() })()
				serve(c)
			})
		}
	})
	t.Cleanup(func() { l.Close(); workers.Wait() })
	return l.Addr().(*net.TCPAddr).AddrPort()
}

func replyAfterEOF(c io.ReadWriteCloser) {
	defer c.Close()
	if b, err := io.ReadAll(c); err == nil && string(b) == "ping" {
		io.WriteString(c, "ok")
	}
}

type testSession struct {
	conn  *gossh.ServerConn
	opens <-chan gossh.NewChannel
	reqs  <-chan *gossh.Request
	err   error
}

func localSSH(t *testing.T, dir string) (config.Upstream, <-chan testSession) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := gossh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &gossh.ServerConfig{PublicKeyCallback: func(c gossh.ConnMetadata, k gossh.PublicKey) (*gossh.Permissions, error) {
		pub, err := os.ReadFile(filepath.Join(dir, "ssh_key.pub"))
		if err != nil || c.User() != "user" || !bytes.Equal(bytes.TrimSpace(pub), bytes.TrimSpace(gossh.MarshalAuthorizedKey(k))) {
			return nil, errors.New("bad user or key")
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	sessions := make(chan testSession, 8)
	addr := listen(t, func(c net.Conn) {
		conn, opens, reqs, err := gossh.NewServerConn(c, cfg)
		select {
		case sessions <- testSession{conn, opens, reqs, err}:
		case <-t.Context().Done():
			return
		}
		if err == nil {
			conn.Wait()
		}
	})
	u := config.Upstream{Name: "west", Transport: "ssh", KeyDir: dir, Servers: []config.Server{{
		ID: "one", Address: fmt.Sprintf("localhost:%d", addr.Port()), User: "user", Transports: 1,
		MaxClientTunnels: 1, MaxPendingOpens: 1, MaxPendingServiceOpens: 1,
	}}}
	return u, sessions
}

func next[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v, ok := <-ch:
		if !ok {
			t.Fatal("unexpected disconnect")
		}
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for transport")
		panic("unreachable")
	}
}

func openPool(t *testing.T, u config.Upstream, factory upstream.Factory) *upstream.Pool {
	t.Helper()
	p, err := upstream.Start(t.Context(), map[string]config.Upstream{u.Name: u}, map[string]upstream.Factory{u.Transport: factory}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := p.Close(); err != nil {
			t.Error(err)
		}
	})
	return p
}

func waitPath(t *testing.T, p *upstream.Pool) upstream.Path {
	t.Helper()
	var path upstream.Path
	await(t, func() bool {
		var err error
		path, err = p.Pick("west", upstream.Key{}, nil)
		return err == nil
	})
	return path
}

func await(t *testing.T, ready func() bool) {
	t.Helper()
	for until := time.Now().Add(3 * time.Second); time.Now().Before(until); {
		if ready() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("timed out waiting for transport state")
}

type counted struct {
	upstream.Slot
	opens *atomic.Int32
}

func (s counted) Dial(ctx context.Context, addr netip.AddrPort, epoch uint64) (upstream.Conn, error) {
	s.opens.Add(1)
	return s.Slot.Dial(ctx, addr, epoch)
}

type substitute struct{}

func (substitute) Server() string      { return "one" }
func (substitute) OutageEpoch() uint64 { return 0 }
func (substitute) Connected() bool     { return true }
func (substitute) Close() error        { return nil }
func (substitute) Dial(ctx context.Context, addr netip.AddrPort, _ uint64) (upstream.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return nil, err
	}
	return c.(*net.TCPConn), nil
}

func acceptOpen(t *testing.T, ch gossh.NewChannel, dst netip.AddrPort) gossh.Channel {
	t.Helper()
	var msg struct {
		Host       string
		Port       uint32
		Origin     string
		OriginPort uint32
	}
	if err := gossh.Unmarshal(ch.ExtraData(), &msg); err != nil || ch.ChannelType() != "direct-tcpip" || msg.Host != dst.Addr().String() || msg.Port != uint32(dst.Port()) {
		t.Fatalf("unexpected SSH request %s %+v %v", ch.ChannelType(), msg, err)
	}
	c, reqs, err := ch.Accept()
	if err != nil {
		t.Fatal(err)
	}
	go gossh.DiscardRequests(reqs)
	return c
}

func exchange(t *testing.T, c upstream.Conn) []byte {
	t.Helper()
	if _, err := io.WriteString(c, "ping"); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

func TestTransport(t *testing.T) {
	for _, name := range []string{"direct", "ssh", "wrapper", "substitute"} {
		t.Run(name, func(t *testing.T) {
			u := config.Upstream{Name: "west", Transport: "direct", IPFamily: "ipv4", MaxClientTunnels: 1}
			var factory upstream.Factory = direct.Start
			var opens atomic.Int32
			var requests <-chan gossh.NewChannel
			var dst netip.AddrPort
			switch name {
			case "direct", "substitute":
				dst = listen(t, func(c net.Conn) { replyAfterEOF(c) })
				if name == "substitute" {
					u.Transport = "ssh"
					u.Servers = []config.Server{{ID: "one", MaxClientTunnels: 1}}
					factory = func(context.Context, config.Upstream) ([]upstream.Slot, error) {
						return []upstream.Slot{substitute{}}, nil
					}
				}
			case "ssh", "wrapper":
				var sessions <-chan testSession
				u, sessions = localSSH(t, filepath.Join(t.TempDir(), "keys"))
				dst = netip.MustParseAddrPort("[2001:db8::1]:443")
				factory = func(ctx context.Context, group config.Upstream) ([]upstream.Slot, error) {
					slots, err := Start(ctx, group)
					if err != nil {
						return nil, err
					}
					if name == "wrapper" {
						slots[0] = counted{slots[0], &opens}
					}
					session := next(t, sessions)
					if session.err != nil {
						t.Fatal(session.err)
					}
					requests = session.opens
					return slots, nil
				}
			}
			p := openPool(t, u, factory)
			path := waitPath(t, p)
			if path.Direct() != (name == "direct") || (path.Scope().Server == "") != path.Direct() {
				t.Fatal(path.Scope())
			}
			for range 2 {
				release, err := path.Reserve()
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				result := make(chan upstream.Conn, 1)
				go func() {
					c, err := path.Open(ctx, dst, upstream.Client, upstream.NewBudget(1, nil))
					if err != nil {
						t.Error(err)
					}
					result <- c
				}()
				if requests != nil {
					go replyAfterEOF(acceptOpen(t, next(t, requests), dst))
				}
				c := next(t, result)
				if c == nil {
					t.Fatal("no connection")
				}
				reply := exchange(t, c)
				_, second := path.Reserve()
				if string(reply) != "ok" || !errors.Is(second, upstream.ErrQuota) {
					t.Fatal(second)
				}
				c.Close()
				release()
			}
			if name == "wrapper" && opens.Load() != 2 {
				t.Fatal(opens.Load())
			}
		})
	}
}

func TestTransportCancelAndReconnect(t *testing.T) {
	u, sessions := localSSH(t, t.TempDir())
	p := openPool(t, u, Start)
	session := next(t, sessions)
	path := waitPath(t, p)
	dst := netip.MustParseAddrPort("192.0.2.1:80")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	attempt := func(ctx context.Context) {
		_, err := path.Open(ctx, dst, upstream.Client, upstream.NewBudget(1, nil))
		result <- err
	}
	go attempt(ctx)
	pending := next(t, session.opens)
	cancel()
	if err := next(t, result); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	attempt(t.Context())
	if err := next(t, result); !errors.Is(err, upstream.ErrQuota) {
		t.Fatal(err)
	}
	check := func() {
		done := make(chan upstream.Conn, 1)
		go func() {
			c, err := path.Open(t.Context(), dst, upstream.DNS, nil)
			if err != nil {
				t.Error(err)
			}
			done <- c
		}()
		go replyAfterEOF(acceptOpen(t, next(t, session.opens), dst))
		c := next(t, done)
		if c == nil || string(exchange(t, c)) != "ok" {
			t.Fatal("service channel lost")
		}
		c.Close()
	}
	check()
	late := acceptOpen(t, pending, dst)
	if _, err := late.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal(err)
	}
	late.Close()
	await(t, func() bool { return p.Snapshot()[0].PendingClient == 0 })
	for range 3 {
		go attempt(t.Context())
		next(t, session.opens).Reject(gossh.ConnectionFailed, "refused")
		err := next(t, result)
		if err == nil || errors.Is(err, upstream.ErrTransport) {
			t.Fatal(err)
		}
	}
	if _, err := p.Pick("west", upstream.Key{}, nil); err != nil {
		t.Fatal(err)
	}
	go attempt(t.Context())
	next(t, session.opens)
	session.conn.Close()
	if err := next(t, result); !errors.Is(err, upstream.ErrTransport) {
		t.Fatal(err)
	}
	session = next(t, sessions)
	waitPath(t, p)
	check()
}

type pausedSlot struct {
	upstream.Slot
	pause func()
}

func (s pausedSlot) Dial(ctx context.Context, addr netip.AddrPort, epoch uint64) (upstream.Conn, error) {
	s.pause()
	return s.Slot.Dial(ctx, addr, epoch)
}

func TestTransportOutageBeforeDial(t *testing.T) {
	u, sessions := localSSH(t, t.TempDir())
	u.HealthInterval, u.HealthTimeout = 10*time.Millisecond, time.Second
	started, resume := make(chan struct{}), make(chan struct{})
	var slot upstream.Slot
	factory := func(ctx context.Context, cfg config.Upstream) ([]upstream.Slot, error) {
		slots, err := Start(ctx, cfg)
		if err != nil {
			return nil, err
		}
		slot = slots[0]
		slots[0] = pausedSlot{slot, sync.OnceFunc(func() {
			close(started)
			select {
			case <-resume:
			case <-ctx.Done():
			}
		})}
		return slots, nil
	}
	var holdChecks atomic.Bool
	probe := func(context.Context, upstream.Path, string) error {
		if holdChecks.Load() {
			return context.Canceled
		}
		return nil
	}
	p, err := upstream.Start(t.Context(), map[string]config.Upstream{"west": u}, map[string]upstream.Factory{"ssh": factory}, probe)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	first := next(t, sessions)
	path := waitPath(t, p)
	dst := netip.MustParseAddrPort("192.0.2.1:80")
	result := make(chan error, 1)
	open := func(purpose upstream.Purpose, budget *upstream.Budget) {
		c, err := path.Open(t.Context(), dst, purpose, budget)
		if c != nil {
			c.Close()
		}
		result <- err
	}
	go open(upstream.Client, upstream.NewBudget(1, nil))
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("dial not started")
	}
	holdChecks.Store(true)
	first.conn.Close()
	second := next(t, sessions)
	await(t, func() bool { return slot.Connected() && slot.OutageEpoch() == 1 })
	close(resume)
	select {
	case ch := <-second.opens:
		ch.Reject(gossh.ConnectionFailed, "unexpected channel")
		t.Fatal("old admission opened a channel on the new SSH client")
	case err := <-result:
		if !errors.Is(err, upstream.ErrUnavailable) || p.Snapshot()[0].PendingClient != 0 {
			t.Fatal(err, p.Snapshot())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stale dial did not return")
	}
	for _, purpose := range []upstream.Purpose{upstream.DNS, upstream.Check, upstream.Client} {
		var budget *upstream.Budget
		if purpose == upstream.Client {
			holdChecks.Store(false)
			waitPath(t, p)
			budget = upstream.NewBudget(1, nil)
		}
		go open(purpose, budget)
		c := acceptOpen(t, next(t, second.opens), dst)
		if err := next(t, result); err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
}

func TestTransportOutageEpoch(t *testing.T) {
	u, sessions := localSSH(t, t.TempDir())
	u.Servers[0].Transports = 2
	slots, err := Start(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range slots {
		t.Cleanup(func() { s.Close() })
	}
	a, b := slots[0], slots[1]
	first := next(t, sessions)
	next(t, sessions)
	await(t, func() bool { return a.Connected() && b.Connected() })
	first.conn.Close()
	next(t, sessions)
	await(t, func() bool { return a.Connected() && b.Connected() })
	if a.OutageEpoch() != 0 || b.OutageEpoch() != 0 {
		t.Fatal("partial loss counted as an outage")
	}
	a.Close()
	b.Close()
	if a.OutageEpoch() != 1 || b.OutageEpoch() != 1 {
		t.Fatal("full loss did not advance both slots")
	}
}

func TestTransportDirectFamily(t *testing.T) {
	dst := listen(t, func(c net.Conn) { replyAfterEOF(c) })
	for _, family := range []string{"ipv4", "ipv6", "both"} {
		slots, err := direct.Start(t.Context(), config.Upstream{IPFamily: family})
		if err != nil {
			t.Fatal(err)
		}
		s := slots[0]
		c, err := s.Dial(t.Context(), dst, 0)
		if family == "ipv6" {
			if err == nil {
				t.Fatal("ipv6 accepted ipv4")
			}
		} else if err != nil {
			t.Fatal(err)
		} else {
			c.Close()
		}
		s.Close()
		if s.Connected() || s.OutageEpoch() != 0 {
			t.Fatal("direct slot still active or reported an SSH outage")
		}
	}
}

func TestTransportKeyChange(t *testing.T) {
	dir := t.TempDir()
	west, westSessions := localSSH(t, dir)
	east, eastSessions := localSSH(t, dir)
	east.Name = "east"
	west.KeyDirExplicit, east.KeyDirExplicit = true, true
	var wg sync.WaitGroup
	for _, group := range []config.Upstream{west, east} {
		wg.Go(func() {
			slots, err := Start(t.Context(), group)
			if err != nil {
				t.Error(err)
				return
			}
			t.Cleanup(func() { slots[0].Close() })
		})
	}
	wg.Wait()
	for _, sessions := range []<-chan testSession{westSessions, eastSessions} {
		if s := next(t, sessions); s.err != nil {
			t.Fatal(s.err)
		}
	}
	east.Name = "west"
	p := openPool(t, east, Start)
	if next(t, eastSessions).err == nil || p.Snapshot()[0].Healthy {
		t.Fatal("accepted a different key for an existing server")
	}
}

func TestTransportCancelHandshake(t *testing.T) {
	banners := make(chan struct{}, 2)
	closed := make(chan struct{}, 2)
	addr := listen(t, func(c net.Conn) {
		var b [4]byte
		if _, err := io.ReadFull(c, b[:]); err == nil && string(b[:]) == "SSH-" {
			banners <- struct{}{}
		}
		io.Copy(io.Discard, c)
		closed <- struct{}{}
	})
	u := config.Upstream{Name: "west", Transport: "ssh", KeyDir: t.TempDir(),
		Servers: []config.Server{{ID: "one", Address: addr.String(), User: "user", Transports: 2}}}
	p := openPool(t, u, Start)
	next(t, banners)
	next(t, banners)
	p.ForceClose()
	next(t, closed)
	next(t, closed)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := p.Drain(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestTransportKeepalive(t *testing.T) {
	u, sessions := localSSH(t, t.TempDir())
	slots, err := Start(t.Context(), u)
	if err != nil {
		t.Fatal(err)
	}
	s := slots[0].(*slot)
	defer s.Close()
	session := next(t, sessions)
	await(t, s.Connected)
	done := make(chan struct{}, 1)
	client, _ := s.current()
	go func() {
		keepalive(t.Context(), client, 50*time.Millisecond)
		done <- struct{}{}
	}()
	req := next(t, session.reqs)
	if req.Type != "keepalive@openssh.com" || !req.WantReply {
		t.Fatal(req.Type)
	}
	if err := req.Reply(false, nil); err != nil {
		t.Fatal(err)
	}
	// A negative reply is still a reply. Ignore the next request.
	next(t, session.reqs)
	next(t, done)
	if s2 := next(t, sessions); s2.err != nil {
		t.Fatal(s2.err)
	}
	await(t, s.Connected)
	if s.OutageEpoch() != 1 {
		t.Fatal(s.OutageEpoch())
	}
}

func TestTransportHostFingerprint(t *testing.T) {
	// A SHA256 digest of 32 zero bytes encodes to 43 unpadded A's.
	raw := strings.Repeat("A", 43)
	for name, fp := range map[string]string{
		"bad":           "SHA256:bad",
		"empty":         "SHA256:",
		"prefix":        "sha256:" + raw,
		"short":         "SHA256:" + raw[:42],
		"long":          "SHA256:" + raw + "A",
		"padding":       "SHA256:" + raw + "=",
		"alphabet":      "SHA256:" + raw[:42] + "!",
		"trailing bits": "SHA256:" + raw[:42] + "B",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "ssh_known_hosts.west")
			if err := os.WriteFile(path, []byte("# test\none "+fp+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			u, _ := localSSH(t, dir)
			slots, err := Start(t.Context(), u)
			for _, s := range slots {
				s.Close()
			}
			if err == nil || !strings.Contains(err.Error(), "ssh_known_hosts.west:2:") {
				t.Fatalf("expected fingerprint error at line 2, got %v", err)
			}
			if _, err := os.Stat(filepath.Join(dir, "ssh_key")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("started key generation before validating fingerprints")
			}
		})
	}
}

func TestLoadSignerPublicKey(t *testing.T) {
	dir := t.TempDir()
	signer, err := loadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	other, err := loadSigner(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ssh_key.pub")
	pub := string(gossh.MarshalAuthorizedKey(signer.PublicKey()))
	labelled := strings.TrimSuffix(pub, "\n") + " operator@host test key\n"
	for _, tt := range []struct {
		name, input, want string
	}{
		{"comment", labelled, labelled},
		{"other key", string(gossh.MarshalAuthorizedKey(other.PublicKey())), pub},
		{"options", "restrict " + labelled, pub},
		{"two entries", labelled + pub, pub},
		{"invalid first line", "bad\n" + labelled, pub},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tt.input), 0644); err != nil {
				t.Fatal(err)
			}
			if _, err := loadSigner(dir); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Fatalf("unexpected ssh_key.pub after loading %s", tt.name)
			}
		})
	}
}

func TestTransportKeyFiles(t *testing.T) {
	for _, file := range []string{"ssh_key", "ssh_known_hosts", "ssh_known_hosts.west"} {
		t.Run(file, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, file)
			if err := os.WriteFile(path, []byte("bad"), 0600); err != nil {
				t.Fatal(err)
			}
			u, _ := localSSH(t, dir)
			slots, err := Start(t.Context(), u)
			if err == nil {
				for _, s := range slots {
					s.Close()
				}
				t.Fatalf("ignored %s", file)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != "bad" {
				t.Fatal("changed key file", err)
			}
		})
	}
	t.Run("broken symlink", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Symlink("missing", filepath.Join(dir, "ssh_key")); err != nil {
			t.Fatal(err)
		}
		if _, err := loadSigner(dir); err == nil {
			t.Fatal("replaced existing key")
		}
	})
	t.Run("reused key and distinct servers", func(t *testing.T) {
		dir := t.TempDir()
		u, first := localSSH(t, dir)
		other, second := localSSH(t, dir)
		other.Servers[0].ID = "two"
		u.Servers = append(u.Servers, other.Servers[0])
		p := openPool(t, u, Start)
		if next(t, first).err != nil || next(t, second).err != nil {
			t.Fatal("cannot pin both servers")
		}
		p.Close()
		data, err := os.ReadFile(filepath.Join(dir, "ssh_known_hosts.west"))
		if err != nil || bytes.Contains(data, []byte("=")) {
			t.Fatal("expected raw SHA256 fingerprints", err)
		}
		path := filepath.Join(dir, "ssh_key")
		key, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+".pub", []byte("stale"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "ssh_known_hosts"), []byte("old"), 0600); err != nil {
			t.Fatal(err)
		}
		openPool(t, u, Start)
		if next(t, first).err != nil || next(t, second).err != nil {
			t.Fatal("valid pins or derived public key not reused")
		}
		if again, err := os.ReadFile(path); err != nil || !bytes.Equal(key, again) {
			t.Fatal("private key changed", err)
		}
	})
}
