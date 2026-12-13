package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"ssh-gate/internal/auth"
	"ssh-gate/internal/config"
	"ssh-gate/internal/control"
	"ssh-gate/internal/dns"
	"ssh-gate/internal/gateway"
	"ssh-gate/internal/identity"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/monitoring"
	"ssh-gate/internal/session"
	"ssh-gate/internal/upstream"
)

func loopback(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func localPlan(t *testing.T) config.Plan {
	dir := t.TempDir()
	health, h, s := loopback(t), loopback(t), loopback(t)
	defer health.Close()
	defer h.Close()
	defer s.Close()
	return config.Plan{
		StateDir: dir, PKIDir: filepath.Join(dir, "pki"), ControlSocket: filepath.Join(dir, "run", "control.sock"),
		HealthListen: health.Addr().String(),
		Ingresses: map[string]config.Ingress{
			"web":   {Name: "web", Type: "http", Listen: h.Addr().String(), Critical: true},
			"proxy": {Name: "proxy", Type: "socks5", Listen: s.Addr().String(), Critical: true},
		},
		Upstreams: map[string]config.Upstream{"exit": {Name: "exit", Transport: "direct", Resolver: "local"}},
		Resolvers: map[string]config.Resolver{"local": {Name: "local", Type: "system"}},
		Access:    config.Access{Default: "allow"}, Routing: config.Routing{Default: "exit"},
	}
}

type testControl struct {
	done     chan error
	start    chan *Runtime
	closed   atomic.Bool
	loads    atomic.Int32
	provider *auth.Provider
}

func (c *testControl) Provider(string) (*auth.Provider, error) {
	c.loads.Add(1)
	if c.provider != nil {
		return c.provider, nil
	}
	return nil, errors.New("provider load failed")
}
func (c *testControl) Done() <-chan error { return c.done }
func (c *testControl) Close() error {
	if c.closed.Swap(true) {
		return errors.New("double close")
	}
	return nil
}

func fakeDaemon(t *testing.T, log io.Writer) (daemon, *testControl) {
	t.Helper()
	t.Setenv("NOTIFY_SOCKET", "")
	c := &testControl{done: make(chan error, 1), start: make(chan *Runtime, 1)}
	d := newDaemon(slog.New(slog.NewJSONHandler(log, nil)), nil)
	d.open = func(_ context.Context, _ config.Plan, _ *session.Registry, rt control.Runtime) (controlService, error) {
		r := rt.(*Runtime)
		if v := r.View(); v.Ready || v.DNS != nil || v.Upstreams != nil || v.Groups != nil || v.Sessions == nil || v.Connections.Active != nil {
			return nil, fmt.Errorf("published before start: %+v", v)
		}
		c.start <- r
		return c, nil
	}
	return d, c
}

func startDaemon(t *testing.T, d daemon, p config.Plan, c *testControl) (*Runtime, func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	var err error
	go func() { defer close(done); err = d.run(ctx, p) }()
	stop := func() error {
		cancel()
		select {
		case <-done:
			return err
		case <-time.After(9 * time.Second):
			t.Fatal("daemon did not stop")
			return nil
		}
	}
	t.Cleanup(func() { stop() })
	select {
	case r := <-c.start:
		return r, stop
	case <-done:
		t.Fatal("daemon failed before control:", err)
	case <-time.After(5 * time.Second):
		t.Fatal("control did not start")
	}
	return nil, nil
}

func awaitDaemon(t *testing.T, r *Runtime, test func(monitoring.View) bool) {
	t.Helper()
	until := time.Now().Add(4 * time.Second)
	for {
		v := r.View()
		if test(v) {
			return
		}
		if time.Now().After(until) {
			t.Fatalf("timeout: %+v", v)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func checkReleased(t *testing.T, p config.Plan) {
	t.Helper()
	for _, addr := range []string{p.HealthListen, p.Ingresses["web"].Listen, p.Ingresses["proxy"].Listen} {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Error("listener still bound:", addr, err)
			continue
		}
		l.Close()
	}
}

// The local SSH server echoes only direct-tcpip channels. It never dials a destination.
func sshEcho(t *testing.T, p config.Plan) *atomic.Int32 {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &gossh.ServerConfig{PublicKeyCallback: func(gossh.ConnMetadata, gossh.PublicKey) (*gossh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(signer)
	l := loopback(t)
	p.Upstreams["exit"] = config.Upstream{Name: "exit", Transport: "ssh", KeyDir: t.TempDir(),
		Servers: []config.Server{{ID: "one", User: "test", Address: l.Addr().String(), Transports: 1, MaxClientTunnels: 1}}}
	var opens atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		server, chans, requests, err := gossh.NewServerConn(c, cfg)
		if err != nil {
			return
		}
		defer server.Close()
		go gossh.DiscardRequests(requests)
		for ch := range chans {
			opens.Add(1)
			if ch.ChannelType() != "direct-tcpip" {
				ch.Reject(gossh.UnknownChannelType, "unsupported")
				continue
			}
			conn, req, err := ch.Accept()
			if err != nil {
				return
			}
			go gossh.DiscardRequests(req)
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	}()
	t.Cleanup(func() {
		l.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("live SSH connection")
		}
	})
	return &opens
}

func connectHTTP(t *testing.T, addr, target string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "CONNECT"})
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(resp, err)
	}
	return c
}

func TestDaemonSharedSSH(t *testing.T) {
	p := localPlan(t)
	opens := sshEcho(t, p)
	var log bytes.Buffer
	d, c := fakeDaemon(t, &log)
	d.probe = func(*dns.Registry) upstream.Probe { return nil }
	var starts atomic.Int32
	ssh := d.transports["ssh"]
	d.transports["ssh"] = func(ctx context.Context, u config.Upstream) ([]upstream.Slot, error) {
		starts.Add(1)
		return ssh(ctx, u)
	}
	r, stop := startDaemon(t, d, p, c)
	awaitDaemon(t, r, func(v monitoring.View) bool { return v.Ready && v.SSHConnected() })
	client := connectHTTP(t, p.Ingresses["web"].Listen, "192.0.2.1:443")
	if _, err := client.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	var b [2]byte
	if _, err := io.ReadFull(client, b[:]); err != nil || string(b[:]) != "hi" {
		t.Fatal(b, err)
	}
	socks, err := net.DialTimeout("tcp", p.Ingresses["proxy"].Listen, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer socks.Close()
	socks.SetDeadline(time.Now().Add(2 * time.Second))
	// No authentication, CONNECT to 192.0.2.1:443.
	if _, err = socks.Write([]byte{5, 1, 0, 5, 1, 0, 1, 192, 0, 2, 1, 1, 187}); err != nil {
		t.Fatal(err)
	}
	var reply [12]byte
	if _, err = io.ReadFull(socks, reply[:]); err != nil || !bytes.Equal(reply[:4], []byte{5, 0, 5, 1}) {
		t.Fatal(reply, err)
	}
	sources := r.sources.Load()
	g := gateway.New(p.Access, p.Routing, sources.pool, sources.dns, nil)
	_, err = g.Open(t.Context(), gateway.Request{Protocol: "socks5", Ingress: "proxy", Target: gateway.Target{IP: netip.MustParseAddr("192.0.2.1"), Port: 443}})
	v := r.View()
	if !errors.Is(err, upstream.ErrQuota) || starts.Load() != 1 || opens.Load() != 1 ||
		len(v.Connections.Active) != 1 || len(v.Connections.History) != 1 || v.Connections.History[0].Attempts != 0 || v.Upstreams[0].Active != 1 {
		t.Fatal(err, starts.Load(), opens.Load(), v)
	}
	client.Close()
	if err := stop(); err != nil || !c.closed.Load() || r.View().Ready {
		t.Fatal(err, r.View())
	}
	if strings.Contains(log.String(), "192.0.2.1") || !strings.Contains(log.String(), "quota") {
		t.Fatal(log.String())
	}
	checkReleased(t, p)
}

func TestDaemonStartup(t *testing.T) {
	for _, stage := range []string{"control", "monitoring", "pool", "http", "socks5", "startup timeout", "control stopped before bind"} {
		t.Run(stage, func(t *testing.T) {
			d, c := fakeDaemon(t, io.Discard)
			p := localPlan(t)
			bad := errors.New("constructor failed")
			switch stage {
			case "control":
				d.open = func(context.Context, config.Plan, *session.Registry, control.Runtime) (controlService, error) {
					return nil, bad
				}
			case "monitoring":
				p.HealthListen = "invalid"
			case "pool":
				d.transports["direct"] = func(context.Context, config.Upstream) ([]upstream.Slot, error) { return nil, bad }
			case "http", "socks5":
				for name, in := range p.Ingresses {
					if in.Type == stage {
						in.Listen = "invalid"
						p.Ingresses[name] = in
					}
				}
			case "startup timeout":
				d.startTimeout = 25 * time.Millisecond
				d.transports["direct"] = func(ctx context.Context, _ config.Upstream) ([]upstream.Slot, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				}
			case "control stopped before bind":
				c.done <- bad
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			err := d.run(ctx, p)
			if err == nil || ctx.Err() != nil || c.closed.Load() != (stage != "control") {
				t.Fatal(stage, err, ctx.Err(), c.closed.Load())
			}
			if stage == "control stopped before bind" && !errors.Is(err, bad) {
				t.Fatal(err)
			}
			if stage == "startup timeout" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal(err)
			}
			if stage == "monitoring" {
				p.HealthListen = "127.0.0.1:0"
			}
			for name, in := range p.Ingresses {
				if in.Listen == "invalid" {
					in.Listen = "127.0.0.1:0"
					p.Ingresses[name] = in
				}
			}
			checkReleased(t, p)
		})
	}
}

func TestDaemonOptionalVPN(t *testing.T) {
	p := localPlan(t)
	p.Ingresses["office"] = config.Ingress{Name: "office", Type: "ikev2", Authentication: "staff"}
	var log bytes.Buffer
	d, c := fakeDaemon(t, &log)
	r, stop := startDaemon(t, d, p, c)
	awaitDaemon(t, r, func(v monitoring.View) bool {
		for _, s := range v.Groups {
			if s.Name == "office" && s.Phase == "failed" && strings.Contains(s.Reason, "provider load failed") {
				return v.Ready
			}
		}
		return false
	})
	if c.loads.Load() != 4 {
		t.Fatal(c.loads.Load())
	}
	if err := r.StopProvider(t.Context(), "staff"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get("http://" + p.HealthListen + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "restart limit reached") {
		t.Fatal(log.String())
	}
	checkReleased(t, p)
}

func TestDaemonCoreFailure(t *testing.T) {
	for _, stage := range []string{"control", "monitoring", "pool"} {
		t.Run(stage, func(t *testing.T) {
			p := localPlan(t)
			d, c := fakeDaemon(t, io.Discard)
			r, stop := startDaemon(t, d, p, c)
			awaitDaemon(t, r, func(v monitoring.View) bool { return v.Ready })
			switch stage {
			case "control":
				close(c.done)
			case "monitoring":
				r.sources.Load().monitor.ForceClose()
			case "pool":
				r.sources.Load().pool.ForceClose()
			}
			awaitDaemon(t, r, func(v monitoring.View) bool { return c.closed.Load() && !v.Ready })
			if err := stop(); err == nil || !strings.Contains(err.Error(), stage) {
				t.Fatal(stage, err)
			}
			checkReleased(t, p)
		})
	}
}

func TestDaemonCLI(t *testing.T) {
	var out, diag bytes.Buffer
	if code := Main(t.Context(), []string{"internal-offline"}, &out, &diag); code != 1 || strings.Contains(diag.String(), "config.yaml") {
		t.Fatal(code, diag.String())
	}
	path := filepath.Join(t.TempDir(), "invalid.yaml")
	if err := os.WriteFile(path, []byte("unknown: option"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := Main(t.Context(), []string{"--config", path}, &out, &diag); code != 78 {
		t.Fatal(code, diag.String())
	}
	if err := Run(t.Context(), config.Plan{}); err == nil {
		t.Fatal("empty plan started")
	}
}

func TestDaemonSIGTERM(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux control socket")
	}
	if path := os.Getenv("SSH_GATE_TEST_DAEMON"); path != "" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		code := Main(ctx, []string{"--config", path}, os.Stdout, os.Stderr)
		stop()
		os.Exit(code)
	}
	p := localPlan(t)
	path := filepath.Join(p.StateDir, "daemon.yaml")
	cfg := fmt.Sprintf(`storage: {directory: %q}
control: {socket: %q}
health: {listen: %q}
resolvers: {local: {type: system}}
upstreams: {exit: {transport: direct, resolver: local}}
access: {default: allow}
routing: {default: exit}
ingresses:
  web: {type: http, listen: %q}
  proxy: {type: socks5, listen: %q}
`, p.StateDir, p.ControlSocket, p.HealthListen, p.Ingresses["web"].Listen, p.Ingresses["proxy"].Listen)
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	notify := filepath.Join(p.StateDir, "notify.sock")
	l, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: notify, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDaemonSIGTERM$")
	cmd.Env = append(os.Environ(), "SSH_GATE_TEST_DAEMON="+path, "NOTIFY_SOCKET="+notify)
	var diag bytes.Buffer
	cmd.Stderr = &diag
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
			t.Log(diag.String())
		}
	}()
	waitNotify := func(want string) {
		t.Helper()
		l.SetReadDeadline(time.Now().Add(6 * time.Second))
		for {
			var b [4096]byte
			n, err := l.Read(b[:])
			if err != nil {
				t.Fatal(want, err)
			}
			if strings.Contains(string(b[:n]), want) {
				return
			}
			if strings.Contains(string(b[:n]), "READY=1") {
				t.Fatal("duplicate readiness")
			}
		}
	}
	waitNotify("READY=1")
	// This child has our UID. C6 rejects root as a service and C8
	// rejects non-root administrative callers.
	var out, errOut bytes.Buffer
	if code := Main(t.Context(), []string{"--config", path, "status"}, &out, &errOut); code != 1 || out.Len() != 0 || errOut.Len() == 0 {
		t.Fatal(code, out.String(), errOut.String())
	}
	resp, err := http.Get("http://" + p.HealthListen + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	status, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || !bytes.Contains(status, []byte(`"ready":true`)) || !bytes.Contains(status, []byte(`"sessions":0`)) {
		t.Fatal(err, string(status))
	}
	target := loopback(t)
	client := connectHTTP(t, p.Ingresses["web"].Listen, target.Addr().String())
	peer, err := target.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waitNotify("STOPPING=1")
	if err := Run(t.Context(), p); !errors.Is(err, identity.ErrBusy) {
		t.Fatal("owner lock released before drain", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err, diag.String())
	}
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("CONNECT still open", err)
	}
	if _, err := os.Stat(p.ControlSocket); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("socket still present", err)
	}
	checkReleased(t, p)
}

// A partial monitoring start still transfers the listener to the daemon.
func TestDaemonPartialMonitor(t *testing.T) {
	d, c := fakeDaemon(t, io.Discard)
	p := localPlan(t)
	bad := errors.New("after bind")
	d.monitor = func(p config.Plan, view func() monitoring.View) (lifecycle.Instance, error) {
		s, err := monitoring.Start(p, view)
		if err != nil {
			return nil, err
		}
		return s, bad
	}
	if err := d.run(t.Context(), p); !errors.Is(err, bad) || !c.closed.Load() {
		t.Fatal(err)
	}
	checkReleased(t, p)
}

type alternateSlot struct {
	address string
	closes  atomic.Int32
}

func (s *alternateSlot) Server() string      { return "" }
func (s *alternateSlot) Connected() bool     { return s.closes.Load() == 0 }
func (s *alternateSlot) OutageEpoch() uint64 { return 0 }
func (s *alternateSlot) Close() error        { s.closes.Add(1); return nil }
func (s *alternateSlot) Dial(ctx context.Context, _ netip.AddrPort, _ uint64) (upstream.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.address)
	if err != nil {
		return nil, err
	}
	return c.(*net.TCPConn), nil
}

func TestDaemonAlternateTransport(t *testing.T) {
	target := loopback(t)
	slot := &alternateSlot{address: target.Addr().String()}
	p := localPlan(t)
	d, c := fakeDaemon(t, io.Discard)
	var access bytes.Buffer
	d.access = slog.New(slog.NewJSONHandler(&access, nil))
	binding, bound := make(chan struct{}), make(chan struct{})
	d.transports["direct"] = func(ctx context.Context, _ config.Upstream) ([]upstream.Slot, error) {
		close(binding)
		select {
		case <-bound:
			return []upstream.Slot{slot}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	r, stop := startDaemon(t, d, p, c)
	select {
	case <-binding:
	case <-time.After(3 * time.Second):
		t.Fatal("pool did not start")
	}
	if r.Status().(map[string]any)["ready"] != false || r.Upstreams() != nil {
		t.Fatal(r.Status())
	}
	resp, err := http.Get("http://" + p.HealthListen + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 503 {
		t.Fatal("ready before bind", resp.StatusCode)
	}
	close(bound)
	awaitDaemon(t, r, func(v monitoring.View) bool { return v.Ready })
	client := connectHTTP(t, p.Ingresses["web"].Listen, "192.0.2.17:80")
	peer, err := target.Accept()
	if err != nil {
		t.Fatal(err)
	}
	peer.Close()
	client.Close()
	if err := stop(); err != nil || slot.closes.Load() != 1 || !strings.Contains(access.String(), "192.0.2.17") {
		t.Fatal(err, slot.closes.Load(), access.String())
	}
	checkReleased(t, p)
}

func TestDaemonMissingKey(t *testing.T) {
	p := localPlan(t)
	p.PKIDirExplicit = true
	p.Ingresses["office"] = config.Ingress{Name: "office", Type: "ikev2", Authentication: "staff"}
	path := filepath.Join(p.PKIDir, "staff", "server")
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ca.crt", "ike.crt"} {
		if err := os.WriteFile(filepath.Join(path, name), []byte("test certificate contents"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var log bytes.Buffer
	d, c := fakeDaemon(t, &log)
	c.provider = auth.New(config.Provider{Name: "staff", Type: "x509"}, session.NewRegistry())
	r, stop := startDaemon(t, d, p, c)
	awaitDaemon(t, r, func(v monitoring.View) bool {
		for _, s := range v.Groups {
			if s.Name == "office" && s.Phase == "failed" && strings.Contains(s.Reason, "ike.key") {
				return v.Ready
			}
		}
		return false
	})
	if err := stop(); err != nil || c.loads.Load() != 4 || strings.Contains(log.String(), "test certificate contents") {
		t.Fatal(err, c.loads.Load(), log.String())
	}
	checkReleased(t, p)
}

func TestDaemonControlFailureBeforeSignal(t *testing.T) {
	for _, failure := range []error{errors.New("control listener lost"), context.DeadlineExceeded} {
		t.Run(failure.Error(), func(t *testing.T) {
			d, c := fakeDaemon(t, io.Discard)
			p := localPlan(t)
			parent, signal := context.WithCancel(t.Context())
			defer signal()
			open := d.open
			var running context.Context
			d.open = func(ctx context.Context, plan config.Plan, reg *session.Registry, r control.Runtime) (controlService, error) {
				running = ctx
				return open(ctx, plan, reg, r)
			}
			d.monitor = func(plan config.Plan, view func() monitoring.View) (lifecycle.Instance, error) {
				c.done <- failure
				select {
				case <-running.Done():
				case <-time.After(time.Second):
					t.Fatal("control failure did not cancel daemon")
				}
				signal()
				return monitoring.Start(plan, view)
			}
			if err := d.run(parent, p); !errors.Is(err, failure) || !strings.Contains(err.Error(), "control") || !c.closed.Load() {
				t.Fatal("lost control failure", err)
			}
			checkReleased(t, p)
		})
	}
}

func TestDaemonStandaloneRollback(t *testing.T) {
	for _, kind := range []string{"dns", "transparent"} {
		t.Run(kind, func(t *testing.T) {
			d, c := fakeDaemon(t, io.Discard)
			// Reserve TCP and UDP during port selection, then let DNS bind its
			// TCP listener. The occupied UDP port forces a partial rollback.
			l := loopback(t)
			addr := l.Addr().(*net.TCPAddr)
			udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: addr.IP, Port: addr.Port})
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			p := localPlan(t)
			in := config.Ingress{Name: kind, Type: kind, Critical: true, AllowedClients: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
			if kind == "dns" {
				in.Listen = addr.String()
				in.DNSUpstream = "exit"
				l.Close()
			} else {
				// Reject bind even on a host that permits IP_TRANSPARENT.
				in.Listen = fmt.Sprintf("0.0.0.0:%d", addr.Port)
			}
			p.Ingresses[kind] = in
			slot := &alternateSlot{}
			d.transports["direct"] = func(context.Context, config.Upstream) ([]upstream.Slot, error) { return []upstream.Slot{slot}, nil }
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			err = d.run(ctx, p)
			if err == nil || !strings.Contains(err.Error(), kind+": restart limit reached") || !c.closed.Load() || slot.closes.Load() != 1 || ctx.Err() != nil {
				t.Fatal(err, c.closed.Load(), slot.closes.Load())
			}
			if kind == "dns" && (!errors.Is(err, syscall.EADDRINUSE) || !strings.Contains(err.Error(), "udp")) {
				t.Fatal("DNS did not reach UDP bind", err)
			}
			if kind == "transparent" && !errors.Is(err, syscall.EADDRINUSE) && !strings.Contains(err.Error(), "IP_TRANSPARENT") {
				t.Fatal("transparent listener was not attempted", err)
			}
			l.Close()
			rebound, err := net.Listen("tcp4", addr.String())
			if err != nil {
				t.Fatal("partial listener leaked", err)
			}
			rebound.Close()
			checkReleased(t, p)
		})
	}
}
