package transparent

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"ssh-gate/internal/config"
	"ssh-gate/internal/gateway"
	"ssh-gate/internal/session"
	"ssh-gate/internal/upstream"
	"ssh-gate/internal/vpn"
)

var (
	source  = netip.MustParseAddrPort("10.77.0.2:53001")
	dest    = netip.MustParseAddrPort("198.18.1.2:8443")
	pool    = netip.MustParsePrefix("10.77.0.0/24")
	binding = session.Lease{Epoch: 9, IP: source.Addr(), Number: 4}
)

func profile() config.Ingress {
	return config.Ingress{
		Name: "vpn", Type: "transparent", Listen: "0.0.0.0:15001", Pool: pool,
		AllowedClients:     []netip.Prefix{pool},
		DeniedDestinations: []netip.Prefix{netip.MustParsePrefix("198.19.0.0/24")},
	}
}

func testNetworks() ([]netip.Prefix, error) {
	return []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, nil
}

type openFunc func(context.Context, gateway.Request) (gateway.Result, error)

func (f openFunc) Open(ctx context.Context, req gateway.Request) (gateway.Result, error) {
	return f(ctx, req)
}

func TestTransparentStart(t *testing.T) {
	cfg := profile()
	open := openFunc(func(context.Context, gateway.Request) (gateway.Result, error) {
		t.Error("unexpected open")
		return gateway.Result{}, net.ErrClosed
	})
	guard := &testGuard{ctx: t.Context()}
	if _, err := Start(t.Context(), cfg, open, nil); err == nil || !strings.Contains(err.Error(), "guard") {
		t.Fatal("VPN without guard", err)
	}
	cfg.Pool = netip.Prefix{}
	if _, err := Start(t.Context(), cfg, open, guard); err == nil || !strings.Contains(err.Error(), "guard") {
		t.Fatal("standalone with VPN guard", err)
	}
	if _, err := Start(t.Context(), cfg, nil, nil); err == nil {
		t.Fatal("missing opener")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Start(canceled, cfg, open, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	cfg.AllowedClients = nil
	if _, err := Start(t.Context(), cfg, open, nil); err == nil || !strings.Contains(err.Error(), "allowed_clients") {
		t.Fatal("empty client list", err)
	}
	cfg.AllowedClients = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	if _, err := Start(t.Context(), cfg, open, nil); err == nil || !strings.Contains(err.Error(), "allowed_clients") {
		t.Fatal("unrestricted client list", err)
	}
	cfg = profile()
	cfg.Listen = "gateway.example:443"
	if _, err := Start(t.Context(), cfg, open, guard); err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatal("named listener", err)
	}
	cfg = profile()
	cfg.DeniedDestinations = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}
	if _, err := Start(t.Context(), cfg, open, guard); err == nil || !strings.Contains(err.Error(), "denied_destinations") {
		t.Fatal("IPv6 denial on IPv4 listener", err)
	}
}

func TestTransparentSocket(t *testing.T) {
	own, err := interfaceNetworks()
	if err != nil || !contains(own, netip.MustParseAddr("127.0.0.1")) {
		t.Fatal(own, err)
	}
	if runtime.GOOS != "linux" {
		cfg := profile()
		cfg.Pool = netip.Prefix{}
		var open openFunc = func(context.Context, gateway.Request) (gateway.Result, error) {
			return gateway.Result{}, net.ErrClosed
		}
		if _, err := Start(t.Context(), cfg, open, nil); err == nil || !strings.Contains(err.Error(), "IP_TRANSPARENT") {
			t.Fatal("expected unsupported socket error", err)
		}
		return
	}
	ln, err := listen(t.Context(), "127.0.0.1:0")
	if err != nil {
		if !strings.Contains(err.Error(), "set IP_TRANSPARENT") ||
			!errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EACCES) {
			t.Fatal(err)
		}
		t.Log(err)
		return
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
}

type testGuard struct {
	ctx       context.Context
	err       error
	name      string
	acquired  netip.Addr
	lease     session.Lease
	dest      netip.Addr
	when      time.Time
	released  int
	onLookup  func()
	onRelease func()
}

func (*testGuard) OnRelease(func(context.Context) error) func() { return func() {} }

func (g *testGuard) Acquire(ip netip.Addr) (session.ID, session.Principal, session.Lease, context.Context, func(), error) {
	g.acquired = ip
	if g.err != nil {
		return "", session.Principal{}, session.Lease{}, nil, nil, g.err
	}
	return "ike/9/4", session.Principal{Provider: "ca", User: "alice", Device: "phone"}, binding, g.ctx, func() {
		g.released++
		if g.onRelease != nil {
			g.onRelease()
		}
	}, nil
}

func (g *testGuard) Lookup(l session.Lease, dst netip.Addr, when time.Time) string {
	g.lease, g.dest, g.when = l, dst, when
	if g.onLookup != nil {
		g.onLookup()
	}
	return g.name
}

type stream struct {
	src, dst  netip.AddrPort
	input     io.Reader
	output    bytes.Buffer
	reads     int
	deadlines []time.Time
	closed    atomic.Bool
}

func socket(data []byte) *stream {
	return &stream{src: source, dst: dest, input: bytes.NewReader(data)}
}

func (s *stream) Read(p []byte) (int, error) {
	s.reads++
	return s.input.Read(p)
}

func (s *stream) Write(p []byte) (int, error)       { return s.output.Write(p) }
func (s *stream) LocalAddr() net.Addr               { return net.TCPAddrFromAddrPort(s.dst) }
func (s *stream) RemoteAddr() net.Addr              { return net.TCPAddrFromAddrPort(s.src) }
func (s *stream) SetDeadline(time.Time) error       { return nil }
func (s *stream) SetReadDeadline(d time.Time) error { s.deadlines = append(s.deadlines, d); return nil }
func (s *stream) SetWriteDeadline(time.Time) error  { return nil }
func (s *stream) CloseWrite() error                 { return nil }
func (s *stream) Close() error                      { s.closed.Store(true); return nil }

func (s *server) serve(ctx context.Context, client upstream.Conn) {
	if run := s.admit(ctx, client); run != nil {
		run()
	}
}

func TestTransparent(t *testing.T) {
	revoke, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		name, addr string
	}{
		{"operator", "198.19.0.7:443"}, {"own subnet", "192.0.2.7:80"},
		{"private", "192.168.10.8:443"}, {"client pool", "10.77.0.8:443"},
		{"link local", "169.254.169.254:80"}, {"shared", "100.64.0.1:53"},
		{"localhost", "127.0.0.1:8080"}, {"this network", "0.1.2.3:80"},
		{"multicast", "224.0.0.5:443"}, {"reserved", "240.0.0.1:80"},
		{"mapped reserved", "[::ffff:250.0.0.1]:80"}, {"IPv6", "[2001:db8::1]:443"},
		{"zero port", "198.18.1.2:0"},
		{"outside allowed clients", ""}, {"expired", ""}, {"revoked", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := socket([]byte("GET /"))
			g := &testGuard{ctx: t.Context()}
			switch tc.name {
			case "outside allowed clients":
				client.src = netip.MustParseAddrPort("10.99.0.8:1000")
			case "expired":
				g.err = errors.New("expired")
			case "revoked":
				g.ctx = revoke
			default:
				client.dst = netip.MustParseAddrPort(tc.addr)
			}
			opens := 0
			s := server{cfg: profile(), guard: g, networks: testNetworks,
				opener: openFunc(func(context.Context, gateway.Request) (gateway.Result, error) {
					opens++
					return gateway.Result{}, net.ErrClosed
				})}
			s.serve(t.Context(), client)
			reads := client.reads
			if reads != 0 || opens != 0 {
				t.Fatal(reads, opens)
			}
			// A dynamic interface check holds a lease, unlike static denials.
			held := tc.name == "revoked" || tc.name == "own subnet"
			if g.acquired.IsValid() != (tc.name == "expired" || held) || g.released != 0 && !held {
				t.Fatal(g)
			}
			if held && g.released != 1 {
				t.Fatal(g.released)
			}
		})
	}
}

func TestTransparentAdmission(t *testing.T) {
	opens := 0
	s := server{cfg: profile(), networks: testNetworks, opener: openFunc(func(context.Context, gateway.Request) (gateway.Result, error) {
		opens++
		return gateway.Result{}, net.ErrClosed
	})}
	s.cfg.Pool = netip.Prefix{}
	outsider := socket([]byte("GET /"))
	outsider.src = netip.MustParseAddrPort("10.99.0.8:53000")
	s.serve(t.Context(), outsider)
	client := socket([]byte("GET /"))
	s.active.Store(256)
	s.serve(t.Context(), client)
	if outsider.reads != 0 || client.reads != 0 || opens != 0 || s.active.Load() != 256 {
		t.Fatal(outsider.reads, client.reads, opens, s.active.Load())
	}
}

func TestTransparentInterfaceChanges(t *testing.T) {
	cfg := profile()
	cfg.Pool = netip.Prefix{}
	own := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	var snapshotErr error
	calls := 0
	snapshot := func() ([]netip.Prefix, error) {
		calls++
		return own, snapshotErr
	}
	opens := 0
	s := server{cfg: cfg, networks: snapshot, opener: openFunc(func(context.Context, gateway.Request) (gateway.Result, error) {
		opens++
		return gateway.Result{}, net.ErrClosed
	})}
	denied := socket([]byte("GET /"))
	denied.dst = netip.MustParseAddrPort("198.19.0.7:443")
	s.serve(t.Context(), denied)
	if calls != 0 || denied.reads != 0 || opens != 0 {
		t.Fatal("configured denial must precede interface lookup", calls, denied.reads, opens)
	}
	request := func() *stream {
		opens = 0
		client := socket([]byte("GET /"))
		s.serve(t.Context(), client)
		return client
	}
	if c := request(); c.reads == 0 || opens != 1 {
		t.Fatal("public destination refused", c.reads, opens)
	}
	own = []netip.Prefix{netip.MustParsePrefix("198.18.1.0/24")}
	if c := request(); c.reads != 0 || opens != 0 {
		t.Error("new local subnet", c.reads, opens)
	}
	own = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	snapshotErr = errors.New("interface lookup failed")
	if c := request(); c.reads != 0 || opens != 0 {
		t.Error("failed interface lookup", c.reads, opens)
	}
	snapshotErr = nil
	if c := request(); c.reads == 0 || opens != 1 {
		t.Error("interface lookup recovered", c.reads, opens)
	}
	if calls != 4 {
		t.Errorf("got %d interface lookups for 4 clients", calls)
	}
}

func TestTransparentRevokedDuringLookup(t *testing.T) {
	lease, revoke := context.WithCancel(t.Context())
	defer revoke()
	g := &testGuard{ctx: lease, onLookup: revoke}
	s := server{cfg: profile(), guard: g, networks: testNetworks, opener: openFunc(func(context.Context, gateway.Request) (gateway.Result, error) {
		t.Error("opened after lease was revoked")
		return gateway.Result{}, net.ErrClosed
	})}
	s.serve(t.Context(), socket([]byte("GET /")))
	if g.released != 1 || g.when.IsZero() {
		t.Fatal(g)
	}
}

func TestTransparentReuseWhileCheckingInterfaces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		registry := session.NewRegistry()
		old := session.Principal{Provider: "ca", User: "u", Device: "one"}
		next := session.Principal{Provider: "ca", User: "u", Device: "two", Fingerprint: [32]byte{1}}
		registry.Publish("ca", []session.Principal{old, next})
		g := vpn.NewGuard(binding.Epoch, pool, registry)
		if err := g.Bind(binding, "old", old, func(ctx context.Context) error { return g.Release(ctx, binding) }); err != nil {
			t.Fatal(err)
		}
		entered, resume := make(chan struct{}), make(chan struct{})
		s := server{cfg: profile(), guard: g, networks: func() ([]netip.Prefix, error) {
			close(entered)
			<-resume
			return testNetworks()
		}, opener: openFunc(func(_ context.Context, req gateway.Request) (gateway.Result, error) {
			t.Errorf("opened old socket as %s", req.Session)
			return gateway.Result{}, net.ErrClosed
		})}
		client := socket([]byte("GET /"))
		go s.serve(t.Context(), client)
		<-entered
		released := make(chan error, 1)
		go func() { released <- registry.Terminate(t.Context(), "old") }()
		synctest.Wait()
		reused := binding
		reused.Number++
		bind := func() error { return g.Bind(reused, "new", next, func(context.Context) error { return nil }) }
		early := bind() == nil
		if early {
			t.Error("reused address while the accepted socket was checking interfaces")
		}
		close(resume)
		if err := <-released; err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if !early {
			if err := bind(); err != nil {
				t.Fatal(err)
			}
		}
		if client.reads != 0 || !client.closed.Load() || !registry.Valid("new") {
			t.Error("invalid state after reuse", client.reads, client.closed.Load(), registry.List())
		}
	})
}

func vector(data []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
}

func record(payload []byte) []byte {
	return append([]byte{22, 3, 1}, vector(payload)...)
}

func sniExtension(names ...string) []byte {
	var list []byte
	for _, name := range names {
		list = append(list, 0)
		list = append(list, vector([]byte(name))...)
	}
	return append([]byte{0, 0}, vector(vector(list))...)
}

func hello(ech bool, names ...string) []byte {
	ext := sniExtension(names...)
	if ech {
		ext = append(ext, 0xfe, 0x0d, 0, 1, 0)
	}
	return fragmentedHello(ext)
}

// Split both the handshake header and the extension block across records.
func fragmentedHello(ext []byte) []byte {
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0, 0x2f, 1, 0)
	body = append(body, vector(ext)...)
	msg := append([]byte{1, 0}, vector(body)...)
	wire := append(record(msg[:2]), record(msg[2:len(msg)-8])...)
	wire = append(wire, record(msg[len(msg)-8:])...)
	return append(wire, "next record"...)
}

func TestTransparentReplay(t *testing.T) {
	sni := sniExtension("service.example")
	for _, tc := range []struct {
		name              string
		data              []byte
		dns, hint, origin string
		standalone        bool
	}{
		{"SNI first", hello(false, "service.example"), "other.example", "service.example", "sni", false},
		{"ECH with DNS", hello(true, "outer.example"), "dns.example", "dns.example", "dns", false},
		{"ECH ambiguous DNS", hello(true, "outer.example"), "", "", "", false},
		{"two names", hello(false, "a.example", "b.example"), "", "", "", false},
		{"duplicate extension", fragmentedHello(bytes.Repeat(sni, 2)), "", "", "", false},
		{"invalid name", hello(false, "bad..example"), "", "", "", false},
		{"IP literal", hello(false, "203.0.113.1"), "", "", "", false},
		{"standalone SNI", hello(false, "service.example"), "", "service.example", "sni", true},
		{"standalone raw", []byte("GET /index"), "", "", "", true},
		{"short FIN", []byte{22, 3}, "dns.example", "dns.example", "dns", false},
		{"empty FIN", nil, "", "", "", false},
		{"wrong handshake", record([]byte{2, 0, 0, 1, 1}), "", "", "", false},
		{"oversize", []byte{22, 3, 1, 0x40, 1}, "", "", "", false},
		{"bad body", record([]byte{1, 0, 0, 1, 1}), "", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, up := socket(tc.data), socket([]byte("reply"))
			g := &testGuard{ctx: t.Context(), name: tc.dns}
			g.onRelease = func() {
				if !client.closed.Load() || !up.closed.Load() {
					t.Error("lease released before socket close")
				}
			}
			var req gateway.Request
			opens := 0
			s := server{cfg: profile(), guard: g, networks: testNetworks, opener: openFunc(func(_ context.Context, r gateway.Request) (gateway.Result, error) {
				opens++
				req = r
				return gateway.Result{Conn: up}, nil
			})}
			if tc.standalone {
				s.cfg.Pool = netip.Prefix{}
				s.guard = nil
			}
			s.serve(t.Context(), client)
			want := gateway.Target{Fixed: true, IP: dest.Addr(), Port: dest.Port(), Hint: tc.hint, Origin: tc.origin}
			if opens != 1 || req.Target != want || req.Source != source || req.Ingress != "vpn" || req.Protocol != "transparent" {
				t.Fatal(opens, req)
			}
			if !bytes.Equal(up.output.Bytes(), tc.data) || client.output.String() != "reply" {
				t.Fatal(up.output.Bytes(), client.output.String())
			}
			if tc.standalone {
				if req.Principal != nil || req.Session != "" || g.acquired.IsValid() {
					t.Fatal(req, g)
				}
				return
			}
			if req.Principal == nil || req.Principal.User != "alice" || req.Principal.Device != "phone" || req.Session != "ike/9/4" || g.acquired != source.Addr() || g.released != 1 {
				t.Fatal(req, g)
			}
			if tc.origin == "sni" {
				if !g.when.IsZero() {
					t.Error("DNS lookup despite open SNI")
				}
			} else if g.lease != binding || g.dest != dest.Addr() || g.when.IsZero() {
				t.Fatal(g)
			}
		})
	}
}

func TestTransparentSniffBounds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, peer := net.Pipe()
		defer client.Close()
		defer peer.Close()
		go peer.Write([]byte{22, 3})
		start := time.Now()
		name, prefix, err := sniff(client)
		if name != "" || err != nil || !bytes.Equal(prefix, []byte{22, 3}) || time.Since(start) != 500*time.Millisecond {
			t.Fatal(name, prefix, err, time.Since(start))
		}
		go peer.Write([]byte{1})
		var one [1]byte
		if _, err := io.ReadFull(client, one[:]); err != nil || one[0] != 1 {
			t.Fatal(one, err)
		}
	})
	fragment := make([]byte, 1<<14)
	copy(fragment, []byte{1, 1, 1, 1})
	data := bytes.Repeat(record(fragment), 5)
	c := socket(data)
	name, prefix, err := sniff(c)
	if name != "" || err != nil || !bytes.Equal(prefix, data[:64<<10]) || len(c.deadlines) != 2 || !c.deadlines[1].IsZero() {
		t.Fatal(name, len(prefix), c.deadlines, err)
	}
}

// An in-flight operation may need time to finish even after Close returns.
type stalled struct {
	*stream
	closing, finish chan struct{}
	waitRead        bool
	done            atomic.Bool
}

func (s *stalled) Close() error {
	if !s.closed.Swap(true) {
		close(s.closing)
	}
	return nil
}

func (s *stalled) Read(p []byte) (int, error) {
	if !s.waitRead {
		return s.stream.Read(p)
	}
	<-s.closing
	s.done.Store(true)
	return 0, net.ErrClosed
}

func (s *stalled) Write(p []byte) (int, error) {
	<-s.closing
	<-s.finish
	s.done.Store(true)
	return 0, net.ErrClosed
}

func TestTransparentCancel(t *testing.T) {
	for _, stage := range []string{"sniff", "open", "copy", "force"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				live, force := context.WithCancel(t.Context())
				defer force()
				lease, revoke := context.WithCancel(t.Context())
				defer revoke()
				client := &stalled{stream: socket([]byte("request")), closing: make(chan struct{}), waitRead: stage == "sniff"}
				up := &stalled{stream: socket(nil), closing: make(chan struct{}), finish: make(chan struct{})}
				g := &testGuard{ctx: lease}
				g.onRelease = func() {
					if !client.closed.Load() || stage != "sniff" && !up.closed.Load() {
						t.Error("early release before socket close")
					}
					if stage == "sniff" && !client.done.Load() || (stage == "copy" || stage == "force") && !up.done.Load() {
						t.Error("early release during I/O")
					}
				}
				opened := false
				s := server{cfg: profile(), guard: g, networks: testNetworks, opener: openFunc(func(ctx context.Context, _ gateway.Request) (gateway.Result, error) {
					opened = true
					if stage == "open" {
						<-ctx.Done()
					}
					return gateway.Result{Conn: up}, nil
				})}
				go s.serve(live, client)
				synctest.Wait()
				if g.released != 0 || opened != (stage != "sniff") {
					t.Fatal(g, opened)
				}
				if stage == "force" {
					force()
				} else {
					revoke()
				}
				synctest.Wait()
				if stage == "copy" || stage == "force" {
					if !client.closed.Load() || !up.closed.Load() || g.released != 0 {
						t.Fatal("cancel did not close both sockets before waiting", g)
					}
					close(up.finish)
					synctest.Wait()
				}
				if g.released != 1 || opened != (stage != "sniff") {
					t.Fatal(g, opened)
				}
			})
		})
	}
}
