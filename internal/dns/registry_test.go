package dns

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"ssh-gate/internal/config"
	"ssh-gate/internal/upstream"
)

type testPath struct {
	scope   upstream.Scope
	direct  bool
	timeout time.Duration
	dial    func(context.Context, netip.AddrPort, upstream.Purpose) (upstream.Conn, error)
	calls   atomic.Int32
}

func (p *testPath) Scope() upstream.Scope        { return p.scope }
func (p *testPath) Direct() bool                 { return p.direct }
func (p *testPath) Limits() (int, time.Duration) { return 3, p.timeout }
func (*testPath) Reserve() (func(), error)       { panic("service took a client reservation") }
func (p *testPath) Open(ctx context.Context, addr netip.AddrPort, purpose upstream.Purpose, budget *upstream.Budget) (upstream.Conn, error) {
	if budget != nil || purpose == upstream.Client {
		panic("service used client budget")
	}
	p.calls.Add(1)
	if p.dial != nil {
		return p.dial(ctx, addr, purpose)
	}
	if purpose != upstream.DNS {
		return nil, errors.New("expected DNS open")
	}
	return localDial(ctx, addr)
}

func localDial(ctx context.Context, addr netip.AddrPort) (upstream.Conn, error) {
	if !addr.Addr().IsLoopback() {
		return nil, errors.New("only loopback allowed")
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return nil, err
	}
	return c.(*net.TCPConn), nil
}

func dnsPath(group, server string) *testPath {
	return &testPath{scope: upstream.Scope{Resolver: "remote", Group: group, Server: server}, timeout: 3 * time.Second}
}

func readTCPDNSQuery(c net.Conn) (dnsmessage.Message, error) {
	var msg dnsmessage.Message
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return msg, err
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n < 12 {
		return msg, errors.New("short DNS query")
	}
	packet := make([]byte, n)
	if _, err := io.ReadFull(c, packet); err != nil {
		return msg, err
	}
	if err := msg.Unpack(packet); err != nil {
		return msg, err
	}
	if msg.Response || !msg.RecursionDesired || len(msg.Questions) != 1 || msg.Questions[0].Class != dnsmessage.ClassINET {
		return msg, errors.New("bad DNS question")
	}
	return msg, nil
}

func writeTCPDNSAnswer(c net.Conn, msg dnsmessage.Message) error {
	packet, err := msg.Pack()
	if err != nil {
		return err
	}
	_, err = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...))
	return err
}

func tcpDNSAnswer(msg dnsmessage.Message, ttl uint32) dnsmessage.Message {
	msg.Response = true
	q := msg.Questions[0]
	var body dnsmessage.ResourceBody = &dnsmessage.AResource{A: [4]byte{203, 0, 113, 1}}
	if q.Type == dnsmessage.TypeAAAA {
		body = &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::1").As16()}
	}
	msg.Answers = []dnsmessage.Resource{doHRecord(q.Name.String(), ttl, body)}
	return msg
}

func tcpDNSPeer(t *testing.T, serve func(net.Conn)) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var opens atomic.Int64
	var wg sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			opens.Add(1)
			wg.Add(1)
			go func() { defer wg.Done(); defer c.Close(); c.SetDeadline(time.Now().Add(3 * time.Second)); serve(c) }()
		}
	}()
	t.Cleanup(func() { ln.Close(); <-done; wg.Wait() })
	return ln.Addr().String(), &opens
}

func readDoHWireQuery(r *http.Request) (dnsmessage.Message, error) {
	var msg dnsmessage.Message
	query := r.URL.Query()
	if r.Method != http.MethodGet || r.Header.Get("Accept") != "application/dns-message" ||
		len(query) != 1 || len(query["dns"]) != 1 {
		return msg, errors.New("expected a binary DoH GET")
	}
	packet, err := base64.RawURLEncoding.DecodeString(query.Get("dns"))
	if err != nil {
		return msg, err
	}
	if err := msg.Unpack(packet); err != nil {
		return msg, err
	}
	if msg.ID != 0 || msg.Response || !msg.RecursionDesired || len(msg.Questions) != 1 ||
		msg.Questions[0].Class != dnsmessage.ClassINET {
		return msg, errors.New("unexpected DNS question")
	}
	return msg, nil
}

func doHRecord(name string, ttl uint32, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: ttl,
		},
		Body: body,
	}
}

func doHSOA(zone string, ttl, minimum uint32) dnsmessage.Resource {
	return doHRecord(zone, ttl, &dnsmessage.SOAResource{
		NS: dnsmessage.MustNewName("ns.example."), MBox: dnsmessage.MustNewName("hostmaster.example."),
		MinTTL: minimum,
	})
}

func writeDoHWireResponse(t *testing.T, w http.ResponseWriter, msg dnsmessage.Message) {
	t.Helper()
	packet, err := msg.Pack()
	if err != nil {
		t.Errorf("pack DNS response: %v", err)
		http.Error(w, "invalid test response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(packet)
}

func answerPair(t *testing.T, c net.Conn, reply func(dnsmessage.Message) dnsmessage.Message) {
	a, err := readTCPDNSQuery(c)
	if err != nil {
		return
	}
	b, err := readTCPDNSQuery(c)
	if err != nil {
		return
	}
	if a.ID == b.ID || a.Questions[0].Type != dnsmessage.TypeA || b.Questions[0].Type != dnsmessage.TypeAAAA {
		t.Error("expected pipelined A and AAAA with distinct IDs")
		return
	}
	for _, msg := range []dnsmessage.Message{b, a} {
		if err := writeTCPDNSAnswer(c, reply(msg)); err != nil {
			return
		}
	}
}

func TestScope(t *testing.T) {
	addr, _ := tcpDNSPeer(t, func(c net.Conn) {
		answerPair(t, c, func(m dnsmessage.Message) dnsmessage.Message { return tcpDNSAnswer(m, 30) })
	})
	r := New(map[string]config.Resolver{
		"remote": {Type: "tcp", Servers: []string{addr}},
		"local":  {Type: "system"},
	})
	defer r.Close()
	var system atomic.Int32
	r.localLookup = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		system.Add(1)
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	a, b := dnsPath("west", "edge-a"), dnsPath("west", "edge-b")
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 24 {
		for _, p := range []*testPath{a, b} {
			wg.Go(func() {
				<-start
				got, err := r.Lookup(t.Context(), p, "Host.Example.", false)
				if err != nil || len(got) != 2 || got[0].String() != "203.0.113.1" {
					t.Errorf("%v: %v %v", p.Scope(), got, err)
					return
				}
				got[0] = netip.Addr{}
			})
		}
	}
	close(start)
	wg.Wait()
	for _, fresh := range []bool{false, true} {
		got, err := r.Lookup(t.Context(), a, "host.example", fresh)
		if err != nil || len(got) != 2 || !got[0].IsValid() {
			t.Fatal(got, err)
		}
	}
	callsA, callsB, local := a.calls.Load(), b.calls.Load(), system.Load()
	if callsA != 2 || callsB != 1 || local != 0 {
		t.Fatal(callsA, callsB, local)
	}
	other := dnsPath("east", "edge-a")
	if _, err := r.Lookup(t.Context(), other, "host.example", false); err != nil || other.calls.Load() != 1 {
		t.Fatal(err)
	}
	st := r.Snapshot()
	if len(st) != 3 || !st[0].Available || st[0].Resolver != addr || st[0].RTT <= 0 {
		t.Fatal(st)
	}
	st[0].Scope = upstream.Scope{}
	if r.Snapshot()[0].Scope == st[0].Scope {
		t.Fatal("mutable status")
	}
	direct := &testPath{scope: upstream.Scope{Resolver: "local", Group: "lan"}, direct: true}
	got, err := r.Lookup(t.Context(), direct, "host.example", false)
	if err != nil || len(got) != 1 || !got[0].IsLoopback() || system.Load() != 1 {
		t.Fatal(got, err)
	}
}

func replyAs(m dnsmessage.Message, kind string) dnsmessage.Message {
	m.Response = true
	m.Authorities = []dnsmessage.Resource{doHSOA("example.", 30, 10)}
	switch kind {
	case "address":
		return tcpDNSAnswer(m, 30)
	case "zero":
		return tcpDNSAnswer(m, 0)
	case "nodata":
	case "nxdomain":
		m.RCode = dnsmessage.RCodeNameError
	case "servfail":
		m.RCode = dnsmessage.RCodeServerFailure
	case "refused":
		m.RCode = dnsmessage.RCodeRefused
	case "invalid":
		m.Truncated = true
	case "id":
		m.ID++
	case "question":
		m.Questions[0].Name = dnsmessage.MustNewName("forged.example.")
	case "class":
		m.Questions[0].Class = dnsmessage.ClassCHAOS
	default:
		panic(kind)
	}
	return m
}

func TestScopeFamilies(t *testing.T) {
	for _, proto := range []string{"tcp", "doh"} {
		for _, tt := range []struct {
			a, b             string
			n                int
			negative, cached bool
		}{
			{"address", "address", 2, false, true},
			{"address", "zero", 2, false, false},
			{"address", "nodata", 1, false, true},
			{"nodata", "address", 1, false, true},
			{"address", "refused", 1, false, false},
			{"address", "servfail", 1, false, false},
			{"servfail", "address", 1, false, false},
			{"address", "nxdomain", 1, false, false},
			{"nxdomain", "nxdomain", 0, true, true},
			{"nodata", "nodata", 0, true, true},
			{"nodata", "servfail", 0, false, false},
			{"servfail", "nxdomain", 0, false, false},
			{"address", "invalid", 0, false, false},
			{"id", "address", 0, false, false},
			{"address", "question", 0, false, false},
			{"address", "class", 0, false, false},
		} {
			t.Run(proto+"/"+tt.a+"/"+tt.b, func(t *testing.T) {
				reply := func(m dnsmessage.Message) dnsmessage.Message {
					if m.Questions[0].Type == dnsmessage.TypeA {
						return replyAs(m, tt.a)
					}
					return replyAs(m, tt.b)
				}
				var r *Registry
				if proto == "tcp" {
					addr, _ := tcpDNSPeer(t, func(c net.Conn) { answerPair(t, c, reply) })
					r = New(map[string]config.Resolver{"remote": {Type: "tcp", Servers: []string{addr}}})
				} else {
					r = dohServer(t, func(w http.ResponseWriter, req *http.Request) {
						m, err := readDoHWireQuery(req)
						if err != nil {
							t.Error(err)
							return
						}
						writeDoHWireResponse(t, w, reply(m))
					})
				}
				defer r.Close()
				r.localLookup = func(context.Context, string, string) ([]netip.Addr, error) {
					t.Error("SSH used system DNS")
					return nil, errors.New("system DNS unavailable")
				}
				p := dnsPath("west", "exit")
				for range 2 {
					calls := p.calls.Load()
					got, err := r.Lookup(t.Context(), p, "host.example", false)
					if len(got) != tt.n || (err == nil) != (tt.n > 0) || errors.Is(err, ErrNotFound) != tt.negative {
						t.Fatalf("%v %v", got, err)
					}
					if (calls == p.calls.Load()) != (tt.cached && calls > 0) {
						t.Fatalf("calls %d -> %d", calls, p.calls.Load())
					}
				}
			})
		}
	}
}

func dohServer(t *testing.T, handler http.HandlerFunc) *Registry {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Host != "example.com:8443" || req.TLS.ServerName != "example.com" || req.URL.Path != "/custom-query" {
			t.Errorf("wrong DoH host, SNI or path: %q %q %q", req.Host, req.TLS.ServerName, req.URL.Path)
		}
		handler(w, req)
	}))
	t.Cleanup(srv.Close)
	r := New(map[string]config.Resolver{"remote": {Type: "doh", URL: "https://example.com:8443/custom-query", Servers: []string{srv.Listener.Addr().String()}}})
	r.rootCAs = x509.NewCertPool()
	r.rootCAs.AddCert(srv.Certificate())
	return r
}

func TestScopeTTL(t *testing.T) {
	for _, negative := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			r := New(map[string]config.Resolver{"local": {Type: "system", TTL: 30 * time.Second, NegativeTTL: 10 * time.Second}})
			defer r.Close()
			var calls int
			r.localLookup = func(context.Context, string, string) ([]netip.Addr, error) {
				calls++
				if negative {
					return nil, &net.DNSError{IsNotFound: true}
				}
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			p := &testPath{scope: upstream.Scope{Resolver: "local"}, direct: true}
			ttl := 30 * time.Second
			if negative {
				ttl = 10 * time.Second
			}
			for i, wait := range []time.Duration{0, ttl - time.Nanosecond, time.Nanosecond} {
				time.Sleep(wait)
				_, err := r.Lookup(t.Context(), p, "name.example", false)
				if errors.Is(err, ErrNotFound) != negative || calls != 1+i/2 {
					t.Fatal(err, calls)
				}
			}
		})
	}
}

type waitingContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *waitingContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestScopeWaitersAndProbe(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	addr, _ := tcpDNSPeer(t, func(c net.Conn) {
		if first.CompareAndSwap(false, true) {
			close(started)
			<-release
		}
		answerPair(t, c, func(m dnsmessage.Message) dnsmessage.Message { return tcpDNSAnswer(m, 30) })
	})
	r := New(map[string]config.Resolver{"remote": {Type: "tcp", Servers: []string{addr}}})
	defer r.Close()
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	p := dnsPath("west", "exit")
	denied := errors.New("probe connected to the expected target")
	p.dial = func(ctx context.Context, addr netip.AddrPort, purpose upstream.Purpose) (upstream.Conn, error) {
		if purpose == upstream.Check {
			if addr != netip.MustParseAddrPort("203.0.113.1:8443") {
				t.Error(addr)
			}
			return nil, denied
		}
		return localDial(ctx, addr)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	firstDone, secondDone := make(chan error, 1), make(chan error, 1)
	lookup := func(ctx context.Context, done chan<- error) {
		_, err := r.Lookup(ctx, p, "name.example", false)
		done <- err
	}
	go lookup(ctx, firstDone)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("no DNS connection")
	}
	waiting := &waitingContext{Context: t.Context(), waiting: make(chan struct{})}
	go lookup(waiting, secondDone)
	select {
	case <-waiting.waiting:
	case <-time.After(time.Second):
		t.Fatal("second waiter missing")
	}
	cancel()
	if err := <-firstDone; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	probe := upstream.HTTPS(r)
	if err := probe(t.Context(), p, "https://name.example:8443/test"); !errors.Is(err, denied) {
		t.Fatal(err)
	}
	unblock()
	if err := <-secondDone; err != nil || p.calls.Load() != 3 {
		t.Fatal(err, p.calls.Load())
	}
	if err := probe(t.Context(), p, "https://name.example:8443/test"); !errors.Is(err, denied) || p.calls.Load() != 5 {
		t.Fatal(err, p.calls.Load())
	}
}

func TestScopeClose(t *testing.T) {
	started, closed := make(chan struct{}), make(chan struct{})
	addr, _ := tcpDNSPeer(t, func(c net.Conn) {
		if _, err := readTCPDNSQuery(c); err != nil {
			return
		}
		close(started)
		io.Copy(io.Discard, c)
		close(closed)
	})
	r := New(map[string]config.Resolver{"remote": {Type: "tcp", Servers: []string{addr}}})
	defer r.Close()
	p := dnsPath("west", "exit")
	done := make(chan error, 1)
	go func() {
		_, err := r.Lookup(t.Context(), p, "host.example", false)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("no request")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("open DNS channel")
	}
	if _, err := r.Lookup(t.Context(), p, "127.0.0.1", true); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestScopeDeadline(t *testing.T) {
	for _, protocol := range []string{"tcp", "doh"} {
		for _, fresh := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fresh=%v", protocol, fresh), func(t *testing.T) {
				var r *Registry
				if protocol == "tcp" {
					addr, _ := tcpDNSPeer(t, func(c net.Conn) {
						m, err := readTCPDNSQuery(c)
						if err != nil {
							return
						}
						if _, err := readTCPDNSQuery(c); err != nil {
							return
						}
						writeTCPDNSAnswer(c, tcpDNSAnswer(m, 30))
						io.Copy(io.Discard, c)
					})
					r = New(map[string]config.Resolver{"remote": {Type: "tcp", Servers: []string{addr}}})
				} else {
					r = dohServer(t, func(w http.ResponseWriter, req *http.Request) {
						m, err := readDoHWireQuery(req)
						if err != nil {
							t.Error(err)
							return
						}
						if m.Questions[0].Type == dnsmessage.TypeA {
							writeDoHWireResponse(t, w, tcpDNSAnswer(m, 30))
							return
						}
						<-req.Context().Done()
					})
				}
				defer r.Close()
				p := dnsPath("west", "exit")
				ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
				defer cancel()
				got, err := r.Lookup(ctx, p, "host.example", fresh)
				if !errors.Is(err, context.DeadlineExceeded) || len(got) > 0 {
					t.Fatal(got, err)
				}
				got, err = r.Lookup(t.Context(), p, "host.example", fresh)
				if err != nil || len(got) != 1 {
					t.Fatal(got, err)
				}
			})
		}
	}
}

func TestScopePauseAndQuota(t *testing.T) {
	addr, _ := tcpDNSPeer(t, func(c net.Conn) {
		answerPair(t, c, func(m dnsmessage.Message) dnsmessage.Message { return tcpDNSAnswer(m, 30) })
	})
	r := New(map[string]config.Resolver{"remote": {Type: "tcp", Servers: []string{addr}}})
	defer r.Close()
	a, b := dnsPath("west", "edge"), dnsPath("east", "edge")
	blocked := errors.New("open failed")
	a.dial = func(context.Context, netip.AddrPort, upstream.Purpose) (upstream.Conn, error) { return nil, blocked }
	if _, err := r.Lookup(t.Context(), a, "host.example", false); !errors.Is(err, blocked) {
		t.Fatal(err)
	}
	if _, err := r.Lookup(t.Context(), a, "other.example", false); !errors.Is(err, errUnreachable) || a.calls.Load() != 1 {
		t.Fatal(err, a.calls.Load())
	}
	if _, err := r.Lookup(t.Context(), b, "host.example", false); err != nil || b.calls.Load() != 1 {
		t.Fatal(err, b.calls.Load())
	}
	st := r.Snapshot()
	if len(st) != 2 || st[0].Scope != b.Scope() || !st[0].Available || st[1].Scope != a.Scope() || st[1].Available {
		t.Fatal(st)
	}
	a.dial = nil
	if _, err := r.Lookup(t.Context(), a, "host.example", true); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Lookup(t.Context(), a, "host.example", false); err != nil || a.calls.Load() != 3 {
		t.Fatal(err, a.calls.Load())
	}

	for _, proto := range []string{"tcp", "doh"} {
		cfg := config.Resolver{Type: proto, Servers: []string{addr, addr}, URL: "https://dns.example/query"}
		registry := New(map[string]config.Resolver{"remote": cfg})
		defer registry.Close()
		p := dnsPath("busy", "edge")
		p.dial = func(context.Context, netip.AddrPort, upstream.Purpose) (upstream.Conn, error) {
			return nil, upstream.ErrQuota
		}
		for i := 1; i <= 2; i++ {
			if _, err := registry.Lookup(t.Context(), p, "host.example", false); !errors.Is(err, upstream.ErrQuota) || p.calls.Load() != int32(i) {
				t.Fatal(proto, err, p.calls.Load())
			}
		}
	}
}

func TestScopeRetryTCP(t *testing.T) {
	addr, opens := tcpDNSPeer(t, func(c net.Conn) {
		m, err := readTCPDNSQuery(c)
		if err != nil {
			return
		}
		if m.Questions[0].Type == dnsmessage.TypeA {
			if _, err := readTCPDNSQuery(c); err != nil {
				return
			}
		}
		writeTCPDNSAnswer(c, tcpDNSAnswer(m, 10))
	})
	r := New(map[string]config.Resolver{"remote": {Type: "tcp", Servers: []string{addr}}})
	defer r.Close()
	got, err := r.Lookup(t.Context(), dnsPath("west", "exit"), "name.example", false)
	if err != nil || len(got) != 2 || opens.Load() != 2 {
		t.Fatal(got, err, opens.Load())
	}
}

func TestScopeDoHResponse(t *testing.T) {
	for _, tc := range []struct {
		name         string
		count, opens int
	}{
		{"json", 2, 3}, {"jsonFamily", 0, 2}, {"age", 2, 2}, {"redirect", 0, 1}, {"media", 0, 1}, {"second400", 0, 2}, {"second503", 1, 2}, {"timeoutA", 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := dohServer(t, func(w http.ResponseWriter, req *http.Request) {
				switch tc.name {
				case "json", "jsonFamily":
					if req.Header.Get("Accept") == "application/dns-message" {
						w.WriteHeader(http.StatusUnsupportedMediaType)
						return
					}
					if req.Header.Get("Accept") != "application/dns-json" || req.URL.Query().Get("name") != "name.example" {
						t.Error("wrong JSON request")
					}
					w.Header().Set("Content-Type", "application/dns-json")
					typ, ip := 1, "203.0.113.1"
					if req.URL.Query().Get("type") == "AAAA" {
						typ, ip = 28, "2001:db8::1"
					}
					if tc.name == "jsonFamily" {
						ip = "2001:db8::2"
					}
					fmt.Fprintf(w, `{"Status":0,"Answer":[{"Type":%d,"Data":"%s"}]}`, typ, ip)
					return
				case "redirect":
					http.Redirect(w, req, "https://other.invalid/query", http.StatusFound)
					return
				case "media":
					w.Header().Set("Content-Type", "text/html")
					return
				case "age":
					w.Header().Set("Age", "30")
				}
				m, err := readDoHWireQuery(req)
				if err != nil {
					t.Error(err)
					return
				}
				if m.Questions[0].Type == dnsmessage.TypeAAAA {
					switch tc.name {
					case "second400":
						w.WriteHeader(http.StatusBadRequest)
						return
					case "second503":
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
				} else if tc.name == "timeoutA" {
					<-req.Context().Done()
					return
				}
				writeDoHWireResponse(t, w, tcpDNSAnswer(m, 30))
			})
			defer r.Close()
			p := dnsPath("west", "exit")
			p.timeout = 600 * time.Millisecond
			for i := 1; i <= 2; i++ {
				got, err := r.Lookup(t.Context(), p, "name.example", false)
				want := tc.opens * i
				if tc.name == "json" {
					want = tc.opens
				}
				if (err == nil) != (tc.count > 0) || len(got) != tc.count || p.calls.Load() != int32(want) {
					t.Fatalf("answer=%v err=%v opens=%d, want %d", got, err, p.calls.Load(), want)
				}
			}
		})
	}
}

func TestScopeTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("request reached untrusted server") }))
	defer srv.Close()
	addr := srv.Listener.Addr().String()
	r := New(map[string]config.Resolver{"remote": {Type: "doh", URL: "https://example.com/dns-query", Servers: []string{addr}}})
	defer r.Close()
	p := dnsPath("west", "exit")
	if _, err := r.Lookup(t.Context(), p, "name.example", false); !errors.As(err, new(x509.UnknownAuthorityError)) {
		t.Fatal(err)
	}
	p.dial = func(ctx context.Context, target netip.AddrPort, purpose upstream.Purpose) (upstream.Conn, error) {
		if target.String() != addr || purpose != upstream.Check {
			t.Error(target, purpose)
		}
		return localDial(ctx, target)
	}
	probe := upstream.HTTPS(r)
	if err := probe(t.Context(), p, srv.URL); !errors.As(err, new(x509.UnknownAuthorityError)) {
		t.Fatal(err)
	}
	if p.calls.Load() != 2 {
		t.Fatal(p.calls.Load())
	}
}

func TestScopeTLSCancel(t *testing.T) {
	for _, purpose := range []upstream.Purpose{upstream.DNS, upstream.Check} {
		t.Run(fmt.Sprint(purpose), func(t *testing.T) {
			hello, closed := make(chan struct{}), make(chan struct{})
			addr, _ := tcpDNSPeer(t, func(c net.Conn) {
				if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
					return
				}
				close(hello)
				io.Copy(io.Discard, c)
				close(closed)
			})
			r := New(map[string]config.Resolver{"remote": {Type: "doh", URL: "https://example.com/dns-query", Servers: []string{addr}}})
			defer r.Close()
			p := dnsPath("west", "exit")
			p.dial = func(ctx context.Context, target netip.AddrPort, actual upstream.Purpose) (upstream.Conn, error) {
				if actual != purpose {
					t.Error(actual, purpose)
				}
				return localDial(ctx, target)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				if purpose == upstream.Check {
					done <- upstream.HTTPS(r)(ctx, p, "https://"+addr)
				} else {
					_, err := r.Lookup(ctx, p, "name.example", true)
					done <- err
				}
			}()
			select {
			case <-hello:
			case <-time.After(time.Second):
				t.Fatal("no ClientHello")
			}
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			select {
			case <-closed:
			case <-time.After(time.Second):
				t.Fatal("canceled handshake kept the channel open")
			}
		})
	}
}

func TestScopeDoHJSONTrust(t *testing.T) {
	for _, body := range []string{
		`{"Status":0,"Question":[{"Type":1,"Name":"other.example"}],"Answer":[{"Type":1,"Data":"203.0.113.1"}]}`,
		`{"Status":0,"TC":true,"Answer":[{"Type":1,"Data":"203.0.113.1"}]}`,
		`{"Status":0,"Answer":[{"Name":"other.example","Type":1,"Data":"203.0.113.1"}]}`,
	} {
		q := dnsmessage.Question{Name: dnsmessage.MustNewName("name.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
		if a, err := decodeJSON([]byte(body), q, time.Now(), nil); err == nil || len(a.addrs) > 0 {
			t.Error(body, a, err)
		}
	}
}

func TestScopeDoHJSONAlias(t *testing.T) {
	body := `{"Status":0,"Answer":[{"Type":5,"Name":"name.example","Data":"alias.example.","TTL":12},{"Type":1,"Name":"alias.example","Data":"203.0.113.1","TTL":30}]}`
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("name.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	now := time.Now()
	a, err := decodeJSON([]byte(body), q, now, []string{"2"})
	if err != nil || len(a.addrs) != 1 || !a.validUntil.Equal(now.Add(10*time.Second)) {
		t.Error(a, err)
	}
}

func TestScopeInvalidName(t *testing.T) {
	addr, _ := tcpDNSPeer(t, func(c net.Conn) {
		answerPair(t, c, func(m dnsmessage.Message) dnsmessage.Message { return tcpDNSAnswer(m, 30) })
	})
	r := New(map[string]config.Resolver{
		"remote": {Type: "tcp", Servers: []string{addr}},
		"local":  {Type: "system"},
	})
	defer r.Close()
	var local atomic.Int32
	r.localLookup = func(context.Context, string, string) ([]netip.Addr, error) {
		local.Add(1)
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	remote := dnsPath("west", "a")
	direct := &testPath{scope: upstream.Scope{Resolver: "local"}, direct: true}
	for _, p := range []*testPath{remote, direct} {
		for _, host := range []string{"test.example..", "test.example.\u3002", "bad-.test.example", "bad..example"} {
			if got, err := r.Lookup(t.Context(), p, host, false); err == nil {
				t.Errorf("resolved %q on %s: %v", host, p.scope.Resolver, got)
			}
		}
	}
	if remote.calls.Load() != 0 || local.Load() != 0 || len(r.Snapshot()) != 0 {
		t.Fatal("invalid name reached DNS", remote.calls.Load(), local.Load(), r.Snapshot())
	}
}

func TestScopeDirectAbsoluteName(t *testing.T) {
	r := New(map[string]config.Resolver{"local": {Type: "system"}})
	defer r.Close()
	p := &testPath{scope: upstream.Scope{Resolver: "local"}, direct: true}
	names := map[string]netip.Addr{
		"host":  netip.MustParseAddr("192.0.2.1"),
		"host.": netip.MustParseAddr("192.0.2.2"),
	}
	var calls int
	r.localLookup = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		calls++
		return []netip.Addr{names[host]}, nil
	}
	for _, host := range []string{"host.", "host", "host.", "host"} {
		got, err := r.Lookup(t.Context(), p, host, false)
		if err != nil || len(got) != 1 || got[0] != names[host] {
			t.Errorf("lookup %q = %v, %v, want %v", host, got, err, names[host])
		}
	}
	if calls != 2 {
		t.Fatalf("system calls = %d, want 2", calls)
	}
	names["xn--bcher-kva.example."] = netip.MustParseAddr("192.0.2.3")
	got, err := r.Lookup(t.Context(), p, "B\u00dcCHER.example\u3002", false)
	if err != nil || len(got) != 1 || got[0] != names["xn--bcher-kva.example."] {
		t.Fatal(got, err)
	}
}

func TestScopeNXDomainAlias(t *testing.T) {
	for _, format := range []string{"wire", "json"} {
		for _, tc := range []struct {
			ttl, age uint32
			cached   bool
		}{{0, 0, false}, {3, 3, false}, {8, 1, true}} {
			t.Run(fmt.Sprintf("%s/ttl=%d/age=%d", format, tc.ttl, tc.age), func(t *testing.T) {
				r := dohServer(t, func(w http.ResponseWriter, req *http.Request) {
					w.Header().Set("Age", fmt.Sprint(tc.age))
					if format == "json" {
						if req.Header.Get("Accept") == "application/dns-message" {
							w.WriteHeader(http.StatusUnsupportedMediaType)
							return
						}
						w.Header().Set("Content-Type", "application/dns-json")
						fmt.Fprintf(w, `{"Status":3,"Answer":[{"Name":"name.example","Type":5,"Data":"alias.example.","TTL":%d}]}`, tc.ttl)
						return
					}
					m, err := readDoHWireQuery(req)
					if err != nil {
						t.Error(err)
						return
					}
					m = replyAs(m, "nxdomain")
					m.Answers = []dnsmessage.Resource{doHRecord("name.example.", tc.ttl, &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("alias.example.")})}
					writeDoHWireResponse(t, w, m)
				})
				defer r.Close()
				p := dnsPath("west", "exit")
				for _, host := range []string{"Name.Example.", "name.example"} {
					before := p.calls.Load()
					if _, err := r.Lookup(t.Context(), p, host, false); !errors.Is(err, ErrNotFound) {
						t.Fatal(err)
					}
					if (p.calls.Load() == before) != (tc.cached && before > 0) {
						t.Fatalf("unexpected cache result: calls %d -> %d", before, p.calls.Load())
					}
				}
			})
		}
	}
}
