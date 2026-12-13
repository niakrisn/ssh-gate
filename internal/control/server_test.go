package control

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ssh-gate/internal/pki"
	"ssh-gate/internal/session"
)

type backend struct {
	calls atomic.Int32
	apply func(context.Context, pki.Change) (pki.Record, error)
}

func (b *backend) Status() any                              { b.calls.Add(1); return "ready" }
func (b *backend) Upstreams() any                           { b.calls.Add(1); return []string{"direct"} }
func (*backend) StopProvider(context.Context, string) error { panic("unexpected stop") }
func (b *backend) List(_ context.Context, provider string) ([]pki.Record, error) {
	b.calls.Add(1)
	return []pki.Record{{Change: pki.Change{Device: pki.Device{Provider: provider}}}}, nil
}
func (b *backend) Apply(ctx context.Context, change pki.Change) (pki.Record, error) {
	b.calls.Add(1)
	return b.apply(ctx, change)
}

func socketPath(t *testing.T) string {
	t.Helper()
	// Keep the socket name below the Unix path limit on macOS.
	dir, err := os.MkdirTemp("/tmp", "c6-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "run", "control.sock")
}

func trusted(net.Conn) error        { return nil }
func root(net.Conn) (uint32, error) { return 0, nil }

func TestControlScope(t *testing.T) {
	b := &backend{}
	reg := session.NewRegistry()
	path := socketPath(t)
	reg.SetPermissions("company", []string{"admin"}, nil)
	reg.Publish("company", []session.Principal{{Provider: "company", User: "admin", Device: "phone"}})
	admin, ok := reg.Lookup("company", [32]byte{})
	if !ok || !admin.Admin {
		t.Fatal("missing VPN administrator")
	}
	if err := reg.Register("vpn", admin, func(context.Context) error {
		b.calls.Add(1)
		reg.End("vpn")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var uid atomic.Uint32
	uid.Store(1000)
	s, err := serve(path, b, reg, b, func(net.Conn) (uint32, error) {
		return uid.Load(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, req := range []Request{
		{Command: "status"},
		{Command: "upstreams list"},
		{Command: "sessions list"},
		{Command: "sessions terminate", Session: "vpn"},
		{Command: "pki list", Provider: "company"},
		{Command: "pki apply", Change: &pki.Change{Device: pki.Device{Provider: "company"}}},
	} {
		denied, err := call(t.Context(), path, req, trusted)
		if err != nil || denied.Code != 403 || b.calls.Load() != 0 || !reg.Valid("vpn") {
			t.Fatalf("unauthorized control %q: %+v, %v", req.Command, denied, err)
		}
	}
	uid.Store(0)
	got, err := call(t.Context(), path, Request{Command: "status"}, trusted)
	if err != nil || got.Code != 200 || string(got.Result) != `"ready"` || b.calls.Load() != 1 {
		t.Fatalf("status: %+v, %v", got, err)
	}
}

func TestPlatform(t *testing.T) {
	b := &backend{}
	path := socketPath(t)
	s, err := Serve(path, b, session.NewRegistry(), b)
	if runtime.GOOS != "linux" {
		if err == nil {
			s.Close()
			t.Fatal("unverified server")
		}
		if _, err := Call(t.Context(), path, Request{Command: "status"}); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected unsupported client: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, err := call(t.Context(), path, Request{Command: "status"}, trusted)
	if err != nil || (got.Code == 200) != (os.Geteuid() == 0) {
		t.Fatalf("peer UID %d: %+v, %v", os.Geteuid(), got, err)
	}
	if os.Geteuid() == 0 {
		if _, err := Call(t.Context(), path, Request{Command: "status"}); err == nil || b.calls.Load() != 1 {
			t.Fatalf("client trusted a root server: %v", err)
		}
	}
	if _, err := Call(t.Context(), path+".absent", Request{Command: "status"}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lost offline error: %v", err)
	}
}

func TestCommandResults(t *testing.T) {
	path := socketPath(t)
	reg := session.NewRegistry()
	p := session.Principal{Provider: "company", User: "user", Device: "tablet"}
	reg.Publish("company", []session.Principal{p})
	if err := reg.Register("a", p, func(context.Context) error { reg.End("a"); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("b", p, func(context.Context) error { return errors.New("stop failed") }); err != nil {
		t.Fatal(err)
	}
	b := &backend{apply: func(ctx context.Context, c pki.Change) (pki.Record, error) {
		record := pki.Record{Change: c, Generation: 2}
		switch c.ID {
		case "stale":
			return pki.Record{}, pki.ErrConflict
		case "partial":
			return record, errors.New("commit without confirmation")
		}
		return record, nil
	}}
	s, err := serve(path, b, reg, b, root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	check := func(req Request, code int) json.RawMessage {
		t.Helper()
		got, err := call(t.Context(), path, req, trusted)
		if err != nil || got.Code != code || (got.Error == "") != (code == 200) {
			t.Fatalf("request %+v: want %d, got %+v %v", req, code, got, err)
		}
		return got.Result
	}
	if got := check(Request{Command: "upstreams list"}, 200); string(got) != `["direct"]` {
		t.Fatalf("upstreams: %s", got)
	}
	check(Request{Command: "sessions terminate", Session: "a"}, 200)
	check(Request{Command: "sessions terminate", Session: "b"}, 503)
	if got := check(Request{Command: "sessions list"}, 200); string(got) != `["b"]` {
		t.Fatalf("sessions: %s", got)
	}
	var list []pki.Record
	data := check(Request{Command: "pki list", Provider: "company"}, 200)
	if json.Unmarshal(data, &list) != nil || len(list) != 1 || list[0].Device.Provider != "company" {
		t.Fatalf("list: %s", data)
	}
	c := pki.Change{ID: "first", Action: "issue", Device: pki.Device{Provider: "company", User: "user", Name: "phone"}, DER: []byte("public")}
	req := Request{Command: "pki apply", Change: &c}
	data = check(req, 200)
	var rec pki.Record
	if json.Unmarshal(data, &rec) != nil || rec.Generation != 2 || !c.Equal(rec.Change) {
		t.Fatalf("result: %s", data)
	}
	c.ID = "stale"
	check(req, 409)
	c.ID = "partial"
	if got := check(req, 503); string(got) != "null" {
		t.Fatalf("unconfirmed result: %s", got)
	}
	for _, invalid := range []Request{
		{Command: "sessions terminate"}, {Command: "pki list"}, {Command: "pki apply"},
		{Command: "pki apply", Provider: "external", Change: &c}, {Command: "other"},
	} {
		check(invalid, 400)
	}
	if b.calls.Load() != 5 {
		t.Fatalf("unexpected calls: %d", b.calls.Load())
	}
}

func TestApplyDisconnect(t *testing.T) {
	path := socketPath(t)
	started := make(chan context.Context, 1)
	release := make(chan struct{})
	finished := make(chan error, 1)
	b := &backend{apply: func(ctx context.Context, change pki.Change) (pki.Record, error) {
		started <- ctx
		<-release
		finished <- ctx.Err()
		return pki.Record{Change: change}, nil
	}}
	s, err := serve(path, b, session.NewRegistry(), b, root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	defer close(release)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client := make(chan error, 1)
	go func() {
		req := Request{Command: "pki apply", Change: &pki.Change{ID: "first", Device: pki.Device{Provider: "company"}}}
		_, err := call(ctx, path, req, trusted)
		client <- err
	}()
	select {
	case op := <-started:
		deadline, ok := op.Deadline()
		if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 30*time.Second {
			t.Fatal("missing operation timeout")
		}
	case err := <-client:
		t.Fatalf("early return: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("apply did not start")
	}
	cancel()
	if err := <-client; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	if err := <-s.Done(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-closed:
		t.Fatalf("close returned during apply: %v", err)
	default:
	}
	release <- struct{}{}
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-finished:
		if err != nil {
			t.Fatalf("canceled after disconnect: %v", err)
		}
	default:
		t.Fatal("apply still running")
	}
}

func TestSocketProtection(t *testing.T) {
	b := &backend{}
	t.Run("symlink before parent", func(t *testing.T) {
		dir := filepath.Dir(socketPath(t))
		public := filepath.Join(dir, "public")
		child := filepath.Join(public, "child")
		if err := os.MkdirAll(child, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(public, 0755); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "alias")
		if err := os.Symlink(child, link); err != nil {
			t.Fatal(err)
		}
		// Dir resolves to dir, but the kernel resolves this path under public.
		path := link + "/../control.sock"
		if s, err := serve(path, b, session.NewRegistry(), b, root); err == nil {
			s.Close()
			t.Error("server accepted an ambiguous socket path")
		}
		ln, err := net.Listen("unix", filepath.Join(public, "control.sock"))
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		reached := errors.New("client connected to the public socket")
		_, err = call(t.Context(), path, Request{Command: "status"}, func(net.Conn) error { return reached })
		if err == nil || errors.Is(err, reached) || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("client accepted an ambiguous socket path: %v", err)
		}
	})
	path := socketPath(t)
	dir := filepath.Dir(path)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	start := func() (*Server, error) { return serve(path, b, session.NewRegistry(), b, root) }
	mode := func(name string, want os.FileMode) {
		t.Helper()
		info, err := os.Lstat(name)
		if err != nil || info.Mode() != want {
			t.Fatalf("bad mode: %s %v %v", name, info, err)
		}
	}
	if s, err := start(); err == nil {
		s.Close()
		t.Fatal("public directory accepted")
	}
	mode(dir, os.ModeDir|0755)
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if s, err := start(); err == nil {
		s.Close()
		t.Fatal("existing file replaced")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "existing" {
		t.Fatal("file changed")
	}
	path += ".stale"
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := start()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	mode(path, os.ModeSocket|0600)
	if second, err := start(); err == nil {
		second.Close()
		t.Fatal("live socket replaced")
	} else if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket after close: %v", err)
	}
}

func TestControlFrame(t *testing.T) {
	b := &backend{}
	h := &handler{rt: b, reg: session.NewRegistry(), ops: b}
	for _, tc := range []struct {
		method, path, body string
		code               int
	}{
		{"GET", endpoint, "", 405},
		{"POST", "/other", "", 404},
		{"POST", endpoint, `{"Command":"status","Admin":true}`, 400},
		{"POST", endpoint, `{"Command":"status"}{}`, 400},
		{"POST", endpoint, `{"Command":"status"}` + strings.Repeat(" ", maxRequest), 413},
	} {
		ctx := context.WithValue(t.Context(), rootKey{}, true)
		req := httptest.NewRequestWithContext(ctx, tc.method, tc.path, strings.NewReader(tc.body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.code || b.calls.Load() != 0 {
			t.Fatalf("got %d for %s %s, want %d", rec.Code, tc.method, tc.path, tc.code)
		}
	}
}

type largeRegistry struct {
	*backend
}

func (*largeRegistry) List(_ context.Context, provider string) ([]pki.Record, error) {
	// Together the unrelated certificates exceed the response limit.
	der := make([]byte, 4096)
	records := make([]pki.Record, maxResponse/len(der))
	for i := range records {
		records[i].Device = pki.Device{Provider: provider, User: "user" + strconv.Itoa(i), Name: "phone"}
		records[i].DER = der
	}
	records[0].Device = pki.Device{Provider: provider, User: "alice", Name: "tablet"}
	return append(records, pki.Record{Change: pki.Change{
		Device: pki.Device{Provider: provider, User: "alice", Name: "phone"}, ID: "first",
	}, Generation: 1}), nil
}

func TestControlDeviceList(t *testing.T) {
	h := &handler{rt: &backend{}, ops: &largeRegistry{}}
	query := func(body string, code int) []pki.Record {
		t.Helper()
		ctx := context.WithValue(t.Context(), rootKey{}, true)
		req := httptest.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var reply Response
		if rec.Code != code || json.Unmarshal(rec.Body.Bytes(), &reply) != nil || reply.Code != code {
			t.Fatalf("device list: want %d, got %d", code, rec.Code)
		}
		var records []pki.Record
		if err := json.Unmarshal(reply.Result, &records); err != nil {
			t.Fatal(err)
		}
		return records
	}
	const prefix = `{"Command":"pki list","Provider":"company","Device":`
	records := query(prefix+`{"Provider":"company","User":"alice","Name":"phone"}}`, 200)
	if len(records) != 1 || records[0].ID != "first" {
		t.Fatal("expected only the selected device")
	}
	if len(query(prefix+`{"Provider":"company","User":"bob","Name":"phone"}}`, 200)) != 0 {
		t.Fatal("missing device should have no records")
	}
	query(prefix+`{"Provider":"external","User":"alice","Name":"phone"}}`, 400)
	query(prefix+`{"Provider":"company","Name":"phone"}}`, 400)
	query(`{"Command":"status","Device":{"Provider":"company","User":"alice","Name":"phone"}}`, 400)
}

func TestUnverifiedPeers(t *testing.T) {
	b := &backend{}
	path := socketPath(t)
	failure := errors.New("cannot identify peer")
	s, err := serve(path, b, session.NewRegistry(), b, func(net.Conn) (uint32, error) { return 0, failure })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	req := Request{Command: "status"}
	got, err := call(t.Context(), path, req, trusted)
	if err != nil || got.Code != 403 {
		t.Fatalf("accepted unknown caller: %+v %v", got, err)
	}
	if _, err := call(t.Context(), path, req, func(net.Conn) error { return failure }); !errors.Is(err, failure) {
		t.Fatalf("accepted unknown server: %v", err)
	}
	if b.calls.Load() != 0 {
		t.Fatal("unexpected command")
	}
}
