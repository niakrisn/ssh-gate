//go:build linux

package identity

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"ssh-gate/internal/auth"
	"ssh-gate/internal/config"
	"ssh-gate/internal/pki"
	"ssh-gate/internal/session"
)

type ownerRuntime struct{}

func (ownerRuntime) Status() any                                { return nil }
func (ownerRuntime) Upstreams() any                             { return nil }
func (ownerRuntime) StopProvider(context.Context, string) error { return nil }

func ownerPlan(dir string) config.Plan {
	return config.Plan{StateDir: filepath.Join(dir, "state"), PKIDir: filepath.Join(dir, "pki"),
		ControlSocket: filepath.Join(dir, "run", "control.sock")}
}

func TestOwnerExclusion(t *testing.T) {
	if dir := os.Getenv("SSH_GATE_TEST_OWNER_DIR"); dir != "" {
		s, err := Open(t.Context(), ownerPlan(dir), session.NewRegistry(), ownerRuntime{})
		if os.Getenv("SSH_GATE_TEST_OWNER_BUSY") == "true" {
			if !errors.Is(err, ErrBusy) {
				t.Fatalf("second writer: %v", err)
			}
		} else if err != nil {
			t.Fatal(err)
		} else {
			// Exit after a committed revocation, before any graceful close.
			issue := newCutover(t).change(t, "phone", "first", 0)
			if _, err := s.coord.store.Apply(t.Context(), issue); err != nil {
				t.Fatal(err)
			}
			if _, err := s.coord.store.Apply(t.Context(), pki.Change{
				ID: "stop", Action: "revoke", Device: issue.Device, Expected: 1,
			}); err != nil {
				t.Fatal(err)
			}
		}
		// Exit without closing the service. Only the kernel releases the lock.
		runtime.KeepAlive(s)
		return
	}
	dir := t.TempDir()
	p := ownerPlan(dir)
	child := func(busy string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestOwnerExclusion$")
		cmd.Env = append(os.Environ(), "SSH_GATE_TEST_OWNER_DIR="+dir, "SSH_GATE_TEST_OWNER_BUSY="+busy)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("child: %v\n%s", err, out)
		}
	}

	// Hold the actual lock before a database or socket exists.
	state := filepath.Join(p.StateDir, "identity")
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(state, "owner.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	child("true")
	files, err := os.ReadDir(state)
	if err != nil || len(files) != 1 || files[0].Name() != "owner.lock" {
		t.Fatalf("second writer changed state: %v %v", files, err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	child("false")
	for path, mode := range map[string]os.FileMode{
		filepath.Join(state, "state.db"): 0600, filepath.Dir(p.ControlSocket): os.ModeDir | 0700,
		p.ControlSocket: os.ModeSocket | 0600,
	} {
		info, err := os.Lstat(path)
		if err != nil || info.Mode() != mode {
			t.Fatalf("after crash: %s: %v %v", path, info, err)
		}
	}

	s, err := Open(t.Context(), p, session.NewRegistry(), ownerRuntime{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if records, err := s.coord.store.List(t.Context(), "company"); err != nil || len(records) != 1 || !records[0].Revoked {
		t.Fatalf("lost committed revocation after crash: %v", err)
	}
	if err := s.server.Close(); err != nil {
		t.Fatal(err)
	}
	if err, ok := <-s.Done(); !ok || err != nil {
		t.Fatalf("control completion: %v %v", err, ok)
	}
	if _, err := os.Lstat(p.ControlSocket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("control still reachable: %v", err)
	}
	child("true")
	if _, err := openOwnedStore(p.StateDir); !errors.Is(err, ErrBusy) {
		t.Fatalf("offline writer with closed socket: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := openOwnedStore(p.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := Open(t.Context(), p, session.NewRegistry(), ownerRuntime{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("daemon started during offline write: %v", err)
	}
}

func TestOwnerMissingState(t *testing.T) {
	issue := newCutover(t).change(t, "phone", "first", 0)
	revoke := pki.Change{ID: "stop", Action: "revoke", Device: issue.Device, Expected: 1}
	for _, file := range []string{"state.db", "owner.lock"} {
		t.Run(file, func(t *testing.T) {
			p := ownerPlan(t.TempDir())
			db, err := openOwnedStore(p.StateDir)
			if err != nil {
				t.Fatal(err)
			}
			for _, ch := range []pki.Change{issue, revoke} {
				if _, err := db.Apply(t.Context(), ch); err != nil {
					t.Fatal(err)
				}
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(p.StateDir, "identity", file)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if next, err := openOwnedStore(p.StateDir); err == nil {
					defer next.Close()
					if _, err := next.Apply(t.Context(), issue); err != nil {
						t.Fatal(err)
					}
					records, err := next.List(t.Context(), "company")
					if err == nil && len(records) == 1 && !records[0].Revoked {
						t.Fatal("replay restored a revoked certificate")
					}
					t.Fatal("opened registry with missing ownership state")
				} else if errors.Is(err, ErrBusy) {
					t.Fatalf("leaked owner lock: %v", err)
				}
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("recreated %s: %v", file, err)
				}
			}
		})
	}
}

func TestOwnerUnlinkedLock(t *testing.T) {
	p := ownerPlan(t.TempDir())
	s, err := Open(t.Context(), p, session.NewRegistry(), ownerRuntime{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.server.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(p.StateDir, "identity", "owner.lock")
	marker, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	checkBusy := func() {
		t.Helper()
		if second, err := openOwnedStore(p.StateDir); !errors.Is(err, ErrBusy) {
			if second != nil {
				second.Close()
			}
			t.Fatalf("offline writer bypassed live owner: %v", err)
		}
	}
	checkBusy()
	if err := os.WriteFile(path, marker, 0600); err != nil {
		t.Fatal(err)
	}
	checkBusy()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{nil, []byte("damaged")} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if second, err := openOwnedStore(p.StateDir); err == nil {
			second.Close()
			t.Fatal("damaged owner marker accepted")
		}
	}
}

func openFailedProvider(t *testing.T) (*Service, *cutoverFixture, pki.Change) {
	t.Helper()
	p := ownerPlan(t.TempDir())
	p.Providers = map[string]config.Provider{
		"company": {Name: "company", Type: "x509", Organization: "Acme", Domain: "example.test", Admins: []string{"alice"}},
		"other":   {Name: "other", Type: "x509"},
	}
	// The provider has a device but cannot load its CA.
	fixture := newCutover(t)
	ch := fixture.change(t, "phone", "issue", 0)
	db, err := openOwnedStore(p.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Apply(t.Context(), ch); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	reg := session.NewRegistry()
	old := cutoverPrincipal(ch)
	reg.Publish("company", []session.Principal{old})
	s, err := Open(t.Context(), p, reg, ownerRuntime{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if reg.Allowed(old) {
		t.Fatal("startup kept unverified admission")
	}
	return s, fixture, ch
}

func TestOwnerExclusionProviderFailure(t *testing.T) {
	s, fixture, ch := openFailedProvider(t)
	reg, p := s.coord.reg, s.coord.plan
	for _, name := range []string{"company", "unknown"} {
		if provider, err := s.Provider(name); err == nil || provider != nil {
			t.Fatalf("accepted %s", name)
		}
	}
	other, err := s.Provider("other")
	if err != nil || other == nil {
		t.Fatalf("other provider unavailable: %v", err)
	}
	conn, err := net.Dial("unix", p.ControlSocket)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if _, err := os.Lstat(p.PKIDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("created PKI files: %v", err)
	}

	// Parallel retries must share one successful read and leave "other" ready.
	loading, resume := make(chan struct{}), make(chan struct{})
	loads := 0
	s.coord.loadAuthority = func(config.Plan, string) (*x509.Certificate, error) {
		loads++
		if loads == 1 {
			close(loading)
			<-resume
		}
		return fixture.ca, nil
	}
	retried := make(chan error, 2)
	retry := func() {
		_, err := s.Provider("company")
		retried <- err
	}
	go retry()
	select {
	case <-loading:
	case err := <-retried:
		t.Fatalf("no recovery attempt: %v", err)
	}
	go retry()
	available := make(chan error, 1)
	go func() {
		_, err := s.Provider("other")
		available <- err
	}()
	select {
	case err := <-available:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(2 * time.Second):
		t.Error("recovery blocked another provider")
	}
	close(resume)
	for range 2 {
		if err := <-retried; err != nil {
			t.Error(err)
		}
	}
	company, err := s.Provider("company")
	if err != nil {
		t.Fatal(err)
	}
	if loads != 1 {
		t.Fatalf("CA loaded %d times after recovery, want 1", loads)
	}
	cert := &x509.Certificate{Raw: ch.DER}
	if principal, err := company.Verify(cert); err != nil || !principal.Admin || !reg.Allowed(principal) {
		t.Fatalf("provider did not recover: %v %v", principal, err)
	}
	if _, err := other.Verify(cert); err == nil {
		t.Fatal("foreign device admitted")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := company.Verify(cert); err == nil {
		t.Fatal("stale admission after losing ownership")
	}
	if _, err := s.Provider("other"); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("provider after shutdown: %v", err)
	}
}

func TestOwnerExclusionFailedRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newCutover(t)
		ch := f.change(t, "phone", "issue", 0)
		if _, err := f.store.Store.Apply(t.Context(), ch); err != nil {
			t.Fatal(err)
		}
		entry := &serviceProvider{provider: auth.New(f.coord.plan.Providers["company"], f.reg), retry: true}
		s := &Service{coord: f.coord, retryCtx: t.Context(), providers: map[string]*serviceProvider{"company": entry}}
		loads := 0
		f.store.list = func(ctx context.Context, _ string) ([]pki.Record, error) {
			loads++
			<-ctx.Done()
			return nil, ctx.Err()
		}
		start := time.Now()
		results := make(chan error, 4)
		for range cap(results) {
			go func() {
				_, err := s.Provider("company")
				results <- err
			}()
		}
		for range cap(results) {
			if err := <-results; !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("unexpected retry result: %v", err)
			}
		}
		if elapsed := time.Since(start); loads != 1 || elapsed > 25*time.Second {
			t.Fatalf("failed retries: %d reads in %v", loads, elapsed)
		}
		f.store.list = nil
		if _, err := s.Provider("company"); err != nil || !f.reg.Allowed(cutoverPrincipal(ch)) {
			t.Fatalf("recovery after shared failure: %v", err)
		}
	})
}

func TestOwnerExclusionCloseDuringRetry(t *testing.T) {
	s, _, _ := openFailedProvider(t)
	reading, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	s.coord.store = &cutoverStore{Store: s.coord.store, list: func(ctx context.Context, _ string) ([]pki.Record, error) {
		close(reading)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-release:
			return nil, errors.New("shutdown did not cancel retry")
		}
	}}
	result := make(chan error, 1)
	go func() {
		_, err := s.Provider("company")
		result <- err
	}()
	<-reading
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close waiting for retry timeout")
	}
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("retry during shutdown: %v", err)
	}
}

func TestOwnerExclusionLinkedDatabase(t *testing.T) {
	p := ownerPlan(t.TempDir())
	db, err := openOwnedStore(p.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	alias := ownerPlan(t.TempDir())
	dir := filepath.Join(alias.StateDir, "identity")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(p.StateDir, "identity", "state.db"), filepath.Join(dir, "state.db")); err != nil {
		t.Fatal(err)
	}
	if second, err := openOwnedStore(alias.StateDir); err == nil {
		second.Close()
		t.Fatal("opened the same database under a second lock")
	}
}

func TestOwnerExclusionRollback(t *testing.T) {
	p := ownerPlan(t.TempDir())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Open(ctx, p, session.NewRegistry(), ownerRuntime{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled startup: %v", err)
	}
	if _, err := os.Lstat(p.StateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled startup touched state: %v", err)
	}
	if err := os.Mkdir(filepath.Dir(p.ControlSocket), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.ControlSocket, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), p, session.NewRegistry(), ownerRuntime{}); err == nil {
		t.Fatal("overwrote a regular file")
	}
	db, err := openOwnedStore(p.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(p.StateDir, "identity", "state.db")
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := openOwnedStore(p.StateDir); err == nil || errors.Is(err, ErrBusy) {
			t.Fatalf("damaged database or leaked lock: %v", err)
		}
	}
}
