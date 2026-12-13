package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"ssh-gate/internal/config"
	"ssh-gate/internal/pki"
	"ssh-gate/internal/session"
	"ssh-gate/internal/storage/sqlite"
)

// Interrupt operations at the transaction boundary without faking the journal.
type cutoverStore struct {
	Store
	apply               func(context.Context, pki.Change) (pki.Record, error)
	list                func(context.Context, string) ([]pki.Record, error)
	journalErr, listErr error
}

func (s *cutoverStore) Apply(ctx context.Context, ch pki.Change) (pki.Record, error) {
	if s.apply != nil {
		return s.apply(ctx, ch)
	}
	return s.Store.Apply(ctx, ch)
}

func (s *cutoverStore) Operation(ctx context.Context, id string) (pki.Record, error) {
	if s.journalErr != nil {
		return pki.Record{}, s.journalErr
	}
	return s.Store.Operation(ctx, id)
}

func (s *cutoverStore) List(ctx context.Context, name string) ([]pki.Record, error) {
	if s.list != nil {
		return s.list(ctx, name)
	}
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.Store.List(ctx, name)
}

type cutoverFixture struct {
	reg   *session.Registry
	store *cutoverStore
	coord *Coordinator
	ca    *x509.Certificate
	key   *ecdsa.PrivateKey
	stops int
}

func (f *cutoverFixture) StopProvider(ctx context.Context, name string) error {
	f.stops++
	if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil || name != "company" {
		return errors.New("wrong group or deadline")
	}
	return errors.New("group stop failed")
}

func newCutover(t *testing.T) *cutoverFixture {
	t.Helper()
	p := config.Provider{Name: "company", Type: "x509", Domain: "example.test", Organization: "Acme"}
	db, err := sqlite.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	f := &cutoverFixture{store: &cutoverStore{Store: db}, reg: session.NewRegistry()}
	f.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{Subject: pkix.Name{CommonName: "example.test CA"}, IsCA: true,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, MaxPathLenZero: true}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &f.key.PublicKey, f.key)
	if err != nil {
		t.Fatal(err)
	}
	f.ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	plan := config.Plan{Providers: map[string]config.Provider{p.Name: p}}
	f.coord = NewCoordinator(plan, f.store, f.reg, f)
	f.coord.loadAuthority = func(config.Plan, string) (*x509.Certificate, error) { return f.ca, nil }
	return f
}

func (f *cutoverFixture) change(t *testing.T, name, id string, expected uint64, alter ...func(*x509.Certificate)) pki.Change {
	t.Helper()
	ch := pki.Change{ID: id, Action: "issue", Expected: expected, Device: pki.Device{Provider: "company", User: "alice", Name: name}}
	if expected != 0 {
		ch.Action = "reissue"
	}
	label := strings.ToLower(rand.Text()) + ".example.test"
	fields := []string{label, id, ch.Action, "company", "alice", name, strconv.FormatUint(expected, 10)}
	sum := sha256.Sum256([]byte(strings.Join(fields, "\x00")))
	sum[0] &= 0x7f
	leaf := &x509.Certificate{SerialNumber: new(big.Int).SetBytes(sum[:20]),
		Subject: pkix.Name{CommonName: label, Organization: []string{"Acme"}}, DNSNames: []string{label},
		BasicConstraintsValid: true, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	for _, change := range alter {
		change(leaf)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ch.DER, err = x509.CreateCertificate(rand.Reader, leaf, f.ca, &key.PublicKey, f.key)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

func cutoverPrincipal(ch pki.Change) session.Principal {
	return session.Principal{Provider: ch.Device.Provider, User: ch.Device.User, Device: ch.Device.Name,
		Fingerprint: sha256.Sum256(ch.DER)}
}

func (f *cutoverFixture) seed(t *testing.T, changes ...pki.Change) {
	t.Helper()
	for _, ch := range changes {
		if _, err := f.store.Store.Apply(t.Context(), ch); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.coord.Load(t.Context(), "company"); err != nil {
		t.Fatal(err)
	}
}

func TestCutover(t *testing.T) {
	f := newCutover(t)
	reg := f.reg
	phone, tablet := f.change(t, "phone", "one", 0), f.change(t, "tablet", "two", 0)
	f.seed(t, phone, tablet)
	ch := f.change(t, "phone", "rotate", 1)
	old, next, second := cutoverPrincipal(phone), cutoverPrincipal(ch), cutoverPrincipal(tablet)
	stopping := make(chan session.ID, 2)
	for _, id := range []session.ID{"ike", "https"} {
		if err := reg.Register(id, old, func(ctx context.Context) error {
			if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
				t.Error("lost operation lifetime")
			}
			stopping <- id
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	otherStop := func(context.Context) error { t.Error("unrelated stop"); return nil }
	if err := reg.Register("tablet", second, otherStop); err != nil {
		t.Fatal(err)
	}
	before, commit := make(chan struct{}), make(chan struct{})
	after, reply := make(chan struct{}), make(chan struct{})
	f.store.apply = func(ctx context.Context, c pki.Change) (pki.Record, error) {
		close(before)
		<-commit
		if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
			t.Error("canceled with CLI or unbounded")
		}
		if _, err := f.store.Store.Apply(ctx, c); err != nil {
			t.Error(err)
		}
		close(after)
		<-reply
		return pki.Record{}, errors.New("lost commit response")
	}
	check := func() {
		t.Helper()
		if reg.Allowed(old) || reg.Allowed(next) || !reg.Allowed(second) {
			t.Error("wrong cutover")
		}
		if !reg.Valid("tablet") || reg.Valid("ike") || reg.Valid("https") ||
			reg.Register("late", old, otherStop) == nil || reg.Register("early", next, otherStop) == nil {
			t.Error("wrong session admission")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		got, err := f.coord.Apply(ctx, ch)
		if err == nil && (!got.Change.Equal(ch) || got.Generation != 2) {
			err = errors.New("wrong operation result")
		}
		done <- err
	}()
	select {
	case <-before:
	case err := <-done:
		t.Fatalf("before commit: %v", err)
	}
	check()
	cancel()
	close(commit)
	<-after
	check()
	if len(stopping) != 0 {
		t.Error("premature stop")
	}
	close(reply)
	for range 2 {
		select {
		case id := <-stopping:
			check()
			if len(done) != 0 {
				t.Error("returned before End")
			}
			reg.End(id)
		case err := <-done:
			t.Fatalf("before End: %v", err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if reg.Allowed(old) || !reg.Allowed(next) || !reg.Valid("tablet") || f.stops != 0 {
		t.Fatal("wrong committed snapshot")
	}
	if err := reg.Register("fresh", next, otherStop); err != nil {
		t.Fatal(err)
	}
	for _, retry := range []pki.Change{ch, phone} {
		got, err := f.coord.Apply(t.Context(), retry)
		if err != nil || !got.Change.Equal(retry) || !reg.Valid("fresh") {
			t.Fatalf("replayed completed change: %v", err)
		}
	}
}

func TestCutoverRetryAfterFailedStop(t *testing.T) {
	f := newCutover(t)
	phone, tablet := f.change(t, "phone", "one", 0), f.change(t, "tablet", "two", 0)
	f.seed(t, phone, tablet)
	revoke := pki.Change{ID: "revoke", Action: "revoke", Device: phone.Device, Expected: 1}
	old, second := cutoverPrincipal(phone), cutoverPrincipal(tablet)
	calls := 0
	if err := f.reg.Register("ike", old, func(context.Context) error {
		calls++
		if calls == 1 {
			return errors.New("not isolated")
		}
		f.reg.End("ike")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.coord.Apply(t.Context(), revoke); err == nil || f.stops != 1 || f.reg.Allowed(second) || f.reg.Allowed(old) {
		t.Fatalf("isolation failure: %v, stops %d", err, f.stops)
	}
	if err := f.coord.Load(t.Context(), "company"); err == nil || f.reg.Allowed(second) {
		t.Fatal("load bypassed isolation")
	}
	if _, err := f.coord.Apply(t.Context(), f.change(t, "tablet", "other", 1)); err == nil {
		t.Fatal("accepted change while blocked")
	}
	got, err := f.coord.Apply(t.Context(), revoke)
	if err != nil || !got.Revoked || calls != 2 || !f.reg.Allowed(second) || f.reg.Allowed(old) {
		t.Fatalf("retry: %v, calls %d", err, calls)
	}
}

func TestCutoverUncertain(t *testing.T) {
	for _, mode := range []string{"before commit", "journal unavailable", "snapshot unavailable"} {
		t.Run(mode, func(t *testing.T) {
			f := newCutover(t)
			phone, tablet := f.change(t, "phone", "one", 0), f.change(t, "tablet", "two", 0)
			f.seed(t, phone, tablet)
			ch := f.change(t, "phone", "rotate", 1)
			old, next, second := cutoverPrincipal(phone), cutoverPrincipal(ch), cutoverPrincipal(tablet)
			fail := errors.New("unavailable")
			calls := 0
			f.store.apply = func(ctx context.Context, c pki.Change) (pki.Record, error) {
				calls++
				if mode == "before commit" {
					f.store.listErr = fail
					return pki.Record{}, fail
				}
				r, err := f.store.Store.Apply(ctx, c)
				if err != nil {
					t.Fatal(err)
				}
				if mode == "journal unavailable" {
					f.store.journalErr = fail
					return pki.Record{}, fail
				}
				f.store.listErr = fail
				return r, nil
			}
			if _, err := f.coord.Apply(t.Context(), ch); err == nil || f.reg.Allowed(old) || f.reg.Allowed(next) || f.reg.Allowed(second) {
				t.Fatalf("uncertain commit: %v", err)
			}
			f.store.journalErr, f.store.listErr = nil, nil
			if _, err := f.coord.List(t.Context(), "company"); err != nil || f.reg.Allowed(second) || f.reg.Allowed(next) {
				t.Fatalf("read bypassed pending change: %v", err)
			}
			if _, err := f.coord.Apply(t.Context(), f.change(t, "tablet", "other", 1)); err == nil || calls != 1 {
				t.Fatal("unrelated write during reconciliation")
			}
			if got, err := f.coord.Apply(t.Context(), tablet); err != nil || !got.Change.Equal(tablet) {
				t.Fatalf("completed replay: %v", err)
			}
			conflict := ch
			conflict.Expected++
			if _, err := f.coord.Apply(t.Context(), conflict); !errors.Is(err, pki.ErrConflict) {
				t.Fatalf("changed retry: %v", err)
			}
			f.store.apply = func(ctx context.Context, c pki.Change) (pki.Record, error) {
				calls++
				return f.store.Store.Apply(ctx, c)
			}
			got, err := f.coord.Apply(t.Context(), ch)
			if err != nil || !got.Change.Equal(ch) || !f.reg.Allowed(next) || f.reg.Allowed(old) || !f.reg.Allowed(second) {
				t.Fatalf("confirmed retry: %v", err)
			}
			want := 1
			if mode == "before commit" {
				want++
			}
			if calls != want {
				t.Fatalf("expected %d transactions, got %d", want, calls)
			}
		})
	}
}

func TestCutoverRollback(t *testing.T) {
	f := newCutover(t)
	phone := f.change(t, "phone", "one", 0)
	f.seed(t, phone)
	old := cutoverPrincipal(phone)
	if err := f.reg.Register("ike", old, func(context.Context) error { return errors.New("unexpected stop") }); err != nil {
		t.Fatal(err)
	}
	fail := errors.New("transaction rolled back")
	calls := 0
	f.store.apply = func(context.Context, pki.Change) (pki.Record, error) {
		calls++
		if f.reg.Valid("ike") {
			t.Fatal("not suspended")
		}
		return pki.Record{}, fail
	}
	ch := f.change(t, "phone", "rotate", 1)
	for _, bad := range []pki.Change{
		f.change(t, "phone", "ca.key", 1),
		f.change(t, "phone", "one", 1),
		f.change(t, "phone", "stale", 2),
		f.change(t, "phone", "server", 1, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }),
		f.change(t, "phone", "wrong-san", 1, func(c *x509.Certificate) { c.DNSNames = []string{"wrong.example.test"} }),
		f.change(t, "phone", "expired", 1, expireDevice),
	} {
		if _, err := f.coord.Apply(t.Context(), bad); err == nil || calls != 0 || !f.reg.Valid("ike") {
			t.Fatalf("accepted %s or disturbed existing session: %v", bad.ID, err)
		}
	}
	foreign := newCutover(t).change(t, "phone", "wrong-ca", 1)
	mismatch := f.change(t, "watch", "wrong-device", 1)
	mismatch.Device = phone.Device
	for _, bad := range []pki.Change{foreign, mismatch} {
		if _, err := f.coord.Apply(t.Context(), bad); err == nil || calls != 0 || !f.reg.Valid("ike") {
			t.Fatalf("accepted %s: %v", bad.ID, err)
		}
	}
	if _, err := f.coord.Apply(t.Context(), ch); !errors.Is(err, fail) || calls != 1 || !f.reg.Valid("ike") || f.reg.Allowed(cutoverPrincipal(ch)) {
		t.Fatalf("rollback: %v", err)
	}
}

func expireDevice(c *x509.Certificate) {
	c.NotAfter = time.Now().Add(-30 * time.Second)
}

func TestCutoverLoad(t *testing.T) {
	f := newCutover(t)
	phone, tablet := f.change(t, "phone", "one", 0, expireDevice), f.change(t, "tablet", "two", 0)
	f.seed(t, phone, tablet)
	expired, second := cutoverPrincipal(phone), cutoverPrincipal(tablet)
	if f.reg.Allowed(expired) || !f.reg.Allowed(second) {
		t.Fatal("expired device changed admission of another device")
	}
	if _, err := f.coord.Apply(t.Context(), pki.Change{ID: "revoke", Action: "revoke", Device: phone.Device, Expected: 1}); err != nil || !f.reg.Allowed(second) {
		t.Fatalf("could not revoke expired device: %v", err)
	}
	f.store.listErr = errors.New("offline")
	if err := f.coord.Load(t.Context(), "company"); err == nil || f.reg.Allowed(second) {
		t.Fatal("loaded unreadable snapshot")
	}
	f.store.listErr = nil
	if err := f.coord.Load(t.Context(), "company"); err != nil || !f.reg.Allowed(second) {
		t.Fatalf("reload: %v", err)
	}
	bad := f.change(t, "watch", "tampered", 0, expireDevice)
	bad.Device.User = "bob"
	if _, err := f.store.Store.Apply(t.Context(), bad); err != nil {
		t.Fatal(err)
	}
	if err := f.coord.Load(t.Context(), "company"); err == nil || f.reg.Allowed(second) {
		t.Fatal("did not verify expired certificate binding")
	}
}

func TestCutoverReusedSessionID(t *testing.T) {
	f := newCutover(t)
	phone, tablet := f.change(t, "phone", "one", 0), f.change(t, "tablet", "two", 0)
	f.seed(t, phone, tablet)
	stop := func(context.Context) error { return errors.New("stopped the wrong session") }
	if err := f.reg.Register("ike", cutoverPrincipal(phone), stop); err != nil {
		t.Fatal(err)
	}
	f.store.apply = func(ctx context.Context, ch pki.Change) (pki.Record, error) {
		f.reg.End("ike")
		if err := f.reg.Register("ike", cutoverPrincipal(tablet), stop); err != nil {
			t.Fatal(err)
		}
		return f.store.Store.Apply(ctx, ch)
	}
	if _, err := f.coord.Apply(t.Context(), f.change(t, "phone", "rotate", 1)); err != nil || !f.reg.Valid("ike") {
		t.Fatalf("terminated another device: %v", err)
	}
}

func TestCutoverReadFailure(t *testing.T) {
	f := newCutover(t)
	phone := f.change(t, "phone", "one", 0)
	f.seed(t, phone)
	other := cutoverPrincipal(phone)
	other.Provider = "other"
	f.reg.Publish("other", []session.Principal{other})
	old := cutoverPrincipal(phone)
	ctx, cancel := context.WithCancel(t.Context())
	f.store.list = func(ctx context.Context, name string) ([]pki.Record, error) {
		cancel()
		return nil, ctx.Err()
	}
	if _, err := f.coord.List(ctx, "company"); !errors.Is(err, context.Canceled) || !f.reg.Allowed(old) {
		t.Fatalf("canceled client: %v", err)
	}
	f.store.list = nil
	ch := f.change(t, "phone", "rotate", 1)
	fail := errors.New("read error")
	for _, step := range []string{"list", "preflight", "journal"} {
		var err error
		switch step {
		case "list":
			f.store.listErr = fail
			_, err = f.coord.List(t.Context(), "company")
		case "preflight":
			f.store.listErr = fail
			_, err = f.coord.Apply(t.Context(), ch)
		case "journal":
			f.store.journalErr = fail
			_, err = f.coord.Apply(t.Context(), ch)
		}
		if !errors.Is(err, fail) || f.reg.Allowed(old) || !f.reg.Allowed(other) {
			t.Errorf("%s failure: %v, admitted: %t", step, err, f.reg.Allowed(old))
		}
		f.store.listErr, f.store.journalErr = nil, nil
		if _, err := f.coord.List(t.Context(), "company"); err != nil || !f.reg.Allowed(old) {
			t.Fatalf("confirmed snapshot: %v", err)
		}
	}
}

func TestCutoverConcurrentList(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		plan := config.Plan{Providers: map[string]config.Provider{"company": {Name: "company", Type: "x509"}}}
		blocked := make(chan struct{})
		calls := 0
		store := &cutoverStore{journalErr: pki.ErrOperationNotFound}
		store.list = func(context.Context, string) ([]pki.Record, error) {
			calls++
			<-blocked
			return nil, nil
		}
		c := NewCoordinator(plan, store, session.NewRegistry(), nil)
		read := make(chan error, 1)
		go func() { _, err := c.List(t.Context(), "company"); read <- err }()
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		write := make(chan error, 1)
		go func() {
			_, err := c.Apply(ctx, pki.Change{ID: "revoke", Action: "revoke", Device: pki.Device{Provider: "company", User: "alice", Name: "phone"}, Expected: 1})
			write <- err
		}()
		synctest.Wait()
		cancel()
		synctest.Wait()
		close(blocked)
		if err := <-read; err != nil {
			t.Fatal(err)
		}
		if err := <-write; !errors.Is(err, context.Canceled) || calls != 1 {
			t.Fatalf("queued operation: %v, %d reads", err, calls)
		}
	})
}

func TestCutoverInternalDeadline(t *testing.T) {
	for _, step := range []string{"preflight", "rollback", "committed"} {
		t.Run(step, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newCutover(t)
				phone, tablet := f.change(t, "phone", "one", 0), f.change(t, "tablet", "two", 0)
				f.seed(t, phone, tablet)
				if step == "rollback" {
					f.store.apply = func(context.Context, pki.Change) (pki.Record, error) {
						return pki.Record{}, errors.New("commit failed")
					}
				}
				calls := 0
				f.store.list = func(ctx context.Context, provider string) ([]pki.Record, error) {
					calls++
					if step != "preflight" && calls == 1 {
						return f.store.Store.List(ctx, provider)
					}
					<-ctx.Done()
					return nil, ctx.Err()
				}
				revoke := pki.Change{ID: "revoke", Action: "revoke", Device: phone.Device, Expected: 1}
				if _, err := f.coord.Apply(t.Context(), revoke); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("internal timeout returned %v", err)
				}
				if f.reg.Allowed(cutoverPrincipal(tablet)) || f.reg.Allowed(cutoverPrincipal(phone)) {
					t.Fatal("provider still open after internal read deadline")
				}
			})
		})
	}
}
