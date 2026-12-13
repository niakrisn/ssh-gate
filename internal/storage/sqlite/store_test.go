package sqlite

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"ssh-gate/internal/pki"
)

func certificate(t *testing.T) []byte {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestAtomicRotation(t *testing.T) {
	ctx := t.Context()
	if path := os.Getenv("SSH_GATE_TEST_COMMIT_WITHOUT_REPLY"); path != "" {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		device := pki.Device{Provider: "company", User: "alex", Name: "phone"}
		if _, err := s.Apply(ctx, pki.Change{ID: "stop", Action: "revoke", Device: device, Expected: 2}); err != nil {
			t.Fatal(err)
		}
		os.Exit(17)
	}
	path := filepath.Join(t.TempDir(), "registry.db")
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	device := pki.Device{Provider: "company", User: "alex", Name: "phone"}
	issue := pki.Change{ID: "first", Action: "issue", Device: device, DER: certificate(t)}
	original, err := first.Apply(ctx, issue)
	if err != nil || original.Generation != 1 || original.Revoked || !reflect.DeepEqual(original.Change, issue) {
		t.Fatalf("first issue: %+v, %v", original, err)
	}

	// Independent database handles must agree even without a shared Go lock.
	rotations := []pki.Change{
		{ID: "a", Action: "reissue", Device: device, Expected: 1, DER: certificate(t)},
		{ID: "b", Action: "reissue", Device: device, Expected: 1, DER: certificate(t)},
	}
	start := make(chan struct{})
	type result struct {
		change pki.Change
		err    error
	}
	results := make(chan result, 2)
	for i, store := range []*Store{first, second} {
		go func() {
			<-start
			_, err := store.Apply(ctx, rotations[i])
			results <- result{rotations[i], err}
		}()
	}
	close(start)
	var winner pki.Change
	var committed, active int
	var generation uint64
	for range rotations {
		out := <-results
		if out.err == nil {
			winner = out.change
			committed++
		} else if !errors.Is(out.err, pki.ErrConflict) {
			t.Fatalf("rotation failed for the wrong reason: %v", out.err)
		} else if _, err := first.Operation(ctx, out.change.ID); !errors.Is(err, pki.ErrOperationNotFound) {
			t.Fatalf("loser in operation log: %v", err)
		}
	}
	records, err := second.List(ctx, device.Provider)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range records {
		if !r.Revoked {
			active++
			generation = r.Generation
		}
	}
	if committed != 1 || active != 1 || generation != 2 {
		t.Fatal("conflicting rotation")
	}
	if len(records) != 1 || !reflect.DeepEqual(records[0].Change, winner) {
		t.Fatal("list does not match the winning operation")
	}
	again, err := second.Apply(ctx, winner)
	if err != nil || !reflect.DeepEqual(again, records[0]) {
		t.Fatalf("repeat rotation: %+v, %v", again, err)
	}
	for _, change := range []func(*pki.Change){
		func(c *pki.Change) { c.Action = "issue" },
		func(c *pki.Change) { c.Device.Provider = "elsewhere" },
		func(c *pki.Change) { c.Device.User = "other" },
		func(c *pki.Change) { c.Device.Name = "laptop" },
		func(c *pki.Change) { c.Expected++ },
		func(c *pki.Change) { c.DER = certificate(t) },
	} {
		c := winner
		change(&c)
		if _, err := first.Apply(ctx, c); !errors.Is(err, pki.ErrConflict) {
			t.Fatalf("operation ID reused with different request: %v", err)
		}
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}

	// The child commits, then exits without closing the DB or sending a reply.
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAtomicRotation$")
	cmd.Env = append(os.Environ(), "SSH_GATE_TEST_COMMIT_WITHOUT_REPLY="+path)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 17 {
		t.Fatalf("commit subprocess: %v, %s", err, out)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	revoke := pki.Change{ID: "stop", Action: "revoke", Device: device, Expected: 2}
	stopped, err := reopened.Operation(ctx, revoke.ID)
	if err != nil || !stopped.Revoked || stopped.Generation != 3 || !reflect.DeepEqual(stopped.Change, revoke) {
		t.Fatalf("recovered revoke: %+v, %v", stopped, err)
	}
	checkList(t, reopened, device.Provider, stopped)
	replacement := pki.Change{ID: "new", Action: "issue", Device: device, Expected: 3, DER: certificate(t)}
	next, err := reopened.Apply(ctx, replacement)
	if err != nil || next.Revoked || next.Generation != 4 || !reflect.DeepEqual(next.Change, replacement) {
		t.Fatalf("issue after revoke: %+v, %v", next, err)
	}
	for _, old := range []pki.Record{original, again, stopped} {
		replayed, err := reopened.Apply(ctx, old.Change)
		if err != nil || !reflect.DeepEqual(replayed, old) {
			t.Fatalf("late retry: %+v, %v", replayed, err)
		}
		checkList(t, reopened, device.Provider, next)
	}
}

func TestOpenExisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.db")
	if s, err := OpenExisting(path); !errors.Is(err, os.ErrNotExist) {
		if s != nil {
			s.Close()
		}
		t.Fatalf("missing registry: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("created a missing registry: %v", err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenExisting(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func checkList(t *testing.T, s *Store, provider string, want ...pki.Record) {
	t.Helper()
	got, err := s.List(t.Context(), provider)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("List(%s) = %+v, %v, want %+v", provider, got, err, want)
	}
}

func TestRegistry(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "pki?mode=memory#db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 || info.Size() == 0 {
		t.Fatalf("database file: %v, %v", info, err)
	}
	for i := range 2 {
		conn, err := s.db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		var sync, foreignKeys int
		err = conn.QueryRowContext(ctx, "SELECT synchronous, foreign_keys FROM pragma_synchronous, pragma_foreign_keys").Scan(&sync, &foreignKeys)
		if err != nil || sync != 2 || foreignKeys != 1 {
			t.Fatalf("connection %d: synchronous %d, foreign_keys %d, %v", i, sync, foreignKeys, err)
		}
	}
	create := func(id, provider, user, device string) pki.Record {
		t.Helper()
		c := pki.Change{ID: id, Action: "issue", Device: pki.Device{Provider: provider, User: user, Name: device}, DER: certificate(t)}
		r, err := s.Apply(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	phone := create("a", "company", "alex", "phone")
	laptop := create("b", "company", "alex", "laptop")
	otherUser := create("c", "company", "bea", "phone")
	otherProvider := create("d", "other", "alex", "phone")
	checkList(t, s, "company", laptop, phone, otherUser)
	checkList(t, s, "other", otherProvider)
	checkList(t, s, "unknown")

	var fingerprint []byte
	err = s.db.QueryRow("SELECT fingerprint FROM operations WHERE id=?", phone.ID).Scan(&fingerprint)
	want := sha256.Sum256(phone.DER)
	if err != nil || !bytes.Equal(fingerprint, want[:]) {
		t.Fatalf("wrong fingerprint %x, %v", fingerprint, err)
	}
	revoke := pki.Change{ID: "revoke", Action: "revoke", Device: phone.Device, Expected: 1}
	stopped, err := s.Apply(ctx, revoke)
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range []pki.Device{
		phone.Device,
		{Provider: "company", User: "alex", Name: "new"},
		{Provider: "other", User: "bea", Name: "new"},
	} {
		c := pki.Change{ID: "reused", Action: "issue", Device: device, DER: phone.DER}
		if device == phone.Device {
			c.Expected = stopped.Generation
		}
		if _, err := s.Apply(ctx, c); !errors.Is(err, pki.ErrConflict) {
			t.Fatalf("reused revoked certificate: %v", err)
		}
	}
	checkList(t, s, "company", laptop, stopped, otherUser)
	checkList(t, s, "other", otherProvider)
}

func TestRejectInvalidChanges(t *testing.T) {
	ctx := t.Context()
	s, err := Open(filepath.Join(t.TempDir(), "registry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	d := pki.Device{Provider: "company", User: "alex", Name: "phone"}
	der := certificate(t)
	conflict := func(action string, expected uint64) {
		t.Helper()
		c := pki.Change{ID: "bad", Action: action, Expected: expected, Device: d}
		if action != "revoke" {
			c.DER = certificate(t)
		}
		if _, err := s.Apply(ctx, c); !errors.Is(err, pki.ErrConflict) {
			t.Fatalf("unexpected result for %q from generation %d: %v", action, expected, err)
		}
	}
	conflict("issue", 1)
	conflict("reissue", 0)
	conflict("revoke", 0)
	for _, c := range []pki.Change{
		{ID: "bad", Action: "invalid", Device: d, DER: der},
		{ID: "bad", Action: "issue", Device: d},
		{ID: "bad", Action: "issue", Device: d, DER: []byte("not a certificate")},
		{ID: "bad", Action: "issue", Device: d, DER: append(bytes.Clone(der), 1)},
		{ID: "bad", Action: "issue", DER: der},
		{Action: "issue", Device: d, DER: der},
	} {
		if _, err := s.Apply(ctx, c); err == nil {
			t.Fatalf("invalid request accepted: %+v", c)
		}
	}
	checkList(t, s, d.Provider)
	current, err := s.Apply(ctx, pki.Change{ID: "ok", Action: "issue", Device: d, DER: der})
	if err != nil {
		t.Fatal(err)
	}
	conflict("issue", 1)
	conflict("reissue", 0)
	conflict("revoke", 2)
	if _, err := s.Apply(ctx, pki.Change{ID: "bad", Action: "revoke", Device: d, Expected: 1, DER: der}); err == nil {
		t.Fatal("accepted data on revoke")
	}
	checkList(t, s, d.Provider, current)
	revoked, err := s.Apply(ctx, pki.Change{ID: "stop", Action: "revoke", Device: d, Expected: 1})
	if err != nil {
		t.Fatal(err)
	}
	conflict("issue", 0)
	conflict("reissue", 2)
	conflict("revoke", 2)
	checkList(t, s, d.Provider, revoked)
	if _, err := s.Operation(ctx, "bad"); !errors.Is(err, pki.ErrOperationNotFound) {
		t.Fatalf("invalid operation recorded: %v", err)
	}
}

func TestRollbackAndStorageFailure(t *testing.T) {
	ctx := t.Context()
	s, err := Open(filepath.Join(t.TempDir(), "registry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	d := pki.Device{Provider: "company", User: "alex", Name: "phone"}
	old, err := s.Apply(ctx, pki.Change{ID: "a", Action: "issue", Device: d, DER: certificate(t)})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate failure after moving the device pointer but before commit.
	_, err = s.db.Exec(`CREATE TRIGGER fail_log BEFORE INSERT ON operations BEGIN SELECT RAISE(ABORT, 'log failed'); END`)
	if err != nil {
		t.Fatal(err)
	}
	next := pki.Change{ID: "b", Action: "reissue", Device: d, Expected: 1, DER: certificate(t)}
	if _, err := s.Apply(ctx, next); err == nil || errors.Is(err, pki.ErrConflict) || errors.Is(err, pki.ErrOperationNotFound) {
		t.Fatalf("storage error misreported: %v", err)
	}
	checkList(t, s, d.Provider, old)
	if _, err := s.Operation(ctx, next.ID); !errors.Is(err, pki.ErrOperationNotFound) {
		t.Fatalf("partial operation left behind: %v", err)
	}
	if _, err := s.db.Exec("DROP TRIGGER fail_log"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(ctx, next); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Operation(ctx, "missing"); err == nil || errors.Is(err, pki.ErrOperationNotFound) {
		t.Fatalf("connection loss misreported: %v", err)
	}
	if _, err := s.List(ctx, d.Provider); err == nil {
		t.Fatal("listed on a closed database")
	}
	if _, err := s.Apply(ctx, next); err == nil {
		t.Fatal("committed on a closed database")
	}
}

func TestRejectDamagedDatabase(t *testing.T) {
	for name, data := range map[string][]byte{"empty": nil, "invalid": []byte("bad file")} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "registry.db")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if s, err := Open(path); err == nil {
				s.Close()
				t.Fatal("accepted damaged database")
			}
			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("database overwritten: %v", err)
			}
		})
	}
	t.Run("foreign", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "registry.db")
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec("CREATE TABLE unrelated(n INTEGER)"); err != nil {
			t.Fatal(err)
		}
		if err = db.Close(); err != nil {
			t.Fatal(err)
		}
		if s, err := Open(path); err == nil {
			s.Close()
			t.Fatal("initialized an existing database")
		}
	})
	t.Run("stale generation", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "registry.db")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		ctx := t.Context()
		d := pki.Device{Provider: "company", User: "alex", Name: "phone"}
		if _, err := s.Apply(ctx, pki.Change{ID: "a", Action: "issue", Device: d, DER: certificate(t)}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Apply(ctx, pki.Change{ID: "b", Action: "revoke", Device: d, Expected: 1}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec("UPDATE devices SET generation=1"); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if s, err := Open(path); err == nil {
			s.Close()
			t.Fatal("restored a revoked certificate")
		}
	})
	t.Run("fingerprint mismatch", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "registry.db")
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		ctx := t.Context()
		d := pki.Device{Provider: "company", User: "alex", Name: "phone"}
		issue := pki.Change{ID: "first", Action: "issue", Device: d, DER: certificate(t)}
		if _, err := s.Apply(ctx, issue); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.Exec("UPDATE operations SET fingerprint=zeroblob(32)"); err != nil {
			t.Fatal(err)
		}
		if rows, err := s.List(ctx, d.Provider); err == nil || len(rows) != 0 {
			t.Fatal("returned an unverified certificate")
		}
		if _, err := s.Apply(ctx, issue); err == nil || errors.Is(err, pki.ErrConflict) {
			t.Fatalf("replayed a damaged operation: %v", err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if s, err := Open(path); err == nil {
			s.Close()
			t.Fatal("accepted damaged certificate history")
		}
	})
}
