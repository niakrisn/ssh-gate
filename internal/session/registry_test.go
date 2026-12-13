package session_test

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"slices"
	"testing"
	"testing/synctest"

	"ssh-gate/internal/auth"
	"ssh-gate/internal/config"
	"ssh-gate/internal/session"
)

func device(name, der string) session.Principal {
	return session.Principal{Provider: "company", User: "alice", Device: name, Fingerprint: sha256.Sum256([]byte(der))}
}

func TestPublished(t *testing.T) {
	reg := session.NewRegistry()
	if reg.Published("company") {
		t.Fatal("missing snapshot")
	}
	reg.Publish("company", nil)
	if !reg.Published("company") || reg.Published("other") {
		t.Fatal("empty snapshot")
	}
	reg.Block("company")
	if reg.Published("company") {
		t.Fatal("blocked provider")
	}
	p := device("phone", "one")
	reg.Publish("company", []session.Principal{p})
	reg.Suspend("company", p.User, p.Device)
	if !reg.Published("company") {
		t.Fatal("suspending the last device discarded the snapshot")
	}
	reg.Publish("company", []session.Principal{p, p})
	if reg.Published("company") {
		t.Fatal("inconsistent snapshot")
	}
}

func TestRevokedHandshake(t *testing.T) {
	reg := session.NewRegistry()
	provider := auth.New(config.Provider{Name: "company"}, reg)
	old, other := device("phone", "old"), device("tablet", "other")
	reg.Publish("company", []session.Principal{old, other})
	stop := func(context.Context) error { return nil }
	if err := reg.Register("ike/phone", old, stop); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register("ike/tablet", other, stop); err != nil {
		t.Fatal(err)
	}

	verified := make(chan struct{})
	resume := make(chan struct{})
	result := make(chan error)
	go func() {
		p, err := provider.Verify(&x509.Certificate{Raw: []byte("old")})
		if err != nil {
			t.Error(err)
		}
		close(verified)
		<-resume
		result <- reg.Register("https/phone", p, stop)
	}()
	<-verified
	next := device("phone", "new")
	reg.Publish("company", []session.Principal{next, other})
	close(resume)
	if <-result == nil || reg.Allowed(old) || reg.Valid("ike/phone") {
		t.Fatal("old certificate admitted after rotation")
	}
	if !reg.Allowed(next) || !reg.Allowed(other) || !reg.Valid("ike/tablet") {
		t.Fatal("rotation blocked a current certificate")
	}
	if err := reg.Register("ike/phone", next, stop); err == nil {
		t.Fatal("overwrote a session before End")
	}
	reg.Block("company")
	if reg.Valid("ike/tablet") || reg.Allowed(next) || reg.Register("ike/new", next, stop) == nil {
		t.Fatal("provider block did not stop admission")
	}
}

func TestInvalidAdmission(t *testing.T) {
	reg := session.NewRegistry()
	p := device("phone", "one")
	stop := func(context.Context) error { return nil }
	reg.Publish("company", []session.Principal{p})
	if reg.Register("", p, stop) == nil || reg.Register("ike", p, nil) == nil {
		t.Fatal("accepted session without ID or stop")
	}
	foreign := device("tablet", "two")
	foreign.Provider = "other"
	for _, invalid := range []session.Principal{foreign, device("phone", "two"), device("tablet", "one")} {
		reg.Publish("company", []session.Principal{p, invalid})
		if reg.Allowed(p) || reg.Allowed(invalid) {
			t.Fatal("accepted inconsistent snapshot")
		}
	}
}

func TestTerminateWaitsForEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reg := session.NewRegistry()
		p := device("phone", "one")
		reg.Publish("company", []session.Principal{p})
		calls := 0
		if err := reg.Register("ike", p, func(context.Context) error {
			calls++
			if reg.Valid("ike") {
				t.Error("still valid during stop")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan error, 2)
		go func() { result <- reg.Terminate(ctx, "ike") }()
		synctest.Wait()
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("interrupted termination returned %v", err)
		}
		for range 2 {
			go func() { result <- reg.Terminate(t.Context(), "ike") }()
		}
		synctest.Wait()
		if calls != 1 || len(result) != 0 || !slices.Equal(reg.List(), []session.ID{"ike"}) {
			t.Fatalf("before End: %d stops, %d results, sessions %v", calls, len(result), reg.List())
		}
		reg.End("ike")
		for range 2 {
			if err := <-result; err != nil {
				t.Fatal(err)
			}
		}
		reg.End("ike")
		if len(reg.List()) != 0 || reg.Terminate(t.Context(), "ike") != nil {
			t.Fatal("session still present after End")
		}
	})
}

func TestConcurrentTermination(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reg := session.NewRegistry()
		p := device("phone", "one")
		reg.Publish("company", []session.Principal{p})
		stopped := make(chan struct{})
		calls := 0
		if err := reg.Register("ike", p, func(context.Context) error {
			calls++
			<-stopped
			reg.End("ike")
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		result := make(chan error, 2)
		go func() { result <- reg.Terminate(ctx, "ike") }()
		synctest.Wait()
		go func() { result <- reg.Terminate(t.Context(), "ike") }()
		synctest.Wait()
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) || calls != 1 || reg.Valid("ike") {
			t.Fatalf("interrupted stop returned %v after %d calls", err, calls)
		}
		close(stopped)
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	})
}

func TestRetryFailedStop(t *testing.T) {
	reg := session.NewRegistry()
	p := device("phone", "one")
	reg.Publish("company", []session.Principal{p})
	failed := errors.New("stop failed")
	calls := 0
	if err := reg.Register("ike", p, func(context.Context) error {
		calls++
		if calls == 1 {
			return failed
		}
		reg.End("ike")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Terminate(t.Context(), "ike"); !errors.Is(err, failed) || reg.Valid("ike") {
		t.Fatalf("failed stop returned %v, valid %t", err, reg.Valid("ike"))
	}
	if err := reg.Terminate(t.Context(), "ike"); err != nil || len(reg.List()) != 0 {
		t.Fatalf("retry returned %v, sessions %v", err, reg.List())
	}
}

func TestTerminateCanceledFirstCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reg := session.NewRegistry()
		p := device("phone", "one")
		reg.Publish("company", []session.Principal{p})
		calls := 0
		finish := make(chan struct{})
		if err := reg.Register("ike", p, func(ctx context.Context) error {
			calls++
			if calls == 1 {
				<-ctx.Done()
				return ctx.Err()
			}
			<-finish
			reg.End("ike")
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		first := make(chan error, 1)
		go func() { first <- reg.Terminate(ctx, "ike") }()
		synctest.Wait()
		result := make(chan error, 2)
		for range 2 {
			go func() { result <- reg.Terminate(t.Context(), "ike") }()
		}
		synctest.Wait()
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Fatalf("first caller got %v", err)
		}
		synctest.Wait()
		if calls != 2 || len(result) != 0 || reg.Valid("ike") {
			t.Errorf("expected a single retry before End, got %d calls and %d results", calls, len(result))
		}
		close(finish)
		for range 2 {
			if err := <-result; err != nil {
				t.Errorf("waiting caller got %v", err)
			}
		}
	})
}

// Pause a waiter after it has joined the current stop attempt and released
// the registry lock. The other waiter can finish a retry before this select.
type pausedWaiter struct {
	context.Context
	resume <-chan struct{}
}

func (p pausedWaiter) Done() <-chan struct{} {
	<-p.resume
	return p.Context.Done()
}

func TestTerminateCanceledFirstCallerFailedRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reg := session.NewRegistry()
		p := device("phone", "one")
		reg.Publish("company", []session.Principal{p})
		calls := 0
		failed := errors.New("stop failed")
		if err := reg.Register("ike", p, func(ctx context.Context) error {
			calls++
			switch calls {
			case 1:
				<-ctx.Done()
				return ctx.Err()
			case 2:
				return failed
			default:
				reg.End("ike")
				return nil
			}
		}); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		first := make(chan error, 1)
		go func() { first <- reg.Terminate(ctx, "ike") }()
		synctest.Wait()
		resume := make(chan struct{})
		prompt, delayed := make(chan error, 1), make(chan error, 1)
		go func() { prompt <- reg.Terminate(t.Context(), "ike") }()
		go func() { delayed <- reg.Terminate(pausedWaiter{t.Context(), resume}, "ike") }()
		synctest.Wait()
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Errorf("first caller got %v", err)
		}
		if err := <-prompt; !errors.Is(err, failed) {
			t.Errorf("first waiter got %v", err)
		}
		close(resume)
		if err := <-delayed; !errors.Is(err, failed) || calls != 2 || reg.Valid("ike") {
			t.Errorf("delayed waiter got %v after %d stops, want the same failed retry", err, calls)
		}
		if err := reg.Terminate(t.Context(), "ike"); err != nil || calls != 3 || len(reg.List()) != 0 {
			t.Fatalf("independent retry got %v after %d stops", err, calls)
		}
	})
}
