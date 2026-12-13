package auth

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"slices"
	"testing"

	"ssh-gate/internal/config"
	"ssh-gate/internal/session"
)

func TestVerifyRegistryState(t *testing.T) {
	reg := session.NewRegistry()
	provider := New(config.Provider{Name: "company"}, reg)
	cert := &x509.Certificate{Raw: []byte("one")}
	phone := session.Principal{Provider: "company", User: "alice", Device: "phone", Fingerprint: sha256.Sum256(cert.Raw)}
	reject := func(want error) {
		t.Helper()
		if _, err := provider.Verify(cert); !errors.Is(err, want) {
			t.Fatalf("Verify returned %v, want %v", err, want)
		}
	}
	reject(ErrRegistryUnavailable)
	reg.Publish("company", nil)
	reject(ErrCertificateInactive)
	reg.Publish("company", []session.Principal{phone})
	reg.Suspend("company", phone.User, phone.Device)
	reject(ErrCertificateInactive)
	reg.Block("company")
	reject(ErrRegistryUnavailable)
	reg.Publish("company", []session.Principal{phone})
	if p, err := provider.Verify(cert); err != nil || p.Device != phone.Device {
		t.Fatalf("Verify after recovery returned %+v, %v", p, err)
	}
}

func TestAdminScope(t *testing.T) {
	reg := session.NewRegistry()
	cfg := config.Provider{Name: "company", Admins: []string{"alice"}, Groups: map[string][]string{"alice": {"dev"}}}
	company := New(cfg, reg)
	cfg.Groups["alice"][0] = "changed"
	cfg.Admins[0] = "bob"

	phone := session.Principal{Provider: "company", User: "alice", Device: "phone", Fingerprint: sha256.Sum256([]byte("one"))}
	tablet := session.Principal{Provider: "company", User: "alice", Device: "tablet", Fingerprint: sha256.Sum256([]byte("two"))}
	bob := session.Principal{Provider: "company", User: "bob", Device: "phone", Fingerprint: sha256.Sum256([]byte("three")), Admin: true, Groups: []string{"dev"}}
	reg.Publish("company", []session.Principal{phone, tablet, bob})
	foreign := phone
	foreign.Provider = "other"
	reg.Publish("other", []session.Principal{foreign})
	other := New(config.Provider{Name: "other", Groups: map[string][]string{"alice": {"ops"}}}, reg)

	verify := func(provider *Provider, raw string, user string, admin bool, groups ...string) session.Principal {
		t.Helper()
		cert := &x509.Certificate{Raw: []byte(raw), Subject: pkix.Name{CommonName: "alice"}}
		p, err := provider.Verify(cert)
		if err != nil || p.User != user || p.Admin != admin || !slices.Equal(p.Groups, groups) {
			t.Fatalf("Verify(%q) = %+v, %v", raw, p, err)
		}
		return p
	}
	first := verify(company, "one", "alice", true, "dev")
	first.Groups[0] = "changed"
	again, ok := reg.Lookup("company", phone.Fingerprint)
	if !ok || !again.Admin || !slices.Equal(again.Groups, []string{"dev"}) {
		t.Fatalf("snapshot changed through Verify: %+v", again)
	}
	again.Groups[0] = "changed"
	verify(company, "one", "alice", true, "dev")
	verify(company, "two", "alice", true, "dev")
	verify(other, "one", "alice", false, "ops")
	ordinary := verify(company, "three", "bob", false)
	ordinary.User = "alice"
	stop := func(context.Context) error { return nil }
	for _, forged := range []session.Principal{bob, first, ordinary} {
		if reg.Register("forged", forged, stop) == nil {
			t.Fatal("registered altered identity or permissions")
		}
	}
	reg.Publish("company", []session.Principal{tablet})
	for _, cert := range []*x509.Certificate{nil, {}, {Raw: []byte("one")}} {
		if _, err := company.Verify(cert); err == nil {
			t.Fatal("accepted missing or revoked certificate")
		}
	}
	verify(company, "two", "alice", true, "dev")
	phone.Fingerprint = sha256.Sum256([]byte("replacement"))
	reg.Publish("company", []session.Principal{phone, tablet})
	verify(company, "replacement", "alice", true, "dev")
	reg.Block("company")
	verify(other, "one", "alice", false, "ops")
}
