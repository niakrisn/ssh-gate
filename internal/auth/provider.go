// Package auth maps verified client certificates to active devices.
package auth

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"

	"ssh-gate/internal/config"
	"ssh-gate/internal/session"
)

var (
	ErrRegistryUnavailable = errors.New("certificate registry is unavailable")
	ErrCertificateInactive = errors.New("client certificate is not active")
)

type Provider struct {
	name     string
	registry *session.Registry
}

func New(cfg config.Provider, registry *session.Registry) *Provider {
	registry.SetPermissions(cfg.Name, cfg.Admins, cfg.Groups)
	return &Provider{name: cfg.Name, registry: registry}
}

// Verify checks enrollment only. The protocol adapter must first verify
// the chain, validity, clientAuth, key ownership and protocol identity.
func (p *Provider) Verify(cert *x509.Certificate) (session.Principal, error) {
	if cert == nil || len(cert.Raw) == 0 {
		return session.Principal{}, errors.New("missing client certificate")
	}
	principal, active, published := p.registry.LookupWithStatus(p.name, sha256.Sum256(cert.Raw))
	if !published {
		return session.Principal{}, ErrRegistryUnavailable
	}
	if !active {
		return session.Principal{}, ErrCertificateInactive
	}
	return principal, nil
}
