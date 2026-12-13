// Package pki manages provider certificates and private keys for the local CLI.
package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ssh-gate/internal/config"
)

// Init adds only missing pairs. Existing files are never replaced or imported.
func Init(plan config.Plan, provider string) error {
	return initPKI(plan, provider, administrator)
}

func initPKI(plan config.Plan, provider string, authorize func() (ownership, error)) error {
	owner, err := authorize()
	if err != nil {
		return err
	}
	p, f, err := owner.provider(plan, provider)
	if err != nil {
		return err
	}
	return f.initCertificates(p, providerVPN(plan, provider))
}

func (owner ownership) provider(plan config.Plan, provider string) (config.Provider, files, error) {
	p, f, err := owner.providerFiles(plan, provider)
	if err != nil {
		return p, f, err
	}
	return p, f, f.initDirs()
}

func (owner ownership) providerFiles(plan config.Plan, provider string) (config.Provider, files, error) {
	p := plan.Providers[provider]
	if p.Type != "x509" || p.Name != provider || !filepath.IsLocal(provider) || provider == "." || strings.ContainsAny(provider, "/\\") {
		return p, files{}, errors.New("invalid X.509 provider")
	}
	if !filepath.IsAbs(plan.PKIDir) || filepath.Clean(plan.PKIDir) != plan.PKIDir || plan.PKIDir == "/" {
		return p, files{}, errors.New("invalid PKI directory")
	}
	return p, files{filepath.Join(plan.PKIDir, provider), owner}, nil
}

func providerVPN(plan config.Plan, provider string) config.Ingress {
	for _, in := range plan.Ingresses {
		if in.Type == "ikev2" && in.Authentication == provider {
			return in
		}
	}
	return config.Ingress{}
}

func caSubject(p config.Provider) pkix.Name {
	return pkix.Name{Organization: []string{p.Organization}, OrganizationalUnit: []string{p.Name}, CommonName: p.Domain + " CA"}
}

// LoadAuthority reads only the public CA as the service user. It never
// creates directories or requires access to the private key.
func LoadAuthority(plan config.Plan, provider string) (*x509.Certificate, error) {
	return (ownership{serviceUID: os.Geteuid(), serviceGID: os.Getegid()}).loadAuthority(plan, provider)
}

func (owner ownership) loadAuthority(plan config.Plan, provider string) (*x509.Certificate, error) {
	p, f, err := owner.providerFiles(plan, provider)
	if err != nil {
		return nil, err
	}
	if err := owner.checkPath(plan.PKIDir, false, false); err != nil {
		return nil, err
	}
	for _, path := range []string{f.dir, filepath.Join(f.dir, "server")} {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if err := owner.check(path, info, os.ModeDir|0750, owner.serviceGID); err != nil {
			return nil, err
		}
	}
	data, err := f.read("server/ca.crt")
	if err != nil {
		return nil, err
	}
	der, err := singlePEM(data, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if err := validateCA(ca, caSubject(p)); err != nil {
		return nil, err
	}
	return ca, nil
}

func (f files) loadCA(p config.Provider) (*keyPair, error) {
	ca, err := f.loadPair("server/ca.crt", "private/ca.key")
	if err != nil || ca == nil {
		return nil, err
	}
	return ca, validateCA(ca.cert, caSubject(p))
}

func (f files) initCertificates(p config.Provider, vpn config.Ingress) error {
	ca, err := f.loadCA(p)
	if err != nil {
		return err
	}
	newCA := ca == nil
	if newCA {
		ca, err = issuePair(caSubject(p), "", nil)
		if err != nil {
			return err
		}
	}

	// Validate the whole set before adding any files. Never adopt existing
	// server material if its issuer is missing, even with the VPN disabled.
	pending := make(map[string]*keyPair)
	seen := map[string]bool{string(ca.cert.RawSubjectPublicKeyInfo): true}
	for _, entry := range []struct{ name, host string }{{"ike", vpn.ID}, {"web", vpn.VPN.StatsHost}} {
		path := "server/" + entry.name
		pair, err := f.loadPair(path+".crt", path+".key")
		if err != nil {
			return err
		}
		if pair == nil {
			if entry.host == "" {
				continue
			}
			dn := pkix.Name{Organization: []string{p.Organization}, CommonName: entry.host}
			pair, err = issuePair(dn, entry.host, ca)
			if err != nil {
				return err
			}
			pending[path] = pair
		} else if newCA || !pair.validServer(ca, entry.host) {
			return fmt.Errorf("invalid %s certificate for provider %s", entry.name, p.Name)
		}
		publicKey := string(pair.cert.RawSubjectPublicKeyInfo)
		if seen[publicKey] {
			return errors.New("reused PKI key")
		}
		seen[publicKey] = true
	}
	if newCA {
		if err := f.savePair("server/ca.crt", "private/ca.key", ca); err != nil {
			return err
		}
	}
	for path, pair := range pending {
		if err := f.savePair(path+".crt", path+".key", pair); err != nil {
			return err
		}
	}
	return nil
}

type keyPair struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func issuePair(subject pkix.Name, host string, ca *keyPair) (*keyPair, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		Subject: subject, NotBefore: now.Add(-5 * time.Minute), BasicConstraintsValid: true,
	}
	if ca == nil {
		template.IsCA = true
		template.MaxPathLenZero = true
		template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		template.NotAfter = now.AddDate(0, 0, 3650)
		ca = &keyPair{cert: template, key: key}
	} else {
		if ip := net.ParseIP(host); ip != nil {
			template.IPAddresses = []net.IP{ip}
		} else {
			template.DNSNames = []string{host}
		}
		template.KeyUsage = x509.KeyUsageDigitalSignature
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		// The lifetime includes the clock skew allowed by NotBefore.
		template.NotAfter = template.NotBefore.Add(825 * 24 * time.Hour)
		if template.NotAfter.After(ca.cert.NotAfter) {
			template.NotAfter = ca.cert.NotAfter
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &keyPair{cert: cert, key: key}, nil
}

func validateCA(c *x509.Certificate, subject pkix.Name) error {
	now := time.Now()
	if !c.IsCA || !c.MaxPathLenZero || c.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign ||
		len(c.ExtKeyUsage)+len(c.UnknownExtKeyUsage)+len(c.UnhandledCriticalExtensions) != 0 || c.Subject.String() != subject.String() ||
		!bytes.Equal(c.RawIssuer, c.RawSubject) || c.CheckSignatureFrom(c) != nil || now.Before(c.NotBefore) || now.After(c.NotAfter) {
		return errors.New("invalid provider CA")
	}
	return nil
}

func (pair *keyPair) validServer(ca *keyPair, host string) bool {
	c := pair.cert
	if c.IsCA || c.KeyUsage != x509.KeyUsageDigitalSignature || len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth ||
		len(c.UnknownExtKeyUsage)+len(c.EmailAddresses)+len(c.URIs) != 0 || len(c.DNSNames)+len(c.IPAddresses) != 1 ||
		host != "" && len(c.DNSNames) == 1 && c.DNSNames[0] != host {
		return false
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	_, err := c.Verify(x509.VerifyOptions{Roots: roots, DNSName: host})
	return err == nil
}

func singlePEM(data []byte, kind string) ([]byte, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != kind || !bytes.Equal(data, pem.EncodeToMemory(block)) {
		return nil, fmt.Errorf("expected a single %s PEM block", kind)
	}
	return block.Bytes, nil
}

func (f files) loadPair(certName, keyName string) (*keyPair, error) {
	crt, certErr := f.read(certName)
	key, keyErr := f.read(keyName)
	if errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist) {
		return nil, nil
	}
	if certErr != nil || keyErr != nil {
		return nil, errors.Join(certErr, keyErr)
	}
	der, err := singlePEM(crt, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	private, err := singlePEM(key, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(private)
	k, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || k.Curve != elliptic.P256() || !k.PublicKey.Equal(c.PublicKey) {
		return nil, fmt.Errorf("invalid or mismatched key: %s", keyName)
	}
	return &keyPair{cert: c, key: k}, nil
}

func (f files) savePair(certName, keyName string, pair *keyPair) error {
	private, err := x509.MarshalPKCS8PrivateKey(pair.key)
	if err != nil {
		return err
	}
	if err := f.create(keyName, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})); err != nil {
		return err
	}
	if err := f.create(certName, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.cert.Raw})); err != nil {
		os.Remove(filepath.Join(f.dir, keyName))
		return err
	}
	return nil
}
