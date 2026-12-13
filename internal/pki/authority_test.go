package pki

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"ssh-gate/internal/config"
)

func testPKI(t *testing.T) (config.Plan, func() (ownership, error)) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := config.Provider{Name: "company", Type: "x509", Organization: "Example", Domain: "example.test"}
	plan := config.Plan{
		PKIDir:    filepath.Join(base, "pki"),
		Providers: map[string]config.Provider{p.Name: p},
		Ingresses: make(map[string]config.Ingress),
	}
	return plan, func() (ownership, error) {
		return ownership{uid: os.Geteuid(), gid: os.Getegid(), serviceUID: os.Geteuid(), serviceGID: os.Getegid()}, nil
	}
}

func readPKI(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestInitIsolation(t *testing.T) {
	plan, admin := testPKI(t)
	base := filepath.Join(plan.PKIDir, "company")
	server := filepath.Join(base, "server")
	caPath := filepath.Join(server, "ca.crt")
	keyPath := filepath.Join(base, "private", "ca.key")
	if os.Geteuid() != 0 && !errors.Is(Init(plan, "company"), os.ErrPermission) {
		t.Fatal("expected root check before system group lookup")
	}
	if err := initPKI(plan, "unknown", admin); err == nil {
		t.Fatal("accepted unknown provider")
	}
	denied := func() (ownership, error) { return ownership{}, os.ErrPermission }
	if err := initPKI(plan, "company", denied); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("admin check: %v", err)
	}
	if _, err := os.Stat(plan.PKIDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created files before authorization")
	}
	initCompany := func() {
		t.Helper()
		if err := initPKI(plan, "company", admin); err != nil {
			t.Fatal(err)
		}
	}
	cert := func(path, key string) *x509.Certificate {
		t.Helper()
		pair, err := tls.LoadX509KeyPair(path, key)
		if err != nil {
			t.Fatal(err)
		}
		return pair.Leaf
	}
	initCompany()
	original := cert(caPath, keyPath)
	previous := original.SerialNumber
	if !original.IsCA || original.CheckSignatureFrom(original) != nil {
		t.Fatal("invalid CA")
	}
	if entries, err := os.ReadDir(server); err != nil || len(entries) != 1 {
		t.Fatalf("expected only the CA certificate: %v, %v", entries, err)
	}
	in := config.Ingress{Type: "ikev2", Authentication: "company", ID: "vpn.example.test"}
	plan.Ingresses["vpn"] = in
	initCompany()
	ikePath := filepath.Join(server, "ike.crt")
	ikeKey := filepath.Join(server, "ike.key")
	ike := cert(ikePath, ikeKey)
	ca := cert(caPath, keyPath)
	if ca.SerialNumber.Cmp(previous) != 0 || ike.VerifyHostname(in.ID) != nil {
		t.Fatal("wrong issuer or SAN")
	}
	if _, err := os.Stat(filepath.Join(server, "web.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("generated a web key with statistics disabled")
	}
	in.VPN.StatsHost = "stats.example.test"
	plan.Ingresses["vpn"] = in
	initCompany()
	web := cert(filepath.Join(server, "web.crt"), filepath.Join(server, "web.key"))
	roots := x509.NewCertPool()
	roots.AddCert(original)
	for leaf, host := range map[*x509.Certificate]string{ike: in.ID, web: in.VPN.StatsHost} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: host}); err != nil {
			t.Fatal(err)
		}
		if lifetime := leaf.NotAfter.Sub(leaf.NotBefore); lifetime > 825*24*time.Hour {
			t.Errorf("%s certificate lifetime %s exceeds 825 days", host, lifetime)
		}
		if len(leaf.DNSNames) != 1 || leaf.IsCA || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
			t.Fatal("wrong server certificate usage")
		}
		if bytes.Equal(leaf.RawSubjectPublicKeyInfo, ca.RawSubjectPublicKeyInfo) {
			t.Fatal("reused CA key")
		}
	}
	if bytes.Equal(ike.RawSubjectPublicKeyInfo, web.RawSubjectPublicKeyInfo) {
		t.Fatal("shared server key")
	}
	initCompany()
	if !original.Equal(cert(caPath, keyPath)) || !ike.Equal(cert(ikePath, ikeKey)) ||
		!web.Equal(cert(filepath.Join(server, "web.crt"), filepath.Join(server, "web.key"))) {
		t.Fatal("replaced existing certificates")
	}
	for path, mode := range map[string]os.FileMode{
		".": 0750, "server": 0750, "private": 0700, "exports": 0700,
		"private/ca.key": 0600, "server/ca.crt": 0640,
		"server/ike.key": 0640, "server/ike.crt": 0640,
		"server/web.key": 0640, "server/web.crt": 0640,
	} {
		info, err := os.Lstat(filepath.Join(base, path))
		if err != nil {
			t.Fatal(err)
		}
		stat := info.Sys().(*syscall.Stat_t)
		if info.Mode().Perm() != mode || int(stat.Uid) != os.Geteuid() || int(stat.Gid) != os.Getegid() {
			t.Errorf("%s has mode %v, uid %d, gid %d", path, info.Mode(), stat.Uid, stat.Gid)
		}
	}
	other := plan.Providers["company"]
	other.Name = "other"
	plan.Providers[other.Name] = other
	if err := initPKI(plan, other.Name, admin); err != nil {
		t.Fatal(err)
	}
	otherBase := filepath.Join(plan.PKIDir, other.Name)
	if entries, err := os.ReadDir(filepath.Join(otherBase, "server")); err != nil || len(entries) != 1 {
		t.Fatal("issued for a VPN of another provider")
	}
	reject := func(path string, data []byte) {
		t.Helper()
		saved := readPKI(t, path)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := initPKI(plan, "company", admin); err == nil || !bytes.Equal(data, readPKI(t, path)) {
			t.Fatalf("accepted or replaced invalid material at %s", path)
		}
		if err := os.WriteFile(path, saved, 0600); err != nil {
			t.Fatal(err)
		}
	}
	reject(ikeKey, readPKI(t, filepath.Join(server, "web.key")))
	reject(keyPath, readPKI(t, filepath.Join(otherBase, "private", "ca.key")))
	reject(caPath, append(readPKI(t, caPath), readPKI(t, filepath.Join(otherBase, "server", "ca.crt"))...))
	in.ID = "different.example.test"
	plan.Ingresses["vpn"] = in
	if err := initPKI(plan, "company", admin); err == nil || !ike.Equal(cert(ikePath, ikeKey)) {
		t.Fatal("accepted or replaced a certificate for another name")
	}
}

func TestInitIsolationPaths(t *testing.T) {
	for _, path := range []string{"pki", "pki/company", "pki/company/server", "pki/company/private", "pki/company/exports", "pki/company/private/ca.key", "pki/company/server/ca.crt"} {
		t.Run(path, func(t *testing.T) {
			plan, admin := testPKI(t)
			if err := initPKI(plan, "company", admin); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(filepath.Dir(plan.PKIDir), path)
			target := link + ".saved"
			if err := os.Rename(link, target); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			if err := initPKI(plan, "company", admin); err == nil {
				t.Fatal("accepted symlink")
			}
		})
	}
}

func TestInitIsolationTraversal(t *testing.T) {
	plan, admin := testPKI(t)
	parent := plan.PKIDir
	plan.PKIDir = filepath.Join(parent, "pki")
	if err := os.MkdirAll(plan.PKIDir, 0700); err != nil {
		t.Fatal(err)
	}
	// The test service owns these directories. It can use owner-only paths.
	if err := initPKI(plan, "company", admin); err != nil {
		t.Fatalf("owner cannot use private path: %v", err)
	}
	for _, path := range []string{parent, plan.PKIDir} {
		if err := os.Chmod(path, 0611); err != nil {
			t.Fatal(err)
		}
		err := initPKI(plan, "company", admin)
		if restoreErr := os.Chmod(path, 0700); restoreErr != nil {
			t.Fatal(restoreErr)
		}
		var pathErr *os.PathError
		if !errors.As(err, &pathErr) || pathErr.Path != path || !errors.Is(err, os.ErrPermission) {
			t.Fatalf("expected traversal error at %s, got %v", path, err)
		}
	}
}

func TestInitIsolationServicePermissions(t *testing.T) {
	service := ownership{serviceUID: 123, serviceGID: 456}
	for _, tc := range []struct {
		name     string
		mode     os.FileMode
		uid, gid int
		allow    bool
	}{
		{"private parent", 0700, 0, 0, false},
		{"group cannot use other bits", 0701, 0, 456, false},
		{"group can search", 0750, 0, 456, true},
		{"other can search", 0701, 0, 0, true},
		{"owner cannot use group bits", 0611, 123, 456, false},
		{"owner can search", 0700, 123, 456, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if service.canTraverse(tc.mode, tc.uid, tc.gid) != tc.allow {
				t.Fatalf("wrong search permission on %04o for %d:%d", tc.mode, tc.uid, tc.gid)
			}
		})
	}
}

func TestInitIsolationForeignCA(t *testing.T) {
	plan, admin := testPKI(t)
	if err := initPKI(plan, "company", admin); err != nil {
		t.Fatal(err)
	}
	// The 0.8 CA had no path length constraint. Reproduce that difference
	// with a test key, even keeping the subject and key of the new CA.
	base := filepath.Join(plan.PKIDir, "company")
	caPath := filepath.Join(base, "server", "ca.crt")
	current, err := tls.LoadX509KeyPair(caPath, filepath.Join(base, "private", "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	legacy := current.Leaf
	legacy.MaxPathLenZero, legacy.MaxPathLen = false, -1
	der, err := x509.CreateCertificate(rand.Reader, legacy, legacy, legacy.PublicKey, current.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	unrestricted := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(caPath, unrestricted, 0640); err != nil {
		t.Fatal(err)
	}
	if err := initPKI(plan, "company", admin); err == nil || !bytes.Equal(unrestricted, readPKI(t, caPath)) {
		t.Fatal("adopted or replaced an unrestricted CA")
	}
	other := plan.Providers["company"]
	other.Name = "other"
	plan.Providers[other.Name] = other
	if err := initPKI(plan, other.Name, admin); err != nil {
		t.Fatal(err)
	}
	// Copy a complete, matching pair with the same organization and domain.
	// No VPN certificates exist yet to detect the wrong issuer.
	for _, path := range []string{"server/ca.crt", "private/ca.key"} {
		src := filepath.Join(plan.PKIDir, other.Name, path)
		dst := filepath.Join(plan.PKIDir, "company", path)
		if err := os.WriteFile(dst, readPKI(t, src), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := initPKI(plan, "company", admin); err == nil {
		t.Fatal("adopted the CA of another provider")
	}
}

func TestInitIsolationProviderPath(t *testing.T) {
	plan, admin := testPKI(t)
	for _, name := range []string{"..", ".", "../another", "nested/name", "/absolute"} {
		plan.Providers[name] = config.Provider{Name: name, Type: "x509"}
		if err := initPKI(plan, name, admin); err == nil {
			t.Errorf("accepted provider path %q", name)
		}
	}
	if _, err := os.Stat(plan.PKIDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created files for invalid provider")
	}
}

func TestInitIsolationPrivateKey(t *testing.T) {
	plan, admin := testPKI(t)
	if err := initPKI(plan, "company", admin); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(plan.PKIDir, "company", "private", "ca.key")
	if err := os.Chmod(key, 0640); err != nil {
		t.Fatal(err)
	}
	if err := initPKI(plan, "company", admin); err == nil {
		t.Fatal("accepted a group-readable CA key")
	}
	if err := os.Chmod(key, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(key, key+".copy"); err != nil {
		t.Fatal(err)
	}
	if err := initPKI(plan, "company", admin); err == nil {
		t.Fatal("accepted a hard link to the CA key")
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	if err := initPKI(plan, "company", admin); err == nil {
		t.Fatal("accepted an incomplete CA")
	}
	if _, err := os.Stat(key); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("replaced a missing key")
	}
}
