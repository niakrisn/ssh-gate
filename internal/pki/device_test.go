package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"software.sslmate.com/src/go-pkcs12"
	"ssh-gate/internal/config"
)

// Decode the plist independently of the profile generator.
type plistNode struct {
	XMLName  xml.Name
	Text     string      `xml:",chardata"`
	Children []plistNode `xml:",any"`
}

func (n plistNode) dict(t *testing.T) map[string]plistNode {
	t.Helper()
	if n.XMLName.Local != "dict" || len(n.Children)%2 != 0 {
		t.Fatal("invalid plist dictionary")
	}
	m := make(map[string]plistNode)
	for i := 0; i < len(n.Children); i += 2 {
		k := n.Children[i]
		if _, seen := m[k.Text]; seen || k.XMLName.Local != "key" {
			t.Fatal("duplicate or invalid plist key")
		}
		m[k.Text] = n.Children[i+1]
	}
	return m
}

func (n plistNode) blob(t *testing.T) []byte {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(n.Text)
	if n.XMLName.Local != "data" || err != nil {
		t.Fatal("invalid plist data")
	}
	return data
}

func (n plistNode) strings() []string {
	var out []string
	for _, el := range n.Children {
		if el.XMLName.Local != "string" {
			return nil
		}
		out = append(out, el.Text)
	}
	return out
}

func devicePKI(t *testing.T) (config.Plan, func() (ownership, error), Change) {
	t.Helper()
	plan, admin := testPKI(t)
	p := plan.Providers["company"]
	p.Organization = "A & B <Lab>"
	plan.Providers[p.Name] = p
	plan.Ingresses["vpn"] = config.Ingress{
		Type: "ikev2", ID: "vpn.example.test", Authentication: p.Name,
		VPN: config.VPN{Gateway: netip.MustParseAddr("10.0.0.1"), StatsHost: "stats.example.test"},
	}
	if err := initPKI(plan, p.Name, admin); err != nil {
		t.Fatal(err)
	}
	return plan, admin, Change{ID: "req.1", Action: "issue", Device: Device{Provider: p.Name, User: "private.login", Name: "phone"}}
}

func TestDeviceExport(t *testing.T) {
	plan, admin, req := devicePKI(t)
	base := filepath.Join(plan.PKIDir, "company")
	private := filepath.Join(base, "private", req.ID)
	exports := filepath.Join(base, "exports", req.ID)
	if os.Geteuid() != 0 {
		if _, err := Prepare(plan, req); !errors.Is(err, os.ErrPermission) {
			t.Fatal("unprivileged Prepare")
		}
		if _, err := LoadChange(plan, "company", req.ID); !errors.Is(err, os.ErrPermission) {
			t.Fatal("unprivileged LoadChange")
		}
		if err := Export(plan, req); !errors.Is(err, os.ErrPermission) {
			t.Fatal("unprivileged Export")
		}
	}
	c, err := prepare(plan, req, admin)
	if err != nil {
		t.Fatal(err)
	}
	check := func() (string, string) {
		t.Helper()
		for _, path := range []string{private, exports} {
			info, err := os.Lstat(path)
			if err != nil || info.Mode() != 0700|os.ModeDir {
				t.Fatal("unsafe operation directory")
			}
			entries, err := os.ReadDir(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				info, err := entry.Info()
				if err != nil || info.Mode() != 0600 {
					t.Fatal("unsafe operation file")
				}
			}
		}
		profile := readPKI(t, filepath.Join(exports, "client.mobileconfig"))
		if bytes.Contains(profile, []byte("ssh-gate")) || bytes.Contains(profile, []byte(c.Device.User)) {
			t.Fatal("product or user in profile")
		}
		var plist plistNode
		if xml.Unmarshal(profile, &plist) != nil || plist.XMLName.Local != "plist" || len(plist.Children) != 1 {
			t.Fatal("invalid profile")
		}
		root := plist.Children[0].dict(t)
		if root["PayloadType"].Text != "Configuration" || root["PayloadOrganization"].Text != plan.Providers["company"].Organization {
			t.Fatal("invalid profile header")
		}
		payloads := make(map[string]map[string]plistNode)
		uuids := map[string]bool{root["PayloadUUID"].Text: true}
		for _, ent := range root["PayloadContent"].Children {
			p := ent.dict(t)
			uuid := p["PayloadUUID"].Text
			if len(uuid) != 36 || uuids[uuid] {
				t.Fatal("bad payload UUID")
			}
			uuids[uuid] = true
			payloads[p["PayloadType"].Text] = p
		}
		ca := payloads["com.apple.security.root"]
		identity := payloads["com.apple.security.pkcs12"]
		vpn := payloads["com.apple.vpn.managed"]
		ike := vpn["IKEv2"].dict(t)
		if len(payloads) != 3 || ca == nil || identity == nil {
			t.Error("expected a root, an identity and a named VPN")
		}
		shortID, _, ok := strings.Cut(root["PayloadUUID"].Text, "-")
		wantName := "A & B <Lab> [" + shortID + "] - vpn.example.test"
		if !ok || len(shortID) != 8 || root["PayloadDisplayName"].Text != wantName ||
			vpn["PayloadDisplayName"].Text != wantName || vpn["UserDefinedName"].Text != wantName {
			t.Error("profile and VPN must show the organization, short profile ID and gateway")
		}
		if _, ok := ike["RemoteCertificateAnchorUUID"]; ok || ike["PayloadCertificateUUID"].Text != identity["PayloadUUID"].Text {
			t.Error("invalid certificate references")
		}
		if vpn["VPNType"].Text != "IKEv2" || ike["OnDemandEnabled"].XMLName.Local != "integer" || ike["OnDemandEnabled"].Text != "0" ||
			ike["RemoteIdentifier"].Text != "vpn.example.test" || ike["RemoteAddress"].Text != "vpn.example.test" ||
			ike["CertificateType"].Text != "ECDSA256" || ike["ServerCertificateIssuerCommonName"].Text != "example.test CA" ||
			ike["AuthenticationMethod"].Text != "Certificate" ||
			ike["ExtendedAuthEnabled"].XMLName.Local != "integer" || ike["ExtendedAuthEnabled"].Text != "0" {
			t.Error("wrong VPN configuration")
		}
		dns := vpn["DNS"].dict(t)
		if dns["DNSProtocol"].Text != "Cleartext" || dns["DomainName"].Text != "example.test" ||
			!slices.Equal(dns["ServerAddresses"].strings(), []string{"10.0.0.1"}) ||
			!slices.Equal(dns["SupplementalMatchDomains"].strings(), []string{"stats.example.test"}) {
			t.Fatal("wrong tunnel DNS")
		}
		password := identity["Password"].Text
		blob := identity["PayloadContent"].blob(t)
		if len(password) < 32 || !bytes.Equal(blob, readPKI(t, filepath.Join(exports, "client.p12"))) {
			t.Fatal("wrong password or PKCS#12")
		}
		if _, _, _, err := pkcs12.DecodeChain(blob, ""); err == nil {
			t.Fatal("unencrypted identity")
		}
		k, leaf, chain, err := pkcs12.DecodeChain(blob, password)
		if err != nil || len(chain) != 1 || leaf.CheckSignatureFrom(chain[0]) != nil {
			t.Fatal("invalid identity chain")
		}
		localID := ike["LocalIdentifier"].Text
		label, domain, _ := strings.Cut(localID, ".")
		if !bytes.Equal(leaf.Raw, c.DER) || leaf.VerifyHostname(localID) != nil || leaf.Subject.CommonName != localID ||
			len(leaf.DNSNames) != 1 || domain != "example.test" || label == "" || label == c.Device.Name ||
			!slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
			t.Fatal("wrong device")
		}
		owner, _ := admin()
		f := files{base, owner}
		pair, err := f.loadPair("private/req.1/client.crt", "private/req.1/client.key")
		if err != nil || pair == nil || !pair.cert.Equal(leaf) || !pair.key.Equal(k.(*ecdsa.PrivateKey)) {
			t.Fatal("wrong exported key or certificate")
		}
		issuer, err := f.loadCA(plan.Providers["company"])
		if err != nil || !chain[0].Equal(issuer.cert) || !bytes.Equal(ca["PayloadContent"].blob(t), issuer.cert.Raw) {
			t.Fatal("wrong CA")
		}
		return password, root["PayloadUUID"].Text
	}
	password, profileID := check()
	key := filepath.Join(private, "client.key")
	keyBefore := readPKI(t, key)
	if err := exportDevice(plan, c, admin); err != nil {
		t.Fatal(err)
	}
	if next, id := check(); next == password || id != profileID || !bytes.Equal(keyBefore, readPKI(t, key)) {
		t.Fatal("expected a fresh password and the original profile and key")
	}
	again, err := prepare(plan, req, admin)
	if err != nil || !bytes.Equal(again.DER, c.DER) {
		t.Fatal("retry changed certificate")
	}
	saved, err := loadChange(plan, "company", req.ID, admin)
	if err != nil || saved.Device != req.Device || saved.Action != req.Action || !bytes.Equal(saved.DER, c.DER) {
		t.Fatal("operation not recoverable")
	}
	other := plan.Providers["company"]
	other.Name = "other"
	plan.Providers[other.Name] = other
	if _, err := loadChange(plan, other.Name, req.ID, admin); err == nil {
		t.Fatal("read another provider's operation")
	}
}

func TestDeviceExportOrphan(t *testing.T) {
	plan, admin, req := devicePKI(t)
	if _, err := prepare(plan, req, admin); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(plan.PKIDir, req.Device.Provider)
	private := filepath.Join(base, "private", req.ID)
	export := filepath.Join(base, "exports", req.ID)
	profile := readPKI(t, filepath.Join(export, "client.mobileconfig"))
	identity := readPKI(t, filepath.Join(export, "client.p12"))
	if err := os.Rename(private, private+".lost"); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(plan, req, admin); err == nil {
		t.Error("issued new keys for an existing export")
	}
	if _, err := os.Lstat(private); !errors.Is(err, os.ErrNotExist) {
		t.Error("created new private material")
	}
	if !bytes.Equal(profile, readPKI(t, filepath.Join(export, "client.mobileconfig"))) ||
		!bytes.Equal(identity, readPKI(t, filepath.Join(export, "client.p12"))) {
		t.Error("replaced existing export")
	}
}

func TestDeviceExportSyncRetry(t *testing.T) {
	for _, action := range []string{"issue", "reissue", "revoke"} {
		t.Run(action, func(t *testing.T) {
			plan, admin, req := devicePKI(t)
			req.Action = action
			op, err := lockOperation(plan, req.Device.Provider, req.ID, admin)
			if err != nil {
				t.Fatal(err)
			}
			// A closed descriptor makes the private directory Sync fail
			// after Rename. This isolated operation has no other writers.
			if err := op.lock.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := op.run(req, true); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("first sync failure: %v", err)
			}
			pending, _, err := op.load(req.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := op.run(req, true); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("retry skipped directory sync: %v", err)
			}
			got, err := prepare(plan, req, admin)
			if err != nil || got.Action != action || !bytes.Equal(got.DER, pending.DER) {
				t.Fatal("retry lost the original operation")
			}
		})
	}
}

func TestDeviceExportRetry(t *testing.T) {
	plan, admin, req := devicePKI(t)
	results := make(chan Change, 2)
	for range 2 {
		go func() {
			got, err := prepare(plan, req, admin)
			if err != nil {
				t.Error(err)
			}
			results <- got
		}()
	}
	first, second := <-results, <-results
	if len(first.DER) == 0 || !bytes.Equal(first.DER, second.DER) {
		t.Fatal("parallel retry issued a second certificate")
	}
	for _, change := range []func(*Change){
		func(c *Change) { c.Device.Name = "other" },
		func(c *Change) { c.Device.User = "other" },
		func(c *Change) { c.Expected++ },
		func(c *Change) { c.Action = "reissue" },
		func(c *Change) { c.Action = "revoke"; c.DER = nil },
		func(c *Change) { c.ID = "../req.1" },
		func(c *Change) { c.DER = []byte("invalid") },
	} {
		bad := first
		change(&bad)
		if _, err := prepare(plan, bad, admin); err == nil {
			t.Fatal("accepted conflicting operation")
		}
		if err := exportDevice(plan, bad, admin); err == nil {
			t.Fatal("exported conflicting operation")
		}
	}
	base := filepath.Join(plan.PKIDir, "company")
	private := filepath.Join(base, "private", req.ID)
	export := filepath.Join(base, "exports", req.ID, "client.mobileconfig")
	old := readPKI(t, export)
	next := req
	next.Action = "reissue"
	next.ID = "req-2"
	next.Expected = 1
	// A failed export must never publish another device's credentials.
	pending, err := prepare(plan, next, admin)
	if err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(base, "exports", next.ID)
	if err := os.Rename(bad, bad+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(export), bad); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(plan, next, admin); err == nil {
		t.Fatal("accepted linked export")
	}
	if !bytes.Equal(old, readPKI(t, export)) {
		t.Fatal("failed preparation replaced the active profile")
	}
	loaded, err := loadChange(plan, "company", next.ID, admin)
	if err != nil || !bytes.Equal(loaded.DER, pending.DER) {
		t.Fatal("lost the pending operation after export failed")
	}
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	rotated, err := prepare(plan, next, admin)
	if err != nil || !bytes.Equal(pending.DER, rotated.DER) || bytes.Equal(first.DER, rotated.DER) || !bytes.Equal(old, readPKI(t, export)) {
		t.Fatal("reissue did not isolate the new certificate")
	}
	prevLeaf, _ := x509.ParseCertificate(first.DER)
	newLeaf, err := x509.ParseCertificate(rotated.DER)
	if err != nil || bytes.Equal(prevLeaf.RawSubjectPublicKeyInfo, newLeaf.RawSubjectPublicKeyInfo) {
		t.Fatal("reused old key")
	}
	saved, err := loadChange(plan, "company", next.ID, admin)
	if err != nil || saved.Expected != 1 || !bytes.Equal(saved.DER, rotated.DER) {
		t.Fatal("lost original generation on retry")
	}
	if err := os.Remove(filepath.Join(private, "client.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(plan, req, admin); err == nil {
		t.Fatal("regenerated missing key")
	}
	if err := exportDevice(plan, first, admin); err == nil {
		t.Fatal("exported incomplete pair")
	}
	if err := os.Remove(filepath.Join(base, "private", "ca.key")); err != nil {
		t.Fatal(err)
	}
	revoke := Change{ID: "req-3", Action: "revoke", Device: first.Device, Expected: 2}
	if _, err := prepare(plan, revoke, admin); err != nil {
		t.Fatal(err)
	}
	saved, err = loadChange(plan, "company", revoke.ID, admin)
	if err != nil || saved.Expected != revoke.Expected || len(saved.DER) != 0 || saved.Action != "revoke" {
		t.Fatal("could not resume revoke without the CA key")
	}
	if err := exportDevice(plan, saved, admin); err == nil {
		t.Fatal("exported revocation")
	}
}

func TestDeviceBinding(t *testing.T) {
	plan, admin, req := devicePKI(t)
	c, err := prepare(plan, req, admin)
	if err != nil {
		t.Fatal(err)
	}
	p := plan.Providers[c.Device.Provider]
	owner, err := admin()
	if err != nil {
		t.Fatal(err)
	}
	ca, err := owner.loadAuthority(plan, p.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyDevice(p, ca, c); err != nil {
		t.Fatal(err)
	}
	for name, modify := range map[string]func(*Change){
		"id":         func(ch *Change) { ch.ID += "2" },
		"action":     func(ch *Change) { ch.Action = "reissue" },
		"generation": func(ch *Change) { ch.Expected++ },
		"provider":   func(ch *Change) { ch.Device.Provider = "other" },
		"user":       func(ch *Change) { ch.Device.User = "bob" },
		"device":     func(ch *Change) { ch.Device.Name = "tablet" },
		"DER":        func(ch *Change) { ch.DER = ca.Raw },
	} {
		bad := c
		modify(&bad)
		if err := VerifyDevice(p, ca, bad); err == nil {
			t.Errorf("accepted altered %s", name)
		}
	}
	// The daemon must not open the private directory.
	base := filepath.Join(plan.PKIDir, p.Name)
	if err := os.Rename(filepath.Join(base, "private"), filepath.Join(base, "saved")); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.loadAuthority(plan, p.Name); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.loadAuthority(plan, "unknown"); err == nil {
		t.Fatal("loaded authority for an unknown provider")
	}
	linked := plan
	linked.PKIDir += ".link"
	if err := os.Symlink(plan.PKIDir, linked.PKIDir); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.loadAuthority(linked, p.Name); err == nil {
		t.Fatal("accepted linked PKI directory")
	}
	cert := filepath.Join(base, "server", "ca.crt")
	if err := os.Chmod(cert, 0660); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.loadAuthority(plan, p.Name); err == nil {
		t.Fatal("accepted writable CA")
	}
}
