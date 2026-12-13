package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"software.sslmate.com/src/go-pkcs12"
)

func (op *operation) export(id string, pair *keyPair, ca *x509.Certificate) error {
	var secret [32]byte
	rand.Read(secret[:])
	password := base64.StdEncoding.EncodeToString(secret[:])
	blob, err := pkcs12.Modern2023.Encode(pair.key, pair.cert, []*x509.Certificate{ca}, password)
	if err != nil {
		return errors.New("cannot encode PKCS#12")
	}
	profile := op.profile(pair.cert.DNSNames[0], ca, blob, password)
	if xml.Unmarshal(profile, &struct{}{}) != nil || bytes.Contains(bytes.ToLower(profile), []byte("ssh-gate")) {
		return errors.New("invalid Apple profile")
	}
	stage, err := op.stage("exports")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage.dir)
	if err := stage.create("client.p12", blob); err != nil {
		return err
	}
	if err := stage.create("client.mobileconfig", profile); err != nil {
		return err
	}
	saved, err := stage.read("client.mobileconfig")
	if err != nil || !bytes.Equal(saved, profile) {
		return errors.New("cannot verify Apple profile")
	}
	stored, err := stage.read("client.p12")
	if err != nil || !bytes.Equal(stored, blob) {
		return errors.New("cannot verify PKCS#12")
	}
	key, leaf, chain, err := pkcs12.DecodeChain(stored, password)
	client, ok := key.(*ecdsa.PrivateKey)
	if err != nil || !ok || !pair.key.Equal(client) || !pair.cert.Equal(leaf) || len(chain) != 1 || !chain[0].Equal(ca) {
		return errors.New("wrong PKCS#12 identity")
	}
	if _, _, _, err := pkcs12.DecodeChain(stored, ""); err == nil {
		return errors.New("unencrypted PKCS#12")
	}
	if err := syncDirectory(stage.dir); err != nil {
		return err
	}
	return op.publishExports(id, stage.dir)
}

// Move the files as a pair so the profile always carries the right password.
// Only replace exports created for this operation. Reject unexpected files.
func (op *operation) publishExports(id, stage string) error {
	name := filepath.Join("exports", id)
	target := filepath.Join(op.dir, name)
	parent := filepath.Dir(target)
	backup := ""
	err := op.checkDirectory(name)
	if err == nil {
		entries, err := os.ReadDir(target)
		if err != nil {
			return err
		}
		for _, file := range entries {
			if file.Name() != "client.p12" && file.Name() != "client.mobileconfig" {
				return errors.New("unexpected file in export directory")
			}
			info, err := file.Info()
			if err != nil {
				return err
			}
			if err := op.check(filepath.Join(target, file.Name()), info, 0600, op.gid); err != nil {
				return err
			}
		}
		backup = filepath.Join(parent, ".previous-"+rand.Text())
		if err := os.Rename(target, backup); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(stage, target); err != nil {
		if backup != "" {
			return errors.Join(err, os.Rename(backup, target))
		}
		return err
	}
	if backup != "" {
		if err := os.RemoveAll(backup); err != nil {
			return err
		}
	}
	return syncDirectory(parent)
}

// Stable UUIDv8 names keep Apple payload references intact across re-exports.
func payloadUUID(localID, kind string) string {
	sum := sha256.Sum256([]byte(localID + "\x00" + kind))
	sum[6] = 0x80 | sum[6]&0x0f
	sum[8] = 0x80 | sum[8]&0x3f
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

// The profile contains both the identity and its password. Protect it like a key.
func (op *operation) profile(localID string, ca *x509.Certificate, identity []byte, password string) []byte {
	var b bytes.Buffer
	b.WriteString(xml.Header)
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">`)
	text := func(key, value string) {
		b.WriteString("<key>" + key + "</key><string>")
		xml.EscapeText(&b, []byte(value))
		b.WriteString("</string>")
	}
	list := func(key, value string) {
		b.WriteString("<key>" + key + "</key><array><string>")
		xml.EscapeText(&b, []byte(value))
		b.WriteString("</string></array>")
	}
	content := func(blob []byte) {
		b.WriteString("<key>PayloadContent</key><data>" + base64.StdEncoding.EncodeToString(blob) + "</data>")
	}
	payload := func(kind, name string) {
		b.WriteString("<dict>")
		text("PayloadType", kind)
		text("PayloadDisplayName", name)
		text("PayloadIdentifier", localID+"."+kind)
		text("PayloadUUID", payloadUUID(localID, kind))
		b.WriteString("<key>PayloadVersion</key><integer>1</integer>")
	}

	// Keep the short ID visible even if the device truncates the gateway name.
	name := op.provider.Organization + " [" + payloadUUID(localID, "Configuration")[:8] + "] - " + op.vpn.ID
	payload("Configuration", name)
	text("PayloadOrganization", op.provider.Organization)
	text("PayloadDescription", "IKEv2 VPN through "+op.vpn.ID)
	b.WriteString("<key>PayloadRemovalDisallowed</key><false/><key>PayloadContent</key><array>")

	const client = "com.apple.security.pkcs12"
	payload("com.apple.security.root", "Root CA")
	content(ca.Raw)
	b.WriteString("</dict>")

	payload(client, "Client identity")
	content(identity)
	text("PayloadCertificateFileName", "client.p12")
	text("Password", password)
	b.WriteString("</dict>")

	payload("com.apple.vpn.managed", name)
	text("UserDefinedName", name)
	text("VPNType", "IKEv2")
	b.WriteString("<key>IKEv2</key><dict><key>OnDemandEnabled</key><integer>0</integer>")
	text("AuthenticationMethod", "Certificate")
	text("CertificateType", "ECDSA256")
	text("ServerCertificateIssuerCommonName", ca.Subject.CommonName)
	text("LocalIdentifier", localID)
	text("RemoteAddress", op.vpn.ID)
	text("RemoteIdentifier", op.vpn.ID)
	b.WriteString("<key>ExtendedAuthEnabled</key><integer>0</integer>")
	text("PayloadCertificateUUID", payloadUUID(localID, client))
	b.WriteString("</dict>")

	b.WriteString("<key>DNS</key><dict>")
	text("DNSProtocol", "Cleartext")
	text("DomainName", op.provider.Domain)
	list("ServerAddresses", op.vpn.VPN.Gateway.String())
	if op.vpn.VPN.StatsHost != "" {
		list("SupplementalMatchDomains", op.vpn.VPN.StatsHost)
	}
	b.WriteString("</dict></dict></array></dict></plist>\n")
	return b.Bytes()
}
