package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"ssh-gate/internal/config"
)

type Device struct {
	Provider, User, Name string
}

// Change contains only public data. Expected is the original device generation.
type Change struct {
	ID, Action string
	Device     Device
	Expected   uint64
	DER        []byte
}

func (c Change) Equal(other Change) bool {
	return c.ID == other.ID && c.Action == other.Action && c.Device == other.Device &&
		c.Expected == other.Expected && bytes.Equal(c.DER, other.DER)
}

// Record describes the result at commit time, even on a later retry.
type Record struct {
	Change
	Generation uint64
	Revoked    bool
}

var (
	ErrOperationNotFound = errors.New("PKI operation not found")
	ErrConflict          = errors.New("conflicting PKI operation")
	ErrDeviceExpired     = errors.New("device certificate expired")
)

// Prepare signs and checks an operation before the CLI submits it for activation.
func Prepare(plan config.Plan, c Change) (Change, error) {
	return prepare(plan, c, administrator)
}

// Export uses an existing operation and never generates a device key.
func Export(plan config.Plan, c Change) error {
	return exportDevice(plan, c, administrator)
}

// LoadChange recovers the original request after an interrupted CLI operation.
// Check the device and action, then call Prepare again before submitting it.
func LoadChange(plan config.Plan, provider, id string) (Change, error) {
	return loadChange(plan, provider, id, administrator)
}

type operation struct {
	files
	provider config.Provider
	vpn      config.Ingress
	lock     *os.File
}

var operationID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func ValidOperationID(id string) bool {
	return operationID.MatchString(id) && !strings.EqualFold(id, "ca.key")
}

func lockOperation(plan config.Plan, provider, id string, authorize func() (ownership, error)) (*operation, error) {
	owner, err := authorize()
	if err != nil {
		return nil, err
	}
	if !ValidOperationID(id) {
		return nil, errors.New("invalid PKI operation ID")
	}
	p, f, err := owner.provider(plan, provider)
	if err != nil {
		return nil, err
	}
	lock, err := openDirectory(filepath.Join(f.dir, "private"))
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		lock.Close()
		return nil, err
	}
	return &operation{f, p, providerVPN(plan, provider), lock}, nil
}

func loadChange(plan config.Plan, provider, id string, authorize func() (ownership, error)) (Change, error) {
	op, err := lockOperation(plan, provider, id, authorize)
	if err != nil {
		return Change{}, err
	}
	defer op.lock.Close()
	c, _, err := op.load(id)
	return c, err
}

func prepare(plan config.Plan, c Change, authorize func() (ownership, error)) (Change, error) {
	return runOperation(plan, c, true, authorize)
}

func exportDevice(plan config.Plan, c Change, authorize func() (ownership, error)) error {
	_, err := runOperation(plan, c, false, authorize)
	return err
}

func (c Change) Valid() bool {
	d := c.Device
	if !ValidOperationID(c.ID) {
		return false
	}
	for _, s := range []string{d.Provider, d.User, d.Name} {
		if strings.TrimSpace(s) == "" || !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
			return false
		}
	}
	return c.Action == "issue" || c.Action == "reissue" || c.Action == "revoke" && len(c.DER) == 0
}

func runOperation(plan config.Plan, c Change, prepare bool, authorize func() (ownership, error)) (Change, error) {
	op, err := lockOperation(plan, c.Device.Provider, c.ID, authorize)
	if err != nil {
		return Change{}, err
	}
	defer op.lock.Close()
	return op.run(c, prepare)
}

func (op *operation) run(c Change, prepare bool) (Change, error) {
	if !c.Valid() || !prepare && c.Action == "revoke" {
		return Change{}, errors.New("invalid PKI request")
	}
	saved, pair, err := op.load(c.ID)
	create := errors.Is(err, os.ErrNotExist)
	if create && prepare && len(c.DER) == 0 {
		saved = c
	} else if err != nil {
		return Change{}, err
	} else if saved.Device != c.Device || saved.Action != c.Action || saved.Expected != c.Expected ||
		len(c.DER) != 0 && !bytes.Equal(saved.DER, c.DER) {
		return Change{}, errors.New("conflicting PKI operation")
	} else if prepare {
		// The prior Rename may have succeeded but its directory Sync failed.
		if err := op.lock.Sync(); err != nil {
			return Change{}, err
		}
	}
	if c.Action == "revoke" {
		if create {
			err = op.save(saved, nil)
		}
		return saved, err
	}
	if op.vpn.ID == "" || !op.vpn.VPN.Gateway.Is4() {
		return Change{}, errors.New("missing IKEv2 settings for provider")
	}
	ca, err := op.loadCA(op.provider)
	if err != nil || ca == nil {
		return Change{}, errors.New("invalid or missing provider CA")
	}
	if create {
		pair, err = issueDevice(op.provider, ca, c)
		if err != nil {
			return Change{}, err
		}
		saved.DER = pair.cert.Raw
	}
	if err := VerifyDevice(op.provider, ca.cert, saved); err != nil {
		return Change{}, err
	}
	if create {
		if err := op.save(saved, pair); err != nil {
			return Change{}, err
		}
	}
	if err := op.export(c.ID, pair, ca.cert); err != nil {
		return Change{}, err
	}
	return saved, nil
}

// Both directories must be absent for a new request. Losing the private
// material must never allow a retry to replace the original identity.
func (op *operation) load(id string) (Change, *keyPair, error) {
	dir := filepath.Join("private", id)
	if err := op.checkDirectory(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if _, exportErr := os.Lstat(filepath.Join(op.dir, "exports", id)); !errors.Is(exportErr, os.ErrNotExist) {
				return Change{}, nil, errors.New("cannot establish a new PKI operation: check existing exports")
			}
		}
		return Change{}, nil, err
	}
	data, err := op.read(filepath.Join(dir, "change.json"))
	var c Change
	if err != nil || json.Unmarshal(data, &c) != nil || !c.Valid() || c.Device.Provider != op.provider.Name || c.ID != id {
		return Change{}, nil, errors.New("invalid PKI operation record")
	}
	if c.Action == "revoke" {
		return c, nil, nil
	}
	pair, err := op.loadPair(filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key"))
	if err != nil || pair == nil || !bytes.Equal(pair.cert.Raw, c.DER) {
		return Change{}, nil, errors.New("invalid or missing device material")
	}
	return c, pair, nil
}

func (op *operation) save(c Change, pair *keyPair) error {
	stage, err := op.stage("private")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage.dir)
	if pair != nil {
		if err := stage.savePair("client.crt", "client.key", pair); err != nil {
			return err
		}
	}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := stage.create("change.json", data); err != nil {
		return err
	}
	if err := syncDirectory(stage.dir); err != nil {
		return err
	}
	if err := os.Rename(stage.dir, filepath.Join(op.dir, "private", c.ID)); err != nil {
		return err
	}
	return op.lock.Sync()
}

// Bind the signed certificate to its request without publishing the random
// operation ID or internal names. All fields exclude NUL. Keep the serial
// positive and within 20 DER octets.
func deviceSerial(host string, c Change) *big.Int {
	d := c.Device
	fields := []string{host, c.ID, c.Action, d.Provider, d.User, d.Name, strconv.FormatUint(c.Expected, 10)}
	sum := sha256.Sum256([]byte(strings.Join(fields, "\x00")))
	sum[0] &= 0x7f
	return new(big.Int).SetBytes(sum[:20])
}

func issueDevice(p config.Provider, ca *keyPair, change Change) (*keyPair, error) {
	host := strings.ToLower(rand.Text()) + "." + p.Domain
	if len(host) > 253 {
		return nil, errors.New("provider domain too long for device name")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber: deviceSerial(host, change),
		Subject:      pkix.Name{Organization: []string{p.Organization}, CommonName: host},
		NotBefore:    now.Add(-5 * time.Minute), NotAfter: now.AddDate(0, 0, 825),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, DNSNames: []string{host},
	}
	if leaf.NotAfter.After(ca.cert.NotAfter) {
		leaf.NotAfter = ca.cert.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &keyPair{cert, key}, nil
}

// VerifyDevice distinguishes an otherwise valid expired certificate, so it
// can be revoked or replaced without granting access to the device.
func VerifyDevice(p config.Provider, ca *x509.Certificate, change Change) error {
	c, err := x509.ParseCertificate(change.DER)
	if err != nil || ca == nil || !change.Valid() || change.Device.Provider != p.Name {
		return errors.New("invalid device certificate")
	}
	label, domain, _ := strings.Cut(c.Subject.CommonName, ".")
	if domain != p.Domain || label == "" || strings.ContainsAny(label, "*\x00") || c.IsCA ||
		len(c.Subject.Organization) != 1 || c.Subject.Organization[0] != p.Organization ||
		c.SerialNumber.Cmp(deviceSerial(c.Subject.CommonName, change)) != 0 ||
		c.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		len(c.UnknownExtKeyUsage)+len(c.IPAddresses)+len(c.EmailAddresses)+len(c.URIs) != 0 ||
		len(c.DNSNames) != 1 || c.DNSNames[0] != c.Subject.CommonName {
		return errors.New("invalid device certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	now := time.Now()
	expired := now.After(c.NotAfter)
	if expired {
		now = c.NotAfter
	}
	_, err = c.Verify(x509.VerifyOptions{CurrentTime: now, Roots: roots, DNSName: c.DNSNames[0], KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return errors.New("untrusted device certificate")
	}
	if expired {
		return ErrDeviceExpired
	}
	return nil
}

func openDirectory(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
}

func syncDirectory(path string) error {
	dir, err := openDirectory(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (f files) checkDirectory(name string) error {
	path := filepath.Join(f.dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	return f.check(path, info, os.ModeDir|0700, f.gid)
}

func (f files) stage(parent string) (files, error) {
	path, err := os.MkdirTemp(filepath.Join(f.dir, parent), ".new-")
	if err != nil {
		return files{}, err
	}
	dir, err := openDirectory(path)
	if err == nil {
		err = setAccess(dir, 0700, f.gid)
		dir.Close()
	}
	if err != nil {
		os.Remove(path)
		return files{}, err
	}
	return files{path, f.ownership}, nil
}
