package ssh

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	gossh "golang.org/x/crypto/ssh"
)

type hostKeys struct {
	mu   sync.Mutex
	path string
	pins map[string]string
}

func validFingerprint(fp string) bool {
	raw, ok := strings.CutPrefix(fp, "SHA256:")
	if !ok || len(raw) != base64.RawStdEncoding.EncodedLen(sha256.Size) {
		return false
	}
	digest, err := base64.RawStdEncoding.Strict().DecodeString(raw)
	return err == nil && len(digest) == sha256.Size
}

func loadHostKeys(path string) (*hostKeys, error) {
	data, exists, err := readKey(path)
	if err != nil {
		return nil, err
	}
	keys := &hostKeys{path: path, pins: make(map[string]string)}
	if !exists {
		// Old host keys lack a group. Never guess which group owns them.
		legacy := filepath.Join(filepath.Dir(path), "ssh_known_hosts")
		if _, err := os.Lstat(legacy); err == nil {
			return nil, fmt.Errorf("unscoped SSH host keys at %s: provide group host keys in %s", legacy, path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return keys, nil
	}
	for i, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if len(fields) != 2 || !validFingerprint(fields[1]) {
			return nil, fmt.Errorf("%s:%d: expected server ID and SHA256 fingerprint", path, i+1)
		}
		if keys.pins[fields[0]] != "" {
			return nil, fmt.Errorf("%s:%d: duplicate server ID %q", path, i+1, fields[0])
		}
		keys.pins[fields[0]] = fields[1]
	}
	if len(keys.pins) == 0 {
		return nil, fmt.Errorf("%s contains no SSH host keys", path)
	}
	return keys, nil
}

// Serialize first use across the whole group. Do not authenticate until
// the server's fingerprint has been saved successfully.
func (k *hostKeys) verify(id string, key gossh.PublicKey) error {
	fp := gossh.FingerprintSHA256(key)
	k.mu.Lock()
	defer k.mu.Unlock()
	if pinned := k.pins[id]; pinned != "" {
		if pinned != fp {
			return fmt.Errorf("SSH host key changed for server %q", id)
		}
		return nil
	}
	var data strings.Builder
	for _, name := range slices.Sorted(maps.Keys(k.pins)) {
		fmt.Fprintf(&data, "%s %s\n", name, k.pins[name])
	}
	fmt.Fprintf(&data, "%s %s\n", id, fp)
	if err := writeKey(k.path, []byte(data.String()), 0600, os.Rename); err != nil {
		return fmt.Errorf("save SSH host key for %q: %w", id, err)
	}
	k.pins[id] = fp
	return nil
}
