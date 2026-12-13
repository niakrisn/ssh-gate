package ssh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	gossh "golang.org/x/crypto/ssh"
)

// Only an absent entry permits first use. A dangling symlink or FIFO is
// an invalid key, even if an earlier configuration check passed.
func readKey(path string) ([]byte, bool, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := io.ReadAll(f)
	return data, true, err
}

func writeKey(path string, data []byte, mode os.FileMode, publish func(string, string) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".key-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return publish(f.Name(), path)
}

func generateKey(path string) error {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	block, err := gossh.MarshalPrivateKey(key, "")
	if err != nil {
		return err
	}
	// Groups may share a key directory. Link publishes a complete file
	// without replacing a key created by a concurrent start.
	err = writeKey(path, pem.EncodeToMemory(block), 0600, os.Link)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	return err
}

func matchesPublicKey(data []byte, want gossh.PublicKey) bool {
	// ParseAuthorizedKey skips invalid lines. A .pub file must hold one key.
	line := bytes.Trim(data, " \t\r\n")
	if bytes.ContainsAny(line, "\r\n") {
		return false
	}
	key, _, options, _, err := gossh.ParseAuthorizedKey(line)
	return err == nil && len(options) == 0 && bytes.Equal(key.Marshal(), want.Marshal())
}

func loadSigner(dir string) (gossh.Signer, error) {
	path := filepath.Join(dir, "ssh_key")
	data, exists, err := readKey(path)
	if err != nil {
		return nil, err
	}
	if !exists {
		if err := generateKey(path); err != nil {
			return nil, fmt.Errorf("generate SSH key: %w", err)
		}
		data, _, err = readKey(path)
		if err != nil {
			return nil, err
		}
	}
	signer, err := gossh.ParsePrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	current, _, err := readKey(path + ".pub")
	if err != nil {
		return nil, err
	}
	if !matchesPublicKey(current, signer.PublicKey()) {
		pub := gossh.MarshalAuthorizedKey(signer.PublicKey())
		if err := writeKey(path+".pub", pub, 0644, os.Rename); err != nil {
			return nil, fmt.Errorf("write SSH public key: %w", err)
		}
	}
	return signer, nil
}
