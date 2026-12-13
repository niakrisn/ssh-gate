package config

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"syscall"
)

// ErrOptionalMaterial marks a warning for an optional VPN with default PKI paths.
var ErrOptionalMaterial = errors.New("optional VPN material unavailable")

// CheckMaterials checks read access only. Key validation belongs to startup.
func CheckMaterials(p Plan) error {
	for _, name := range slices.Sorted(maps.Keys(p.Upstreams)) {
		u := p.Upstreams[name]
		if u.Transport != "ssh" {
			continue
		}
		if u.KeyDirExplicit {
			info, err := os.Stat(u.KeyDir)
			if err != nil {
				return fmt.Errorf("upstream %s: %w", name, err)
			}
			if !info.IsDir() {
				return fmt.Errorf("upstream %s: %s is not a directory", name, u.KeyDir)
			}
		}
		// Startup generates missing keys. A dangling symlink is an existing entry.
		for _, file := range []string{"ssh_key", "ssh_key.pub", "ssh_known_hosts." + name} {
			path := filepath.Join(u.KeyDir, file)
			if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err := checkReadable(path); err != nil {
				return fmt.Errorf("upstream %s: %w", name, err)
			}
		}
	}

	// A validated plan has at most one VPN. Check it after shared dependencies
	// so an optional warning cannot mask a fatal error.
	for name, ingress := range p.Ingresses {
		if ingress.Type != "ikev2" {
			continue
		}
		server := filepath.Join(p.PKIDir, ingress.Authentication, "server")
		files := []string{"ca.crt", "ike.crt", "ike.key"}
		if ingress.VPN.StatsHost != "" {
			files = append(files, "web.crt", "web.key")
		}
		for _, file := range files {
			if err := checkReadable(filepath.Join(server, file)); err != nil {
				if !ingress.Critical && !p.PKIDirExplicit {
					return fmt.Errorf("%w for ingress %s: %w", ErrOptionalMaterial, name, err)
				}
				return fmt.Errorf("ingress %s: %w", name, err)
			}
		}
	}
	return nil
}

func checkReadable(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	// Do not block if the file is replaced by a FIFO after Stat.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	opened, err := f.Stat()
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return fmt.Errorf("%s changed during the check", path)
	}
	return closeErr
}
