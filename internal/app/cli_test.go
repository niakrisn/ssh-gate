package app

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		files[path] = info.Mode().String()
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			files[path] += string(data)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestCheckOnly(t *testing.T) {
	dir := t.TempDir()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	base := fmt.Sprintf(`storage: {directory: "%s/state"}
control: {socket: "%s/control.sock"}
resolvers:
  remote: {type: tcp, servers: ["127.0.0.1:53"]}
upstreams:
  exit:
    transport: ssh
    resolver: remote
    health_url: https://127.0.0.1:8443
    servers: [{id: exit-1, address: "127.0.0.1:22", user: tunnel}]
access: {default: allow}
routing: {default: exit}
ingresses:
  proxy: {type: socks5, listen: "%s"}
`, dir, dir, listener.Addr())

	check := func(t *testing.T, body string, want int, messages ...string) {
		t.Helper()
		path := filepath.Join(dir, "test.yaml")
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		before := snapshot(t, dir)
		var out, diag bytes.Buffer
		code := Main(t.Context(), []string{"-t", "--config", path}, &out, &diag)
		if code != want || (len(messages) == 0 && diag.Len() != 0) {
			t.Fatalf("exit %d, want %d, stderr %q", code, want, diag.String())
		}
		for _, message := range messages {
			if !strings.Contains(diag.String(), message) {
				t.Fatalf("missing %q in %q", message, diag.String())
			}
		}
		if strings.Contains(out.String()+diag.String(), "private-test-value") {
			t.Fatal("material contents in diagnostics")
		}
		if code == 0 && diag.Len() != 0 {
			t.Log(strings.TrimSpace(diag.String()))
		}
		if after := snapshot(t, dir); !reflect.DeepEqual(before, after) {
			t.Fatal("check changed files")
		}
	}

	t.Run("occupied port and first SSH start", func(t *testing.T) {
		check(t, base, 0)
		check(t, base+"unknown: true\n", 78, "test.yaml:", "unknown")
	})
	t.Run("explicit SSH directory", func(t *testing.T) {
		keys := filepath.Join(dir, "keys")
		body := strings.Replace(base, "transport: ssh", "transport: ssh\n    key_dir: "+keys, 1)
		check(t, body, 78, keys)
		if err := os.Mkdir(keys, 0700); err != nil {
			t.Fatal(err)
		}
		check(t, body, 0)
		// A directory in place of a key fails even when the test runs as root.
		if err := os.Mkdir(filepath.Join(keys, "ssh_key"), 0700); err != nil {
			t.Fatal(err)
		}
		check(t, body, 78, "ssh_key")
	})
	t.Run("FIFO instead of SSH key", func(t *testing.T) {
		keys := filepath.Join(dir, "fifo-keys")
		if err := os.Mkdir(keys, 0700); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(filepath.Join(keys, "ssh_key"), 0600); err != nil {
			t.Fatal(err)
		}
		body := strings.Replace(base, "transport: ssh", "transport: ssh\n    key_dir: "+keys, 1)
		check(t, body, 78, "ssh_key", "not a regular file")
	})

	// Use a unique provider to avoid matching local certificates in the default path.
	provider := "test-" + rand.Text()
	vpn := base + fmt.Sprintf(`  office:
    type: ikev2
    listen: "127.0.0.1"
    id: vpn.example.org
    pool: 10.77.0.0/24
    dns_upstream: exit
    authentication: %s
    critical: false
authentication:
  %s: {type: x509, organization: Test, domain: vpn.example.org}
`, provider, provider)
	t.Run("default VPN materials", func(t *testing.T) {
		check(t, vpn, 0, "warning", "office", provider, "ca.crt")
		check(t, strings.Replace(vpn, "critical: false", "critical: true", 1), 78, "office", "ca.crt")
	})
	t.Run("optional VPN cannot mask a broken SSH key", func(t *testing.T) {
		keys := t.TempDir()
		if err := os.Symlink("missing", filepath.Join(keys, "ssh_key")); err != nil {
			t.Fatal(err)
		}
		check(t, strings.Replace(vpn, "transport: ssh", "transport: ssh\n    key_dir: "+keys, 1), 78, "ssh_key")
	})
	t.Run("explicit PKI and optional HTTPS", func(t *testing.T) {
		body := vpn + fmt.Sprintf("pki: {directory: %q}\n", dir)
		server := filepath.Join(dir, provider, "server")
		check(t, body, 78, filepath.Join(server, "ca.crt"))
		if err := os.MkdirAll(server, 0700); err != nil {
			t.Fatal(err)
		}
		write := func(name string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(server, name), []byte("private-test-value"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		write("ca.crt")
		write("ike.crt")
		check(t, body, 78, "ike.key")
		write("ike.key")
		check(t, body, 0)
		stats := strings.Replace(body, "critical: false", "stats: {enabled: true}", 1)
		check(t, stats, 78, "web.crt")
		write("web.crt")
		check(t, stats, 78, "web.key")
		write("web.key")
		check(t, stats, 0)
	})
}

func TestUnsupportedCommand(t *testing.T) {
	for _, args := range [][]string{{"internal-offline", "extra"}, {"unknown"}, {"-t", "unknown"}, {"-T"}} {
		var out, diag bytes.Buffer
		if code := Main(t.Context(), args, &out, &diag); code == 0 || diag.Len() == 0 {
			t.Errorf("%q: exit %d, stderr %q", args, code, diag.String())
		}
	}
}
