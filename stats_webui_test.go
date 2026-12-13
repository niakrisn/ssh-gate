package main

import (
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestStatsWebUIRoutes(t *testing.T) {
	server := newStatsHTTPTestServer(t, nil, statsTestDialer{connected: true}, nil, func() []vpnPeerStats { return nil })
	for _, path := range []string{"/veepin", "/ssh-gate"} {
		t.Run(path, func(t *testing.T) {
			resp := server.request(t, server.client(), http.MethodGet, path)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				body, _ := io.ReadAll(resp.Body)
				t.Fatalf("status = %d, want 200: %s", resp.StatusCode, body)
			}
			if got := resp.Header.Get("Content-Type"); got != "text/html; charset=utf-8" {
				t.Errorf("Content-Type = %q, want text/html", got)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if len(body) == 0 {
				t.Fatal("page body is empty")
			}
		})
	}
}

func TestStatsWebUIUnknownRoute(t *testing.T) {
	server := newStatsHTTPTestServer(t, nil, statsTestDialer{connected: true}, nil, func() []vpnPeerStats { return nil })
	resp := server.request(t, server.client(), http.MethodGet, "/unknown")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
}

func TestStatsWebUIRejectsUnexpectedHost(t *testing.T) {
	server := newStatsHTTPTestServer(t, nil, statsTestDialer{connected: true}, nil, func() []vpnPeerStats { return nil })
	req, err := http.NewRequest(http.MethodGet, server.url+"/veepin", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "attacker.example"
	resp, err := server.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
}

func TestStatsWebUIHasSecurityHeaders(t *testing.T) {
	server := newStatsHTTPTestServer(t, nil, statsTestDialer{connected: true}, nil, func() []vpnPeerStats { return nil })
	resp := server.request(t, server.client(), http.MethodGet, "/veepin")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	for header, want := range map[string]string{
		"X-Frame-Options":        "DENY",
		"X-Content-Type-Options": "nosniff",
		"Cache-Control":          "no-store",
	} {
		if got := resp.Header.Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}
	csp := resp.Header.Get("Content-Security-Policy")
	for _, directive := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, directive) {
			t.Errorf("Content-Security-Policy %q is missing %q", csp, directive)
		}
	}
}

func TestStatsWebUIScriptUsesTextContent(t *testing.T) {
	script, err := os.ReadFile("stats_ui/stats.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), ".textContent") {
		t.Fatal("stats.js must render untrusted API values with textContent")
	}
	for _, unsafe := range []string{".innerHTML", "insertAdjacentHTML", "document.write("} {
		if strings.Contains(string(script), unsafe) {
			t.Errorf("stats.js contains unsafe HTML sink %q", unsafe)
		}
	}
}

func TestStatsWebUIRejectsPlainHTTP(t *testing.T) {
	pki := newStatsTestPKI(t)
	api, err := NewStatsServer(StatsServerConfig{
		Listen: "127.0.0.1:0", CertFile: pki.certFile, KeyFile: pki.keyFile, ClientCAFile: pki.clientCAFile,
	}, statsTestDialer{connected: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(api.ForceClose)
	if err := api.Start(); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get("http://" + api.listener.Addr().String() + "/veepin")
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("plain HTTP returned status %d, want rejection before the UI", resp.StatusCode)
		}
	}
}
