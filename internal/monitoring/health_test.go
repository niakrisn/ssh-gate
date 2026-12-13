package monitoring

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ssh-gate/internal/accounting"
	"ssh-gate/internal/config"
	"ssh-gate/internal/dns"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/session"
	"ssh-gate/internal/upstream"
)

func TestReadiness(t *testing.T) {
	var latest atomic.Pointer[View]
	latest.Store(&View{})
	plan := config.Plan{
		HealthListen: "127.0.0.1:0", UIAllowedHosts: []string{"test.example"},
		Upstreams: map[string]config.Upstream{
			"east": {Servers: []config.Server{{ID: "one", MaxClientTunnels: 33}}},
			"west": {Servers: []config.Server{{ID: "one", MaxClientTunnels: 55}}},
		},
	}
	health, err := Start(plan, func() View { return *latest.Load() })
	if err != nil {
		t.Fatal(err)
	}
	defer health.ForceClose()
	origin := "http://" + health.(*service).listener.Addr().String()
	client := &http.Client{Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	request := func(method, path, host string, want int) string {
		t.Helper()
		req, err := http.NewRequest(method, origin+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		buf, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s %s %s: %d %q %v", method, host, path, resp.StatusCode, buf, err)
		}
		if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Frame-Options") != "DENY" {
			t.Fatal(resp.Header)
		}
		return string(buf)
	}
	get := func(path string, want int) string { t.Helper(); return request("GET", path, "localhost", want) }
	for _, path := range []string{"/", "/app.js", "/api/status", "/api/connections"} {
		request("GET", path, "unknown.example", 403)
		request("POST", path, "localhost", 405)
	}
	for _, host := range []string{"127.0.0.1", "Localhost", "[::1]:9090", "Test.Example.:9090"} {
		request("GET", "/", host, 200)
	}
	for _, path := range []string{"/", "/app.js", "/connections.js", "/style.css"} {
		if get(path, 200) == "" {
			t.Fatal(path)
		}
	}
	get("/missing", 404)
	request("GET", "/healthz", "probe.example", 200)
	request("GET", "/readyz", "probe.example", 503)
	get("/api/connections", 503)
	if status := get("/api/status", 200); !strings.Contains(status, `"dns":null`) || !strings.Contains(status, `"servers":null`) {
		t.Fatal(status)
	}
	snapshot := View{
		Ready: true, StartedAt: time.Now(),
		Groups: []lifecycle.State{
			{Name: "proxy", Phase: "ready", Ready: true},
			{Name: "vpn", Phase: "ready", Ready: true},
		},
		Upstreams: []upstream.Status{
			{Group: "east", Server: "one", Healthy: true, PendingService: 2, ServiceOpens: 123, Loads: []int{1, 2}},
			{Group: "west", Server: "one", Healthy: true},
			{Group: "direct", Healthy: true},
		},
		DNS: []dns.Status{}, Sessions: []session.ID{},
		Connections: accounting.Snapshot{Active: []accounting.Record{}, History: []accounting.Record{{ID: 1, Proto: "http", Host: "target.example"}, {ID: 2, Proto: "socks5", Host: "target.example"}}},
	}
	checkReadiness := func(v View, code int) string {
		t.Helper()
		latest.Store(&v)
		get("/healthz", 200)
		get("/readyz", code)
		body := get("/api/status", 200)
		var status struct {
			Ready  bool
			Groups []groupStatus
			SSH    struct{ Connected bool }
		}
		if err := json.Unmarshal([]byte(body), &status); err != nil {
			t.Fatal(err)
		}
		vpn := v.Groups[1]
		if status.Ready != (code == 200) || status.SSH.Connected != v.Upstreams[0].Healthy ||
			len(status.Groups) != 2 || status.Groups[1].Name != "vpn" ||
			status.Groups[1].Ready != vpn.Ready || status.Groups[1].Reason != vpn.Reason {
			t.Fatal(body)
		}
		return body
	}

	noVPN := snapshot
	noVPN.Groups = slices.Clone(snapshot.Groups)
	noVPN.Groups[1] = lifecycle.State{Name: "vpn", Phase: "stopped", Reason: "key unavailable"}
	status := checkReadiness(noVPN, 200)
	for _, part := range []string{`"dns":[]`, `"service_opens":123`, `"loads":[1,2]`, `"max_client":33`, `"max_client":55`} {
		if !strings.Contains(status, part) {
			t.Fatalf("missing %s: %s", part, status)
		}
	}
	noSSH := snapshot
	noSSH.Upstreams = slices.Clone(snapshot.Upstreams)
	noSSH.Upstreams[0].Healthy, noSSH.Upstreams[1].Healthy = false, false
	checkReadiness(noSSH, 200)
	if s := get("/api/connections", 200); !strings.Contains(s, `"items":[]`) {
		t.Fatal(s)
	}
	if s := get("/api/connections?tab=history&proto=http&q=TARGET&page_size=1", 200); !strings.Contains(s, `"total":1`) || !strings.Contains(s, `"id":1`) {
		t.Fatal(s)
	}
	for _, bad := range []string{"tab=no", "page_size=201", "page=-1", "page_size=x"} {
		get("/api/connections?"+bad, 400)
	}
	noControl := snapshot
	noControl.Ready = false // E3 supplies this flag while SSH and VPN are still healthy.
	checkReadiness(noControl, 503)
	direct := snapshot
	direct.Upstreams = []upstream.Status{{Group: "direct", Healthy: true}}
	direct.DNS = []dns.Status{{Resolver: "system", Available: true, RTT: 1500 * time.Microsecond}}
	latest.Store(&direct)
	get("/readyz", 200)
	if status := get("/api/status", 200); !strings.Contains(status, `"servers":[]`) || !strings.Contains(status, `"rtt_ms":1.5`) {
		t.Fatal(status)
	}
	if !health.Ready() || health.StopAccept() != nil || health.Ready() {
		t.Fatal("listener readiness")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := health.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-health.Done(); err != nil {
		t.Fatal(err)
	}
	if err := health.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestReadinessForceClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	started := make(chan struct{})
	unblock := make(chan struct{})
	h, err := Start(config.Plan{HealthListen: "127.0.0.1:0"}, func() View {
		close(started)
		select {
		case <-ctx.Done():
		case <-unblock:
		}
		return View{}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.ForceClose()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+h.(*service).listener.Addr().String()+"/api/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	h.ForceClose()
	expired, stop := context.WithCancel(ctx)
	stop()
	if h.Drain(expired) == nil {
		t.Fatal("confirmed shutdown before handler returned")
	}
	close(unblock)
	if err := h.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-h.Done(); err != nil {
		t.Fatal(err)
	}
}
