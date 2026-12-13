package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/xen0bit/veepin/client"
)

type statsTestDialer struct {
	connected bool
}

func (d statsTestDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("unexpected dial")
}

func (d statsTestDialer) Connected() bool { return d.connected }
func (statsTestDialer) stop()             {}

type statsTestPKI struct {
	caCert       *x509.Certificate
	caKey        *ecdsa.PrivateKey
	caPool       *x509.CertPool
	certFile     string
	keyFile      string
	clientCAFile string
}

func newStatsTestPKI(t *testing.T) *statsTestPKI {
	t.Helper()
	dir := t.TempDir()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: "ssh-gate stats test CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	_, serverDER, serverKeyPEM := statsTestLeaf(t, caCert, caKey, "stats.niakrisn.ru", x509.ExtKeyUsageServerAuth)
	certFile := filepath.Join(dir, "web.crt")
	keyFile := filepath.Join(dir, "web.key")
	clientCAFile := filepath.Join(dir, "client-ca.crt")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, serverKeyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientCAFile, caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	return &statsTestPKI{
		caCert:       caCert,
		caKey:        caKey,
		caPool:       caPool,
		certFile:     certFile,
		keyFile:      keyFile,
		clientCAFile: clientCAFile,
	}
}

func statsTestLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, commonName string, usage x509.ExtKeyUsage) (tls.Certificate, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{usage},
		BasicConstraintsValid: true,
	}
	if usage == x509.ExtKeyUsageServerAuth {
		template.DNSNames = []string{"stats.niakrisn.ru"}
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair, der, keyPEM
}

func (p *statsTestPKI) clientCertificate(t *testing.T, commonName string) tls.Certificate {
	t.Helper()
	pair, _, _ := statsTestLeaf(t, p.caCert, p.caKey, commonName, x509.ExtKeyUsageClientAuth)
	return pair
}

type statsHTTPTestServer struct {
	url string
	pki *statsTestPKI
}

func newStatsHTTPTestServer(t *testing.T, adminIDs []string, d dialer, tracker *ConnTracker, peers func() []vpnPeerStats) *statsHTTPTestServer {
	t.Helper()
	pki := newStatsTestPKI(t)
	api, err := NewStatsServer(StatsServerConfig{
		Listen:         "127.0.0.1:0",
		CertFile:       pki.certFile,
		KeyFile:        pki.keyFile,
		ClientCAFile:   pki.clientCAFile,
		AdminClientIDs: adminIDs,
	}, d, tracker, peers)
	if err != nil {
		t.Fatalf("NewStatsServer: %v", err)
	}
	t.Cleanup(api.ForceClose)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = "10.77.0.5:12345"
		api.handler().ServeHTTP(w, r)
	})
	server := httptest.NewUnstartedServer(handler)
	server.TLS = api.http.TLSConfig.Clone()
	server.StartTLS()
	t.Cleanup(server.Close)
	return &statsHTTPTestServer{url: server.URL, pki: pki}
}

func (s *statsHTTPTestServer) client(certificates ...tls.Certificate) *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs:      s.pki.caPool,
		Certificates: certificates,
		MinVersion:   tls.VersionTLS12,
	}}}
}

func (s *statsHTTPTestServer) request(t *testing.T, client *http.Client, method, path string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, s.url+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "stats.niakrisn.ru"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp
}

func TestStatsSummaryContainsOnlyAggregates(t *testing.T) {
	tracker := NewConnTracker(10, time.Minute)
	tracker.Begin(ConnMeta{Proto: "socks5", Src: "10.77.0.8:50000"}, "private.example", 443)
	peers := func() []vpnPeerStats {
		return []vpnPeerStats{
			{ID: "peer-a", Name: "secret-a", Address: "10.77.0.2", State: "connected", RxBytes: 100, TxBytes: 200, RxPackets: 3, TxPackets: 4},
			{ID: "peer-b", Name: "secret-b", Address: "10.77.0.3", State: "connected", RxBytes: 300, TxBytes: 400, RxPackets: 5, TxPackets: 6},
		}
	}
	server := newStatsHTTPTestServer(t, nil, statsTestDialer{connected: true}, tracker, peers)
	resp := server.request(t, server.client(), http.MethodGet, "/api/stats/summary")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	wantKeys := []string{"vpn_peers", "vpn_rx_bytes", "vpn_tx_bytes", "ssh_connected", "active_connections", "uptime_s"}
	if len(body) != len(wantKeys) {
		t.Fatalf("summary keys = %v, want only %v", body, wantKeys)
	}
	for _, key := range wantKeys {
		if _, ok := body[key]; !ok {
			t.Errorf("summary is missing aggregate field %q", key)
		}
	}
	if body["vpn_peers"] != float64(2) || body["vpn_rx_bytes"] != float64(400) || body["vpn_tx_bytes"] != float64(600) {
		t.Errorf("VPN aggregates = %v, want 2 peers, 400 rx bytes, 600 tx bytes", body)
	}
	if body["ssh_connected"] != true || body["active_connections"] != float64(1) {
		t.Errorf("SSH aggregates = %v, want connected=true and one active connection", body)
	}
	if _, ok := body["uptime_s"].(float64); !ok {
		t.Errorf("uptime_s = %T, want numeric seconds", body["uptime_s"])
	}
	encoded, _ := json.Marshal(body)
	for _, private := range []string{"peer-a", "secret-a", "10.77.0.2", "private.example"} {
		if strings.Contains(string(encoded), private) {
			t.Errorf("summary exposed per-client data %q: %s", private, encoded)
		}
	}
}

func TestStatsDetailsRequireClientCertificate(t *testing.T) {
	server := newStatsHTTPTestServer(t, []string{"admin"}, statsTestDialer{connected: true}, nil, func() []vpnPeerStats { return nil })
	for _, path := range []string{"/api/admin/veepin", "/api/admin/ssh-gate?tab=active&page=1&page_size=50"} {
		t.Run(path, func(t *testing.T) {
			resp := server.request(t, server.client(), http.MethodGet, path)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 without a client certificate", resp.StatusCode)
			}
		})
	}
}

func TestStatsDetailsRejectNonAdmin(t *testing.T) {
	server := newStatsHTTPTestServer(t, []string{"admin"}, statsTestDialer{connected: true}, nil, func() []vpnPeerStats { return nil })
	client := server.client(server.pki.clientCertificate(t, "regular.vpn.ssh-gate"))
	for _, path := range []string{"/api/admin/veepin", "/api/admin/ssh-gate?tab=active&page=1&page_size=50"} {
		t.Run(path, func(t *testing.T) {
			resp := server.request(t, client, http.MethodGet, path)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 for an unlisted client ID", resp.StatusCode)
			}
		})
	}
}

func TestStatsEmptyAdminListDeniesDetails(t *testing.T) {
	server := newStatsHTTPTestServer(t, nil, statsTestDialer{connected: true}, nil, func() []vpnPeerStats { return nil })
	client := server.client(server.pki.clientCertificate(t, "admin.vpn.ssh-gate"))
	for _, path := range []string{"/api/admin/veepin", "/api/admin/ssh-gate?tab=active&page=1&page_size=50"} {
		t.Run(path, func(t *testing.T) {
			resp := server.request(t, client, http.MethodGet, path)
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 with an empty admin list", resp.StatusCode)
			}
		})
	}
}

func TestStatsDetailsPermitListedAdmin(t *testing.T) {
	peers := func() []vpnPeerStats {
		return []vpnPeerStats{{
			ID: "admin.vpn.ssh-gate", Name: "admin", Address: "10.77.0.2", State: "connected",
			LastHandshake: "2026-12-09T12:00:00Z", LastSeen: "2026-12-09T12:01:00Z",
			RxBytes: 123, TxBytes: 456, RxPackets: 7, TxPackets: 8,
		}}
	}
	server := newStatsHTTPTestServer(t, []string{"admin"}, statsTestDialer{connected: true}, nil, peers)
	client := server.client(server.pki.clientCertificate(t, "admin.vpn.ssh-gate"))
	resp := server.request(t, client, http.MethodGet, "/api/admin/veepin")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var body struct {
		Items []vpnPeerStats `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	want := peers()
	if !reflect.DeepEqual(body.Items, want) {
		t.Fatalf("items = %+v, want %+v", body.Items, want)
	}
}

func TestStatsRejectsUnexpectedHost(t *testing.T) {
	server := newStatsHTTPTestServer(t, nil, statsTestDialer{connected: true}, nil, func() []vpnPeerStats { return nil })
	req, err := http.NewRequest(http.MethodGet, server.url+"/api/stats/summary", nil)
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
		t.Fatalf("status = %d, want 403 for an unexpected Host", resp.StatusCode)
	}
}

func TestStatsRejectsNonGET(t *testing.T) {
	server := newStatsHTTPTestServer(t, nil, statsTestDialer{connected: true}, nil, func() []vpnPeerStats { return nil })
	resp := server.request(t, server.client(), http.MethodPost, "/api/stats/summary")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405 for non-GET", resp.StatusCode)
	}
}

type statsPeerVPNRuntime struct {
	peers []client.PeerInfo
}

func (statsPeerVPNRuntime) ListenAndServe() error { return nil }
func (statsPeerVPNRuntime) Close() error          { return nil }
func (r statsPeerVPNRuntime) Peers() []client.PeerInfo {
	return append([]client.PeerInfo(nil), r.peers...)
}

func TestVPNPeerStatsMapsAllFields(t *testing.T) {
	peer := client.PeerInfo{
		ID: "client-id", Name: "label", Address: "10.77.0.9", State: "connected",
		LastHandshake: "2026-12-09T12:00:00Z", LastSeen: "2026-12-09T12:01:00Z",
		RxBytes: 123, TxBytes: 456, RxPackets: 7, TxPackets: 8,
	}
	server := &vpnServer{rt: statsPeerVPNRuntime{peers: []client.PeerInfo{peer}}}
	got := server.PeerStats()
	want := []vpnPeerStats{{
		ID: peer.ID, Name: peer.Name, Address: peer.Address, State: peer.State,
		LastHandshake: peer.LastHandshake, LastSeen: peer.LastSeen,
		RxBytes: peer.RxBytes, TxBytes: peer.TxBytes, RxPackets: peer.RxPackets, TxPackets: peer.TxPackets,
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PeerStats = %+v, want %+v", got, want)
	}
}

func TestStartStatsServerUsesVPNPeerStats(t *testing.T) {
	pki := newStatsTestPKI(t)
	peer := client.PeerInfo{ID: "client-id", Address: "10.77.0.9", State: "connected", RxBytes: 42}
	cfg := config{stats: &statsConfig{
		listen: "127.0.0.1:0", certFile: pki.certFile, keyFile: pki.keyFile,
		clientCAFile: pki.clientCAFile,
	}}
	vpn := &vpnServer{rt: statsPeerVPNRuntime{peers: []client.PeerInfo{peer}}}
	api, err := startStatsServer(cfg, statsTestDialer{connected: true}, NewConnTracker(10, time.Minute), vpn)
	if err != nil {
		t.Fatalf("startStatsServer: %v", err)
	}
	if api == nil || api.listener == nil {
		t.Fatal("stats server did not start and bind its listener")
	}
	t.Cleanup(api.ForceClose)

	req := httptest.NewRequest(http.MethodGet, "/api/stats/summary", nil)
	req.Host = "stats.niakrisn.ru"
	req.RemoteAddr = "10.77.0.5:12345"
	rec := httptest.NewRecorder()
	api.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("summary status = %d, want 200: %s", rec.Code, rec.Body)
	}
	var summary map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if summary["vpn_peers"] != float64(1) || summary["vpn_rx_bytes"] != float64(42) {
		t.Fatalf("summary did not use VPN peer stats: %v", summary)
	}
	if err := api.StopAccept(); err != nil {
		t.Fatalf("StopAccept: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := api.Drain(ctx); err != nil {
		t.Fatalf("Drain: %v", err)
	}
}

func TestStatsForceCloseClosesListenerBeforeHTTPRegistration(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	// Recreate the state after Start publishes the bound listener, but before
	// the ServeTLS goroutine runs. Do not hand the socket to net/http yet.
	s := &StatsServer{http: &http.Server{}, listener: &statsListener{Listener: raw, close: sync.OnceValue(raw.Close)}}
	s.started.Store(true)
	addr := raw.Addr().String()
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial before ForceClose: %v", err)
	}
	conn.Close()

	s.ForceClose()
	conn, err = net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		conn.Close()
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("dial after ForceClose before HTTP registration: got %v, want connection refused", err)
	}
}

func TestStatsDrainAfterCompletionWithCanceledContext(t *testing.T) {
	pki := newStatsTestPKI(t)
	s, err := NewStatsServer(StatsServerConfig{
		Listen: "127.0.0.1:0", CertFile: pki.certFile, KeyFile: pki.keyFile,
		ClientCAFile: pki.clientCAFile,
	}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.ForceClose)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.Drain(ctx); err != nil {
		t.Fatalf("first Drain: %v", err)
	}

	canceled, cancelDrain := context.WithCancel(context.Background())
	cancelDrain()
	// A regression using a single select can pick either ready channel.
	for i := range 64 {
		if err := s.Drain(canceled); err != nil {
			t.Fatalf("Drain %d after completion with canceled context: %v", i+1, err)
		}
	}
}

func TestStatsDrainAfterStopAcceptWhileListenerIsTracked(t *testing.T) {
	pki := newStatsTestPKI(t)
	s, err := NewStatsServer(StatsServerConfig{
		Listen: "127.0.0.1:0", CertFile: pki.certFile, KeyFile: pki.keyFile,
		ClientCAFile: pki.clientCAFile,
	}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.ForceClose)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	// Hold ServeTLS after net/http tracks the listener but before Accept.
	registered := make(chan struct{})
	barrierTimedOut := make(chan struct{})
	gate, release := context.WithCancel(context.Background())
	defer release()
	s.http.BaseContext = func(net.Listener) context.Context {
		close(registered)
		select {
		case <-gate.Done():
		case <-ctx.Done():
			// Unblock net/http even if Drain never invokes the shutdown callback.
			close(barrierTimedOut)
		}
		return context.Background()
	}
	// Shutdown calls this after closing the tracked listener, before waiting for ServeTLS.
	s.http.RegisterOnShutdown(release)
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	select {
	case <-registered:
	case <-ctx.Done():
		t.Fatal("stats listener was not registered")
	}

	addr := s.listener.Addr().String()
	if err := s.StopAccept(); err != nil {
		t.Fatalf("StopAccept: %v", err)
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err == nil {
		conn.Close()
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("dial after StopAccept: got %v, want connection refused", err)
	}
	err = s.Drain(ctx)
	select {
	case <-barrierTimedOut:
		t.Fatal("ServeTLS barrier timed out before the Shutdown callback released it")
	default:
	}
	if err != nil {
		t.Fatalf("Drain: %v", err)
	}
	select {
	case <-gate.Done():
	default:
		t.Fatal("Drain returned without releasing the ServeTLS barrier")
	}
}
