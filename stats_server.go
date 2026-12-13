package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"
)

type StatsServerConfig struct {
	Listen         string
	CertFile       string
	KeyFile        string
	ClientCAFile   string
	AdminClientIDs []string
}

type statsSummary struct {
	VPNPeers          int    `json:"vpn_peers"`
	VPNRxBytes        uint64 `json:"vpn_rx_bytes"`
	VPNTxBytes        uint64 `json:"vpn_tx_bytes"`
	SSHConnected      bool   `json:"ssh_connected"`
	ActiveConnections int    `json:"active_connections"`
	UptimeS           int64  `json:"uptime_s"`
}

type statsPeersResponse struct {
	Items []vpnPeerStats `json:"items"`
}

type StatsServer struct {
	cfg        StatsServerConfig
	d          dialer
	tracker    *ConnTracker
	peers      func() []vpnPeerStats
	admins     map[string]struct{}
	http       *http.Server
	listenerMu sync.Mutex
	listener   net.Listener
	started    atomic.Bool
	done       chan struct{}
	startTime  time.Time
}

const statsHostName = "stats.niakrisn.ru"
const statsListenAddress = "10.77.0.1:443"

var statsVPNPrefix = netip.MustParsePrefix("10.77.0.0/24")
var statsVPNAddress = netip.MustParseAddr("10.77.0.1")

func NewStatsServer(cfg StatsServerConfig, d dialer, tracker *ConnTracker, peers func() []vpnPeerStats) (*StatsServer, error) {
	if _, _, err := net.SplitHostPort(cfg.Listen); err != nil {
		return nil, fmt.Errorf("stats.listen: %w", err)
	}
	if cfg.CertFile == "" || cfg.KeyFile == "" || cfg.ClientCAFile == "" {
		return nil, errors.New("stats.cert_file, stats.key_file and vpn.ikev2.client_ca_file are required")
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("stats HTTPS certificate and key: %w", err)
	}
	caPEM, err := os.ReadFile(cfg.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("stats client CA: %w", err)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("stats client CA contains no certificates")
	}
	if peers == nil {
		peers = func() []vpnPeerStats { return nil }
	}
	admins := make(map[string]struct{}, len(cfg.AdminClientIDs))
	for _, id := range cfg.AdminClientIDs {
		admins[id] = struct{}{}
	}

	s := &StatsServer{
		cfg:       cfg,
		d:         d,
		tracker:   tracker,
		peers:     peers,
		admins:    admins,
		done:      make(chan struct{}),
		startTime: time.Now(),
	}
	s.http = &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			ClientCAs:    clientCAs,
			ClientAuth:   tls.VerifyClientCertIfGiven,
			MinVersion:   tls.VersionTLS12,
		},
	}
	return s, nil
}

func startStatsServer(cfg config, d dialer, tracker *ConnTracker, vpn *vpnServer) (*StatsServer, error) {
	if cfg.stats == nil {
		return nil, nil
	}
	if vpn == nil {
		return nil, errors.New("stats requires a running IKEv2 server")
	}
	server, err := NewStatsServer(StatsServerConfig{
		Listen: cfg.stats.listen, CertFile: cfg.stats.certFile, KeyFile: cfg.stats.keyFile,
		ClientCAFile: cfg.stats.clientCAFile, AdminClientIDs: cfg.stats.adminClientIDs,
	}, d, tracker, vpn.PeerStats)
	if err != nil {
		return nil, err
	}
	if err := server.Start(); err != nil {
		server.ForceClose()
		return nil, err
	}
	return server, nil
}

func (s *StatsServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/stats/summary", s.handleSummary)
	mux.Handle("/api/admin/veepin", s.adminOnly(http.HandlerFunc(s.handleVeePin)))
	mux.Handle("/api/admin/ssh-gate", s.adminOnly(handleConnections(s.tracker)))
	registerStatsUI(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		if !statsHostAllowed(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !statsVPNClient(r.RemoteAddr) {
			http.Error(w, "forbidden source", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func statsHostAllowed(host string) bool {
	host = strings.ToLower(host)
	return host == statsHostName || host == statsHostName+":443"
}

func statsVPNClient(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Is4() && statsVPNPrefix.Contains(addr)
}

func (s *StatsServer) handleSummary(w http.ResponseWriter, _ *http.Request) {
	peers := s.peers()
	summary := statsSummary{
		VPNPeers: len(peers),
		UptimeS:  int64(time.Since(s.startTime).Seconds()),
	}
	for _, peer := range peers {
		summary.VPNRxBytes += peer.RxBytes
		summary.VPNTxBytes += peer.TxBytes
	}
	if s.d != nil {
		summary.SSHConnected = s.d.Connected()
	}
	if s.tracker != nil {
		for _, n := range s.tracker.ActiveByProto() {
			summary.ActiveConnections += n
		}
	}
	writeStatsJSON(w, summary)
}

func (s *StatsServer) adminOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isAdmin(r) {
			http.Error(w, "client certificate required", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *StatsServer) handleVeePin(w http.ResponseWriter, _ *http.Request) {
	items := s.peers()
	if items == nil {
		items = []vpnPeerStats{}
	}
	writeStatsJSON(w, statsPeersResponse{Items: items})
}

func (s *StatsServer) isAdmin(r *http.Request) bool {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return false
	}
	commonName := r.TLS.VerifiedChains[0][0].Subject.CommonName
	const suffix = ".vpn.ssh-gate"
	if !strings.HasSuffix(commonName, suffix) {
		return false
	}
	id := strings.TrimSuffix(commonName, suffix)
	_, ok := s.admins[id]
	return ok
}

func writeStatsJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Debug().Err(err).Msg("write stats response")
	}
}

type statsListener struct {
	net.Listener
	close func() error
}

func (l *statsListener) Close() error { return l.close() }

func (s *StatsServer) Start() error {
	if !s.started.CompareAndSwap(false, true) {
		return errors.New("stats server already started")
	}
	raw, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		s.started.Store(false)
		return fmt.Errorf("stats listen %s: %w", s.cfg.Listen, err)
	}
	// StatsServer and net/http share ownership of closing the socket.
	ln := &statsListener{Listener: raw, close: sync.OnceValue(raw.Close)}
	s.listenerMu.Lock()
	s.listener = ln
	s.listenerMu.Unlock()
	go func() {
		defer close(s.done)
		if err := s.http.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			log.Error().Err(err).Str("listen", s.cfg.Listen).Msg("stats HTTPS server stopped")
		}
	}()
	return nil
}

func (s *StatsServer) StopAccept() error {
	s.listenerMu.Lock()
	ln := s.listener
	s.listenerMu.Unlock()
	if ln == nil {
		return nil
	}
	if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

func (s *StatsServer) Drain(ctx context.Context) error {
	if !s.started.Load() {
		return nil
	}
	if err := s.http.Shutdown(ctx); err != nil {
		return err
	}
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		select {
		case <-s.done:
			return nil
		default:
			return ctx.Err()
		}
	}
}

func (s *StatsServer) ForceClose() {
	// net/http may not have registered the listener published by Start yet.
	_ = s.StopAccept()
	_ = s.http.Close()
}

func (s *StatsServer) server() server {
	return server{Name: "Stats HTTPS", StopAccept: s.StopAccept, Drain: s.Drain, ForceClose: s.ForceClose}
}
