package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestStartServicesCanceledBeforeStartup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, _, _, err := startServices(ctx, config{}, nil, newSDStatus(), nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled startup: err=%v", err)
	}
}

func TestProxyStartupFailureReturnsError(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	cfg, err := loadConfigFile(writeConfig(t, "proxy:\n  http:\n    listen: [\"127.0.0.1:3128\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.httpAddrs = []string{occupied.Addr().String()}
	_, _, _, _, err = startProxies(context.Background(), cfg, nil, newSDStatus(), nil)
	if err == nil {
		t.Fatal("expected listener error")
	}
}

func TestPolicyRuleReadyFollowsRecovery(t *testing.T) {
	h := &HealthServer{}
	var ruleReady atomic.Bool
	h.SetPolicyRuleReady(ruleReady.Load)
	h.SetReady(true)
	for _, tc := range []struct {
		ready bool
		want  int
	}{{false, http.StatusServiceUnavailable}, {true, http.StatusOK}, {false, http.StatusServiceUnavailable}} {
		ruleReady.Store(tc.ready)
		w := httptest.NewRecorder()
		h.readyHandler(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if w.Code != tc.want {
			t.Fatalf("rule ready=%v: got %d, want %d", tc.ready, w.Code, tc.want)
		}
	}
}

func TestPolicyRuleDisabledKeepsExistingReadiness(t *testing.T) {
	h := &HealthServer{}
	for _, ready := range []bool{false, true} {
		h.SetReady(ready)
		w := httptest.NewRecorder()
		h.readyHandler(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if (w.Code == http.StatusOK) != ready {
			t.Fatalf("listeners ready=%v: got %d", ready, w.Code)
		}
	}
}
