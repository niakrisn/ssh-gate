package ikev2

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	veepin "github.com/xen0bit/veepin/ikev2"

	"ssh-gate/internal/auth"
)

func TestHandshakeLog(t *testing.T) {
	for _, tc := range []struct {
		err    error
		reason string
	}{
		{auth.ErrRegistryUnavailable, "registry_unavailable"},
		{auth.ErrCertificateInactive, "certificate_inactive"},
		{errors.New("other error"), "registration_failed"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			var out bytes.Buffer
			h := newHandshakeLog(slog.New(slog.NewJSONHandler(&out, nil)), "employees", 42)
			h.record(veepin.HandshakeEvent{Attempt: 1, Stage: "ike_sa_init", Result: "pending"})
			h.record(veepin.HandshakeEvent{Attempt: 1, Stage: "session", Result: "failed", Reason: "registration_failed",
				AssignError: fmt.Errorf("private certificate data: %w", tc.err)})
			h.record(veepin.HandshakeEvent{Attempt: 2, Stage: "child_sa", Result: "established", Session: 7})
			if strings.Contains(out.String(), "private") {
				t.Fatal("raw error written to journal")
			}
			d := json.NewDecoder(&out)
			for i, result := range []string{"pending", "failed", "established"} {
				var fields map[string]any
				if err := d.Decode(&fields); err != nil {
					t.Fatal(err)
				}
				if fields["msg"] != "IKEv2 handshake" || fields["epoch"] != 42.0 || fields["ingress"] != "employees" || fields["result"] != result ||
					fields["attempt"] != []float64{1, 1, 2}[i] || fields["stage"] != []string{"ike_sa_init", "session", "child_sa"}[i] ||
					fields["reason"] != []any{nil, tc.reason, nil}[i] || fields["session"] != []any{nil, nil, "ike/42/7"}[i] {
					t.Fatal(fields)
				}
			}
		})
	}
}

func TestHandshakeLogLimits(t *testing.T) {
	var out bytes.Buffer
	h := newHandshakeLog(slog.New(slog.NewJSONHandler(&out, nil)), "employees", 1)
	now := time.Now()
	event := veepin.HandshakeEvent{Attempt: 1, Stage: "ike_auth", Result: "failed", Reason: "certificate_invalid"}
	for range handshakeBurst + 100 {
		h.write(event, now)
	}
	event.Reason = "certificate_untrusted"
	h.write(event, now)
	h.write(veepin.HandshakeEvent{Attempt: 2, Stage: "child_sa", Result: "established", Session: 7}, now)
	event.Reason = "certificate_invalid"
	h.write(event, now.Add(time.Second))
	logs := out.String()
	if strings.Count(logs, "IKEv2 handshake records limited") != 1 || strings.Count(logs, `"result":"failed"`) != handshakeBurst+2 ||
		!strings.Contains(logs, "certificate_untrusted") || !strings.Contains(logs, "established") {
		t.Fatal("incorrect rate limit")
	}
}
