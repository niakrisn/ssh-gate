package ikev2

import (
	"errors"
	"log/slog"
	"sync"
	"time"

	veepin "github.com/xen0bit/veepin/ikev2"

	"ssh-gate/internal/auth"
)

const handshakeBurst = 20

type handshakeLog struct {
	log   *slog.Logger
	epoch uint64

	mu    sync.Mutex
	until time.Time
	count map[string]int
}

func newHandshakeLog(log *slog.Logger, name string, epoch uint64) *handshakeLog {
	return &handshakeLog{
		log: log.With("ingress", name, "epoch", epoch), epoch: epoch,
		count: make(map[string]int),
	}
}

func (h *handshakeLog) record(e veepin.HandshakeEvent) {
	h.write(e, time.Now())
}

// Count only fixed responder codes. A noisy peer cannot grow the map by
// changing its address or hide a different failure behind its own.
func (h *handshakeLog) occurrences(reason string, now time.Time) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !now.Before(h.until) {
		clear(h.count)
		h.until = now.Add(time.Second)
	}
	h.count[reason]++
	return h.count[reason]
}

func (h *handshakeLog) write(e veepin.HandshakeEvent, now time.Time) {
	reason := e.Reason
	switch {
	case errors.Is(e.AssignError, auth.ErrRegistryUnavailable):
		reason = "registry_unavailable"
	case errors.Is(e.AssignError, auth.ErrCertificateInactive):
		reason = "certificate_inactive"
	}

	// Starts and refusals can come from unauthenticated traffic. Keep
	// successful connections independent of their limits.
	if e.Result != "established" {
		code := reason
		if code == "" {
			code = e.Result
		}
		n := h.occurrences(code, now)
		if n > handshakeBurst {
			if n == handshakeBurst+1 {
				h.log.Info("IKEv2 handshake records limited", "code", code, "limit_per_second", handshakeBurst)
			}
			return
		}
	}
	const msg = "IKEv2 handshake"
	fields := []any{"attempt", e.Attempt, "stage", e.Stage, "result", e.Result}
	if reason != "" {
		fields = append(fields, "reason", reason)
	}
	if e.Result == "established" {
		fields = append(fields, "session", sessionID(h.epoch, e.Session))
	}
	switch reason {
	case "registry_unavailable", "registration_failed", "address_assignment_failed", "server_credentials_missing",
		"server_signature_failed", "key_generation_failed", "response_failed", "responder_busy":
		h.log.Warn(msg, fields...)
	default:
		h.log.Info(msg, fields...)
	}
}
