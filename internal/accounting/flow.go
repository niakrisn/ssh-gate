package accounting

import (
	"cmp"
	"net/netip"
	"sync/atomic"
	"time"

	"ssh-gate/internal/gateway"
	"ssh-gate/internal/upstream"
)

type flow struct {
	store          *Store
	started        time.Time
	record         Record
	sent, received atomic.Int64
}

func (s *Store) Begin(req gateway.Request) gateway.Flow {
	r := Record{
		Session: req.Session, Ingress: req.Ingress, Proto: req.Protocol,
		Host: cmp.Or(req.Target.Name, req.Target.Hint), Port: int(req.Target.Port), Status: "dialing",
	}
	if req.Source.IsValid() {
		r.Src = req.Source.String()
	}
	if req.Target.IP.IsValid() {
		r.DstIP = req.Target.IP.String()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.prune(now)
	s.nextID++
	r.ID, r.StartedAt = s.nextID, now.Unix()
	f := &flow{store: s, started: now, record: r}
	s.active[r.ID] = f
	return f
}

func (f *flow) ID() uint64 { return f.record.ID }

func (f *flow) path(scope upstream.Scope, addr netip.AddrPort) {
	f.record.Group, f.record.ServerID = scope.Group, scope.Server
	f.record.DstIP, f.record.Port = addr.Addr().String(), int(addr.Port())
}

func (f *flow) Attempt(scope upstream.Scope, addr netip.AddrPort, _ error) {
	f.store.mu.Lock()
	defer f.store.mu.Unlock()
	f.record.Attempts++
	if f.record.Status == "dialing" {
		f.path(scope, addr)
	}
}

func (f *flow) Connected(scope upstream.Scope, addr netip.AddrPort, reason string) {
	f.store.mu.Lock()
	defer f.store.mu.Unlock()
	f.path(scope, addr)
	f.record.Reason, f.record.Status = reason, "active"
}

// Copying traffic never takes the store lock. Gateway waits for the last
// Read and Write before End freezes the counters in history.
func (f *flow) Bytes(sent, received int64) {
	if sent != 0 {
		f.sent.Add(sent)
	}
	if received != 0 {
		f.received.Add(received)
	}
}

func (f *flow) snapshot(now time.Time) Record {
	r := f.record
	r.DurationMs = now.Sub(f.started).Milliseconds()
	r.BytesUp, r.BytesDown = f.sent.Load(), f.received.Load()
	return r
}

func (f *flow) End(err error) {
	var message string
	if err != nil {
		message = err.Error()
	}
	s := f.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active[f.ID()] != f {
		return
	}
	delete(s.active, f.ID())
	now := s.now()
	r := f.snapshot(now)
	r.Status = "closed"
	if err != nil {
		r.Status, r.Error = "error", message
	}
	s.push(r, now)
}
