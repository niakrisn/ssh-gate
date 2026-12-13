// Package accounting keeps active client flows and recent outcomes in memory.
package accounting

import (
	"cmp"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"ssh-gate/internal/session"
)

type Record struct {
	ID         uint64     `json:"id"`
	Session    session.ID `json:"session_id,omitempty"`
	Ingress    string     `json:"ingress"`
	Proto      string     `json:"proto"`
	Src        string     `json:"src"`
	Host       string     `json:"host"`
	DstIP      string     `json:"dst_ip"`
	Port       int        `json:"port"`
	Group      string     `json:"group"`
	ServerID   string     `json:"server_id,omitempty"`
	Reason     string     `json:"reason"`
	Attempts   int        `json:"attempts"`
	Status     string     `json:"status"`
	Error      string     `json:"error,omitempty"`
	StartedAt  int64      `json:"started_at"`
	DurationMs int64      `json:"duration_ms"`
	BytesUp    int64      `json:"bytes_up"`
	BytesDown  int64      `json:"bytes_down"`
}

// Snapshot owns both slices, ordered by most recently started flow first.
type Snapshot struct {
	Active  []Record `json:"active"`
	History []Record `json:"history"`
}

type finished struct {
	record Record
	closed time.Time
}

type Store struct {
	mu          sync.Mutex
	now         func() time.Time
	age         time.Duration
	nextID      uint64
	active      map[uint64]*flow
	ring        []finished
	head, count int
}

func New(capacity int, age time.Duration, now func() time.Time) *Store {
	if capacity <= 0 || capacity > 1000 {
		capacity = 1000
	}
	if age <= 0 || age > 10*time.Minute {
		age = 10 * time.Minute
	}
	if now == nil {
		now = time.Now
	}
	return &Store{
		now: now, age: age, active: make(map[uint64]*flow),
		ring: make([]finished, capacity),
	}
}

// Only writers advance the ring. A full ring evicts in completion order.
func (s *Store) prune(now time.Time) {
	for s.count > 0 && now.Sub(s.ring[s.head].closed) > s.age {
		s.ring[s.head] = finished{}
		s.head = (s.head + 1) % len(s.ring)
		s.count--
	}
}

func (s *Store) push(r Record, now time.Time) {
	s.prune(now)
	s.ring[(s.head+s.count)%len(s.ring)] = finished{r, now}
	if s.count == len(s.ring) {
		s.head = (s.head + 1) % len(s.ring)
	} else {
		s.count++
	}
}

func (s *Store) Snapshot() Snapshot {
	s.mu.Lock()
	now := s.now()
	out := Snapshot{Active: make([]Record, 0, len(s.active)), History: make([]Record, 0, s.count)}
	for _, f := range s.active {
		out.Active = append(out.Active, f.snapshot(now))
	}
	for i := range s.count {
		entry := s.ring[(s.head+i)%len(s.ring)]
		if now.Sub(entry.closed) <= s.age {
			out.History = append(out.History, entry.record)
		}
	}
	s.mu.Unlock()

	// IDs are allocated at Begin, including for simultaneous requests.
	newest := func(a, b Record) int { return cmp.Compare(b.ID, a.ID) }
	slices.SortFunc(out.Active, newest)
	slices.SortFunc(out.History, newest)
	return out
}

func (s Snapshot) ActiveByProto() map[string]int {
	counts := make(map[string]int)
	for _, r := range s.Active {
		counts[r.Proto]++
	}
	return counts
}

func (s Snapshot) List(tab, q, proto string, page, pageSize int) ([]Record, int, error) {
	var records []Record
	switch tab {
	case "active":
		records = s.Active
	case "history":
		records = s.History
	default:
		return nil, 0, errors.New("invalid tab (active|history)")
	}
	if page < 1 {
		return nil, 0, errors.New("page must be >= 1")
	}
	if pageSize < 1 || pageSize > 200 {
		return nil, 0, errors.New("page_size must be in 1..200")
	}
	q = strings.ToLower(q)
	items := make([]Record, 0, min(pageSize, len(records)))
	total := 0
	for _, r := range records {
		if proto != "" && r.Proto != proto {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(r.Host), q) &&
			!strings.Contains(strings.ToLower(r.DstIP), q) && !strings.Contains(strings.ToLower(r.Src), q) {
			continue
		}
		// Avoid multiplying an untrusted page number by pageSize.
		if total/pageSize == page-1 {
			items = append(items, r)
		}
		total++
	}
	return items, total, nil
}
