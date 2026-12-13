package accounting_test

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"ssh-gate/internal/accounting"
	"ssh-gate/internal/config"
	"ssh-gate/internal/gateway"
	"ssh-gate/internal/upstream"
)

func TestHistory(t *testing.T) {
	t.Run("one flow across retries and a direct flow", func(t *testing.T) {
		now := time.Unix(100, 0)
		store := accounting.New(1000, 10*time.Minute, func() time.Time { return now })
		pool, err := upstream.Start(t.Context(), map[string]config.Upstream{
			"remote": {Transport: "ssh", Servers: []config.Server{{ID: "exit-1"}}},
			"local":  {Transport: "direct"},
		}, map[string]upstream.Factory{"ssh": echoFactory, "direct": echoFactory}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		engine := gateway.New(config.Access{Default: "allow"}, config.Routing{
			Default: "remote", Rules: []config.RouteRule{{Match: config.Match{Ingress: "vpn"}, Upstream: "local"}},
		}, pool, answers{}, store)
		req := gateway.Request{
			Ingress: "proxy", Protocol: "http", Source: netip.MustParseAddrPort("192.0.2.1:5000"),
			Target: gateway.Target{Name: "test.example", Port: 443},
		}
		ssh, err := engine.Open(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
		defer ssh.Conn.Close()
		direct, err := engine.Open(t.Context(), gateway.Request{
			Ingress: "vpn", Session: "session-1", Protocol: "transparent", Source: netip.MustParseAddrPort("192.0.2.2:4000"),
			Target: gateway.Target{Fixed: true, IP: netip.MustParseAddr("203.0.113.3"), Port: 8443, Hint: "vpn.example", Origin: "sni"},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer direct.Conn.Close()
		if _, err := ssh.Conn.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(ssh.Conn, make([]byte, 3)); err != nil {
			t.Fatal(err)
		}
		now = now.Add(1250 * time.Millisecond)
		active := store.Snapshot()
		if len(active.Active) != 2 || len(active.History) != 0 || ssh.ID == 0 || direct.ID == ssh.ID {
			t.Fatal(active)
		}
		winner := active.Active[1]
		if winner.ID != ssh.ID || winner.Status != "active" || winner.Attempts != 2 || winner.BytesUp != 5 ||
			winner.BytesDown != 3 || winner.DurationMs != 1250 || winner.DstIP != "203.0.113.2" {
			t.Fatal(winner)
		}
		active.Active[1].Host = "changed"
		now = now.Add(time.Second)
		for range 2 {
			if err := ssh.Conn.Close(); err != nil {
				t.Fatal(err)
			}
			if err := direct.Conn.Close(); err != nil {
				t.Fatal(err)
			}
		}
		now = now.Add(time.Second)
		s := store.Snapshot()
		if len(s.History) != 2 || len(s.Active) != 0 {
			t.Fatal(s)
		}
		first, second := s.History[1], s.History[0]
		if first != (accounting.Record{
			ID: ssh.ID, Ingress: "proxy", Proto: "http", Src: "192.0.2.1:5000", Host: "test.example",
			Group: "remote", ServerID: "exit-1", DstIP: "203.0.113.2", Port: 443,
			Reason: "routing.default", Attempts: 2, Status: "closed", StartedAt: 100,
			DurationMs: 2250, BytesUp: 5, BytesDown: 3,
		}) {
			t.Fatal(first)
		}
		if second.ID != direct.ID || second.Session != "session-1" || second.Group != "local" ||
			second.ServerID != "" || second.Attempts != 1 || second.Ingress != "vpn" ||
			second.Reason != "routing.rules[0]" || second.DstIP != "203.0.113.3" ||
			second.Host != "vpn.example" || second.Port != 8443 {
			t.Fatal(second)
		}
		s.History[0].Session = ""
		if store.Snapshot().History[0].Session != "session-1" {
			t.Fatal("snapshot changed history")
		}
	})

	t.Run("read while counting and closing", func(t *testing.T) {
		store := accounting.New(4, time.Minute, time.Now)
		f := store.Begin(gateway.Request{Protocol: "http"})
		var workers sync.WaitGroup
		workers.Go(func() {
			f.Connected(upstream.Scope{Group: "local"}, netip.MustParseAddrPort("192.0.2.9:80"), "routing.default")
			for range 1000 {
				f.Bytes(1, 2)
			}
			f.End(nil)
		})
		for range 100 {
			s := store.Snapshot()
			if len(s.Active)+len(s.History) != 1 {
				t.Fatal(s)
			}
		}
		workers.Wait()
		f.End(errors.New("late"))
		f.Bytes(10, 10)
		s := store.Snapshot()
		if len(s.History) != 1 || s.History[0].Status != "closed" || s.History[0].BytesUp != 1000 || s.History[0].BytesDown != 2000 {
			t.Fatal(s)
		}
	})

	t.Run("a paused snapshot cannot stall byte counting", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			paused, resume := make(chan struct{}), make(chan struct{})
			defer close(resume)
			slow := false
			store := accounting.New(1, time.Minute, func() time.Time {
				if slow {
					close(paused)
					<-resume
				}
				return time.Now()
			})
			f := store.Begin(gateway.Request{})
			slow = true
			go store.Snapshot()
			<-paused
			done := make(chan struct{})
			go func() { f.Bytes(1, 0); close(done) }()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("counter blocked by snapshot")
			}
		})
	})

	t.Run("capacity and restart", func(t *testing.T) {
		now := time.Unix(100, 0)
		store := accounting.New(0, 0, func() time.Time { return now })
		for range 1001 {
			store.Begin(gateway.Request{}).End(nil)
		}
		h := store.Snapshot().History
		if len(h) != 1000 || h[0].ID != 1001 || h[999].ID != 2 {
			t.Fatal("wrong history window", len(h))
		}
		s := accounting.New(1000, 10*time.Minute, nil).Snapshot()
		if s.Active == nil || s.History == nil || len(s.Active)+len(s.History) != 0 {
			t.Fatal(s)
		}
		now = now.Add(10*time.Minute + time.Nanosecond)
		if len(store.Snapshot().History) != 0 {
			t.Fatal("default age exceeded")
		}
	})

	t.Run("custom limits evict by completion order", func(t *testing.T) {
		now := time.Unix(100, 0)
		store := accounting.New(1, time.Minute, func() time.Time { return now })
		old := store.Begin(gateway.Request{})
		store.Begin(gateway.Request{}).End(nil)
		old.End(nil)
		if s := store.Snapshot(); len(s.History) != 1 || s.History[0].ID != old.ID() {
			t.Fatal(s)
		}
		now = now.Add(time.Minute + time.Nanosecond)
		if len(store.Snapshot().History) != 0 {
			t.Fatal("custom age exceeded")
		}
	})

	t.Run("age since end and read only snapshots", func(t *testing.T) {
		now := time.Unix(100, 0)
		store := accounting.New(4, 10*time.Minute, func() time.Time { return now })
		dial := store.Begin(gateway.Request{Protocol: "http"})
		f := store.Begin(gateway.Request{})
		now = now.Add(time.Minute)
		f.End(context.DeadlineExceeded)
		now = now.Add(10 * time.Minute)
		s := store.Snapshot()
		if len(s.History) != 1 || s.History[0].Status != "error" || s.History[0].Error == "" ||
			len(s.Active) != 1 || s.Active[0].ID != dial.ID() || s.Active[0].Status != "dialing" {
			t.Fatal(s)
		}
		now = now.Add(time.Nanosecond)
		if s := store.Snapshot(); len(s.History) != 0 || len(s.Active) != 1 {
			t.Fatal(s)
		}
		now = now.Add(-time.Nanosecond)
		if len(store.Snapshot().History) != 1 {
			t.Fatal("reading expired history changed the store")
		}
		now = now.Add(time.Nanosecond)
		dial.End(nil)
		now = now.Add(-time.Nanosecond)
		if s := store.Snapshot(); len(s.History) != 1 || s.History[0].ID != dial.ID() {
			t.Fatal("write did not prune expired flow", s)
		}
	})
}

func TestHistoryList(t *testing.T) {
	store := accounting.New(4, time.Minute, time.Now)
	var flows []gateway.Flow
	for i, host := range []string{"Example.com", "example.org", "other.net"} {
		f := store.Begin(gateway.Request{
			Protocol: []string{"http", "socks5", "http"}[i], Source: netip.MustParseAddrPort("[2001:db8::1]:8877"),
			Target: gateway.Target{Name: host, Port: 443},
		})
		f.Attempt(upstream.Scope{Group: "a", Server: "exit-1"}, netip.MustParseAddrPort("203.0.113.1:443"), io.EOF)
		flows = append(flows, f)
	}
	s := store.Snapshot()
	if counts := s.ActiveByProto(); counts["http"] != 2 || counts["socks5"] != 1 || len(counts) != 2 {
		t.Fatal(counts)
	}
	if rows, total, err := s.List("active", "EXAMPLE", "", 1, 200); err != nil || total != 2 || len(rows) != 2 || rows[0].ID != 2 {
		t.Fatal(rows, total, err)
	}
	for i := len(flows) - 1; i >= 0; i-- {
		flows[i].End(io.EOF)
	}
	s = store.Snapshot()
	for _, tc := range []struct {
		q, proto          string
		page, size, total int
		first             uint64
	}{
		{"example", "http", 1, 10, 1, 1},
		{"", "HTTP", 1, 10, 0, 0},
		{"DB8", "", 2, 2, 3, 1},
		{"203.0.113.", "socks5", 1, 1, 1, 2},
		{"", "", 1, 1, 3, 3},
		{"", "", math.MaxInt, 200, 3, 0},
	} {
		rows, total, err := s.List("history", tc.q, tc.proto, tc.page, tc.size)
		if err != nil || total != tc.total || rows == nil || tc.first == 0 && len(rows) != 0 ||
			tc.first != 0 && (len(rows) != 1 || rows[0].ID != tc.first) {
			t.Fatal(tc, rows, total, err)
		}
	}
	for _, tc := range []struct {
		tab        string
		page, size int
	}{
		{"bad", 1, 10}, {"history", 0, 1}, {"history", 1, 0}, {"active", 1, 201},
	} {
		if _, _, err := s.List(tc.tab, "", "", tc.page, tc.size); err == nil {
			t.Fatal("accepted", tc)
		}
	}
}

type answers struct{}

func (answers) Lookup(context.Context, upstream.Path, string, bool) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2")}, nil
}

type echoSlot string
type echoConn struct{ net.Conn }

func echoFactory(_ context.Context, group config.Upstream) ([]upstream.Slot, error) {
	if group.Transport == "direct" {
		return []upstream.Slot{echoSlot("")}, nil
	}
	return []upstream.Slot{echoSlot("exit-1")}, nil
}

func (s echoSlot) Server() string    { return string(s) }
func (echoSlot) Connected() bool     { return true }
func (echoSlot) OutageEpoch() uint64 { return 0 }
func (echoSlot) Close() error        { return nil }
func (echoConn) CloseWrite() error   { return nil }
func (echoSlot) Dial(_ context.Context, addr netip.AddrPort, _ uint64) (upstream.Conn, error) {
	if addr.Addr() == netip.MustParseAddr("203.0.113.1") {
		return nil, errors.New("connection refused")
	}
	client, peer := net.Pipe()
	go func() {
		defer peer.Close()
		io.Copy(peer, peer)
	}()
	return echoConn{client}, nil
}
