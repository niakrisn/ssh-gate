package app_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"ssh-gate/internal/accounting"
	"ssh-gate/internal/config"
	"ssh-gate/internal/dns"
	"ssh-gate/internal/gateway"
	"ssh-gate/internal/upstream"
)

func TestScopeIsolation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		failA bool
	}{
		{"cached answer", false},
		{"temporary DNS failure", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			group := config.Upstream{
				Transport: "ssh", Resolver: "shared",
				Servers: []config.Server{{ID: "exit-1", MaxClientTunnels: 1}},
			}
			var dnsWrites atomic.Int32
			factory := func(_ context.Context, group config.Upstream) ([]upstream.Slot, error) {
				slot := scopeSlot{ip: [4]byte{203, 0, 113, 2}, dnsWrites: &dnsWrites}
				if group.Name == "a" {
					slot.ip[3], slot.failed = 1, tc.failA
				}
				return []upstream.Slot{slot}, nil
			}
			pool, err := upstream.Start(t.Context(), map[string]config.Upstream{"a": group, "b": group},
				map[string]upstream.Factory{"ssh": factory}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			resolver := dns.New(map[string]config.Resolver{"shared": {Type: "tcp", Servers: []string{"192.0.2.1:53"}}})
			defer resolver.Close()
			a, err := pool.Pick("a", upstream.Key{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			release, err := a.Reserve()
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			if _, err := a.Reserve(); !errors.Is(err, upstream.ErrQuota) {
				t.Fatal("group a quota not full", err)
			}
			const name = "test.example"
			ips, err := resolver.Lookup(t.Context(), a, name, false)
			if tc.failA {
				if err == nil {
					t.Fatal("DNS failure missing", ips)
				}
				if _, err := resolver.Lookup(t.Context(), a, "other.example", false); err == nil {
					t.Fatal("unreachable endpoint was not paused")
				}
			} else if err != nil || len(ips) != 1 || ips[0].String() != "203.0.113.1" {
				t.Fatal(ips, err)
			}
			store := accounting.New(10, time.Minute, time.Now)
			engine := gateway.New(config.Access{Default: "allow"}, config.Routing{Default: "b"}, pool, resolver, store)
			beforeOpen := dnsWrites.Load()
			got, err := engine.Open(t.Context(), gateway.Request{
				Ingress: "proxy", Protocol: "http", Source: netip.MustParseAddrPort("192.0.2.3:1234"),
				Target: gateway.Target{Name: name, Port: 443},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer got.Conn.Close()
			if got.Path.Group != "b" || got.Path.Server != "exit-1" || got.Actual.String() != "203.0.113.2:443" {
				t.Fatal(got)
			}
			// A repeated lookup must use this group's cache, including while
			// the shared resolver is paused in the other group.
			b, err := pool.Pick("b", upstream.Key{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			beforeLookup := dnsWrites.Load()
			if n := beforeLookup - beforeOpen; n != 2 {
				t.Fatalf("group b sent %d DNS queries, want A and AAAA", n)
			}
			if ips, err := resolver.Lookup(t.Context(), b, name, false); err != nil || len(ips) != 1 || ips[0] != got.Actual.Addr() {
				t.Fatal(ips, err)
			}
			if n := dnsWrites.Load() - beforeLookup; n != 0 {
				t.Fatalf("cached lookup sent %d DNS queries", n)
			}
			if servers := resolver.Snapshot(); len(servers) != 2 || servers[0].Scope.Group != "a" ||
				servers[0].Available == tc.failA || servers[1].Scope.Group != "b" || !servers[1].Available {
				t.Fatal(servers)
			}
			load := pool.Snapshot()
			if len(load) != 2 || load[0].Group != "a" || load[1].Group != "b" ||
				load[0].Active != 1 || load[1].Active != 1 || load[0].ServiceOpens != 1 || load[1].ServiceOpens != 1 ||
				load[0].PendingService != 0 || load[1].PendingService != 0 || load[0].Loads[0] != 0 || load[1].Loads[0] != 1 {
				t.Fatal(load)
			}
			if s := store.Snapshot(); len(s.History) != 0 || len(s.Active) != 1 ||
				s.Active[0].Group != "b" || s.Active[0].Attempts != 1 {
				t.Fatal(s)
			}
			if err := got.Conn.Close(); err != nil {
				t.Fatal(err)
			}
			if s := store.Snapshot(); len(s.History) != 1 || len(s.Active) != 0 || s.History[0].ID != got.ID {
				t.Fatal(s)
			}
			if load := pool.Snapshot(); load[0].Active != 1 || load[1].Active != 0 {
				t.Fatal(load)
			}
		})
	}
}

type scopeSlot struct {
	ip        [4]byte
	failed    bool
	dnsWrites *atomic.Int32
}

func (scopeSlot) Server() string      { return "exit-1" }
func (scopeSlot) Connected() bool     { return true }
func (scopeSlot) OutageEpoch() uint64 { return 0 }
func (scopeSlot) Close() error        { return nil }
func (s scopeSlot) Dial(_ context.Context, addr netip.AddrPort, _ uint64) (upstream.Conn, error) {
	switch addr {
	case netip.MustParseAddrPort("192.0.2.1:53"):
		if s.failed {
			return nil, errors.New("DNS connection refused")
		}
	case netip.AddrPortFrom(netip.AddrFrom4(s.ip), 443):
	default:
		return nil, errors.New("wrong destination for group")
	}
	return &scopeConn{ip: s.ip, dnsWrites: s.dnsWrites}, nil
}

// Each SSH slot reaches a different DNS view at the same endpoint.
type scopeConn struct {
	net.Conn
	ip        [4]byte
	dnsWrites *atomic.Int32
	replies   bytes.Buffer
}

func (*scopeConn) Close() error                 { return nil }
func (*scopeConn) CloseWrite() error            { return nil }
func (c *scopeConn) Read(p []byte) (int, error) { return c.replies.Read(p) }
func (c *scopeConn) Write(frame []byte) (int, error) {
	c.dnsWrites.Add(1)
	var msg dnsmessage.Message
	if len(frame) < 2 || int(binary.BigEndian.Uint16(frame)) != len(frame)-2 ||
		msg.Unpack(frame[2:]) != nil || len(msg.Questions) != 1 {
		return 0, errors.New("bad DNS frame")
	}
	q := msg.Questions[0]
	msg.Response = true
	header := dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}
	if q.Type == dnsmessage.TypeA {
		msg.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: c.ip}}}
	} else {
		// Cache the absence of an IPv6 address for the same lifetime.
		msg.Authorities = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.SOAResource{
			NS: dnsmessage.MustNewName("ns.example."), MBox: dnsmessage.MustNewName("hostmaster.example."), MinTTL: 60,
		}}}
	}
	packet, err := msg.Pack()
	if err != nil {
		return 0, err
	}
	c.replies.Write(binary.BigEndian.AppendUint16(nil, uint16(len(packet))))
	c.replies.Write(packet)
	return len(frame), nil
}
