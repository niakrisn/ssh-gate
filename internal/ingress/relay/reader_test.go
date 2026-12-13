package relay_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"ssh-gate/internal/ingress/relay"
	"ssh-gate/internal/session"
	"ssh-gate/internal/upstream"
	"ssh-gate/internal/vpn"
)

func TestServeAdmission(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		name := "queued input and unrelated worker"
		if shutdown {
			name = "close before acquire"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			r := session.NewRegistry()
			p := session.Principal{Provider: "ca", User: "u", Device: "one"}
			other := session.Principal{Provider: "ca", User: "u", Device: "two", Fingerprint: [32]byte{1}}
			r.Publish("ca", []session.Principal{p, other})
			g := vpn.NewGuard(1, netip.MustParsePrefix("10.77.0.0/24"), r)
			first := session.Lease{Epoch: 1, Number: 1, IP: netip.MustParseAddr("10.77.0.2")}
			second := session.Lease{Epoch: 1, Number: 2, IP: first.IP.Next()}
			stop := func(context.Context) error { return nil }
			if err := g.Bind(first, "old", p, stop); err != nil {
				t.Fatal(err)
			}
			if err := g.Bind(second, "other", other, stop); err != nil {
				t.Fatal(err)
			}

			entered, resume := make(chan struct{}), make(chan struct{})
			next := sync.OnceFunc(func() { close(resume) })
			handled := make(chan session.ID, 4)
			count := 0
			s := relay.ServeAdmitted(ctx, relay.NewTCPReader(ln, g), func(ctx context.Context, c upstream.Conn) func() {
				// Assign test sources by accept order, independently of
				// which loopback addresses the test host has configured.
				count++
				ip := first.IP
				switch count {
				case 1:
					close(entered)
					<-resume
				case 3:
					ip = second.IP
				}
				id, _, _, _, done, err := g.Acquire(ip)
				if err != nil {
					return nil
				}
				return func() {
					defer done()
					defer c.Close()
					handled <- id
					if id == "other" {
						<-ctx.Done()
					}
				}
			})
			defer func() {
				next()
				s.ForceClose()
				if err := s.Drain(ctx); err != nil {
					t.Error(err)
				}
			}()
			dial := func() {
				t.Helper()
				c, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
			}
			dial()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if shutdown {
				if err := s.StopAccept(); err != nil {
					t.Fatal(err)
				}
			} else {
				dial()
				dial()
			}
			short, stopWait := context.WithTimeout(ctx, 20*time.Millisecond)
			defer stopWait()
			if err := g.Release(short, first); !errors.Is(err, context.DeadlineExceeded) || !r.Valid("old") {
				t.Fatal("address freed before admission returned", err)
			}
			next()
			if err := g.Release(ctx, first); err != nil {
				t.Fatal(err)
			}
			if shutdown {
				if err := s.Drain(ctx); err != nil || len(handled) != 0 {
					t.Fatal(err, len(handled))
				}
				return
			}
			check := func(want session.ID) {
				t.Helper()
				select {
				case got := <-handled:
					if got != want {
						t.Fatal("worker", got, "want", want)
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			check("other")
			first.Number = 3
			if err := g.Bind(first, "new", other, stop); err != nil {
				t.Fatal(err)
			}
			dial()
			check("new")
		})
	}
}
