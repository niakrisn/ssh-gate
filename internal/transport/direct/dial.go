package direct

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"ssh-gate/internal/config"
	"ssh-gate/internal/upstream"
)

type slot struct {
	lifetime context.Context
	stop     context.CancelFunc
	family   string
}

func Start(ctx context.Context, group config.Upstream) ([]upstream.Slot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch group.IPFamily {
	case "", "both", "ipv4", "ipv6":
	default:
		return nil, fmt.Errorf("invalid IP family %q", group.IPFamily)
	}
	lifetime, stop := context.WithCancel(ctx)
	return []upstream.Slot{&slot{lifetime, stop, group.IPFamily}}, nil
}

func (s *slot) Server() string      { return "" }
func (s *slot) OutageEpoch() uint64 { return 0 }
func (s *slot) Connected() bool     { return s.lifetime.Err() == nil }

func (s *slot) Close() error {
	s.stop()
	return nil
}

func (s *slot) Dial(ctx context.Context, dst netip.AddrPort, _ uint64) (upstream.Conn, error) {
	if !s.Connected() {
		return nil, net.ErrClosed
	}
	if !dst.IsValid() || dst.Port() == 0 {
		return nil, errors.New("invalid TCP destination")
	}
	ip := dst.Addr().Unmap()
	if s.family == "ipv4" && !ip.Is4() || s.family == "ipv6" && !ip.Is6() {
		return nil, fmt.Errorf("dial %s: expected %s", dst, s.family)
	}
	network := "tcp4"
	if ip.Is6() {
		network = "tcp6"
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(s.lifetime, cancel)()
	d := net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	c, err := d.DialContext(ctx, network, netip.AddrPortFrom(ip, dst.Port()).String())
	if err != nil {
		return nil, err
	}
	return c.(*net.TCPConn), nil
}
