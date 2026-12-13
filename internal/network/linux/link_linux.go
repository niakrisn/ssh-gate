package linux

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/xen0bit/veepin/dataplane"
	"golang.org/x/sys/unix"

	"ssh-gate/internal/config"
	"ssh-gate/internal/network"
)

type link struct{}

func (l link) Create(ctx context.Context, p network.Profile) (network.Device, int, error) {
	name := p.VPN.TUN
	if !config.ValidTUNName(name) {
		return nil, 0, fmt.Errorf("invalid VPN interface name %q", name)
	}
	for attempt := 0; attempt < 8; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, 0, fmt.Errorf("choose VPN interface index: %w", err)
		}
		index := int(binary.BigEndian.Uint32(b[:]) & 0x7fffffff)
		if index == 0 {
			continue
		}
		tun, err := dataplane.OpenTUNExclusive(name, index)
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if errors.Is(err, unix.EBUSY) {
			return nil, 0, fmt.Errorf("interface %s already exists: %w", name, err)
		}
		if err != nil {
			return nil, 0, err
		}
		if err = l.Check(ctx, name, index); err != nil {
			return nil, 0, errors.Join(err, tun.Close())
		}
		return tun, index, nil
	}
	return nil, 0, errors.New("unable to reserve interface index")
}

func (link) Check(ctx context.Context, name string, index int) error {
	s, err := inspectLink(ctx, name, index)
	if err != nil {
		return err
	}
	if s.state != network.Exact {
		return fmt.Errorf("VPN interface %s disappeared or was replaced", name)
	}
	return nil
}

// Match both identifiers in one dump. Either one alone indicates a rename
// or a replacement. With no reserved index, any matching name is occupied.
type linkState struct {
	state network.State
	up    bool
	mtu   uint32
}

func inspectLink(ctx context.Context, name string, index int) (linkState, error) {
	s := linkState{state: network.Missing}
	err := ruleRequest(ctx, unix.RTM_GETLINK, unix.NLM_F_DUMP, make([]byte, unix.SizeofIfInfomsg), func(data []byte) error {
		return s.observe(name, index, data)
	})
	return s, err
}

func (s *linkState) observe(name string, index int, b []byte) error {
	if len(b) < unix.SizeofIfInfomsg {
		return errors.New("short link message")
	}
	id := int(nl32(b, 4))
	flags := nl32(b, 8)
	var actual string
	var mtu []byte
	for b = b[unix.SizeofIfInfomsg:]; len(b) > 0; {
		kind, v, rest, err := splitAttr(b)
		if err != nil {
			return err
		}
		b = rest
		switch kind {
		case unix.IFLA_IFNAME:
			if actual != "" || len(v) < 2 || v[len(v)-1] != 0 {
				return errors.New("invalid interface name")
			}
			actual = string(v[:len(v)-1])
		case unix.IFLA_MTU:
			if mtu != nil || len(v) != 4 {
				return errors.New("invalid interface MTU")
			}
			mtu = v
		}
	}
	if actual == "" || id <= 0 {
		return errors.New("invalid interface identity")
	}
	if id != index && actual != name {
		return nil
	}
	if id != index || actual != name || s.state != network.Missing {
		s.state = network.Conflict
	} else {
		if mtu == nil {
			return errors.New("missing VPN interface MTU")
		}
		s.state = network.Exact
		s.up = flags&unix.IFF_UP != 0
		s.mtu = nl32(mtu, 0)
	}
	return nil
}
