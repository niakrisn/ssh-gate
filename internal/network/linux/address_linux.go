package linux

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"

	"ssh-gate/internal/network"
)

type address struct{}

func (address) Inspect(ctx context.Context, p network.Profile, index int) (network.State, error) {
	l, err := inspectLink(ctx, p.VPN.TUN, index)
	if err != nil {
		return 0, err
	}
	if l.state != network.Exact {
		return l.state, nil
	}
	state := network.Missing
	req := make([]byte, unix.SizeofIfAddrmsg)
	req[0] = unix.AF_INET
	err = ruleRequest(ctx, unix.RTM_GETADDR, unix.NLM_F_DUMP, req, func(b []byte) error {
		if len(b) < unix.SizeofIfAddrmsg {
			return errors.New("short address message")
		}
		if b[0] != unix.AF_INET || int(nl32(b, 4)) != index {
			return nil
		}
		local, err := localAddress(b[unix.SizeofIfAddrmsg:])
		if err != nil {
			return err
		}
		switch {
		case local != p.VPN.Gateway || int(b[1]) != p.Pool.Bits() || state != network.Missing:
			state = network.Conflict
		case !l.up || l.mtu != p.VPN.MTU:
			state = network.Repairable
		default:
			state = network.Exact
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return state, nil
}

func localAddress(attrs []byte) (netip.Addr, error) {
	var local netip.Addr
	for len(attrs) > 0 {
		kind, v, rest, err := splitAttr(attrs)
		if err != nil {
			return netip.Addr{}, err
		}
		attrs = rest
		if kind == unix.IFA_LOCAL {
			if local.IsValid() || len(v) != 4 {
				return netip.Addr{}, errors.New("invalid IPv4 local address")
			}
			local = netip.AddrFrom4([4]byte(v))
		}
	}
	if !local.IsValid() {
		return local, errors.New("missing IPv4 local address")
	}
	return local, nil
}

func (a address) Apply(ctx context.Context, p network.Profile, index int) error {
	if index <= 0 || !p.VPN.Gateway.Is4() || !p.Pool.Contains(p.VPN.Gateway) {
		return errors.New("invalid VPN interface or gateway")
	}
	if !p.VPN.ValidMTU() {
		return fmt.Errorf("invalid VPN MTU %d", p.VPN.MTU)
	}
	state, err := a.Inspect(ctx, p, index)
	if err != nil {
		return err
	}
	switch state {
	case network.Missing:
		if err = (link{}).Check(ctx, p.VPN.TUN, index); err != nil {
			return err
		}
		if err = changeAddress(ctx, p, index, true); err != nil {
			return err
		}
	case network.Repairable:
		// The gateway is present. Only link settings need repair.
	default:
		return errors.New("VPN interface or address is occupied")
	}

	msg := make([]byte, unix.SizeofIfInfomsg)
	ruleOrder.PutUint32(msg[4:], uint32(index))
	ruleOrder.PutUint32(msg[8:], unix.IFF_UP)
	ruleOrder.PutUint32(msg[12:], unix.IFF_UP)
	msg = putRuleAttr(msg, unix.IFLA_MTU, p.VPN.MTU)
	if err = ruleRequest(ctx, unix.RTM_NEWLINK, unix.NLM_F_ACK, msg, nil); err != nil {
		err = fmt.Errorf("bring VPN link up with MTU %d: %w", p.VPN.MTU, err)
		if state == network.Missing {
			cleanup, cancel := context.WithTimeout(context.Background(), rollbackTimeout)
			defer cancel()
			if removeErr := a.Remove(cleanup, p, index); removeErr != nil {
				return errors.Join(err, network.ErrWriteUnconfirmed, removeErr)
			}
		}
	}
	return err
}

func (a address) Remove(ctx context.Context, p network.Profile, index int) error {
	state, err := a.Inspect(ctx, p, index)
	if err != nil || state == network.Missing {
		return err
	}
	if state == network.Conflict {
		return errors.New("VPN interface or address was replaced")
	}
	return changeAddress(ctx, p, index, false)
}

func changeAddress(ctx context.Context, p network.Profile, index int, add bool) error {
	msg := []byte{unix.AF_INET, byte(p.Pool.Bits()), 0, unix.RT_SCOPE_UNIVERSE}
	msg = ruleOrder.AppendUint32(msg, uint32(index))
	msg = ruleOrder.AppendUint16(msg, 8)
	msg = ruleOrder.AppendUint16(msg, unix.IFA_LOCAL)
	ip := p.VPN.Gateway.As4()
	msg = append(msg, ip[:]...)
	kind := uint16(unix.RTM_DELADDR)
	flags := uint16(unix.NLM_F_ACK)
	if add {
		kind = unix.RTM_NEWADDR
		flags |= unix.NLM_F_CREATE | unix.NLM_F_EXCL
	}
	if err := ruleRequest(ctx, kind, flags, msg, nil); err != nil {
		return fmt.Errorf("change gateway %s: %w", p.VPN.Gateway, err)
	}
	return nil
}
