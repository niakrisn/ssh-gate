package linux

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"ssh-gate/internal/network"
)

type rule struct{}

type policyRuleSpec struct{ mark, table, pref uint32 }

func policy(p network.Profile) policyRuleSpec {
	return policyRuleSpec{mark: p.VPN.Mark, table: p.VPN.Table, pref: p.VPN.Pref}
}

func (rule) Inspect(ctx context.Context, p network.Profile, _ int) (network.State, error) {
	st, err := policy(p).inspect(ctx)
	if err != nil {
		return 0, err
	}
	return st.state(), nil
}

func (rule) Apply(ctx context.Context, p network.Profile, _ int) error {
	return policy(p).createAndVerify(ctx)
}

func (rule) Remove(ctx context.Context, p network.Profile, _ int) error {
	return policy(p).remove(ctx)
}

func (st ruleState) state() network.State {
	if st.conflict() != nil {
		return network.Conflict
	}
	if st.exact == 1 {
		return network.Exact
	}
	return network.Missing
}

// Rule messages carry a fib_rule_hdr followed by FRA_* attributes (not RTA_*).
var ruleOrder = binary.NativeEndian

const fullMark uint32 = 0xffffffff

// Each request gets its own port and sequence space. No late ACK or unfinished
// multipart dump can be mistaken for the next transaction. Only one such
// socket is in flight per owner; the separate multicast port stays subscribed.
func openRuleSocket() (*os.File, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "policy-rule-netlink"), nil
}

func receiveRulePacket(f *os.File, buf []byte) (int, error) {
	raw, err := f.SyscallConn()
	if err != nil {
		return 0, err
	}
	var n, flags int
	var addr unix.Sockaddr
	var recvErr error
	err = raw.Read(func(fd uintptr) bool {
		for {
			n, _, flags, addr, recvErr = unix.Recvmsg(int(fd), buf, nil, 0)
			if recvErr != unix.EINTR {
				break
			}
		}
		return recvErr != unix.EAGAIN
	})
	if err != nil {
		return 0, err
	}
	if recvErr != nil {
		return 0, recvErr
	}
	from, ok := addr.(*unix.SockaddrNetlink)
	if !ok || from.Pid != 0 {
		return 0, errors.New("policy rule message not from kernel")
	}
	if n == 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return 0, errors.New("empty or truncated policy rule packet")
	}
	return n, nil
}

func nl32(b []byte, offset int) uint32 { return ruleOrder.Uint32(b[offset:]) }

func putRuleAttr(b []byte, typ uint16, v uint32) []byte {
	b = ruleOrder.AppendUint16(b, 8)
	b = ruleOrder.AppendUint16(b, typ)
	return ruleOrder.AppendUint32(b, v)
}

func (s policyRuleSpec) payload() []byte {
	b := []byte{unix.AF_INET, 0, 0, 0, byte(s.table), 0, 0, unix.FR_ACT_TO_TBL, 0, 0, 0, 0}
	b = putRuleAttr(b, unix.FRA_TABLE, s.table)
	b = putRuleAttr(b, unix.FRA_PRIORITY, s.pref)
	b = putRuleAttr(b, unix.FRA_FWMARK, s.mark)
	b = putRuleAttr(b, unix.FRA_FWMASK, fullMark)
	// Plain ip rule add from the shipped helper has protocol unspec. Include
	// that discriminator in DELRULE as well, not just in the userspace check.
	b = ruleOrder.AppendUint16(b, 5)
	b = ruleOrder.AppendUint16(b, unix.FRA_PROTOCOL)
	return append(b, unix.RTPROT_UNSPEC, 0, 0, 0)
}

type ruleReply struct {
	kind   uint16
	done   bool
	onData func([]byte) error
}

func splitRuleMessage(b []byte) (msg, rest []byte, err error) {
	if len(b) < 16 {
		return nil, nil, errors.New("short netlink header")
	}
	n := int(nl32(b, 0))
	aligned := (n + 3) &^ 3
	if n < 16 || aligned < n || aligned > len(b) {
		return nil, nil, errors.New("invalid policy rule message length")
	}
	return b[:n], b[aligned:], nil
}

func (r *ruleReply) packet(b []byte) error {
	var dataType uint16
	switch r.kind {
	case unix.RTM_GETRULE:
		dataType = unix.RTM_NEWRULE
	case unix.RTM_GETLINK:
		dataType = unix.RTM_NEWLINK
	case unix.RTM_GETADDR:
		dataType = unix.RTM_NEWADDR
	}
	for len(b) > 0 {
		if r.done {
			return errors.New("unexpected policy rule reply tail")
		}
		msg, rest, err := splitRuleMessage(b)
		if err != nil {
			return err
		}
		b = rest
		typ := ruleOrder.Uint16(msg[4:])
		flags := ruleOrder.Uint16(msg[6:])
		if nl32(msg, 8) != 1 {
			return errors.New("unexpected policy rule sequence")
		}
		if flags&unix.NLM_F_DUMP_INTR != 0 {
			return errors.New("interrupted policy rule dump")
		}
		data := msg[16:]
		switch typ {
		case unix.NLMSG_ERROR:
			if len(data) < 20 || ruleOrder.Uint16(data[8:]) != r.kind || nl32(data, 12) != 1 {
				return errors.New("invalid policy rule ACK")
			}
			if err := ruleStatus(data); err != nil {
				return err
			}
			if dataType != 0 {
				return errors.New("unexpected ACK during dump")
			}
			r.done = true
		case unix.NLMSG_DONE:
			if dataType == 0 || flags&unix.NLM_F_MULTI == 0 {
				return errors.New("unexpected policy rule DONE")
			}
			if len(data) != 0 {
				if err := ruleStatus(data); err != nil {
					return err
				}
			}
			r.done = true
		case unix.RTM_NEWRULE, unix.RTM_NEWLINK, unix.RTM_NEWADDR:
			if dataType != typ || r.onData == nil || flags&unix.NLM_F_MULTI == 0 {
				return errors.New("unexpected policy rule data")
			}
			if err := r.onData(data); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unexpected policy rule reply type %d", typ)
		}
	}
	return nil
}

func ruleStatus(b []byte) error {
	if len(b) < 4 {
		return errors.New("missing netlink status")
	}
	code := int32(nl32(b, 0))
	if code < 0 {
		return unix.Errno(-int64(code))
	}
	if code != 0 {
		return fmt.Errorf("unexpected netlink status %d", code)
	}
	return nil
}

func ruleRequest(ctx context.Context, kind, flags uint16, payload []byte, onData func([]byte) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := openRuleSocket()
	if err != nil {
		return err
	}
	defer f.Close()
	b := ruleOrder.AppendUint32(nil, uint32(16+len(payload)))
	b = ruleOrder.AppendUint16(b, kind)
	b = ruleOrder.AppendUint16(b, flags|unix.NLM_F_REQUEST)
	b = ruleOrder.AppendUint32(b, 1)
	b = ruleOrder.AppendUint32(b, 0)
	b = append(b, payload...)
	raw, err := f.SyscallConn()
	if err != nil {
		return err
	}
	// A write in flight needs its ACK even when the caller cancels.
	// Dumps can stop immediately without losing ownership information.
	deadline := time.Now().Add(2 * time.Second)
	if err = f.SetReadDeadline(deadline); err != nil {
		return err
	}
	if onData != nil {
		stop := context.AfterFunc(ctx, func() { _ = f.SetReadDeadline(time.Now()) })
		defer stop()
	}
	var sendErr error
	if err = raw.Control(func(fd uintptr) { sendErr = unix.Sendto(int(fd), b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) }); err != nil {
		return err
	}
	if sendErr != nil {
		return sendErr
	}
	reply := ruleReply{kind: kind, onData: onData}
	return reply.read(ctx, deadline, func(buf []byte) (int, error) { return receiveRulePacket(f, buf) })
}

func (reply *ruleReply) read(ctx context.Context, deadline time.Time, receive func([]byte) (int, error)) error {
	// After Sendto only a kernel ACK can confirm the result of a write.
	// Transport errors (including errno from recvmsg) are not rejections.
	unconfirmed := func(err error) error {
		if reply.onData != nil {
			return err
		}
		return errors.Join(network.ErrWriteUnconfirmed, err)
	}
	buf := make([]byte, 64<<10)
	for !reply.done {
		if time.Now().After(deadline) {
			return unconfirmed(os.ErrDeadlineExceeded)
		}
		n, err := receive(buf)
		if reply.onData != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return unconfirmed(err)
		}
		if err = reply.packet(buf[:n]); err != nil {
			// A negative NLMSG_ERROR carries the kernel's errno.
			if _, rejected := err.(unix.Errno); rejected {
				return err
			}
			return unconfirmed(err)
		}
	}
	return nil
}

// After an acknowledged add, retry a full inspection before attempting cleanup.
// A persistent inspection error or ambiguity must never cause a blind delete.
func (s policyRuleSpec) cleanupUnverifiedCreation() error {
	ctx, cancel := context.WithTimeout(context.Background(), rollbackTimeout)
	defer cancel()
	st, err := s.inspect(ctx)
	if err != nil {
		return fmt.Errorf("inspect acknowledged policy rule: %w", errors.Join(network.ErrWriteUnconfirmed, err))
	}
	return s.rollbackCreation(st)
}

func (s policyRuleSpec) rollbackCreation(st ruleState) error {
	conflict := st.conflict()
	if st.exact == 0 {
		return conflict
	}
	if st.exact > 1 || st.ambiguousDelete {
		return errors.Join(network.ErrWriteUnconfirmed, conflict)
	}
	ctx, cancel := context.WithTimeout(context.Background(), rollbackTimeout)
	defer cancel()
	if err := s.deleteAndVerify(ctx, conflict != nil); err != nil {
		return errors.Join(network.ErrWriteUnconfirmed, conflict, err)
	}
	return conflict
}

type ruleState struct {
	exact, foreign  int
	ambiguousDelete bool
}

func (st ruleState) conflict() error {
	if st.exact > 1 || st.foreign != 0 {
		return fmt.Errorf("policy rule conflict: %d exact, %d conflicting rules", st.exact, st.foreign)
	}
	return nil
}

func (s policyRuleSpec) inspect(ctx context.Context) (ruleState, error) {
	var st ruleState
	b := make([]byte, 12)
	b[0] = unix.AF_INET
	err := ruleRequest(ctx, unix.RTM_GETRULE, unix.NLM_F_DUMP, b, func(data []byte) error { return st.count(s, data) })
	if err != nil {
		return ruleState{}, fmt.Errorf("dump IPv4 policy rules: %w", err)
	}
	return st, nil
}

func splitAttr(b []byte) (kind uint16, value, rest []byte, err error) {
	if len(b) < 4 {
		return 0, nil, nil, errors.New("short netlink attribute")
	}
	n := int(ruleOrder.Uint16(b))
	aligned := (n + 3) &^ 3
	if n < 4 || aligned > len(b) {
		return 0, nil, nil, errors.New("invalid netlink attribute length")
	}
	return ruleOrder.Uint16(b[2:]), b[4:n], b[aligned:], nil
}

func (st *ruleState) count(s policyRuleSpec, b []byte) error {
	if len(b) < 12 {
		return errors.New("short fib_rule_hdr")
	}
	if b[0] != unix.AF_INET {
		return nil
	}
	flags := nl32(b, 8)
	action := b[7]
	extraSelector := b[1] != 0 || b[2] != 0 || b[3] != 0
	exact := !extraSelector && uint32(b[4]) == s.table && b[5] == 0 && b[6] == 0 && b[7] == unix.FR_ACT_TO_TBL && flags == 0
	table := uint32(b[4])
	var pref, mark, mask uint32
	marked := false
	var seen uint64
	for b = b[12:]; len(b) > 0; {
		k, v, rest, err := splitAttr(b)
		if err != nil {
			return err
		}
		b = rest
		if k < 64 {
			bit := uint64(1) << k
			if seen&bit != 0 {
				return fmt.Errorf("duplicate FRA %d", k)
			}
			seen |= bit
		}
		switch k {
		case unix.FRA_TABLE, unix.FRA_PRIORITY, unix.FRA_FWMARK, unix.FRA_FWMASK, unix.FRA_SUPPRESS_PREFIXLEN, unix.FRA_GOTO, unix.FRA_SUPPRESS_IFGROUP, unix.FRA_FLOW:
			if len(v) != 4 {
				return fmt.Errorf("invalid FRA %d value", k)
			}
			x := nl32(v, 0)
			switch k {
			case unix.FRA_TABLE:
				table = x
			case unix.FRA_PRIORITY:
				pref = x
			case unix.FRA_FWMARK:
				mark = x
				marked = true
			case unix.FRA_FWMASK:
				mask = x
				marked = true
			case unix.FRA_SUPPRESS_PREFIXLEN:
				exact = exact && x == fullMark
			case unix.FRA_GOTO, unix.FRA_SUPPRESS_IFGROUP, unix.FRA_FLOW:
				exact = false // Action parameters, not predicates under FIB_RULE_INVERT.
			}
		case unix.FRA_PROTOCOL:
			if len(v) != 1 {
				return errors.New("invalid FRA_PROTOCOL")
			}
			exact = exact && v[0] == unix.RTPROT_UNSPEC
		default:
			extraSelector = true
			exact = false // Unknown selectors must never make a rule adoptable.
		}
	}
	tuple := pref == s.pref && table == s.table && mark == s.mark && mask == fullMark
	if exact && tuple {
		st.exact++
		return nil
	}
	// Preserve the helper's reserved mark bits, and also catch rules whose
	// actual masked comparison would select our traffic (including inversion).
	match := (mark^s.mark)&mask == 0
	if flags&unix.FIB_RULE_INVERT != 0 {
		match = !match || extraSelector // NOT applies to the entire conjunction.
	}
	early := pref < s.pref && !(pref == 0 && action == unix.FR_ACT_TO_TBL && table == unix.RT_TABLE_LOCAL) && (!marked || match)
	if pref == s.pref || early || (action == unix.FR_ACT_TO_TBL && table == s.table) || marked && (match || mark&mask&s.mark == s.mark) {
		st.foreign++
		st.ambiguousDelete = st.ambiguousDelete || tuple
	}
	return nil
}

// A successful ACK identifies our creation, not a lock on the priority.
// There is no rule handle, creator identity or compare-and-delete operation.
func (s policyRuleSpec) createAndVerify(ctx context.Context) error {
	ack := ruleRequest(ctx, unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, s.payload(), nil)
	if ack != nil {
		// Even an exact EEXIST belongs to another creator.
		if errors.Is(ack, unix.EEXIST) {
			st, err := s.inspect(ctx)
			return errors.Join(ack, err, st.conflict())
		}
		return fmt.Errorf("add policy rule (not confirmed): %w", ack)
	}
	st, err := s.inspect(ctx)
	if err != nil {
		return errors.Join(err, s.cleanupUnverifiedCreation())
	}
	if st.conflict() != nil {
		return s.rollbackCreation(st)
	}
	if st.exact != 1 {
		return errors.New("policy rule absent after add")
	}
	return nil
}

func (s policyRuleSpec) remove(ctx context.Context) error {
	st, err := s.inspect(ctx)
	if err != nil {
		return err
	}
	if err = st.conflict(); err != nil {
		return err
	}
	if st.exact == 0 {
		return nil
	}
	return s.deleteAndVerify(ctx, false)
}

func (s policyRuleSpec) deleteAndVerify(ctx context.Context, rollback bool) error {
	err := ruleRequest(ctx, unix.RTM_DELRULE, unix.NLM_F_ACK, s.payload(), nil)
	if err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("delete policy rule: %w", err)
	}
	st, err := s.inspect(ctx)
	if err != nil {
		return errors.Join(network.ErrWriteUnconfirmed, err)
	}
	if st.exact != 0 {
		return errors.New("policy rule still present after deletion")
	}
	if !rollback {
		return st.conflict()
	}
	return nil
}
