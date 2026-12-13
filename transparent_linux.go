//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// transparentBindTimeout bounds socket creation and bind only. With
// IP_TRANSPARENT the bind no longer depends on the addresses this host owns, so
// there is no network condition here worth waiting for.
const transparentBindTimeout = 5 * time.Second

// listenTransparentTCP opens an IPv4 TCP entry that the kernel may hand hijacked
// flows to (TPROXY). Control sets IP_TRANSPARENT before bind, which is what lets
// a socket whose destination belongs to another address be accepted here.
// Nothing rewrites addresses: the accepted conn reports the destination taken
// from the client's original SYN in LocalAddr and the client's own address in
// RemoteAddr.
//
// The kernel also matches a listening socket by its bound address, so an
// unspecified host receives flows for any original destination while a specific
// host only receives flows whose original destination is that address.
//
// Marking, the TPROXY rule and the route that makes the marked destination local
// belong to the operator's network setup; this process never changes them.
// Without the privilege for the socket option the entry fails to start with the
// reason instead of degrading into a plain, non-transparent listener.
func listenTransparentTCP(address string) (net.Listener, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("transparent listen %q: %w", address, err)
	}
	if host != "" {
		// A name is refused on purpose: resolving it here would make the entry
		// depend on a resolver and could bind something other than IPv4.
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is4() {
			return nil, fmt.Errorf("transparent listen %q: host must be an IPv4 literal or unspecified, got %q", address, host)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), transparentBindTimeout)
	defer cancel()
	lc := net.ListenConfig{Control: transparentSocketControl}
	ln, err := lc.Listen(ctx, "tcp4", net.JoinHostPort(host, port))
	if err != nil {
		return nil, fmt.Errorf("transparent listen %q: %w", address, err)
	}
	return ln, nil
}

// transparentSocketControl runs before bind and turns the socket into a
// transparent one. Any refusal is returned so Listen fails.
func transparentSocketControl(_, address string, rc syscall.RawConn) error {
	var opErr error
	if err := rc.Control(func(fd uintptr) {
		opErr = enableTransparentSocket(int(fd), address)
	}); err != nil {
		return fmt.Errorf("control socket for %s: %w", address, err)
	}
	return opErr
}

// enableTransparentSocket sets IP_TRANSPARENT and reads it back: an option the
// kernel quietly refused must not be reported as a transparent listener.
func enableTransparentSocket(socket int, address string) error {
	if err := unix.SetsockoptInt(socket, unix.SOL_IP, unix.IP_TRANSPARENT, 1); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			return fmt.Errorf("setsockopt IP_TRANSPARENT on %s: %w (needs CAP_NET_ADMIN)", address, err)
		}
		return fmt.Errorf("setsockopt IP_TRANSPARENT on %s: %w", address, err)
	}
	got, err := unix.GetsockoptInt(socket, unix.SOL_IP, unix.IP_TRANSPARENT)
	if err != nil {
		return fmt.Errorf("read back IP_TRANSPARENT on %s: %w", address, err)
	}
	if got != 1 {
		return fmt.Errorf("IP_TRANSPARENT on %s: kernel reports %d, want 1", address, got)
	}
	return nil
}
