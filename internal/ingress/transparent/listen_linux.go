package transparent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func listen(ctx context.Context, address string) (net.Listener, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var err error
		if controlErr := raw.Control(func(fd uintptr) {
			err = enableTransparent(int(fd))
		}); controlErr != nil {
			return controlErr
		}
		return err
	}}
	return lc.Listen(ctx, "tcp4", address)
}

// TPROXY preserves the original destination in the accepted socket's
// LocalAddr. Verify the option before bind, with no plain TCP fallback.
func enableTransparent(fd int) error {
	if err := unix.SetsockoptInt(fd, unix.SOL_IP, unix.IP_TRANSPARENT, 1); err != nil {
		return fmt.Errorf("set IP_TRANSPARENT: %w", err)
	}
	value, err := unix.GetsockoptInt(fd, unix.SOL_IP, unix.IP_TRANSPARENT)
	if err != nil {
		return fmt.Errorf("read IP_TRANSPARENT: %w", err)
	}
	if value != 1 {
		return errors.New("kernel did not enable IP_TRANSPARENT")
	}
	return nil
}
