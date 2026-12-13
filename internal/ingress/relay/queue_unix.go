//go:build unix

package relay

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func queueEmpty(socket syscall.Conn) (bool, error) {
	raw, err := socket.SyscallConn()
	if err != nil {
		return false, err
	}
	var n int
	if controlErr := raw.Control(func(fd uintptr) {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		for {
			n, err = unix.Poll(fds, 0)
			if err != unix.EINTR {
				break
			}
		}
	}); controlErr != nil {
		return false, controlErr
	}
	return n == 0, err
}
