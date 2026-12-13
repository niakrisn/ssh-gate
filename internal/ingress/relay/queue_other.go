//go:build !unix

package relay

import (
	"errors"
	"syscall"
)

func queueEmpty(syscall.Conn) (bool, error) {
	return false, errors.ErrUnsupported
}
