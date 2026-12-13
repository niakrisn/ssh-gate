//go:build !linux

package transparent

import (
	"context"
	"errors"
	"net"
)

func listen(context.Context, string) (net.Listener, error) {
	return nil, errors.New("transparent TCP requires Linux IP_TRANSPARENT")
}
