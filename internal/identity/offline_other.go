//go:build !linux

package identity

import (
	"context"
	"errors"
	"io"

	"ssh-gate/internal/config"
	"ssh-gate/internal/control"
)

var errOfflineUnsupported = errors.New("offline PKI requires Linux")

func callOffline(context.Context, config.Plan, control.Request) (control.Response, error) {
	return control.Response{}, errOfflineUnsupported
}

func Offline(context.Context, io.Reader, io.Writer) error {
	return errOfflineUnsupported
}
