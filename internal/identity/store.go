package identity

import (
	"context"

	"ssh-gate/internal/pki"
)

type Store interface {
	Apply(context.Context, pki.Change) (pki.Record, error)
	// List returns the latest record of each device, including revocations.
	List(context.Context, string) ([]pki.Record, error)
	// Operation returns the original result or pki.ErrOperationNotFound.
	Operation(context.Context, string) (pki.Record, error)
	Close() error
}
