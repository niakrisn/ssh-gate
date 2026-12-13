package network

import (
	"context"
	"errors"
	"io"
)

type Device interface {
	io.ReadWriteCloser
	Name() string
}

type Link interface {
	// Create must exclusively claim the requested name and a positive index.
	Create(context.Context, Profile) (Device, int, error)
	Check(ctx context.Context, name string, index int) error
}

type State uint8

const (
	Exact State = iota + 1
	Missing
	Repairable // Managed link settings changed, or the reserved table is stale.
	Conflict   // Foreign or ambiguous. Never modify or remove it.
)

// ErrWriteUnconfirmed means a write may have taken effect and its rollback
// has not been confirmed. A matching object alone does not prove ownership.
var ErrWriteUnconfirmed = errors.New("VPN network write unconfirmed")

type Object interface {
	// Index zero requests a read-only check before TUN creation. With a
	// positive index, Address must check both name and index. After TUN
	// shutdown a vanished address is Missing, a replacement is Conflict.
	Inspect(context.Context, Profile, int) (State, error)
	// A successful write grants ownership before readback. A lost creation
	// race must return an error. Providers undo partial writes or wrap
	// ErrWriteUnconfirmed. Address sets the MTU and brings the link up.
	Apply(context.Context, Profile, int) error
	// Wrap ErrWriteUnconfirmed when deletion may have succeeded.
	Remove(context.Context, Profile, int) error
}

type Observer interface {
	// Subscribe starts observation before returning. A nil event requests a
	// snapshot. An error or channel closure means observation was lost.
	// On cancellation close the channel after all readers have stopped.
	Subscribe(context.Context) (<-chan error, error)
}

type Providers struct {
	Link     Link
	Address  Object
	Route    Object
	Rule     Object
	Firewall Object
	Observer Observer
}
