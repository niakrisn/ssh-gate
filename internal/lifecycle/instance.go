// Package lifecycle manages startup and shutdown of independent service groups.
package lifecycle

import (
	"context"
	"errors"
)

// ErrNotStopped means a handler or resource may still be live. Do not start
// another generation of the group, even if a later call to Ready returns false.
var ErrNotStopped = errors.New("group shutdown not confirmed")

// Instance belongs to one generation of a group.
type Instance interface {
	Ready() bool
	// Done reports the serve loop's exit to the supervisor. It need not
	// mean that work accepted by the loop has finished.
	Done() <-chan error
	// StopAccept stops admission without waiting for accepted work.
	StopAccept() error
	// Drain returns nil only when all work has finished. The stack may
	// call it again after ForceClose to confirm shutdown.
	Drain(context.Context) error
	// ForceClose must unblock a concurrent Drain and close live sockets.
	ForceClose()
	// Close releases the resource after all work in the group has ended.
	// A failure leaves shutdown unconfirmed and is marked ErrNotStopped.
	Close() error
}
