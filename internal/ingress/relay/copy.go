// Package relay runs TCP ingress handlers and copies established tunnels.
package relay

import (
	"context"
	"io"
	"sync"

	"ssh-gate/internal/upstream"
)

var copyBuffers = sync.Pool{New: func() any { return new([32 * 1024]byte) }}

// Copy takes ownership of both connections. A clean EOF stops just one
// direction, so a client can still receive a reply after closing its writer.
func Copy(ctx context.Context, a, b upstream.Conn) error {
	results := make(chan error, 2)
	pump := func(dst, src upstream.Conn) {
		err := ctx.Err()
		if err == nil {
			buf := copyBuffers.Get().(*[32 * 1024]byte)
			_, err = io.CopyBuffer(dst, src, buf[:])
			clear(buf[:])
			copyBuffers.Put(buf)
		}
		if err == nil {
			err = dst.CloseWrite()
		}
		results <- err
	}
	go pump(a, b)
	go pump(b, a)

	var err error
	left := 2
	for left > 0 && err == nil {
		select {
		case err = <-results:
			left--
		case <-ctx.Done():
			err = ctx.Err()
		}
	}
	a.Close()
	b.Close()
	// A lease or quota held by the caller must outlive both copies.
	for range left {
		<-results
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
