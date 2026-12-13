//go:build !linux

package identity

import "errors"

func openOwnedStore(string) (Store, error) {
	return nil, errors.New("identity database ownership requires Linux")
}
