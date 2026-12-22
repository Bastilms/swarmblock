//go:build !linux

package source

import "errors"

// peerUIDFd: the reader socket checks SO_PEERCRED, which only Linux offers here.
func peerUIDFd(uintptr) (uint32, error) {
	return 0, errors.New("peer credentials are only supported on Linux")
}
