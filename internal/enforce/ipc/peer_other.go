//go:build !linux

package ipc

import "errors"

// peerCred is not available here: the enforcer is Linux-only, so every connection is refused.
func peerCred(int) (uint32, error) {
	return 0, errors.New("peer credentials need Linux")
}
