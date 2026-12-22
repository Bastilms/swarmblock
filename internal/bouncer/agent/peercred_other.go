//go:build !linux && !freebsd

package agent

import (
	"errors"
	"net"
)

// peerUID is not available on this platform: every connection is refused (fail closed). Privilege separation
// on Windows is open, see the report.
func peerUID(*net.UnixConn) (uint32, error) {
	return 0, errors.New("peer credentials are not available on this platform")
}
