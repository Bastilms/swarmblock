//go:build freebsd

package agent

import (
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

// xucred is struct xucred of FreeBSD (sys/ucred.h); the stdlib syscall package does not define it.
type xucred struct {
	Version uint32
	UID     uint32
	NGroups int16
	Groups  [16]uint32
}

const (
	solLocal      = 0 // SOL_LOCAL
	localPeerCred = 1 // LOCAL_PEERCRED
)

// peerUID returns the user ID of the process at the other end of a Unix socket connection.
func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred xucred
	var errno syscall.Errno
	if err := raw.Control(func(fd uintptr) {
		l := uint32(unsafe.Sizeof(cred))
		_, _, errno = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, solLocal, localPeerCred,
			uintptr(unsafe.Pointer(&cred)), uintptr(unsafe.Pointer(&l)), 0)
	}); err != nil {
		return 0, err
	}
	if errno != 0 {
		return 0, fmt.Errorf("peer credentials: %w", errno)
	}
	if cred.Version != 0 {
		return 0, fmt.Errorf("peer credentials: unknown xucred version %d", cred.Version)
	}
	return cred.UID, nil
}
