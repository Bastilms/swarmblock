//go:build unix

package bouncer

import (
	"fmt"
	"os"
	"syscall"
)

// lockRecords takes an exclusive flock on path+".lock" and returns the release. Read-modify-write of a records
// file holds it, so the daemon and the admin command cannot lose each other's changes (ADR-0016 for tokens).
func lockRecords(path string) (func(), error) {
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock file: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock file: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
