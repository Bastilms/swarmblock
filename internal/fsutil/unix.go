//go:build unix

package fsutil

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// EnsurePrivateDir makes sure path is a directory of the effective user with mode 0700. A missing directory
// is created with mode 0700; an existing one is never chmod-ed, a wrong owner, mode or symlink is an error.
func EnsurePrivateDir(path string) error {
	return ensurePrivateDir(path, false)
}

// EnsurePrivateDirRootAny is EnsurePrivateDir, but a root process also accepts a directory of another owner.
// Only for root admin commands on the state directory of a service user that enrollment handed over.
func EnsurePrivateDirRootAny(path string) error {
	return ensurePrivateDir(path, true)
}

func ensurePrivateDir(path string, rootAny bool) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.Mkdir(path, 0o700); err != nil {
			return err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("directory %s: not a directory (symlinks are refused)", path)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("directory %s: owner unknown", path)
	}
	euid := os.Geteuid()
	if st.Uid != uint32(euid) && !(euid == 0 && rootAny) {
		return fmt.Errorf("directory %s: owned by uid %d, expected %d", path, st.Uid, euid)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		return fmt.Errorf("directory %s: mode %o instead of 0700 (fix it manually; no automatic chmod)", path, perm)
	}
	return nil
}

func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

// checkOwnerMode accepts owner root or the effective user, and rejects forbidden mode bits.
func checkOwnerMode(info fs.FileInfo, path string, forbidden fs.FileMode) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("file %s: owner unknown", path)
	}
	if st.Uid != 0 && st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("file %s: owned by uid %d", path, st.Uid)
	}
	if perm := info.Mode().Perm(); perm&forbidden != 0 {
		return fmt.Errorf("file %s: mode %o is too permissive", path, perm)
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
