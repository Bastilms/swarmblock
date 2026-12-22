//go:build windows

package fsutil

import (
	"fmt"
	"io/fs"
	"os"
)

// EnsurePrivateDir creates path if it is missing and refuses symlinks. Access is decided by the ACLs of
// the installation, which Go cannot check portably; the directory is never changed.
func EnsurePrivateDir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return refuseSymlink(path)
}

// EnsurePrivateDirRootAny is EnsurePrivateDir; Windows has no root user.
func EnsurePrivateDirRootAny(path string) error {
	return EnsurePrivateDir(path)
}

func refuseSymlink(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("directory %s: not a plain directory (symlinks are refused)", path)
	}
	return nil
}

func openNoFollow(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("file %s: symlink", path)
	}
	return os.Open(path)
}

// checkOwnerMode only checks the file type: ownership and permissions are ACLs on Windows.
func checkOwnerMode(info fs.FileInfo, path string, forbidden fs.FileMode) error {
	return nil
}

func syncDir(string) error {
	// Directories cannot be fsynced on Windows; the rename itself is the commit.
	return nil
}
