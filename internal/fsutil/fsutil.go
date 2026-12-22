// Package fsutil holds the file helpers of all components: private directories, atomic writes and
// size-limited reads of secret and trust files. Ownership and mode rules apply on Unix; on Windows the
// ACLs of the installation decide (see the platform files).
package fsutil

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// Mode bits that files must not have: ForbidSecret for keys and tokens (no access for group or others),
// ForbidTrust for files that are read as trusted input (not writable by group or others).
const (
	ForbidSecret fs.FileMode = 0o077
	ForbidTrust  fs.FileMode = 0o022
)

// WriteAtomic writes data to a temporary file in the same directory, fsyncs it, renames it over path and
// fsyncs the directory. The file gets mode (before the umask), on Windows only the read-only flag matters.
func WriteAtomic(path string, data []byte, mode fs.FileMode) error {
	dir, name := filepath.Dir(path), filepath.Base(path)
	suffix, err := randomHex()
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+name+".tmp-"+suffix)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	err = writeSync(f, data)
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err == nil {
		err = syncDir(dir)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func writeSync(f *os.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// ReadLimited reads a regular file of at most max bytes. Symlinks are refused, the owner must be root or
// the effective user, and no bit of forbidden may be set in the file mode.
func ReadLimited(path string, max int64, forbidden fs.FileMode) ([]byte, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, fmt.Errorf("open %s (symlinks are refused): %w", path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("file %s: not a regular file", path)
	}
	if err := checkOwnerMode(info, path, forbidden); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("file %s: larger than %d bytes", path, max)
	}
	return data, nil
}

func randomHex() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
