//go:build unix

package fsutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnsurePrivateDir(t *testing.T) {
	base := t.TempDir()
	created := filepath.Join(base, "state", "data")
	if err := EnsurePrivateDir(created); err != nil {
		t.Fatalf("create: %v", err)
	}
	if info, _ := os.Stat(created); info.Mode().Perm() != 0o700 {
		t.Fatalf("mode %o, want 0700", info.Mode().Perm())
	}

	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(open); err == nil {
		t.Fatal("mode 0755 accepted")
	}
	if info, _ := os.Stat(open); info.Mode().Perm() != 0o755 {
		t.Fatal("directory was chmod-ed")
	}

	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(link); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestReadLimitedRefusesSymlinkAndWritableFile(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLimited(link, 10, ForbidSecret); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Chmod(secret, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLimited(secret, 10, ForbidSecret); err == nil {
		t.Fatal("group/world readable secret accepted")
	}
	if _, err := ReadLimited(secret, 10, ForbidTrust); err != nil {
		t.Fatalf("0644 trust file refused: %v", err)
	}
}
