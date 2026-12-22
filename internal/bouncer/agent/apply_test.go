//go:build unix

package agent

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The local socket is bound only in a directory closed to others, and a file at its path is never removed.
func TestListenLocalRefusesOpenDirectoryAndForeignFiles(t *testing.T) {
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := listenLocal(filepath.Join(open, "apply.sock")); err == nil {
		t.Fatal("socket in a directory accessible by others accepted")
	}

	dir := filepath.Join(t.TempDir(), "closed")
	path := filepath.Join(dir, "apply.sock")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenLocal(path); err == nil {
		t.Fatal("regular file at the socket path replaced")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "not a socket" {
		t.Fatalf("foreign file changed: %q, %v", b, err)
	}
}

// A stale socket is replaced, and the new one is owner and group only.
func TestListenLocalReplacesStaleSocketWithMode0660(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "closed")
	path := filepath.Join(dir, "apply.sock")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	_ = stale.Close()

	ln, err := listenLocal(path)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	defer ln.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o660 {
		t.Fatalf("socket mode %o, want 660", got)
	}
}

// The apply process trusts only an identity file that is not writable by others and not a symlink.
func TestReadIdentityRefusesSymlinksAndWritableFiles(t *testing.T) {
	dir := t.TempDir()
	good, _ := json.Marshal(agentIdentity{ID: "a1", Zone: "z1", Bouncer: "b1"})
	target := filepath.Join(dir, "real.json")
	if err := os.WriteFile(target, good, 0o644); err != nil {
		t.Fatal(err)
	}
	if id, err := readIdentity(dir); err == nil || id.ID != "" {
		t.Fatalf("identity without agent.json accepted: %+v, %v", id, err)
	}
	if err := os.Symlink(target, filepath.Join(dir, identityFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := readIdentity(dir); err == nil {
		t.Fatal("symlinked identity accepted")
	}
	if err := os.Remove(filepath.Join(dir, identityFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, identityFile), good, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, identityFile), 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := readIdentity(dir); err == nil {
		t.Fatal("identity writable by others accepted")
	}
	if err := os.Chmod(filepath.Join(dir, identityFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if id, err := readIdentity(dir); err != nil || id.ID != "a1" || id.Zone != "z1" {
		t.Fatalf("valid identity: %+v, %v", id, err)
	}
}

// The firewall tools get an empty environment apart from PATH and the C locale, so no variable of the
// service reaches them.
func TestToolsRunWithFixedEnvironment(t *testing.T) {
	t.Setenv("SWARMBLOCK_SECRET", "must-not-leak")
	out, err := execRunner{}.output(context.Background(), "/usr/bin/env", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Fields(string(out))
	slices.Sort(got)
	if !slices.Equal(got, []string{"LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}) {
		t.Fatalf("environment of the tool: %v", got)
	}
}
