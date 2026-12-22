package ipc

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A line that ends without its line feed (the peer went away mid-message) is an error, not a message.
func TestReadLineTruncatedLineIsAnError(t *testing.T) {
	r := bufio.NewReader(strings.NewReader(`{"kind":"status"`))
	if line, err := ReadLine(r, 1024); err == nil {
		t.Fatalf("truncated line accepted: %q", line)
	}
}

// The socket is group-accessible only as far as the peer policy needs: mode 0660.
func TestSocketModeIs0660(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "run", "e.sock")
	srv, err := Listen(sock, uint32(os.Getuid()), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	_ = srv
	fi, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o660 {
		t.Fatalf("socket mode %o, want 0660", got)
	}
}
