package client

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestStateDatabaseIsPrivate: the database is created with mode 0600, and an existing one with wider permissions
// is narrowed when it is opened.
func TestStateDatabaseIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	for _, mode := range []os.FileMode{0o600, 0o644} {
		if _, err := os.Stat(path); err == nil {
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
		}
		st, err := OpenStore(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != 0o600 {
			t.Fatalf("state database mode %o after open (existing mode %o), want 0600", got, mode)
		}
	}
}

// TestOutboxSurvivesRestart: signals queued before a restart are still there after it.
func TestOutboxSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	st, err := OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	for i := byte(1); i <= 3; i++ {
		if _, err := st.Enqueue(ctx, sig(i), 1, 100); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if n, err := st.OutboxLen(ctx); err != nil || n != 3 {
		t.Fatalf("outbox after restart: %d %v, want 3", n, err)
	}
}
