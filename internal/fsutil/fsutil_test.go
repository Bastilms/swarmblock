package fsutil

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAtomicReplacesAndLeavesNoTemp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "list.bin")
	for _, data := range [][]byte{[]byte("first"), []byte("second")} {
		if err := WriteAtomic(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := ReadLimited(path, 100, ForbidSecret)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("read %q, %v; want %q", got, err, data)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temporary files left behind: %d entries", len(entries))
	}
}

func TestReadLimitedSizeAndMissing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, make([]byte, 11), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLimited(path, 10, ForbidSecret); err == nil {
		t.Fatal("file above the limit accepted")
	}
	if got, err := ReadLimited(path, 11, ForbidSecret); err != nil || len(got) != 11 {
		t.Fatalf("file at the limit refused: %v", err)
	}
	if _, err := ReadLimited(filepath.Join(dir, "missing"), 10, ForbidSecret); err == nil {
		t.Fatal("missing file accepted")
	}
}
