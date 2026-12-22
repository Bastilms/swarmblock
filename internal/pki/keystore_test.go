package pki

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestFileKeyStoreCASurvivesRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	pass := []byte("correct horse battery staple")
	ks, err := NewFileKeyStore(dir, pass)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := NewCA(masterID)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := SaveCA(ctx, ks, ca); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewFileKeyStore(dir, pass)
	if err != nil {
		t.Fatal(err)
	}
	back, err := LoadCA(ctx, reopened)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back.DER(), ca.DER()) || !bytes.Equal(back.Seed(), ca.Seed()) {
		t.Fatal("CA changed on reload")
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ca.key"))
	if bytes.Contains(raw, ca.Seed()) {
		t.Fatal("seed stored in clear")
	}
}

func TestFileKeyStoreRefusals(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	ctx := context.Background()
	ks, err := NewFileKeyStore(dir, []byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Store(ctx, "a", []byte("secret-a")); err != nil {
		t.Fatal(err)
	}
	if err := ks.Store(ctx, "b", []byte("secret-b")); err != nil {
		t.Fatal(err)
	}

	if _, err := NewFileKeyStore(dir, []byte("too short")); !errors.Is(err, ErrPassphrase) {
		t.Errorf("short passphrase: %v", err)
	}
	wrong, _ := NewFileKeyStore(dir, []byte("another passphrase here"))
	if _, err := wrong.Load(ctx, "a"); !errors.Is(err, ErrDecrypt) {
		t.Errorf("wrong passphrase: %v", err)
	}
	if _, err := ks.Load(ctx, "missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing entry: %v", err)
	}
	if _, err := ks.Load(ctx, "../a"); err == nil {
		t.Error("path traversal name accepted")
	}

	// Entry "b" copied over "a" must not decrypt: the name is authenticated.
	raw, _ := os.ReadFile(filepath.Join(dir, "b.key"))
	if err := os.WriteFile(filepath.Join(dir, "a.key"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Load(ctx, "a"); !errors.Is(err, ErrDecrypt) {
		t.Errorf("swapped entry: %v", err)
	}

	// One flipped ciphertext bit must not decrypt.
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(filepath.Join(dir, "b.key"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Load(ctx, "b"); !errors.Is(err, ErrDecrypt) {
		t.Errorf("tampered entry: %v", err)
	}
}
