package enforce

import (
	"os"
	"path/filepath"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/sign"
)

// The shipped example parses, so that the documented values stay valid.
func TestExampleEnforcerConfigParses(t *testing.T) {
	if _, err := LoadEnforcerConfig("../../packaging/examples/enforcer.toml"); err != nil {
		t.Fatalf("example enforcer.toml: %v", err)
	}
}

// The pinned master key is refused when others can write it; a key with private permissions is accepted.
func TestLoadMasterKeyRefusesWritableFile(t *testing.T) {
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "master.pub")
	if err := os.WriteFile(path, kp.Public().Bytes(), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	cfg := EnforcerConfig{MasterPublicKeyFile: path}
	if _, err := cfg.LoadMasterKey(); err == nil {
		t.Fatal("world-writable master key accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	pk, err := cfg.LoadMasterKey()
	if err != nil {
		t.Fatalf("private master key: %v", err)
	}
	if pk.KeyID() != kp.Public().KeyID() {
		t.Fatal("loaded key differs from the stored one")
	}
	if err := os.WriteFile(path, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.LoadMasterKey(); err == nil {
		t.Fatal("garbage master key accepted")
	}
}
