package bouncer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const minimalConfig = `
state_dir = "STATE"
[master]
url = "https://master.example.org:7443"
addr = "master.example.org:7443"
[[targets]]
type = "cloudflare"
name = "cf"
account_id = "acc"
list_id = "list"
api_token_file = "/etc/swarmblock/cf.token"
`

func writeConfig(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "bouncer.toml")
	if err := os.WriteFile(p, []byte(strings.ReplaceAll(text, "STATE", t.TempDir())), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMinimalConfigGetsDefaults(t *testing.T) {
	c, err := LoadConfig(writeConfig(t, minimalConfig))
	if err != nil {
		t.Fatal(err)
	}
	if c.SyncIntervalSecs != defSyncSecs || c.MaxParts != defMaxParts || c.Targets[0].MaxEntries != defCFMax {
		t.Fatalf("defaults not applied: %+v", c)
	}
}

func TestUnknownKeysAreRejected(t *testing.T) {
	if _, err := LoadConfig(writeConfig(t, minimalConfig+"\nsurprise = true\n")); err == nil {
		t.Fatal("unknown top-level key accepted")
	}
}

func TestInvalidConfigsAreRejected(t *testing.T) {
	cases := map[string]string{
		"plain http master": strings.Replace(minimalConfig, "https://master", "http://master", 1),
		"missing token":     strings.Replace(minimalConfig, `api_token_file = "/etc/swarmblock/cf.token"`, "", 1),
		"unknown type":      strings.Replace(minimalConfig, `type = "cloudflare"`, `type = "ftp"`, 1),
		"public metrics":    minimalConfig + "\n[metrics]\nlisten = \"0.0.0.0:9199\"\n",
		"bad never_block":   strings.Replace(minimalConfig, "[master]", "never_block = [\"x\"]\n[master]", 1),
	}
	for name, text := range cases {
		if _, err := LoadConfig(writeConfig(t, text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSecretFilesMustNotBeReadableByOthers(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cf.token")
	if err := os.WriteFile(p, []byte("tok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecret(p); err == nil {
		t.Fatal("token readable by others accepted")
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readSecret(p); err != nil || got != "tok" {
		t.Fatalf("readSecret = %q, %v", got, err)
	}
}
