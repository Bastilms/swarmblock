package ctl

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/master"
	"git.ar21.de/sebleh/swarmblock/internal/master/api"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// TestAccessCommandsAgainstRealAPI runs the access commands of swarmblockctl against the admin API of a master with
// the access master on: create, list, show, stats, suspend, resume, token, key-less remove with ban and unban.
func TestAccessCommandsAgainstRealAPI(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, filepath.Join(dir, "master.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	keys, err := pki.NewFileKeyStore(filepath.Join(t.TempDir(), "keys"), []byte("test passphrase, long enough"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.NewCA("m1")
	if err != nil {
		t.Fatal(err)
	}
	signKeys, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := master.DefaultConfig()
	cfg.MasterID = "m1"
	cfg.DataDir = t.TempDir()
	cfg.ServerNames = []string{"localhost"}
	m, err := master.New(master.Options{Config: cfg, Store: st, Keys: signKeys, CA: ca, Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	community, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	communityFile := filepath.Join(t.TempDir(), "community.pub")
	if err := os.WriteFile(communityFile, community.Public().Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.StartAccess(ctx, keys, master.AccessConfig{Enabled: true, Endpoint: "localhost:8443",
		ClientEndpoint: "localhost:8443", CommunityID: "c1", CommunityKeyFile: communityFile}); err != nil {
		t.Fatal(err)
	}

	// Plain HTTP on loopback, as the API allows without certificates.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	srv, err := api.New(ctx, api.Options{Store: st, Master: m, Keys: keys, MasterID: "m1", Listen: addr,
		Limits: api.Limits{AuthFailPerMinute: 60, AuthFailBurst: 20, NameFailPerMinute: 60, NameFailBurst: 20,
			WritePerMinute: 600, WriteBurst: 600}})
	if err != nil {
		t.Fatal(err)
	}
	serveCtx, stop := context.WithCancel(ctx)
	t.Cleanup(stop)
	go func() { _ = srv.Serve(serveCtx) }()
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", addr.String())
		if err == nil {
			_ = c.Close()
			break
		}
		if i == 200 {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	const id = "000000000000000000000002"
	if err := st.CreateAPIToken(ctx, store.APIToken{ID: id, Name: "test", Scope: "master", Role: store.RoleAdmin,
		Hash: sha256.Sum256(secret), ExpiresMs: time.Now().Add(time.Hour).UnixMilli(), CreatedMs: time.Now().UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv(tokenEnv, "swbt1."+id+"."+base64.RawURLEncoding.EncodeToString(secret))
	base := []string{"--url", "http://" + addr.String()}
	must := func(stdin string, args ...string) string {
		t.Helper()
		code, out, errw := cli(t, stdin, append(append([]string{}, base...), args...)...)
		if code != 0 {
			t.Fatalf("%v: code %d: %s", args, code, errw)
		}
		return out
	}
	const who = "carol@example.com"

	id1 := strings.TrimSpace(must(who+"\n", "access", "create", "--identity-file", "-"))
	if !strings.HasPrefix(id1, "a-") {
		t.Fatalf("create printed %q", id1)
	}
	if out := must("", "access", "list"); !strings.Contains(out, id1) || strings.Contains(out, who) {
		t.Fatalf("list must show the account with a masked identity: %q", out)
	}
	if out := must("", "access", "show", id1); !strings.Contains(out, `"account_id"`) || strings.Contains(out, who) {
		t.Fatalf("show: %q", out)
	}
	if out := must("", "access", "stats", id1); !strings.Contains(out, `"accepted"`) {
		t.Fatalf("stats: %q", out)
	}
	must("", "access", "suspend", id1)
	must("", "access", "resume", id1)
	if out := must("", "access", "token", "create", id1); !strings.HasPrefix(out, "swba1.") {
		t.Fatalf("token create: %q", out)
	}
	if out := must("", "access", "token", "invalidate", id1, "--yes"); !strings.Contains(out, `"invalidated": 1`) {
		t.Fatalf("token invalidate: %q", out)
	}
	must(who+"\n", "access", "remove", id1, "--ban", "--identity-file", "-", "--yes")
	if out := must("", "access", "list"); !strings.Contains(out, "removed") {
		t.Fatalf("removed account not listed as removed: %q", out)
	}
	must(who+"\n", "access", "unban", "-", "--yes")
}
