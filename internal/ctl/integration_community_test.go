package ctl

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/master"
	"git.ar21.de/sebleh/swarmblock/internal/master/api"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// newAPIMaster starts a master with its admin API on loopback and stores the API token of the test in its own store.
// It returns the master, its key store and the URL of the API.
func newAPIMaster(t *testing.T, id string, secret []byte) (*master.Master, pki.KeyStore, string) {
	t.Helper()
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
	ca, err := pki.NewCA(id)
	if err != nil {
		t.Fatal(err)
	}
	signKeys, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := master.DefaultConfig()
	cfg.MasterID = id
	cfg.DataDir = t.TempDir()
	cfg.ServerNames = []string{"localhost"}
	m, err := master.New(master.Options{Config: cfg, Store: st, Keys: signKeys, CA: ca, Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.IssueServerCert(); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	srv, err := api.New(ctx, api.Options{Store: st, Master: m, Keys: keys, MasterID: id, Listen: addr,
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
	if err := st.CreateAPIToken(ctx, store.APIToken{ID: "000000000000000000000003", Name: "test", Scope: "master",
		Role: store.RoleAdmin, Hash: sha256.Sum256(secret), ExpiresMs: time.Now().Add(time.Hour).UnixMilli(),
		CreatedMs: time.Now().UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	return m, keys, "http://" + addr.String()
}

// TestCommunityJoinAndLeaveAgainstRealAPI runs access create and token create on an access master, then community
// join, peer show and community leave on a small master, all through the swarmblockctl command code and the admin
// APIs of both masters.
func TestCommunityJoinAndLeaveAgainstRealAPI(t *testing.T) {
	ctx := context.Background()
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	access, _, accessURL := newAPIMaster(t, "m1", secret)
	small, smallKeys, smallURL := newAPIMaster(t, "m2", secret)

	community, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	communityFile := filepath.Join(t.TempDir(), "community.pub")
	if err := os.WriteFile(communityFile, community.Public().Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	keys, err := pki.NewFileKeyStore(filepath.Join(t.TempDir(), "keys"), []byte("test passphrase, long enough"))
	if err != nil {
		t.Fatal(err)
	}
	enroll, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = enroll.Close() })
	enrollPort := enroll.Addr().(*net.TCPAddr).Port
	if _, err := access.StartAccess(ctx, keys, master.AccessConfig{Enabled: true,
		Endpoint: "localhost:" + strconv.Itoa(enrollPort), ClientEndpoint: "localhost:8443", CommunityID: "c1",
		CommunityKeyFile: communityFile}); err != nil {
		t.Fatal(err)
	}
	serveCtx, stopEnroll := context.WithCancel(ctx)
	t.Cleanup(stopEnroll)
	go func() { _ = access.ServeEnroll(serveCtx, enroll) }()
	if err := small.StartCommunity(ctx, smallKeys); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOME", t.TempDir())
	t.Setenv(tokenEnv, "swbt1.000000000000000000000003."+base64.RawURLEncoding.EncodeToString(secret))
	must := func(url, stdin string, args ...string) string {
		t.Helper()
		code, out, errw := cli(t, stdin, append([]string{"--url", url}, args...)...)
		if code != 0 {
			t.Fatalf("%v: code %d: %s", args, code, errw)
		}
		return out
	}
	id := strings.TrimSpace(must(accessURL, "dora@example.com\n", "access", "create", "--identity-file", "-"))
	token := strings.TrimSpace(must(accessURL, "", "access", "token", "create", id))
	if !strings.HasPrefix(token, "swba1.") {
		t.Fatalf("token create printed %q", token)
	}
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	must(smallURL, "", "community", "join", "--token-file", tokenFile, "--receive-mode", "none")
	if out := must(smallURL, "", "peer", "show", "c1"); !strings.Contains(out, "upstream_community") {
		t.Fatalf("community master not visible as a peer after join: %q", out)
	}
	must(smallURL, "", "community", "leave", "--yes")
	if code, _, _ := cli(t, "", "--url", smallURL, "peer", "show", "c1"); code == 0 {
		t.Fatal("community peer still visible after leave")
	}
	code, _, errw := cli(t, "", "--url", smallURL, "community", "leave", "--yes")
	if code == 0 || !strings.Contains(errw, "404 not_found") {
		t.Fatalf("second leave: code %d, %q; want 404 not_found", code, errw)
	}
}
