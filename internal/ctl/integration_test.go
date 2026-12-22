package ctl

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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

// realAPI starts the admin API of a real master over a SQLite file. With plain false it has certificate files and
// serves HTTPS; with plain true it has none and serves plain HTTP on loopback. It returns the URL, an admin token
// and the CA file that signs the certificate (empty when plain).
func realAPI(t *testing.T, plain bool) (string, string, string) {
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
	var certPath, keyPath, caPath string
	if !plain {
		certPEM, keyPEM, caPEM := adminPEM(t, []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)})
		certPath = fixture(t, "cert.pem", string(certPEM), 0o600)
		keyPath = fixture(t, "key.pem", string(keyPEM), 0o600)
		caPath = fixture(t, "ca.pem", string(caPEM), 0o600)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	srv, err := api.New(ctx, api.Options{
		Store: st, Master: m, Keys: keys, MasterID: "m1",
		Listen: addr, CertFile: certPath, KeyFile: keyPath,
		Limits: api.Limits{AuthFailPerMinute: 60, AuthFailBurst: 20, NameFailPerMinute: 60, NameFailBurst: 20,
			WritePerMinute: 600, WriteBurst: 600},
	})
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
	const id = "000000000000000000000001"
	now := time.Now()
	if err := st.CreateAPIToken(ctx, store.APIToken{ID: id, Name: "test", Scope: "master", Role: store.RoleAdmin,
		Hash: sha256.Sum256(secret), ExpiresMs: now.Add(time.Hour).UnixMilli(), CreatedMs: now.UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	scheme := "https://"
	if plain {
		scheme = "http://"
	}
	return scheme + addr.String(), "swbt1." + id + "." + base64.RawURLEncoding.EncodeToString(secret), caPath
}

func TestCtlEndToEnd(t *testing.T) {
	url, token, caPath := realAPI(t, false)
	t.Setenv("HOME", t.TempDir())
	t.Setenv(tokenEnv, token)
	base := []string{"--url", url, "--ca", caPath}
	run := func(stdin string, args ...string) (int, string, string) {
		t.Helper()
		return cli(t, stdin, append(append([]string{}, base...), args...)...)
	}
	must := func(stdin string, args ...string) string {
		t.Helper()
		code, out, errw := run(stdin, args...)
		if code != 0 {
			t.Fatalf("%v: code %d: %s", args, code, errw)
		}
		return out
	}

	must("", "zone", "create", "kunde-a")
	if out := must("", "zone", "list"); !strings.Contains(out, "kunde-a") {
		t.Fatalf("zone list: %q", out)
	}
	if out := must("", "zone", "policy", "get", "kunde-a"); !strings.HasPrefix(out, "{") {
		t.Fatalf("policy get: %q", out)
	}
	must("", "zone", "dry-run", "kunde-a", "on", "--until", "2h")
	must("", "master", "dry-run", "off")

	allow := fixture(t, "allow.txt", "192.0.2.0/24 # VPN\n", 0o600)
	must("", "allowlist", "set", "--zone", "kunde-a", "--reason", "VPN", allow, "--yes")
	if out := must("", "allowlist", "get", "--zone", "kunde-a"); !strings.Contains(out, "192.0.2.0/24") {
		t.Fatalf("allowlist get: %q", out)
	}

	must("", "decision", "block", "--zone", "kunde-a", "8.8.4.4", "--ttl", "1h", "--reason", "test")
	out := must("", "--json", "decision", "list", "--zone", "kunde-a")
	var page struct {
		Decisions []struct {
			DecisionID string `json:"decision_id"`
		} `json:"decisions"`
	}
	if err := json.Unmarshal([]byte(out), &page); err != nil || len(page.Decisions) == 0 {
		t.Fatalf("decision list: %v %q", err, out)
	}
	must("", "decision", "remove", "--zone", "kunde-a", page.Decisions[0].DecisionID, "--yes")
	must("", "decision", "allow", "--zone", "kunde-a", "198.51.100.7", "--ttl", "1h", "--reason", "partner")

	if tok := strings.TrimSpace(must("", "token", "create", "--zone", "kunde-a", "--kind", "client", "--ttl", "15m")); tok == "" {
		t.Fatal("no enrollment token")
	}
	apiTok := strings.TrimSpace(must("", "api-token", "create", "--name", "ci", "--role", "viewer", "--scope", "master", "--ttl", "7d"))
	if !strings.HasPrefix(apiTok, "swbt1.") {
		t.Fatalf("api token: %q", apiTok)
	}
	if out := must("", "api-token", "list"); !strings.Contains(out, "ci") {
		t.Fatalf("api-token list: %q", out)
	}

	pw := fixture(t, "pw", "correct horse battery\n", 0o600)
	if out := must("", "user", "create", "--name", "alice", "--role", "operator", "--scope", "master", "--password-file", pw); !strings.Contains(out, "totp_secret:") {
		t.Fatalf("user create: %q", out)
	}
	must("", "user", "disable", "alice")
	must("", "user", "enable", "alice")
	if out := must("", "user", "totp-reset", "alice", "--yes"); !strings.Contains(out, "totp_secret:") {
		t.Fatalf("totp-reset: %q", out)
	}
	if out := must("", "user", "list"); !strings.Contains(out, "alice") {
		t.Fatalf("user list: %q", out)
	}
	must("", "user", "delete", "alice", "--yes")

	if out := must("", "audit", "--limit", "50"); !strings.Contains(out, "ID") {
		t.Fatalf("audit: %q", out)
	}
	if out := must("", "stats", "--zone", "kunde-a"); !strings.Contains(out, "zone: kunde-a") {
		t.Fatalf("stats: %q", out)
	}
	must("", "known-service", "list")
	must("", "client", "list", "--zone", "kunde-a")

	if code, _, errw := run("", "client", "show", "--zone", "kunde-a", "nope"); code != ExitError || !strings.Contains(errw, "not found") {
		t.Fatalf("unknown client: %d %q", code, errw)
	}
	if code, _, errw := run("", "decision", "list", "--zone", "missing"); code != ExitError || !strings.Contains(errw, "404") {
		t.Fatalf("unknown zone: %d %q", code, errw)
	}
	t.Setenv(tokenEnv, "swbt1.000000000000000000000002.bm9wZQ")
	if code, _, errw := run("", "zone", "list"); code != ExitError || !strings.Contains(errw, "401") || strings.Contains(errw, "bm9wZQ") {
		t.Fatalf("wrong token: %d %q", code, errw)
	}
}

// TestPlainHTTPToLoopbackWorksWithoutCertificates runs the commands against the real API without certificate
// files: http:// is accepted for 127.0.0.1 and for localhost.
func TestPlainHTTPToLoopbackWorksWithoutCertificates(t *testing.T) {
	url, token, _ := realAPI(t, true)
	isolate(t)
	t.Setenv(tokenEnv, token)
	for _, u := range []string{url, strings.Replace(url, "127.0.0.1", "localhost", 1)} {
		if code, out, errw := cli(t, "", "--url", u, "zone", "list"); code != 0 {
			t.Fatalf("%s: %d %q %q", u, code, out, errw)
		}
	}
}

func TestCtlUsesConfigFileAndStdinToken(t *testing.T) {
	url, token, caPath := realAPI(t, false)
	t.Setenv("HOME", t.TempDir())
	t.Setenv(tokenEnv, "")
	cfg := fixture(t, "ctl.toml", "url = \""+url+"\"\nca = \""+caPath+"\"\n", 0o600)
	if code, out, errw := cli(t, token+"\n", "--config", cfg, "--token-stdin", "zone", "list"); code != 0 {
		t.Fatalf("config and stdin token: %d %q %q", code, out, errw)
	}
	bad := fixture(t, "bad.toml", "url = \""+url+"\"\nbogus = true\n", 0o600)
	if code, _, _ := cli(t, token, "--config", bad, "--token-stdin", "zone", "list"); code != ExitError {
		t.Fatalf("unknown key in config: %d", code)
	}
}
