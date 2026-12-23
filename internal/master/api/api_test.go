package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/master"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

const (
	testPassword = "correct horse battery staple"
	testOrigin   = "https://panel.test"
)

// testEnv is a server over a real SQLite file, reached through httptest. Its clock is set by hand.
type testEnv struct {
	t   *testing.T
	st  store.Store
	m   *master.Master
	s   *Server
	srv *http.Server
	now time.Time
	url string
	n   int
}

func newEnv(t *testing.T, mod func(*Options)) *testEnv {
	return newEnvWrapped(t, mod, nil)
}

// newEnvWrapped is newEnv with the store of the master wrapped, for tests of failing stores.
func newEnvWrapped(t *testing.T, mod func(*Options), wrap func(store.Store) store.Store) *testEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(privateDir(t), "master.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	keys, err := pki.NewFileKeyStore(filepath.Join(t.TempDir(), "keys"), []byte("test passphrase, long enough"))
	if err != nil {
		t.Fatal(err)
	}
	e := &testEnv{t: t, st: st, now: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)}
	var ms store.Store = st
	if wrap != nil {
		ms = wrap(st)
	}
	e.m = newMaster(t, ms, func() time.Time { return e.now })
	if err := e.m.StartCommunity(ctx, keys); err != nil {
		t.Fatal(err)
	}
	opt := Options{
		Store: st, Master: e.m, Keys: keys, MasterID: "m1",
		Listen:         netip.MustParseAddrPort("127.0.0.1:8443"),
		AllowedOrigins: []string{testOrigin},
		Limits: Limits{AuthFailPerMinute: 60, AuthFailBurst: 20, NameFailPerMinute: 60, NameFailBurst: 20,
			WritePerMinute: 600, WriteBurst: 600},
	}
	if mod != nil {
		mod(&opt)
	}
	s, err := New(ctx, opt)
	if err != nil {
		t.Fatal(err)
	}
	e.s = s
	s.now = func() time.Time { return e.now }
	e.url = newHTTPTest(t, s)
	return e
}

// newMaster is a master over the given store, with a fixed test clock.
func newMaster(t *testing.T, st store.Store, clock func() time.Time) *master.Master {
	t.Helper()
	ca, err := pki.NewCA("m1")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := master.DefaultConfig()
	cfg.MasterID = "m1"
	cfg.DataDir = t.TempDir()
	cfg.ServerNames = []string{"localhost"}
	m, err := master.New(master.Options{Config: cfg, Store: st, Keys: keys, CA: ca, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// reply is the answer to one request, with the body read.
type reply struct {
	status int
	header http.Header
	body   []byte
}

func (r reply) json(v any) {
	if err := json.Unmarshal(r.body, v); err != nil {
		panic(fmt.Sprintf("body %q: %v", r.body, err))
	}
}

func (r reply) errorCode() string {
	var b struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(r.body, &b)
	return b.Error
}

// do sends one request. hdr holds name, value pairs.
func (e *testEnv) do(method, path string, body any, hdr ...string) reply {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, ok := body.([]byte)
		if !ok {
			var err error
			raw, err = json.Marshal(body)
			if err != nil {
				e.t.Fatal(err)
			}
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.url+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return reply{status: res.StatusCode, header: res.Header, body: b}
}

// session is a browser session: the cookie and its CSRF token.
type session struct{ cookie, csrf string }

func (e *testEnv) code(secret []byte) string {
	return totpCode(secret, e.now.UnixMilli()/1000/totpStep)
}

func (e *testEnv) loginRaw(name, pw, code, origin string) reply {
	e.t.Helper()
	hdr := []string{}
	if origin != "" {
		hdr = append(hdr, "Origin", origin)
	}
	return e.do(http.MethodPost, "/api/v1/session/login",
		map[string]string{"name": name, "password": pw, "totp_code": code}, hdr...)
}

// login signs in with the test password and returns the session.
func (e *testEnv) login(name string, secret []byte) session {
	e.t.Helper()
	return e.loginAs(name, testPassword, secret)
}

// loginAs signs in with pw and returns the session; it fails the test if the login is refused.
func (e *testEnv) loginAs(name, pw string, secret []byte) session {
	e.t.Helper()
	r := e.loginRaw(name, pw, e.code(secret), testOrigin)
	if r.status != http.StatusOK {
		e.t.Fatalf("login %s: %d %s", name, r.status, r.body)
	}
	var me struct {
		CSRFToken string `json:"csrf_token"`
	}
	r.json(&me)
	for _, c := range r.header.Values("Set-Cookie") {
		if len(c) > len(sessionCookie) && c[:len(sessionCookie)] == sessionCookie {
			end := bytes.IndexByte([]byte(c), ';')
			return session{cookie: c[:end], csrf: me.CSRFToken}
		}
	}
	e.t.Fatal("login without session cookie")
	return session{}
}

// sessionReq sends a request with the session; writes carry Origin and the CSRF token.
func (e *testEnv) sessionReq(s session, method, path string, body any) reply {
	e.t.Helper()
	hdr := []string{"Cookie", s.cookie, "Origin", testOrigin}
	if method != http.MethodGet {
		hdr = append(hdr, csrfHeader, s.csrf)
	}
	return e.do(method, path, body, hdr...)
}

func (e *testEnv) bearer(tok string, method, path string, body any) reply {
	e.t.Helper()
	return e.do(method, path, body, "Authorization", "Bearer "+tok)
}

// addUser stores a user with the test password and a fresh TOTP secret, and returns the secret.
func (e *testEnv) addUser(name string, role store.Role, sc string) []byte {
	e.t.Helper()
	hash, err := hashPassword(testPassword)
	if err != nil {
		e.t.Fatal(err)
	}
	secret, err := newTOTPSecret()
	if err != nil {
		e.t.Fatal(err)
	}
	sealed, err := e.s.seal.seal(name, secret)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.CreateUser(context.Background(), store.User{Name: name, PasswordHash: hash, Role: role,
		Scope: sc, TOTPSecret: sealed, CreatedMs: e.now.UnixMilli()}); err != nil {
		e.t.Fatal(err)
	}
	return secret
}

// addToken stores an API token with a known secret and returns its text.
func (e *testEnv) addToken(name string, role store.Role, sc string, ttl time.Duration) string {
	e.t.Helper()
	e.n++
	id := fmt.Sprintf("%024x", e.n)
	secret, err := randomBytes(32)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.CreateAPIToken(context.Background(), store.APIToken{ID: id, Name: name, Scope: sc, Role: role,
		Hash: sha256.Sum256(secret), ExpiresMs: e.now.Add(ttl).UnixMilli(), CreatedMs: e.now.UnixMilli()}); err != nil {
		e.t.Fatal(err)
	}
	return tokenPrefix + "." + id + "." + b64(secret)
}

func (e *testEnv) zone(id string) {
	e.t.Helper()
	if err := e.st.CreateZone(context.Background(), id, json.RawMessage(`{}`), e.now.UnixMilli()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *testEnv) advance(d time.Duration) { e.now = e.now.Add(d) }

// privateDir is a fresh directory with mode 0700, as the store requires for its database.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
