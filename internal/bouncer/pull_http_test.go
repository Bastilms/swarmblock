package bouncer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// pullFx is a pull endpoint with a tokens file, a list engine that has accepted one snapshot, and the plain list.
type pullFx struct {
	h      *Pull
	tokens string
	text   *textList
	m      testMaster
	eng    *Engine
	now    time.Time
}

func newPullFx(t *testing.T, perMin int, allowed []netip.Prefix) *pullFx {
	t.Helper()
	m := newTestMaster(t)
	eng := newTestEngine(t, m.kp, filepath.Join(t.TempDir(), "state.json"))
	text := &textList{}
	tokens := filepath.Join(t.TempDir(), "pull.json")
	return &pullFx{h: NewPull(testZone, tokens, allowed, perMin, eng, text), tokens: tokens, text: text, m: m, eng: eng,
		now: time.Now()}
}

// token creates a pull token with the given networks, valid for an hour.
func (f *pullFx) token(t *testing.T, name string, networks []string) string {
	t.Helper()
	secret, err := CreatePullToken(f.tokens, name, testZone, networks, time.Hour, f.now)
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

// get sends a GET from remote with the bearer token (empty for none) and returns the recorded answer.
func (f *pullFx) get(method, remote, path, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = remote
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

func (f *pullFx) acceptSnapshot(t *testing.T) {
	t.Helper()
	dec := f.m.decision(t, 1, "1.1.1.1/32", f.now)
	if _, err := f.eng.Handle(f.m.snapshot(t, 1, f.now, dec), f.now, f.now); err != nil {
		t.Fatal(err)
	}
}

// A token holder gets every format; the plain list is text, the others carry the master's signed messages.
func TestPullServesEveryFormatToATokenHolder(t *testing.T) {
	f := newPullFx(t, 0, nil)
	tok := f.token(t, "nginx", []string{"192.0.2.0/24"})
	f.text.set("1.1.1.1/32\n")
	const peer = "192.0.2.7:4000"

	if rec := f.get(http.MethodGet, peer, "/v1/blocklist.txt", tok); rec.Code != http.StatusOK || rec.Body.String() != "1.1.1.1/32\n" {
		t.Fatalf("blocklist.txt: HTTP %d %q", rec.Code, rec.Body.String())
	}
	if rec := f.get(http.MethodGet, peer, "/v1/snapshot", tok); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("snapshot before a list: HTTP %d, want 503", rec.Code)
	}
	f.acceptSnapshot(t)
	if rec := f.get(http.MethodGet, peer, "/v1/snapshot", tok); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"payload"`) {
		t.Fatalf("snapshot: HTTP %d %q", rec.Code, rec.Body.String())
	}
	if rec := f.get(http.MethodGet, peer, "/v1/deltas?from=1", tok); rec.Code != http.StatusOK {
		t.Fatalf("deltas from the current version: HTTP %d", rec.Code)
	}
	if rec := f.get(http.MethodGet, peer, "/v1/deltas?from=99", tok); rec.Code != http.StatusConflict {
		t.Fatalf("deltas from an unknown version: HTTP %d, want 409", rec.Code)
	}
	if rec := f.get(http.MethodGet, peer, "/v1/other", tok); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown path: HTTP %d, want 404", rec.Code)
	}
	if rec := f.get(http.MethodPost, peer, "/v1/snapshot", tok); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: HTTP %d, want 405", rec.Code)
	}
}

// Missing, wrong, revoked, expired and other-zone tokens are refused with a challenge.
func TestPullRefusesMissingWrongRevokedAndExpiredTokens(t *testing.T) {
	f := newPullFx(t, 0, nil)
	f.acceptSnapshot(t)
	const peer = "192.0.2.7:4000"
	good := f.token(t, "nginx", []string{"192.0.2.0/24"})
	if rec := f.get(http.MethodGet, peer, "/v1/snapshot", good); rec.Code != http.StatusOK {
		t.Fatalf("good token: HTTP %d", rec.Code)
	}
	if rec := f.get(http.MethodGet, peer, "/v1/snapshot", ""); rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("no token: HTTP %d, challenge %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	if rec := f.get(http.MethodGet, peer, "/v1/snapshot", "wrong"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: HTTP %d", rec.Code)
	}
	if n, err := RevokePullToken(f.tokens, "nginx"); err != nil || n != 1 {
		t.Fatalf("revoke: %d, %v", n, err)
	}
	if rec := f.get(http.MethodGet, peer, "/v1/snapshot", good); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token on the running server: HTTP %d", rec.Code)
	}
	old, err := CreatePullToken(f.tokens, "old", testZone, []string{"192.0.2.0/24"}, time.Minute, f.now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if rec := f.get(http.MethodGet, peer, "/v1/snapshot", old); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired token: HTTP %d", rec.Code)
	}
	other, err := CreatePullToken(f.tokens, "elsewhere", "other-zone", []string{"192.0.2.0/24"}, time.Hour, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if rec := f.get(http.MethodGet, peer, "/v1/snapshot", other); rec.Code != http.StatusUnauthorized {
		t.Fatalf("token of another zone: HTTP %d", rec.Code)
	}
}

// The network check comes before the token check, and a token is also limited to its own networks.
func TestPullNetworkRestrictions(t *testing.T) {
	allowed := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("127.0.0.0/8")}
	f := newPullFx(t, 0, allowed)
	tok := f.token(t, "nginx", []string{"192.0.2.0/24"})
	if rec := f.get(http.MethodGet, "198.51.100.1:1", "/v1/blocklist.txt", tok); rec.Code != http.StatusForbidden {
		t.Fatalf("address outside the allowed networks: HTTP %d, want 403", rec.Code)
	}
	if rec := f.get(http.MethodGet, "192.0.2.7:1", "/v1/blocklist.txt", tok); rec.Code != http.StatusOK {
		t.Fatalf("allowed address: HTTP %d", rec.Code)
	}
	// 127.0.0.1 is allowed by the server, but not by the token's networks.
	if rec := f.get(http.MethodGet, "127.0.0.1:1", "/v1/blocklist.txt", tok); rec.Code != http.StatusUnauthorized {
		t.Fatalf("token outside its networks: HTTP %d, want 401", rec.Code)
	}
}

// Rate limits: per IPv4 address, per IPv6 /64, and per token. Other addresses and other /64s are not affected.
func TestPullRateLimits(t *testing.T) {
	f := newPullFx(t, 2, nil)
	nets := []string{"0.0.0.0/0", "::/0"}
	t1, t2, t3, t4 := f.token(t, "t1", nets), f.token(t, "t2", nets), f.token(t, "t3", nets), f.token(t, "t4", nets)
	steps := []struct {
		remote, token string
		want          int
	}{
		{"192.0.2.1:1", t1, http.StatusOK},
		{"192.0.2.1:1", t1, http.StatusOK},
		{"192.0.2.1:1", t1, http.StatusTooManyRequests},
		{"192.0.2.2:1", t2, http.StatusOK},
		{"[2001:db8:1:1::1]:1", t3, http.StatusOK},
		{"[2001:db8:1:1:ffff::9]:1", t3, http.StatusOK},
		{"[2001:db8:1:1:ffff::9]:1", t3, http.StatusTooManyRequests},
		{"[2001:db8:1:2::1]:1", t4, http.StatusOK},
	}
	for i, s := range steps {
		if rec := f.get(http.MethodGet, s.remote, "/v1/blocklist.txt", s.token); rec.Code != s.want {
			t.Fatalf("step %d (%s): HTTP %d, want %d", i+1, s.remote, rec.Code, s.want)
		}
	}
}

// Authentication and the rate check come before the query is parsed: a bad query costs nothing without a token.
func TestPullChecksBeforeTheQueryIsParsed(t *testing.T) {
	// Unauthenticated requests spend the per-address limit too, so the burst is 2 here.
	f := newPullFx(t, 2, nil)
	tok := f.token(t, "nginx", []string{"0.0.0.0/0"})
	if rec := f.get(http.MethodGet, "192.0.2.1:1", "/v1/deltas?from=bogus", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad query without token: HTTP %d, want 401", rec.Code)
	}
	if rec := f.get(http.MethodGet, "192.0.2.1:1", "/v1/deltas?from=bogus", tok); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad query with token: HTTP %d, want 400", rec.Code)
	}
	if rec := f.get(http.MethodGet, "192.0.2.1:1", "/v1/deltas?from=bogus", tok); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("bad query over the rate: HTTP %d, want 429", rec.Code)
	}
}

// A dry run only shrinks the plain list: it removes entries that are gone and never adds one.
func TestDryRunOnlyShrinksThePlainList(t *testing.T) {
	b := &Bouncer{text: &textList{}}
	p := func(s string) netip.Prefix { return netip.MustParsePrefix(s) }
	b.publish([]netip.Prefix{p("1.1.1.1/32")}, true)
	if got := b.text.get(); got != "" {
		t.Fatalf("dry run from the start published %q", got)
	}
	b.publish([]netip.Prefix{p("1.1.1.1/32"), p("2.2.2.2/32")}, false)
	b.publish([]netip.Prefix{p("1.1.1.1/32"), p("3.3.3.3/32")}, true)
	if got := b.text.get(); got != "1.1.1.1\n" {
		t.Fatalf("dry run added or kept the wrong entries: %q", got)
	}
}

// The pull endpoint's key is read with the file checks of fsutil: a key readable by others is refused.
func TestPullKeyFileMustNotBeReadableByOthers(t *testing.T) {
	certPath, keyPath := writePullPair(t)
	if _, err := loadPullCert(certPath, keyPath); err != nil {
		t.Fatalf("private key refused: %v", err)
	}
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPullCert(certPath, keyPath); err == nil {
		t.Fatal("key readable by others accepted")
	}
}

// writePullPair writes an ordinary PEM certificate and its key for 127.0.0.1 (the pull endpoint's exception).
func writePullPair(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pull"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "pull.crt"), filepath.Join(dir, "pull.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}
