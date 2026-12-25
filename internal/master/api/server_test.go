package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// newHTTPTest serves s on loopback for the duration of the test and returns its base URL.
func newHTTPTest(t *testing.T, s *Server) string {
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	return ts.URL
}

// wantRoutes is the contract: every route the API serves. Adding a route means adding it here and in
// the route table; a route in only one of the two fails the test.
var wantRoutes = []string{
	"GET /api/v1/health",
	"GET /api/v1/me",
	"POST /api/v1/session/login",
	"POST /api/v1/session/logout",
	"GET /api/v1/users",
	"POST /api/v1/users",
	"DELETE /api/v1/users/{name}",
	"PUT /api/v1/users/{name}/disabled",
	"POST /api/v1/users/{name}/totp-reset",
	"GET /api/v1/api-tokens",
	"POST /api/v1/api-tokens",
	"DELETE /api/v1/api-tokens/{id}",
	"GET /api/v1/audit",
	"GET /api/v1/zones",
	"POST /api/v1/zones",
	"GET /api/v1/zones/{zone}/policy",
	"PUT /api/v1/zones/{zone}/policy",
	"PUT /api/v1/zones/{zone}/dry-run",
	"GET /api/v1/master/dry-run",
	"PUT /api/v1/master/dry-run",
	"GET /api/v1/zones/{zone}/stats",
	"GET /api/v1/zones/{zone}/series",
	"GET /api/v1/zones/{zone}/clients",
	"POST /api/v1/zones/{zone}/clients/{client}/approve",
	"POST /api/v1/zones/{zone}/clients/{client}/protect-address",
	"POST /api/v1/zones/{zone}/clients/{client}/suspend",
	"POST /api/v1/zones/{zone}/clients/{client}/unsuspend",
	"DELETE /api/v1/zones/{zone}/clients/{client}",
	"PUT /api/v1/zones/{zone}/clients/{client}/dry-run",
	"POST /api/v1/zones/{zone}/enrollment-tokens",
	"GET /api/v1/zones/{zone}/decisions",
	"POST /api/v1/zones/{zone}/decisions/block",
	"POST /api/v1/zones/{zone}/decisions/allow",
	"DELETE /api/v1/zones/{zone}/decisions/{decision}",
	"GET /api/v1/zones/{zone}/allowlist",
	"PUT /api/v1/zones/{zone}/allowlist",
	"GET /api/v1/allowlist/global",
	"PUT /api/v1/allowlist/global",
	"GET /api/v1/known-services",
	"POST /api/v1/known-services/{name}/confirm",
	"GET /api/v1/access/accounts",
	"POST /api/v1/access/accounts",
	"GET /api/v1/access/accounts/{id}",
	"GET /api/v1/access/accounts/{id}/stats",
	"POST /api/v1/access/accounts/{id}/suspend",
	"POST /api/v1/access/accounts/{id}/resume",
	"DELETE /api/v1/access/accounts/{id}",
	"POST /api/v1/access/accounts/{id}/identity",
	"POST /api/v1/access/accounts/{id}/tokens",
	"DELETE /api/v1/access/accounts/{id}/tokens",
	"DELETE /api/v1/access/accounts/{id}/keys/{key}",
	"POST /api/v1/access/bans/unban",
	"GET /api/v1/peers",
	"GET /api/v1/peer-series",
	"POST /api/v1/peers/preview",
	"POST /api/v1/peers",
	"GET /api/v1/peers/{id}",
	"PUT /api/v1/peers/{id}",
	"PUT /api/v1/peers/{id}/enabled",
	"POST /api/v1/peers/{id}/withdraw",
	"DELETE /api/v1/peers/{id}",
	"GET /api/v1/master/peer-offer",
	"GET /api/v1/scenarios",
	"PUT /api/v1/scenarios",
	"GET /api/v1/community",
	"POST /api/v1/community/decisions/{id}/withdraw",
	"POST /api/v1/community/join",
	"DELETE /api/v1/community/join",
}

func TestRouteTableMatchesContract(t *testing.T) {
	e := newEnv(t, nil)
	got := map[string]bool{}
	for _, rt := range routes(e.s) {
		got[rt.method+" "+rt.path] = true
	}
	for _, w := range wantRoutes {
		if !got[w] {
			t.Errorf("route %s is not in the route table", w)
		}
	}
	if len(got) != len(wantRoutes) {
		t.Errorf("route table has %d rows, contract lists %d", len(got), len(wantRoutes))
	}
}

// panelPath matches one call of the panel's client: c.request<T>('METHOD', '/path' or `/path`, ...).
var panelCall = regexp.MustCompile("c\\.request(?:<[^(]*?>)?\\(\\s*'([A-Z]+)'\\s*,\\s*(?:'([^']*)'|`([^`]*)`)")

// panelRoutes reads the paths the panel calls from web/src/api/endpoints.ts. Template parts are reduced to
// route parameters, and calls about community are left out (not built yet).
func panelRoutes(t *testing.T) []string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "web", "src", "api", "endpoints.ts"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range panelCall.FindAllStringSubmatch(string(src), -1) {
		path := m[2] + m[3]
		path = strings.ReplaceAll(path, "${z(zone)}", "/zones/{zone}")
		path = regexp.MustCompile(`\$\{e\([^)]*\)\}`).ReplaceAllString(path, "{x}")
		if strings.HasPrefix(path, "/community") {
			continue
		}
		out = append(out, m[1]+" /api/v1"+path)
	}
	return out
}

var routeParam = regexp.MustCompile(`\{[^}]*\}`)

// TestPanelPathsExistInRouteTable keeps the panel and the API from drifting apart: every path the panel calls
// (outside community) is in the route table with the same method.
func TestPanelPathsExistInRouteTable(t *testing.T) {
	e := newEnv(t, nil)
	have := map[string]bool{}
	for _, rt := range routes(e.s) {
		have[rt.method+" "+routeParam.ReplaceAllString(rt.path, "{}")] = true
	}
	calls := panelRoutes(t)
	if len(calls) < 30 {
		t.Fatalf("only %d panel calls found; the pattern does not match endpoints.ts", len(calls))
	}
	for _, c := range calls {
		key := routeParam.ReplaceAllString(c, "{}")
		if !have[key] {
			t.Errorf("panel calls %s, which is not in the route table", c)
		}
	}
}

func TestCheckRoutes(t *testing.T) {
	ok := func(_ *call) error { return nil }
	cases := map[string][]route{
		"duplicate":      {{http.MethodGet, "/a", "viewer", false, 0, ok}, {http.MethodGet, "/a", "viewer", false, 0, ok}},
		"no handler":     {{http.MethodGet, "/a", "viewer", false, 0, nil}},
		"unknown role":   {{http.MethodGet, "/a", "root", false, 0, ok}},
		"GET with body":  {{http.MethodGet, "/a", "viewer", false, 10, ok}},
		"write no limit": {{http.MethodPost, "/a", "admin", false, 0, ok}},
	}
	for name, rts := range cases {
		if err := checkRoutes(rts); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := checkRoutes(routes(newEnv(t, nil).s)); err != nil {
		t.Fatalf("real table: %v", err)
	}
}

func TestNewRefusesUnsafeStartup(t *testing.T) {
	cases := map[string]func(*Options){
		"plain http on a public address": func(o *Options) { o.Listen = netip.MustParseAddrPort("203.0.113.5:8443") },
		"certificate without key":        func(o *Options) { o.CertFile = "/x/cert.pem" },
		"zero limit":                     func(o *Options) { o.Limits.AuthFailBurst = 0 },
		"origin with path":               func(o *Options) { o.AllowedOrigins = []string{"https://panel.test/app"} },
		"missing panel directory":        func(o *Options) { o.PanelDir = filepath.Join(t.TempDir(), "none") },
		"certificate file missing":       func(o *Options) { o.CertFile, o.KeyFile = "/nonexistent/c", "/nonexistent/k" },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := newOpt(t, mod); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// newOpt builds a server with the test defaults changed by mod and returns its error.
func newOpt(t *testing.T, mod func(*Options)) (*Server, error) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(privateDir(t), "m.db"))
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	keys, err := pki.NewFileKeyStore(filepath.Join(t.TempDir(), "k"), []byte("test passphrase, long enough"))
	must(t, err)
	opt := Options{Store: st, Keys: keys, MasterID: "m1", Listen: netip.MustParseAddrPort("127.0.0.1:8443"),
		AllowedOrigins: []string{testOrigin},
		Limits: Limits{AuthFailPerMinute: 1, AuthFailBurst: 1, NameFailPerMinute: 1, NameFailBurst: 1,
			WritePerMinute: 1, WriteBurst: 1}}
	mod(&opt)
	return New(ctx, opt)
}

func TestHealthAndSecurityHeaders(t *testing.T) {
	e := newEnv(t, nil)
	tok := e.addToken("ci", store.RoleViewer, "master", time.Hour)
	r := e.bearer(tok, http.MethodGet, "/api/v1/health", nil)
	if r.status != http.StatusOK {
		t.Fatalf("health: %d %s", r.status, r.body)
	}
	var h struct {
		Status   string `json:"status"`
		MasterID string `json:"master_id"`
	}
	r.json(&h)
	if h.Status != "ok" || h.MasterID != "m1" {
		t.Fatalf("health body %+v", h)
	}
	want := map[string]string{
		"Cache-Control":              "no-store",
		"X-Content-Type-Options":     "nosniff",
		"Referrer-Policy":            "no-referrer",
		"Cross-Origin-Opener-Policy": "same-origin",
	}
	for k, v := range want {
		if got := r.header.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if r.header.Get("Content-Security-Policy") == "" {
		t.Error("no Content-Security-Policy")
	}
}
