package api

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// panelDir writes a small panel: an index, an asset, a dotfile and a symlink that leaves the directory.
func panelDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	must(t, os.WriteFile(outside, []byte("outside"), 0o600))
	must(t, os.MkdirAll(filepath.Join(dir, "assets"), 0o755))
	must(t, os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>panel</html>"), 0o644))
	must(t, os.WriteFile(filepath.Join(dir, "assets", "app.js"), []byte("console.log(1)"), 0o644))
	must(t, os.WriteFile(filepath.Join(dir, ".env"), []byte("TOKEN=1"), 0o644))
	must(t, os.Symlink(outside, filepath.Join(dir, "link.txt")))
	return dir
}

func TestPanelServesFilesWithCachePolicyAndFallback(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.PanelDir = panelDir(t) })
	cases := []struct {
		path, cache string
		status      int
		body        string
	}{
		{"/", "no-store", http.StatusOK, "panel"},
		{"/some/route", "no-store", http.StatusOK, "panel"}, // SPA fallback
		{"/assets/app.js", "public, max-age=31536000, immutable", http.StatusOK, "console.log"},
		{"/missing.js", "", http.StatusNotFound, ""},
		{"/.env", "", http.StatusNotFound, ""},
		{"/link.txt", "", http.StatusNotFound, ""},
		{"/../etc/passwd", "", http.StatusTemporaryRedirect, ""}, // ServeMux cleans the path; nothing outside is read
		{"/assets/..%2f..%2fsecret", "", http.StatusOK, "panel"}, // cleaned to /secret: SPA fallback
	}
	for _, c := range cases {
		r := e.do(http.MethodGet, c.path, nil)
		if r.status != c.status {
			t.Errorf("%s: %d, want %d", c.path, r.status, c.status)
			continue
		}
		if c.body != "" && !strings.Contains(string(r.body), c.body) {
			t.Errorf("%s: body %q", c.path, r.body)
		}
		if c.cache != "" && r.header.Get("Cache-Control") != c.cache {
			t.Errorf("%s: cache %q", c.path, r.header.Get("Cache-Control"))
		}
		if r.header.Get("Content-Security-Policy") == "" || r.header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: security headers missing", c.path)
		}
	}
	if r := e.do(http.MethodPost, "/", nil); r.status != http.StatusNotFound || r.errorCode() != "not_found" {
		t.Errorf("POST to panel: %d", r.status)
	}
}

func TestPanelIsAbsentWithoutDirectory(t *testing.T) {
	e := newEnv(t, nil)
	if r := e.do(http.MethodGet, "/", nil); r.status != http.StatusNotFound {
		t.Fatalf("no panel: %d", r.status)
	}
}

func TestUnknownAndWrongMethodAPIPathsAreJSONErrors(t *testing.T) {
	e := newEnv(t, nil)
	if r := e.do(http.MethodGet, "/api/v1/nothing", nil); r.status != http.StatusNotFound || r.errorCode() != "not_found" {
		t.Fatalf("unknown path: %d %s", r.status, r.body)
	}
	r := e.do(http.MethodPost, "/api/v1/health", nil)
	if r.status != http.StatusMethodNotAllowed || r.errorCode() != "method_not_allowed" || r.header.Get("Allow") != "GET" {
		t.Fatalf("wrong method: %d allow=%q", r.status, r.header.Get("Allow"))
	}
}

func TestBodyLimitIsEnforcedBeforeDecoding(t *testing.T) {
	e := newEnv(t, nil)
	big := []byte(`{"name":"` + strings.Repeat("a", 5<<10) + `"}`)
	r := e.do(http.MethodPost, "/api/v1/session/login", big, "Origin", testOrigin)
	if r.status != http.StatusRequestEntityTooLarge || r.errorCode() != "payload_too_large" {
		t.Fatalf("oversized login: %d %s", r.status, r.body)
	}
}

func TestUnknownFieldsAndTrailingDataAreRefused(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.addToken("root", "admin", "master", 3600e9)
	for _, raw := range []string{
		`{"name":"x","role":"viewer","scope":"master","ttl_secs":60,"extra":1}`,
		`{"name":"x","role":"viewer","scope":"master","ttl_secs":60} {}`,
		`not json`,
	} {
		if r := e.bearer(admin, http.MethodPost, "/api/v1/api-tokens", []byte(raw)); r.status != http.StatusBadRequest {
			t.Errorf("%s: %d", raw, r.status)
		}
	}
}
