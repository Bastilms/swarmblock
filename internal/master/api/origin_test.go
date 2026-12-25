package api

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

const foreignOrigin = "https://evil.example.com"

// syncBuf collects log output of the server goroutines.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// captureLog routes the default slog logger into a buffer until the test ends.
func captureLog(t *testing.T) *syncBuf {
	t.Helper()
	buf := &syncBuf{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

// refusedLines counts the log lines of refused origins.
func refusedLines(log string) int {
	return strings.Count(log, "admin api: origin not allowed")
}

func TestTokenWriteWithForeignOriginAnswersOriginNotAllowed(t *testing.T) {
	e := newEnv(t, nil)
	logs := captureLog(t)
	tok := e.addToken("ci", store.RoleAdmin, "master", time.Hour)
	body := map[string]any{"name": "other", "role": "viewer", "scope": "master", "ttl_secs": 3600}
	r := e.do(http.MethodPost, "/api/v1/api-tokens", body,
		"Authorization", "Bearer "+tok, "Origin", foreignOrigin)
	if r.status != http.StatusForbidden || r.errorCode() != "origin_not_allowed" {
		t.Fatalf("got %d %s, want 403 origin_not_allowed", r.status, r.body)
	}
	if !strings.Contains(string(r.body), "admin_allowed_origins") {
		t.Errorf("message does not name the setting: %s", r.body)
	}
	if strings.Contains(string(r.body), "evil.example.com") {
		t.Errorf("answer echoes the origin: %s", r.body)
	}
	if n := refusedLines(logs.String()); n != 1 {
		t.Errorf("logged %d refused origins, want 1:\n%s", n, logs.String())
	}
	if !strings.Contains(logs.String(), "origin="+foreignOrigin) {
		t.Errorf("log lacks the origin attribute:\n%s", logs.String())
	}
}

func TestSessionWriteWithForeignOriginAnswersOriginNotAllowed(t *testing.T) {
	e := newEnv(t, nil)
	secret := e.addUser("op", store.RoleAdmin, "master")
	s := e.login("op", secret)
	logs := captureLog(t)
	body := map[string]any{"name": "ci", "role": "viewer", "scope": "master", "ttl_secs": 3600}
	r := e.do(http.MethodPost, "/api/v1/api-tokens", body,
		"Cookie", s.cookie, "Origin", foreignOrigin, csrfHeader, s.csrf)
	if r.status != http.StatusForbidden || r.errorCode() != "origin_not_allowed" {
		t.Fatalf("got %d %s, want 403 origin_not_allowed", r.status, r.body)
	}
	if n := refusedLines(logs.String()); n != 1 {
		t.Errorf("logged %d refused origins, want 1", n)
	}
}

func TestLoginWithForeignOriginAnswersOriginNotAllowed(t *testing.T) {
	e := newEnv(t, nil)
	secret := e.addUser("alice", store.RoleViewer, "master")
	logs := captureLog(t)
	r := e.loginRaw("alice", testPassword, e.code(secret), foreignOrigin)
	if r.status != http.StatusForbidden || r.errorCode() != "origin_not_allowed" {
		t.Fatalf("got %d %s, want 403 origin_not_allowed", r.status, r.body)
	}
	if r.header.Get("Set-Cookie") != "" {
		t.Error("refused login set a cookie")
	}
	if strings.Contains(string(r.body), "evil.example.com") {
		t.Errorf("answer echoes the origin: %s", r.body)
	}
	if n := refusedLines(logs.String()); n != 1 {
		t.Errorf("logged %d refused origins, want 1", n)
	}
}

func TestLoginWithoutOriginStaysForbidden(t *testing.T) {
	e := newEnv(t, nil)
	secret := e.addUser("alice", store.RoleViewer, "master")
	r := e.loginRaw("alice", testPassword, e.code(secret), "")
	if r.status != http.StatusForbidden || r.errorCode() != "forbidden" {
		t.Fatalf("got %d %s, want 403 forbidden", r.status, r.body)
	}
}

func TestMissingOriginAndWrongCSRFStayForbidden(t *testing.T) {
	e := newEnv(t, nil)
	secret := e.addUser("op", store.RoleAdmin, "master")
	s := e.login("op", secret)
	logs := captureLog(t)
	body := map[string]any{"name": "ci", "role": "viewer", "scope": "master", "ttl_secs": 3600}
	cases := []struct {
		name string
		hdr  []string
	}{
		{"missing origin, correct csrf", []string{"Cookie", s.cookie, csrfHeader, s.csrf}},
		{"missing origin, wrong csrf", []string{"Cookie", s.cookie, csrfHeader, "wrong"}},
		{"allowed origin, wrong csrf", []string{"Cookie", s.cookie, "Origin", testOrigin, csrfHeader, "wrong"}},
	}
	for _, c := range cases {
		r := e.do(http.MethodPost, "/api/v1/api-tokens", body, c.hdr...)
		want := "forbidden"
		if r.status != http.StatusForbidden || r.errorCode() != want {
			t.Errorf("%s: got %d %s, want 403 %s", c.name, r.status, r.body, want)
		}
	}
	if n := refusedLines(logs.String()); n != 0 {
		t.Errorf("allowed or missing origins were logged as refused: %d", n)
	}
}

func TestRefusedOriginIsLogTruncated(t *testing.T) {
	e := newEnv(t, nil)
	logs := captureLog(t)
	tok := e.addToken("ci", store.RoleAdmin, "master", time.Hour)
	long := "https://" + strings.Repeat("a", 1000) + ".example.com"
	r := e.do(http.MethodPost, "/api/v1/api-tokens", map[string]any{"name": "x"},
		"Authorization", "Bearer "+tok, "Origin", long)
	if r.errorCode() != "origin_not_allowed" {
		t.Fatalf("got %d %s", r.status, r.body)
	}
	out := logs.String()
	if strings.Contains(out, strings.Repeat("a", maxLoggedOrigin+1)) {
		t.Errorf("origin not truncated to %d characters", maxLoggedOrigin)
	}
	if !strings.Contains(out, strings.Repeat("a", 100)) {
		t.Errorf("log lacks the origin prefix")
	}
}
