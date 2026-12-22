package api

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

func TestLoginSetsHardenedCookieAndMeReportsSession(t *testing.T) {
	e := newEnv(t, nil)
	e.addUser("alice", store.RoleAdmin, "master")
	secret := e.addUser("bob", store.RoleAdmin, "master")
	r := e.loginRaw("bob", testPassword, e.code(secret), testOrigin)
	if r.status != http.StatusOK {
		t.Fatalf("login: %d %s", r.status, r.body)
	}
	cookie := r.header.Get("Set-Cookie")
	e.advance(30 * time.Second) // the code above is spent; the next login uses the next step
	for _, want := range []string{"__Host-swb_session=", "Path=/", "HttpOnly", "Secure", "SameSite=Strict"} {
		if !strings.Contains(cookie, want) {
			t.Errorf("cookie %q lacks %s", cookie, want)
		}
	}
	s := e.login("bob", secret)
	me := e.do(http.MethodGet, "/api/v1/me", nil, "Cookie", s.cookie)
	var body struct {
		Kind, Name, Role, Scope string
		Idle                    int64  `json:"idle_timeout_secs"`
		CSRF                    string `json:"csrf_token"`
	}
	me.json(&body)
	if me.status != http.StatusOK || body.Kind != "session" || body.Name != "bob" || body.Role != "admin" ||
		body.Scope != "master" || body.Idle != 1800 || body.CSRF == "" || body.CSRF != s.csrf {
		t.Fatalf("me: %d %+v", me.status, body)
	}
	if _, err := e.st.User(t.Context(), "bob"); err != nil {
		t.Fatal(err)
	}
}

func TestFailedLoginsAreGenericAndAudited(t *testing.T) {
	e := newEnv(t, nil)
	alice := e.addUser("alice", store.RoleViewer, "master")
	off := e.addUser("bob", store.RoleViewer, "master")
	if err := e.st.SetUserDisabled(t.Context(), "bob", true, false); err != nil {
		t.Fatal(err)
	}
	wrongCode := "000000"
	if e.code(alice) == wrongCode {
		wrongCode = "000001"
	}
	cases := []struct {
		name, user, pw, code string
	}{
		{"wrong password", "alice", "wrong password here", e.code(alice)},
		{"wrong code", "alice", testPassword, wrongCode},
		{"unknown user", "nobody", testPassword, e.code(alice)},
		{"invalid name", "Not A Name!", testPassword, e.code(alice)},
		{"disabled user", "bob", testPassword, e.code(off)},
		{"short code", "alice", testPassword, "12345"},
	}
	for _, c := range cases {
		r := e.loginRaw(c.user, c.pw, c.code, testOrigin)
		if r.status != http.StatusUnauthorized || r.errorCode() != "unauthorized" {
			t.Errorf("%s: %d %s", c.name, r.status, r.body)
		}
		if r.header.Get("Set-Cookie") != "" {
			t.Errorf("%s: cookie set", c.name)
		}
	}
	events, err := e.st.AuditEvents(t.Context(), store.AuditFilter{Action: "session.login_failed"}, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	reasons := map[string]bool{}
	for _, ev := range events {
		reasons[string(ev.Details)] = true
	}
	for _, r := range []string{"bad_password", "bad_totp", "unknown_user", "disabled"} {
		found := false
		for d := range reasons {
			if strings.Contains(d, `"reason":"`+r+`"`) {
				found = true
			}
		}
		if !found {
			t.Errorf("no audit entry with reason %s", r)
		}
	}
}

func TestSameCodeCannotLoginTwice(t *testing.T) {
	e := newEnv(t, nil)
	secret := e.addUser("alice", store.RoleViewer, "master")
	if r := e.loginRaw("alice", testPassword, e.code(secret), testOrigin); r.status != http.StatusOK {
		t.Fatalf("first login: %d", r.status)
	}
	r := e.loginRaw("alice", testPassword, e.code(secret), testOrigin)
	if r.status != http.StatusUnauthorized {
		t.Fatalf("replayed code: %d %s", r.status, r.body)
	}
	e.advance(30 * time.Second)
	if r := e.loginRaw("alice", testPassword, e.code(secret), testOrigin); r.status != http.StatusOK {
		t.Fatalf("next step: %d %s", r.status, r.body)
	}
}

func TestLoginRequiresAllowedOrigin(t *testing.T) {
	e := newEnv(t, nil)
	secret := e.addUser("alice", store.RoleViewer, "master")
	for _, origin := range []string{"", "https://evil.example.com"} {
		r := e.loginRaw("alice", testPassword, e.code(secret), origin)
		if r.status != http.StatusForbidden || r.header.Get("Set-Cookie") != "" {
			t.Errorf("origin %q: %d", origin, r.status)
		}
	}
}

func TestCSRFAndOriginAreEnforcedForSessionWrites(t *testing.T) {
	e := newEnv(t, nil)
	secret := e.addUser("op", store.RoleAdmin, "master")
	s := e.login("op", secret)
	tokenBody := map[string]any{"name": "ci", "role": "viewer", "scope": "master", "ttl_secs": 3600}
	cases := []struct {
		name   string
		hdr    []string
		status int
	}{
		{"no origin, no csrf", []string{"Cookie", s.cookie}, http.StatusForbidden},
		{"origin without csrf", []string{"Cookie", s.cookie, "Origin", testOrigin}, http.StatusForbidden},
		{"wrong csrf", []string{"Cookie", s.cookie, "Origin", testOrigin, csrfHeader, "wrong"}, http.StatusForbidden},
		{"foreign origin", []string{"Cookie", s.cookie, "Origin", "https://evil.example.com", csrfHeader, s.csrf}, http.StatusForbidden},
		{"all correct", []string{"Cookie", s.cookie, "Origin", testOrigin, csrfHeader, s.csrf}, http.StatusCreated},
	}
	for _, c := range cases {
		r := e.do(http.MethodPost, "/api/v1/api-tokens", tokenBody, c.hdr...)
		if r.status != c.status {
			t.Errorf("%s: %d %s, want %d", c.name, r.status, r.body, c.status)
		}
	}
	if r := e.do(http.MethodGet, "/api/v1/zones", nil, "Cookie", s.cookie); r.status == http.StatusForbidden {
		t.Error("reads need no CSRF token")
	}
}

func TestBearerAndCookieTogetherAreRejected(t *testing.T) {
	e := newEnv(t, nil)
	secret := e.addUser("op", store.RoleAdmin, "master")
	s := e.login("op", secret)
	tok := e.addToken("ci", store.RoleViewer, "master", time.Hour)
	r := e.do(http.MethodGet, "/api/v1/me", nil, "Cookie", s.cookie, "Authorization", "Bearer "+tok)
	if r.status != http.StatusBadRequest {
		t.Fatalf("both credentials: %d", r.status)
	}
}

func TestMalformedCookiesAreUnauthorized(t *testing.T) {
	e := newEnv(t, nil)
	for _, c := range []string{"__Host-swb_session=AAAA", "__Host-swb_session=", "__Host-swb_session=" + strings.Repeat("A", 43)} {
		if r := e.do(http.MethodGet, "/api/v1/me", nil, "Cookie", c); r.status != http.StatusUnauthorized {
			t.Errorf("%q: %d", c, r.status)
		}
	}
}

func TestSessionsExpireIdleAndAbsolute(t *testing.T) {
	e := newEnv(t, nil)
	secret := e.addUser("alice", store.RoleViewer, "master")
	s := e.login("alice", secret)
	me := func() int { return e.do(http.MethodGet, "/api/v1/me", nil, "Cookie", s.cookie).status }
	e.advance(29 * time.Minute)
	if got := me(); got != http.StatusOK {
		t.Fatalf("before idle limit: %d", got)
	}
	e.advance(31 * time.Minute)
	if got := me(); got != http.StatusUnauthorized {
		t.Fatalf("idle: %d", got)
	}
	s = e.login("alice", secret)
	e.advance(30 * time.Second)
	for i := 0; i < 23; i++ {
		e.advance(20 * time.Minute)
		if got := me(); got != http.StatusOK {
			t.Fatalf("active session at step %d: %d", i, got)
		}
	}
	e.advance(20 * time.Minute)
	if got := me(); got != http.StatusUnauthorized {
		t.Fatalf("absolute limit: %d", got)
	}
}

func TestLogoutEndsSessionAndRefusesTokens(t *testing.T) {
	e := newEnv(t, nil)
	secret := e.addUser("alice", store.RoleAdmin, "master")
	s := e.login("alice", secret)
	r := e.sessionReq(s, http.MethodPost, "/api/v1/session/logout", nil)
	if r.status != http.StatusNoContent {
		t.Fatalf("logout: %d %s", r.status, r.body)
	}
	if got := e.do(http.MethodGet, "/api/v1/me", nil, "Cookie", s.cookie).status; got != http.StatusUnauthorized {
		t.Fatalf("after logout: %d", got)
	}
	tok := e.addToken("ci", store.RoleViewer, "master", time.Hour)
	if r := e.bearer(tok, http.MethodPost, "/api/v1/session/logout", nil); r.status != http.StatusBadRequest {
		t.Fatalf("token logout: %d", r.status)
	}
}

func TestLockoutBlocksEvenValidCredentials(t *testing.T) {
	e := newEnv(t, func(o *Options) {
		o.Limits.AuthFailPerMinute, o.Limits.AuthFailBurst = 2, 2
	})
	secret := e.addUser("alice", store.RoleViewer, "master")
	var statuses []int
	for i := 0; i < 4; i++ {
		statuses = append(statuses, e.loginRaw("alice", "wrong password here", "000000", testOrigin).status)
	}
	if statuses[0] != http.StatusUnauthorized || statuses[3] != http.StatusTooManyRequests {
		t.Fatalf("statuses %v", statuses)
	}
	r := e.loginRaw("alice", testPassword, e.code(secret), testOrigin)
	if r.status != http.StatusTooManyRequests || r.header.Get("Set-Cookie") != "" {
		t.Fatalf("valid login while locked: %d", r.status)
	}
}
