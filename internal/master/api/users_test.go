package api

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

const newUserPassword = "another long password"

func TestUserManagement(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.addToken("root", store.RoleAdmin, "master", time.Hour)
	op := e.addToken("op", store.RoleOperator, "master", time.Hour)
	if r := e.bearer(op, http.MethodGet, "/api/v1/users", nil); r.status != http.StatusForbidden {
		t.Fatalf("operator lists users: %d", r.status)
	}
	bad := []map[string]string{
		{"name": "carol", "password": "short", "role": "viewer", "scope": "master"},
		{"name": "Carol X", "password": newUserPassword, "role": "viewer", "scope": "master"},
		{"name": "carol", "password": newUserPassword, "role": "root", "scope": "master"},
		{"name": "carol", "password": newUserPassword, "role": "viewer", "scope": "zone:nope"},
		{"name": "carol", "password": newUserPassword, "role": "viewer", "scope": "zone:"},
	}
	for _, b := range bad {
		if r := e.bearer(admin, http.MethodPost, "/api/v1/users", b); r.status != http.StatusBadRequest {
			t.Errorf("%v: %d", b, r.status)
		}
	}
	e.zone("zone-a")
	newUser := map[string]string{"name": "carol", "password": newUserPassword, "role": "operator", "scope": "zone:zone-a"}
	r := e.bearer(admin, http.MethodPost, "/api/v1/users", newUser)
	if r.status != http.StatusCreated {
		t.Fatalf("create: %d %s", r.status, r.body)
	}
	var created struct {
		User       map[string]any `json:"user"`
		TOTPURI    string         `json:"totp_uri"`
		TOTPSecret string         `json:"totp_secret"`
	}
	r.json(&created)
	if !strings.HasPrefix(created.TOTPURI, "otpauth://totp/swarmblock-m1:carol?secret=") {
		t.Fatalf("totp uri %q", created.TOTPURI)
	}
	if _, has := created.User["password_hash"]; has || created.User["name"] != "carol" {
		t.Fatalf("user view %v", created.User)
	}
	if r := e.bearer(admin, http.MethodPost, "/api/v1/users", newUser); r.status != http.StatusBadRequest {
		t.Fatalf("duplicate: %d", r.status)
	}
	list := e.bearer(admin, http.MethodGet, "/api/v1/users", nil)
	if list.status != http.StatusOK || strings.Contains(string(list.body), "secret") || strings.Contains(string(list.body), "hash") {
		t.Fatalf("list: %d %s", list.status, list.body)
	}
	row, err := e.st.User(t.Context(), "carol")
	if err != nil {
		t.Fatal(err)
	}
	secret := decodeSecret(t, created.TOTPSecret)
	if bytes.Contains(row.TOTPSecret, secret) {
		t.Fatal("totp secret stored in clear")
	}
	s := e.loginAs("carol", newUserPassword, secret)
	if r := e.sessionReq(s, http.MethodGet, "/api/v1/me", nil); r.status != http.StatusOK {
		t.Fatalf("carol me: %d", r.status)
	}
	// Disabling ends the session and blocks new logins.
	if r := e.bearer(admin, http.MethodPut, "/api/v1/users/carol/disabled", map[string]bool{"disabled": true}); r.status != http.StatusNoContent {
		t.Fatalf("disable: %d %s", r.status, r.body)
	}
	if r := e.do(http.MethodGet, "/api/v1/me", nil, "Cookie", s.cookie); r.status != http.StatusUnauthorized {
		t.Fatalf("session after disable: %d", r.status)
	}
	e.advance(30 * time.Second)
	if r := e.loginRaw("carol", newUserPassword, e.code(secret), testOrigin); r.status != http.StatusUnauthorized {
		t.Fatalf("login while disabled: %d", r.status)
	}
	if r := e.bearer(admin, http.MethodPut, "/api/v1/users/carol/disabled", map[string]bool{"disabled": false}); r.status != http.StatusNoContent {
		t.Fatalf("enable: %d", r.status)
	}
	if r := e.bearer(admin, http.MethodDelete, "/api/v1/users/carol", nil); r.status != http.StatusNoContent {
		t.Fatalf("delete: %d", r.status)
	}
	if r := e.bearer(admin, http.MethodDelete, "/api/v1/users/carol", nil); r.status != http.StatusNotFound {
		t.Fatalf("delete missing: %d", r.status)
	}
	if r := e.bearer(admin, http.MethodDelete, "/api/v1/users/Bad%20Name", nil); r.status != http.StatusNotFound {
		t.Fatalf("invalid name: %d", r.status)
	}
	for _, action := range []string{"user.create", "user.disable", "user.enable", "user.delete"} {
		evs, err := e.st.AuditEvents(t.Context(), store.AuditFilter{Action: action}, 10, 0)
		if err != nil || len(evs) == 0 || evs[0].Actor != "root" {
			t.Errorf("audit %s missing: %v", action, err)
		}
	}
}

func TestOwnAccountAndLastAdminAreProtected(t *testing.T) {
	e := newEnv(t, nil)
	secret := e.addUser("root", store.RoleAdmin, "master")
	s := e.login("root", secret)
	if r := e.sessionReq(s, http.MethodDelete, "/api/v1/users/root", nil); r.status != http.StatusConflict {
		t.Fatalf("own delete: %d", r.status)
	}
	if r := e.sessionReq(s, http.MethodPut, "/api/v1/users/root/disabled", map[string]bool{"disabled": true}); r.status != http.StatusConflict {
		t.Fatalf("own disable: %d", r.status)
	}
	// Tokens are not users: root is the only active admin user, so the store refuses its removal.
	tok := e.addToken("ci", store.RoleAdmin, "master", time.Hour)
	if r := e.bearer(tok, http.MethodDelete, "/api/v1/users/root", nil); r.status != http.StatusConflict {
		t.Fatalf("last admin delete: %d %s", r.status, r.body)
	}
}

func TestTOTPResetReplacesSecret(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.addToken("root", store.RoleAdmin, "master", time.Hour)
	old := e.addUser("alice", store.RoleViewer, "master")
	r := e.bearer(admin, http.MethodPost, "/api/v1/users/alice/totp-reset", nil)
	if r.status != http.StatusOK {
		t.Fatalf("reset: %d %s", r.status, r.body)
	}
	var body struct {
		Secret string `json:"totp_secret"`
	}
	r.json(&body)
	fresh := decodeSecret(t, body.Secret)
	if r := e.loginRaw("alice", testPassword, e.code(old), testOrigin); r.status != http.StatusUnauthorized {
		t.Fatalf("old secret still works: %d", r.status)
	}
	e.advance(30 * time.Second)
	if r := e.loginRaw("alice", testPassword, e.code(fresh), testOrigin); r.status != http.StatusOK {
		t.Fatalf("new secret: %d", r.status)
	}
	if r := e.bearer(admin, http.MethodPost, "/api/v1/users/nobody/totp-reset", nil); r.status != http.StatusNotFound {
		t.Fatalf("reset of unknown user: %d", r.status)
	}
}

func TestAPITokenLifecycle(t *testing.T) {
	e := newEnv(t, nil)
	e.zone("zone-a")
	admin := e.addToken("root", store.RoleAdmin, "master", time.Hour)
	zoneAdmin := e.addToken("za", store.RoleAdmin, "zone:zone-a", time.Hour)
	if r := e.bearer(zoneAdmin, http.MethodGet, "/api/v1/api-tokens", nil); r.status != http.StatusForbidden {
		t.Fatalf("zone admin lists tokens: %d", r.status)
	}
	create := map[string]any{"name": "deploy", "role": "viewer", "scope": "zone:zone-a", "ttl_secs": 3600}
	r := e.bearer(admin, http.MethodPost, "/api/v1/api-tokens", create)
	if r.status != http.StatusCreated {
		t.Fatalf("create: %d %s", r.status, r.body)
	}
	var created struct {
		Token string `json:"token"`
		Info  struct {
			TokenID string `json:"token_id"`
			Name    string `json:"name"`
			Scope   string `json:"scope"`
			Revoked *int64 `json:"revoked_at_ms"`
		} `json:"info"`
	}
	r.json(&created)
	if !strings.HasPrefix(created.Token, "swbt1.") || created.Info.Name != "deploy" || created.Info.Revoked != nil {
		t.Fatalf("created %+v", created)
	}
	if r := e.bearer(created.Token, http.MethodGet, "/api/v1/health", nil); r.status != http.StatusOK {
		t.Fatalf("new token: %d", r.status)
	}
	if r := e.bearer(admin, http.MethodPost, "/api/v1/api-tokens", create); r.status != http.StatusConflict {
		t.Fatalf("duplicate active name: %d", r.status)
	}
	for _, bad := range []map[string]any{
		{"name": "x", "role": "viewer", "scope": "master", "ttl_secs": 0},
		{"name": "x", "role": "viewer", "scope": "master", "ttl_secs": 366 * 24 * 3600},
		{"name": "Bad Name", "role": "viewer", "scope": "master", "ttl_secs": 60},
		{"name": "x", "role": "root", "scope": "master", "ttl_secs": 60},
		{"name": "x", "role": "viewer", "scope": "zone:nope", "ttl_secs": 60},
	} {
		if r := e.bearer(admin, http.MethodPost, "/api/v1/api-tokens", bad); r.status != http.StatusBadRequest {
			t.Errorf("%v: %d", bad, r.status)
		}
	}
	list := e.bearer(admin, http.MethodGet, "/api/v1/api-tokens", nil)
	if list.status != http.StatusOK || strings.Contains(string(list.body), created.Token) {
		t.Fatalf("list must not show secrets: %d", list.status)
	}
	if r := e.bearer(admin, http.MethodDelete, "/api/v1/api-tokens/"+created.Info.TokenID, nil); r.status != http.StatusNoContent {
		t.Fatalf("revoke: %d", r.status)
	}
	if r := e.bearer(created.Token, http.MethodGet, "/api/v1/health", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("revoked token: %d", r.status)
	}
	if r := e.bearer(admin, http.MethodDelete, "/api/v1/api-tokens/"+created.Info.TokenID, nil); r.status != http.StatusNotFound {
		t.Fatalf("revoke twice: %d", r.status)
	}
}

func TestAuditQueryFiltersAndScope(t *testing.T) {
	e := newEnv(t, nil)
	e.zone("zone-a")
	e.zone("zone-b")
	ctx := t.Context()
	for _, ev := range []store.AuditEvent{
		{AtMs: 1, Actor: "x", Action: "decision.block", Target: "zone-a/1.2.3.4", Details: json.RawMessage(`{}`)},
		{AtMs: 2, Actor: "x", Action: "decision.block", Target: "zone-b/1.2.3.4", Details: json.RawMessage(`{}`)},
		{AtMs: 3, Actor: "x", Action: "api_token.create", Target: "api_token:ci", Details: json.RawMessage(`{}`)},
	} {
		if _, err := e.st.AppendAudit(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	admin := e.addToken("root", store.RoleAdmin, "master", time.Hour)
	zoneA := e.addToken("za", store.RoleAdmin, "zone:zone-a", time.Hour)

	type page struct {
		Events []struct {
			Action string  `json:"action"`
			Target *string `json:"target"`
		} `json:"events"`
		Next *int64 `json:"next_before_id"`
	}
	var all page
	e.bearer(admin, http.MethodGet, "/api/v1/audit", nil).json(&all)
	if len(all.Events) != 3 {
		t.Fatalf("master sees %d events", len(all.Events))
	}
	var za page
	e.bearer(zoneA, http.MethodGet, "/api/v1/audit", nil).json(&za)
	if len(za.Events) != 1 || *za.Events[0].Target != "zone-a/1.2.3.4" {
		t.Fatalf("zone admin sees %+v", za.Events)
	}
	if r := e.bearer(zoneA, http.MethodGet, "/api/v1/audit?zone=zone-b", nil); r.status != http.StatusNotFound {
		t.Fatalf("foreign zone filter: %d", r.status)
	}
	var byAction page
	e.bearer(admin, http.MethodGet, "/api/v1/audit?action=api_token.create", nil).json(&byAction)
	if len(byAction.Events) != 1 {
		t.Fatalf("action filter: %d", len(byAction.Events))
	}
	var paged page
	e.bearer(admin, http.MethodGet, "/api/v1/audit?limit=2", nil).json(&paged)
	if len(paged.Events) != 2 || paged.Next == nil {
		t.Fatalf("first page %+v", paged)
	}
	var rest page
	e.bearer(admin, http.MethodGet, "/api/v1/audit?limit=2&before_id="+strconv.FormatInt(*paged.Next, 10), nil).json(&rest)
	if len(rest.Events) != 1 {
		t.Fatalf("second page %d", len(rest.Events))
	}
	if r := e.bearer(admin, http.MethodGet, "/api/v1/audit?limit=x", nil); r.status != http.StatusBadRequest {
		t.Fatalf("bad limit: %d", r.status)
	}
}

func decodeSecret(t *testing.T, text string) []byte {
	t.Helper()
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
