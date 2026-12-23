package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/master"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// startAccess turns the master of e into an access master (the listeners are not needed for the admin API).
func startAccess(t *testing.T, e *testEnv) {
	t.Helper()
	ks, err := pki.NewFileKeyStore(filepath.Join(t.TempDir(), "keys"), []byte("test passphrase, long enough"))
	if err != nil {
		t.Fatal(err)
	}
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "community.pub")
	if err := os.WriteFile(keyFile, kp.Public().Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.StartAccess(context.Background(), ks, master.AccessConfig{Enabled: true,
		Endpoint: "localhost:8443", ClientEndpoint: "localhost:8443", CommunityID: "c1", CommunityKeyFile: keyFile}); err != nil {
		t.Fatal(err)
	}
}

// TestAccessIsNotFoundWhileTheAccessMasterIsOff checks that every access route answers 404 without the access master.
func TestAccessIsNotFoundWhileTheAccessMasterIsOff(t *testing.T) {
	e := newEnv(t, nil)
	tok := e.addToken("ops", store.RoleAdmin, "master", time.Hour)
	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/access/accounts"},
		{http.MethodPost, "/api/v1/access/accounts/a-1/tokens"},
	} {
		r := e.bearer(tok, rt.method, rt.path, map[string]any{})
		if r.status != http.StatusNotFound {
			t.Errorf("%s %s: %d, want 404", rt.method, rt.path, r.status)
		}
	}
}

// TestAccessRolesAndMasterScope checks that viewers read, administrators change, and that a zone-scoped token gets 403.
func TestAccessRolesAndMasterScope(t *testing.T) {
	e := newEnv(t, nil)
	e.zone("z1")
	startAccess(t, e)
	viewer := e.addToken("view", store.RoleViewer, "master", time.Hour)
	admin := e.addToken("adm", store.RoleAdmin, "master", time.Hour)
	zoneAdmin := e.addToken("zadm", store.RoleAdmin, "zone:z1", time.Hour)

	if r := e.bearer(viewer, http.MethodGet, "/api/v1/access/accounts", nil); r.status != http.StatusOK {
		t.Errorf("viewer list: %d", r.status)
	}
	if r := e.bearer(viewer, http.MethodPost, "/api/v1/access/accounts", map[string]any{}); r.status != http.StatusForbidden {
		t.Errorf("viewer create: %d, want 403", r.status)
	}
	if r := e.bearer(zoneAdmin, http.MethodGet, "/api/v1/access/accounts", nil); r.status != http.StatusForbidden {
		t.Errorf("zone token list: %d, want 403", r.status)
	}
	if r := e.bearer(zoneAdmin, http.MethodPost, "/api/v1/access/accounts", map[string]any{}); r.status != http.StatusForbidden {
		t.Errorf("zone token create: %d, want 403", r.status)
	}
	if r := e.bearer(admin, http.MethodPost, "/api/v1/access/accounts", map[string]any{"login_identity": nil}); r.status != http.StatusCreated {
		t.Errorf("admin create: %d %s", r.status, r.body)
	}
}

// TestAccessCreateShowsOnlyMaskedIdentityAndAuditsTheActor checks the masking, the no-store token answer, and that
// every audit event names role, authentication, scope and source of the caller.
func TestAccessCreateShowsOnlyMaskedIdentityAndAuditsTheActor(t *testing.T) {
	e := newEnv(t, nil)
	startAccess(t, e)
	admin := e.addToken("adm", store.RoleAdmin, "master", time.Hour)

	r := e.bearer(admin, http.MethodPost, "/api/v1/access/accounts",
		map[string]any{"login_identity": "alice@example.com", "approve_banned": false})
	if r.status != http.StatusCreated {
		t.Fatalf("create: %d %s", r.status, r.body)
	}
	if strings.Contains(string(r.body), "alice@example.com") {
		t.Fatalf("full identity in answer: %s", r.body)
	}
	var acc accountView
	r.json(&acc)
	if acc.LoginIdentity == nil || *acc.LoginIdentity == "" || acc.IdentityHashLegacy || acc.Status != "active" {
		t.Fatalf("account %+v", acc)
	}

	tok := e.bearer(admin, http.MethodPost, "/api/v1/access/accounts/"+acc.AccountID+"/tokens", map[string]any{})
	if tok.status != http.StatusCreated || tok.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("token: %d, cache %q", tok.status, tok.header.Get("Cache-Control"))
	}
	var issued accessTokenView
	tok.json(&issued)
	if !strings.HasPrefix(issued.Token, "swba1.") || issued.ExpiresAtMs == 0 {
		t.Fatalf("token answer %+v", issued)
	}

	evs, err := e.st.AuditEvents(context.Background(), store.AuditFilter{Action: "access.account_created"}, 10, 0)
	if err != nil || len(evs) != 1 {
		t.Fatalf("audit events %d, %v", len(evs), err)
	}
	var d map[string]any
	if err := json.Unmarshal(evs[0].Details, &d); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"actor_role": "admin", "auth": "api_token", "scope": "", "source": "127.0.0.1"}
	for k, v := range want {
		if d[k] != v {
			t.Errorf("audit %s = %v, want %v", k, d[k], v)
		}
	}
	if strings.Contains(string(evs[0].Details), "alice@example.com") {
		t.Error("full identity in audit")
	}
}

// TestAccessStrictDecodingAndErrorMapping covers unknown fields, size limits, and the 409, 422 and 404 answers.
func TestAccessStrictDecodingAndErrorMapping(t *testing.T) {
	e := newEnv(t, nil)
	startAccess(t, e)
	admin := e.addToken("adm", store.RoleAdmin, "master", time.Hour)
	create := func(body any) reply { return e.bearer(admin, http.MethodPost, "/api/v1/access/accounts", body) }

	if r := create(map[string]any{"login_identity": nil, "extra": 1}); r.status != http.StatusBadRequest {
		t.Errorf("unknown field: %d", r.status)
	}
	if r := create(map[string]any{"login_identity": strings.Repeat("x", 5000)}); r.status != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: %d", r.status)
	}
	if r := create(map[string]any{"login_identity": "not an address"}); r.status != http.StatusUnprocessableEntity {
		t.Errorf("invalid identity: %d, want 422", r.status)
	}

	// Two accounts cannot share an address (409); a removed banned address needs approve_banned (409).
	r := create(map[string]any{"login_identity": "bob@example.org"})
	if r.status != http.StatusCreated {
		t.Fatalf("create: %d", r.status)
	}
	var bob accountView
	r.json(&bob)
	if r := create(map[string]any{"login_identity": "bob@example.org"}); r.status != http.StatusConflict {
		t.Errorf("duplicate identity: %d, want 409", r.status)
	}
	if r := e.bearer(admin, http.MethodDelete, "/api/v1/access/accounts/"+bob.AccountID+"?ban=true", nil); r.status != http.StatusNoContent {
		t.Fatalf("remove with ban: %d", r.status)
	}
	if r := create(map[string]any{"login_identity": "bob@example.org"}); r.status != http.StatusConflict {
		t.Errorf("banned identity: %d, want 409", r.status)
	}
	if r := create(map[string]any{"login_identity": "bob@example.org", "approve_banned": true}); r.status != http.StatusCreated {
		t.Errorf("approved banned identity: %d", r.status)
	}

	if r := e.bearer(admin, http.MethodPost, "/api/v1/access/accounts/a-missing/suspend", map[string]any{}); r.status != http.StatusNotFound {
		t.Errorf("suspend unknown: %d", r.status)
	}
	if r := e.bearer(admin, http.MethodDelete, "/api/v1/access/accounts/"+bob.AccountID+"/keys/nothex", nil); r.status != http.StatusUnprocessableEntity {
		t.Errorf("bad key id: %d, want 422", r.status)
	}
	if r := e.bearer(admin, http.MethodDelete, "/api/v1/access/accounts/"+bob.AccountID+"?ban=maybe", nil); r.status != http.StatusBadRequest {
		t.Errorf("bad ban value: %d", r.status)
	}
	if r := e.bearer(admin, http.MethodGet, "/api/v1/access/accounts?limit=0", nil); r.status != http.StatusUnprocessableEntity {
		t.Errorf("limit 0: %d", r.status)
	}
}

// TestAccessSuspendResumeAndPaging covers the state changes and the page cursor.
func TestAccessSuspendResumeAndPaging(t *testing.T) {
	e := newEnv(t, nil)
	startAccess(t, e)
	admin := e.addToken("adm", store.RoleAdmin, "master", time.Hour)
	var ids []string
	for range 3 {
		r := e.bearer(admin, http.MethodPost, "/api/v1/access/accounts", map[string]any{})
		var a accountView
		r.json(&a)
		ids = append(ids, a.AccountID)
	}
	base := "/api/v1/access/accounts/" + ids[0]
	if r := e.bearer(admin, http.MethodPost, base+"/suspend", map[string]any{}); r.status != http.StatusNoContent {
		t.Fatalf("suspend: %d", r.status)
	}
	if r := e.bearer(admin, http.MethodPost, base+"/suspend", map[string]any{}); r.status != http.StatusConflict {
		t.Errorf("suspend twice: %d, want 409", r.status)
	}
	if r := e.bearer(admin, http.MethodPost, base+"/resume", map[string]any{}); r.status != http.StatusNoContent {
		t.Errorf("resume: %d", r.status)
	}
	if r := e.bearer(admin, http.MethodPost, base+"/resume", map[string]any{}); r.status != http.StatusConflict {
		t.Errorf("resume active: %d, want 409", r.status)
	}

	r := e.bearer(admin, http.MethodGet, "/api/v1/access/accounts?limit=2", nil)
	var first []accountView
	r.json(&first)
	if len(first) != 2 {
		t.Fatalf("first page %d", len(first))
	}
	r = e.bearer(admin, http.MethodGet, "/api/v1/access/accounts?limit=2&after="+first[1].AccountID, nil)
	var second []accountView
	r.json(&second)
	if len(second) != 1 || second[0].AccountID == first[0].AccountID || second[0].AccountID == first[1].AccountID {
		t.Fatalf("second page %+v", second)
	}
	if r := e.bearer(admin, http.MethodGet, base, nil); r.status != http.StatusOK || !strings.Contains(string(r.body), `"stats"`) {
		t.Errorf("detail: %d %s", r.status, r.body)
	}
}
