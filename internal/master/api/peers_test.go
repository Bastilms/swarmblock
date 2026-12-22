package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// signedOffer returns the signed offer of a fresh peer master and the fingerprints an operator would compare.
func signedOffer(t *testing.T, id, endpoint string) (json.RawMessage, peer.Fingerprints) {
	t.Helper()
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.NewCA(id)
	if err != nil {
		t.Fatal(err)
	}
	s, err := peer.SignOffer(kp, ca.DER(), peer.Offer{Master: id, Operator: "op-" + id, Endpoint: endpoint, ServerName: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	o, err := peer.ParseOffer(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, o.Prints()
}

// importBody is the body of POST /peers with the offer, the confirmed fingerprints and extra settings.
func importBody(raw json.RawMessage, p peer.Fingerprints, extra map[string]any) map[string]any {
	b := map[string]any{"offer": raw, "confirm": map[string]string{"ca_fingerprint": p.CA, "key_id": p.KeyID}}
	for k, v := range extra {
		b[k] = v
	}
	return b
}

// TestPeerRolesAndMasterScope checks that viewers read and preview, administrators import, and a zone token gets 403.
func TestPeerRolesAndMasterScope(t *testing.T) {
	e := newEnv(t, nil)
	e.zone("z1")
	viewer := e.addToken("view", store.RoleViewer, "master", time.Hour)
	admin := e.addToken("adm", store.RoleAdmin, "master", time.Hour)
	zoneAdmin := e.addToken("zadm", store.RoleAdmin, "zone:z1", time.Hour)
	raw, prints := signedOffer(t, "peer-a", "127.0.0.1:8445")

	if r := e.bearer(viewer, http.MethodGet, "/api/v1/peers", nil); r.status != http.StatusOK {
		t.Errorf("viewer list: %d", r.status)
	}
	if r := e.bearer(viewer, http.MethodPost, "/api/v1/peers/preview", map[string]any{"offer": raw}); r.status != http.StatusOK {
		t.Errorf("viewer preview: %d %s", r.status, r.body)
	}
	if r := e.bearer(viewer, http.MethodPost, "/api/v1/peers", importBody(raw, prints, nil)); r.status != http.StatusForbidden {
		t.Errorf("viewer import: %d, want 403", r.status)
	}
	if r := e.bearer(zoneAdmin, http.MethodGet, "/api/v1/peers", nil); r.status != http.StatusForbidden {
		t.Errorf("zone token list: %d, want 403", r.status)
	}
	if r := e.bearer(admin, http.MethodPost, "/api/v1/peers", importBody(raw, prints, nil)); r.status != http.StatusCreated {
		t.Errorf("admin import: %d %s", r.status, r.body)
	}
}

// TestPeerPreviewShowsOnlyTheFingerprints checks that the preview has the six fields of the comparison and
// no key material of the peer.
func TestPeerPreviewShowsOnlyTheFingerprints(t *testing.T) {
	e := newEnv(t, nil)
	viewer := e.addToken("view", store.RoleViewer, "master", time.Hour)
	raw, prints := signedOffer(t, "peer-a", "127.0.0.1:8445")

	r := e.bearer(viewer, http.MethodPost, "/api/v1/peers/preview", map[string]any{"offer": raw})
	if r.status != http.StatusOK {
		t.Fatalf("preview: %d %s", r.status, r.body)
	}
	var got map[string]any
	r.json(&got)
	want := map[string]any{"master_id": "peer-a", "operator_id": "op-peer-a", "endpoint": "127.0.0.1:8445",
		"tls_server_name": "localhost", "ca_fingerprint": prints.CA, "key_id": prints.KeyID}
	if len(got) != len(want) {
		t.Fatalf("preview has %d fields, want %d: %s", len(got), len(want), r.body)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %v", k, got[k], v)
		}
	}
	for _, leak := range []string{"public_key", "\"ca\"", "payload"} {
		if strings.Contains(string(r.body), leak) {
			t.Errorf("preview shows key material (%s)", leak)
		}
	}
	if r := e.bearer(viewer, http.MethodPost, "/api/v1/peers/preview", map[string]any{"offer": "garbage"}); r.status != http.StatusUnprocessableEntity {
		t.Errorf("garbage offer: %d, want 422", r.status)
	}
}

// TestPeerImportNeedsTheConfirmedFingerprints checks that a wrong fingerprint is refused (422) and that a second
// import of the same peer conflicts (409).
func TestPeerImportNeedsTheConfirmedFingerprints(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.addToken("adm", store.RoleAdmin, "master", time.Hour)
	raw, prints := signedOffer(t, "peer-a", "127.0.0.1:8445")
	wrong := peer.Fingerprints{CA: strings.Repeat("0", 64), KeyID: prints.KeyID}

	if r := e.bearer(admin, http.MethodPost, "/api/v1/peers", importBody(raw, wrong, nil)); r.status != http.StatusUnprocessableEntity {
		t.Errorf("wrong CA fingerprint: %d, want 422", r.status)
	}
	if r := e.bearer(admin, http.MethodPost, "/api/v1/peers", importBody(raw, prints, nil)); r.status != http.StatusCreated {
		t.Fatalf("import: %d %s", r.status, r.body)
	}
	if r := e.bearer(admin, http.MethodPost, "/api/v1/peers", importBody(raw, prints, nil)); r.status != http.StatusConflict {
		t.Errorf("second import: %d, want 409", r.status)
	}
}

// TestPeerStrictDecodingAndPolicyObjects checks unknown fields, the size limit, and that policies are refused
// unless they are JSON objects that the master accepts.
func TestPeerStrictDecodingAndPolicyObjects(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.addToken("adm", store.RoleAdmin, "master", time.Hour)
	raw, prints := signedOffer(t, "peer-a", "127.0.0.1:8445")

	if r := e.bearer(admin, http.MethodPost, "/api/v1/peers", importBody(raw, prints, map[string]any{"extra": 1})); r.status != http.StatusBadRequest {
		t.Errorf("unknown field: %d, want 400", r.status)
	}
	if r := e.bearer(admin, http.MethodPost, "/api/v1/peers", map[string]any{"offer": strings.Repeat("a", maxPeerBody)}); r.status != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: %d, want 413", r.status)
	}
	if r := e.bearer(admin, http.MethodPost, "/api/v1/peers", importBody(raw, prints, map[string]any{"accept_policy": "{}"})); r.status != http.StatusUnprocessableEntity {
		t.Errorf("policy as string: %d, want 422", r.status)
	}
	if r := e.bearer(admin, http.MethodPost, "/api/v1/peers", importBody(raw, prints, map[string]any{"accept_policy": map[string]any{"bogus": 1}})); r.status != http.StatusUnprocessableEntity {
		t.Errorf("unknown policy field: %d, want 422", r.status)
	}
	if r := e.bearer(admin, http.MethodPost, "/api/v1/peers", importBody(raw, prints, map[string]any{"receive_mode": "sometimes"})); r.status != http.StatusUnprocessableEntity {
		t.Errorf("receive mode: %d, want 422", r.status)
	}
	r := e.bearer(admin, http.MethodPost, "/api/v1/peers", importBody(raw, prints, map[string]any{
		"accept_policy": map[string]any{"min_score": 1}, "rate_limits": map[string]any{"messages_per_minute": 10}}))
	if r.status != http.StatusCreated {
		t.Fatalf("valid policies: %d %s", r.status, r.body)
	}
	var v struct {
		AcceptPolicy json.RawMessage `json:"accept_policy"`
		RateLimits   struct {
			MessagesPerMinute int `json:"messages_per_minute"`
		} `json:"rate_limits"`
	}
	r.json(&v)
	if v.RateLimits.MessagesPerMinute != 10 || !strings.Contains(string(v.AcceptPolicy), "min_score") {
		t.Errorf("policies not stored as objects: %s", r.body)
	}
}

// TestPeerEnableWithdrawAndRemove walks through disable, change, withdraw and removal, and checks that the key
// of a removed peer is revoked unless keep_key is given.
func TestPeerEnableWithdrawAndRemove(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.addToken("adm", store.RoleAdmin, "master", time.Hour)
	raw, prints := signedOffer(t, "peer-a", "127.0.0.1:8445")
	if r := e.bearer(admin, http.MethodPost, "/api/v1/peers", importBody(raw, prints, nil)); r.status != http.StatusCreated {
		t.Fatalf("import: %d %s", r.status, r.body)
	}
	const base = "/api/v1/peers/peer-a"

	if r := e.bearer(admin, http.MethodPut, base+"/enabled", map[string]any{"enabled": false}); r.status != http.StatusNoContent {
		t.Fatalf("disable: %d %s", r.status, r.body)
	}
	if r := e.bearer(admin, http.MethodPut, base+"/enabled", map[string]any{}); r.status != http.StatusUnprocessableEntity {
		t.Errorf("enabled missing: %d, want 422", r.status)
	}
	r := e.bearer(admin, http.MethodPut, base, map[string]any{"trust_score": 0.5, "operator_id": ""})
	if r.status != http.StatusOK {
		t.Fatalf("update: %d %s", r.status, r.body)
	}
	var v struct {
		Enabled    bool    `json:"enabled"`
		TrustScore float64 `json:"trust_score"`
	}
	r.json(&v)
	if v.Enabled || v.TrustScore != 0.5 {
		t.Errorf("after update: enabled %v, trust %v", v.Enabled, v.TrustScore)
	}
	if r := e.bearer(admin, http.MethodPost, base+"/withdraw", map[string]any{}); r.status != http.StatusOK || !strings.Contains(string(r.body), `"withdrawn":0`) {
		t.Errorf("withdraw: %d %s", r.status, r.body)
	}
	if r := e.bearer(admin, http.MethodDelete, base+"?keep_key=maybe", nil); r.status != http.StatusBadRequest {
		t.Errorf("bad keep_key: %d, want 400", r.status)
	}
	if r := e.bearer(admin, http.MethodDelete, base+"?keep_key=true", nil); r.status != http.StatusNoContent {
		t.Fatalf("remove keep_key: %d %s", r.status, r.body)
	}
	if r := e.bearer(admin, http.MethodGet, base, nil); r.status != http.StatusNotFound {
		t.Errorf("removed peer: %d, want 404", r.status)
	}
	if r := e.bearer(admin, http.MethodPost, "/api/v1/peers", importBody(raw, prints, nil)); r.status != http.StatusCreated {
		t.Errorf("re-import after keep_key: %d %s", r.status, r.body)
	}
	if r := e.bearer(admin, http.MethodDelete, base, nil); r.status != http.StatusNoContent {
		t.Fatalf("remove: %d %s", r.status, r.body)
	}
	if r := e.bearer(admin, http.MethodPost, "/api/v1/peers", importBody(raw, prints, nil)); r.status != http.StatusConflict {
		t.Errorf("import of a removed key: %d, want 409", r.status)
	}
}
