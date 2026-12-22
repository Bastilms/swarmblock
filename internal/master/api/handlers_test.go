package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/master"
	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

var adminActor = master.Actor{Name: "setup", Role: store.RoleAdmin}

// masterZone creates a zone through the master, with the default policy.
func (e *testEnv) masterZone(id string) {
	e.t.Helper()
	if err := e.m.CreateZone(context.Background(), adminActor, id, scoring.DefaultPolicy()); err != nil {
		e.t.Fatal(err)
	}
}

// pendingClient enrolls a client with a token the master issued and sets its last address.
func (e *testEnv) pendingClient(zone, id, addr string) {
	e.t.Helper()
	ctx := context.Background()
	token, err := e.m.CreateEnrollmentToken(ctx, adminActor, zone, store.KindClient, time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	_, err = e.st.EnrollWithToken(ctx, sha256.Sum256([]byte(token)), e.now.UnixMilli(),
		func(tok store.RedeemedToken) (store.NewClient, store.AuditEvent, error) {
			return store.NewClient{ID: id, PublicKey: []byte("pub-" + id), CertSerial: []byte("serial-" + id),
					LastAddr: addr},
				store.AuditEvent{AtMs: e.now.UnixMilli(), Actor: "test", Action: "client.enroll", Target: tok.Zone + "/" + id,
					Details: json.RawMessage(`{}`)}, nil
		})
	if err != nil {
		e.t.Fatal(err)
	}
}

// activeBlocks lists the targets of the active decisions of a zone, read from the store.
func (e *testEnv) activeBlocks(zone string) []string {
	e.t.Helper()
	ds, err := e.st.ListDecisions(context.Background(), zone, store.DecisionFilter{}, e.now.UnixMilli(), 0, 1000)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, d := range ds {
		out = append(out, d.Target.String())
	}
	return out
}

func TestAuthorizeZoneScope(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	e.masterZone("z2")
	viewer1 := e.addToken("v1", store.RoleViewer, "zone:z1", time.Hour)
	operator1 := e.addToken("o1", store.RoleOperator, "zone:z1", time.Hour)
	admin1 := e.addToken("a1", store.RoleAdmin, "zone:z1", time.Hour)
	masterViewer := e.addToken("mv", store.RoleViewer, "master", time.Hour)
	cases := []struct {
		name, tok, method, path string
		body                    any
		want                    int
	}{
		{"zone viewer on own zone", viewer1, http.MethodGet, "/api/v1/zones/z1/stats", nil, http.StatusOK},
		{"zone viewer on foreign zone", viewer1, http.MethodGet, "/api/v1/zones/z2/stats", nil, http.StatusNotFound},
		{"zone viewer on unknown zone", viewer1, http.MethodGet, "/api/v1/zones/nope/stats", nil, http.StatusNotFound},
		{"invalid zone ID", masterViewer, http.MethodGet, "/api/v1/zones/BAD_ID/stats", nil, http.StatusNotFound},
		{"zone viewer reads policy", viewer1, http.MethodGet, "/api/v1/zones/z1/policy", nil, http.StatusForbidden},
		{"zone operator reads policy", operator1, http.MethodGet, "/api/v1/zones/z1/policy", nil, http.StatusOK},
		{"zone operator writes policy", operator1, http.MethodPut, "/api/v1/zones/z1/policy", map[string]any{}, http.StatusForbidden},
		{"zone admin writes policy", admin1, http.MethodPut, "/api/v1/zones/z1/policy", map[string]any{}, http.StatusOK},
		{"zone admin creates a zone", admin1, http.MethodPost, "/api/v1/zones", map[string]string{"zone_id": "z9"}, http.StatusForbidden},
		{"zone admin switches master dry run", admin1, http.MethodPut, "/api/v1/master/dry-run",
			map[string]any{"enabled": false}, http.StatusForbidden},
		{"zone operator reads a foreign client list", operator1, http.MethodGet, "/api/v1/zones/z2/clients", nil, http.StatusNotFound},
		{"master viewer reads any zone", masterViewer, http.MethodGet, "/api/v1/zones/z2/stats", nil, http.StatusOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := e.bearer(c.tok, c.method, c.path, c.body)
			if r.status != c.want {
				t.Fatalf("%s %s: %d %s, want %d", c.method, c.path, r.status, r.body, c.want)
			}
		})
	}
}

func TestZonesListFiltersByScope(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	e.masterZone("z2")
	all := e.bearer(e.addToken("mv", store.RoleViewer, "master", time.Hour), http.MethodGet, "/api/v1/zones", nil)
	var zones []zoneView
	all.json(&zones)
	if all.status != http.StatusOK || len(zones) != 2 {
		t.Fatalf("master viewer: %d %s", all.status, all.body)
	}
	own := e.bearer(e.addToken("v1", store.RoleViewer, "zone:z1", time.Hour), http.MethodGet, "/api/v1/zones", nil)
	zones = nil
	own.json(&zones)
	if own.status != http.StatusOK || len(zones) != 1 || zones[0].ZoneID != "z1" {
		t.Fatalf("zone viewer: %d %s", own.status, own.body)
	}
}

func TestZoneCreateAndPolicy(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.addToken("root", store.RoleAdmin, "master", time.Hour)
	op := e.addToken("op", store.RoleOperator, "master", time.Hour)
	tests := []struct {
		name string
		body any
		want int
	}{
		{"create", map[string]any{"zone_id": "z1"}, http.StatusCreated},
		{"duplicate", map[string]any{"zone_id": "z1"}, http.StatusConflict},
		{"invalid ID", map[string]any{"zone_id": "Bad Zone"}, http.StatusUnprocessableEntity},
		{"unknown field", map[string]any{"zone_id": "z2", "extra": 1}, http.StatusBadRequest},
		{"invalid policy", map[string]any{"zone_id": "z2", "policy": map[string]any{"max_trust": -1}}, http.StatusUnprocessableEntity},
		{"policy with unknown field", map[string]any{"zone_id": "z2", "policy": map[string]any{"nope": 1}}, http.StatusUnprocessableEntity},
		{"not JSON", []byte("{"), http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if r := e.bearer(admin, http.MethodPost, "/api/v1/zones", tt.body); r.status != tt.want {
				t.Fatalf("%d %s, want %d", r.status, r.body, tt.want)
			}
		})
	}
	if r := e.bearer(op, http.MethodPost, "/api/v1/zones", map[string]string{"zone_id": "z3"}); r.status != http.StatusForbidden {
		t.Fatalf("operator creates a zone: %d", r.status)
	}
	r := e.bearer(op, http.MethodGet, "/api/v1/zones/z1/policy", nil)
	var pol map[string]any
	r.json(&pol)
	if r.status != http.StatusOK || pol["max_trust"] == nil {
		t.Fatalf("policy: %d %s", r.status, r.body)
	}
	if r := e.bearer(admin, http.MethodPut, "/api/v1/zones/z1/policy", map[string]any{"nope": 1}); r.status != http.StatusUnprocessableEntity {
		t.Fatalf("unknown policy field: %d", r.status)
	}
	if r := e.bearer(admin, http.MethodPut, "/api/v1/zones/nope/policy", map[string]any{}); r.status != http.StatusNotFound {
		t.Fatalf("policy of unknown zone: %d", r.status)
	}
}

func TestDryRunSwitches(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	admin := e.addToken("root", store.RoleAdmin, "master", time.Hour)
	op := e.addToken("op", store.RoleOperator, "master", time.Hour)
	zoneAdmin := e.addToken("za", store.RoleAdmin, "zone:z1", time.Hour)
	until := e.now.Add(time.Hour).UnixMilli()
	if r := e.bearer(op, http.MethodPut, "/api/v1/zones/z1/dry-run", map[string]any{"enabled": true}); r.status != http.StatusForbidden {
		t.Fatalf("operator zone dry run: %d", r.status)
	}
	if r := e.bearer(zoneAdmin, http.MethodPut, "/api/v1/zones/z1/dry-run", map[string]any{"enabled": true, "until_ms": until}); r.status != http.StatusNoContent {
		t.Fatalf("zone admin zone dry run: %d %s", r.status, r.body)
	}
	if r := e.bearer(zoneAdmin, http.MethodPut, "/api/v1/zones/z1/dry-run", map[string]any{"enabled": true, "x": 1}); r.status != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", r.status)
	}
	r := e.bearer(op, http.MethodGet, "/api/v1/zones", nil)
	var zs []zoneView
	r.json(&zs)
	if len(zs) != 1 || !zs[0].DryRun || zs[0].DryRunUntilMs == nil || *zs[0].DryRunUntilMs != until {
		t.Fatalf("zone after dry run: %s", r.body)
	}
	if r := e.bearer(admin, http.MethodPut, "/api/v1/master/dry-run", map[string]any{"enabled": true}); r.status != http.StatusNoContent {
		t.Fatalf("master dry run: %d %s", r.status, r.body)
	}
	if r := e.bearer(admin, http.MethodPut, "/api/v1/zones/z1/clients/c1/dry-run", map[string]any{"enabled": true}); r.status != http.StatusNotFound {
		t.Fatalf("client dry run of unknown client: %d", r.status)
	}
}

func TestStatsCountClientsAndDecisions(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	e.pendingClient("z1", "c1", "5.5.5.7")
	e.pendingClient("z1", "c2", "5.5.5.8")
	viewer := e.addToken("v", store.RoleViewer, "master", time.Hour)
	r := e.bearer(viewer, http.MethodGet, "/api/v1/zones/z1/stats", nil)
	var st statsView
	r.json(&st)
	if r.status != http.StatusOK || st.Clients.Pending != 2 || st.Clients.Active != 0 || st.Decisions.Block != 0 {
		t.Fatalf("stats: %d %s", r.status, r.body)
	}
	if st.GeneratedAtMs != e.now.UnixMilli() {
		t.Fatalf("generated_at_ms %d", st.GeneratedAtMs)
	}
}

func TestClientListShowsAddressesOnlyToOperators(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	e.pendingClient("z1", "c1", "5.5.5.7")
	viewer := e.addToken("v", store.RoleViewer, "zone:z1", time.Hour)
	op := e.addToken("o", store.RoleOperator, "zone:z1", time.Hour)
	var vc, oc []clientView
	rv := e.bearer(viewer, http.MethodGet, "/api/v1/zones/z1/clients", nil)
	rv.json(&vc)
	if rv.status != http.StatusOK || len(vc) != 1 || vc[0].LastAddr != nil || vc[0].Status != "pending" {
		t.Fatalf("viewer: %d %s", rv.status, rv.body)
	}
	ro := e.bearer(op, http.MethodGet, "/api/v1/zones/z1/clients", nil)
	ro.json(&oc)
	if ro.status != http.StatusOK || len(oc) != 1 || oc[0].LastAddr == nil || *oc[0].LastAddr != "5.5.5.7" {
		t.Fatalf("operator: %d %s", ro.status, ro.body)
	}
	if rm := e.bearer(e.addToken("mv", store.RoleViewer, "master", time.Hour), http.MethodGet, "/api/v1/zones/nope/clients", nil); rm.status != http.StatusNotFound {
		t.Fatalf("unknown zone: %d", rm.status)
	}
}

func TestApproveTrustAndExpectedAddress(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	e.pendingClient("z1", "c1", "5.5.5.7")
	e.pendingClient("z1", "c2", "5.5.5.8")
	op := e.addToken("o", store.RoleOperator, "zone:z1", time.Hour)
	admin := e.addToken("a", store.RoleAdmin, "zone:z1", time.Hour)
	approve := func(tok, client string, body any) reply {
		return e.bearer(tok, http.MethodPost, "/api/v1/zones/z1/clients/"+client+"/approve", body)
	}
	tests := []struct {
		name, tok, client string
		body              any
		want              int
	}{
		{"operator sets trust", op, "c1", map[string]any{"trust": 2}, http.StatusForbidden},
		{"trust not a number", admin, "c1", map[string]any{"trust": "2"}, http.StatusBadRequest},
		{"trust above max", admin, "c1", map[string]any{"trust": 1e9}, http.StatusUnprocessableEntity},
		{"expected address not an IP", op, "c1", map[string]any{"expected_address": "x"}, http.StatusBadRequest},
		{"expected address differs", op, "c1", map[string]any{"expected_address": "198.51.100.1"}, http.StatusConflict},
		{"unknown field", op, "c1", map[string]any{"nope": 1}, http.StatusBadRequest},
		{"unknown client", op, "nope", nil, http.StatusNotFound},
		{"operator approves with expected address", op, "c1", map[string]any{"expected_address": "5.5.5.7"}, http.StatusOK},
		{"approve again", op, "c1", nil, http.StatusConflict},
		{"admin approves with trust", admin, "c2", map[string]any{"trust": 0.5}, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if r := approve(tt.tok, tt.client, tt.body); r.status != tt.want {
				t.Fatalf("%d %s, want %d", r.status, r.body, tt.want)
			}
		})
	}
	r := e.bearer(op, http.MethodGet, "/api/v1/zones/z1/clients", nil)
	var cs []clientView
	r.json(&cs)
	for _, c := range cs {
		if c.Status != "active" {
			t.Fatalf("client %s is %s", c.ClientID, c.Status)
		}
		if c.ConfirmedAddr == nil {
			t.Fatalf("client %s has no confirmed address", c.ClientID)
		}
	}
}

func TestSuspendUnsuspendRemove(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	e.pendingClient("z1", "c1", "5.5.5.7")
	if _, err := e.m.ApproveClient(context.Background(), adminActor, "z1", "c1", nil, nil); err != nil {
		t.Fatal(err)
	}
	op := e.addToken("o", store.RoleOperator, "zone:z1", time.Hour)
	base := "/api/v1/zones/z1/clients/c1"
	steps := []struct {
		method, path string
		want         int
	}{
		{http.MethodPost, base + "/unsuspend", http.StatusConflict},
		{http.MethodPost, base + "/suspend", http.StatusNoContent},
		{http.MethodPost, base + "/suspend", http.StatusConflict},
		{http.MethodPost, base + "/unsuspend", http.StatusNoContent},
		{http.MethodDelete, base, http.StatusNoContent},
		{http.MethodDelete, base, http.StatusNotFound},
	}
	for _, s := range steps {
		if r := e.bearer(op, s.method, s.path, nil); r.status != s.want {
			t.Fatalf("%s %s: %d %s, want %d", s.method, s.path, r.status, r.body, s.want)
		}
	}
}

func TestEnrollmentTokens(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	op := e.addToken("o", store.RoleOperator, "zone:z1", time.Hour)
	path := "/api/v1/zones/z1/enrollment-tokens"
	tests := []struct {
		name string
		body any
		want int
	}{
		{"client token", map[string]any{"kind": "client", "ttl_secs": 3600}, http.StatusCreated},
		{"bouncer token", map[string]any{"kind": "bouncer", "ttl_secs": 3600}, http.StatusCreated},
		{"unknown kind", map[string]any{"kind": "peer", "ttl_secs": 3600}, http.StatusBadRequest},
		{"zero ttl", map[string]any{"kind": "client", "ttl_secs": 0}, http.StatusBadRequest},
		{"ttl above 7 days", map[string]any{"kind": "client", "ttl_secs": 604801}, http.StatusBadRequest},
		{"unknown field", map[string]any{"kind": "client", "ttl_secs": 60, "x": 1}, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if r := e.bearer(op, http.MethodPost, path, tt.body); r.status != tt.want {
				t.Fatalf("%d %s, want %d", r.status, r.body, tt.want)
			}
		})
	}
	r := e.bearer(op, http.MethodPost, path, map[string]any{"kind": "client", "ttl_secs": 3600})
	var tok enrollmentView
	r.json(&tok)
	if tok.Token == "" || tok.ExpiresAtMs != e.now.Add(time.Hour).UnixMilli() {
		t.Fatalf("token: %s", r.body)
	}
	if r := e.bearer(e.addToken("v", store.RoleViewer, "zone:z1", time.Hour), http.MethodPost, path,
		map[string]any{"kind": "client", "ttl_secs": 60}); r.status != http.StatusForbidden {
		t.Fatalf("viewer token: %d", r.status)
	}
}

func TestDecisionsBlockAllowRemoveAndPaging(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	op := e.addToken("o", store.RoleOperator, "zone:z1", time.Hour)
	admin := e.addToken("a", store.RoleAdmin, "zone:z1", time.Hour)
	base := "/api/v1/zones/z1/decisions"
	block := func(tok string, target string, reason any) reply {
		return e.bearer(tok, http.MethodPost, base+"/block", map[string]any{"target": target, "ttl_secs": 3600, "reason": reason})
	}
	tests := []struct {
		name, tok, target string
		reason            any
		want              int
	}{
		{"operator blocks a host", op, "5.5.5.7", "scan", http.StatusCreated},
		{"operator blocks a /24", op, "5.5.6.0/24", "scan", http.StatusCreated},
		{"operator blocks a wide prefix", op, "5.5.0.0/16", "scan", http.StatusForbidden},
		{"admin blocks a wide prefix", admin, "5.5.0.0/16", "scan", http.StatusCreated},
		{"prefix below the hard floor", admin, "192.0.2.0/8", "scan", http.StatusUnprocessableEntity},
		{"reason missing", op, "5.5.5.9", "", http.StatusUnprocessableEntity},
		{"target not an address", op, "not-an-ip", "scan", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if r := block(tt.tok, tt.target, tt.reason); r.status != tt.want {
				t.Fatalf("%d %s, want %d", r.status, r.body, tt.want)
			}
		})
	}
	r := block(op, "5.5.5.10", "scan")
	var b blockView
	r.json(&b)
	if len(b.Blocked) != 1 || b.Blocked[0] != "5.5.5.10/32" {
		t.Fatalf("blocked: %s", r.body)
	}
	if r := e.bearer(op, http.MethodPost, base+"/block", map[string]any{"target": "5.5.5.11", "ttl_secs": 0, "reason": "x"}); r.status != http.StatusBadRequest {
		t.Fatalf("zero ttl: %d", r.status)
	}

	// Paging: limit 2 over the active blocks; the cursor walks through all of them.
	seen := map[string]bool{}
	var after *uint64
	for pages := 0; pages < 10; pages++ {
		path := base + "?action=block&limit=2"
		if after != nil {
			path += fmt.Sprintf("&after_version=%d", *after)
		}
		rp := e.bearer(op, http.MethodGet, path, nil)
		var page decisionPage
		rp.json(&page)
		if rp.status != http.StatusOK {
			t.Fatalf("page: %d %s", rp.status, rp.body)
		}
		if len(page.Decisions) > 2 {
			t.Fatalf("page of %d", len(page.Decisions))
		}
		for _, d := range page.Decisions {
			seen[d.Target] = true
		}
		if page.NextAfterVersion == nil {
			break
		}
		after = page.NextAfterVersion
	}
	if len(seen) != 4 {
		t.Fatalf("paging saw %v", seen)
	}
	if rp := e.bearer(op, http.MethodGet, base+"?action=nope", nil); rp.status != http.StatusBadRequest {
		t.Fatalf("unknown action filter: %d", rp.status)
	}
	if rp := e.bearer(op, http.MethodGet, base+"?limit=501", nil); rp.status != http.StatusBadRequest {
		t.Fatalf("limit above maximum: %d", rp.status)
	}
	if rp := e.bearer(op, http.MethodGet, base+"?target=5.5.6.7", nil); rp.status != http.StatusOK {
		t.Fatalf("target filter: %d", rp.status)
	} else {
		var page decisionPage
		rp.json(&page)
		// Filters by overlap: the /24 and the admin-wide /16 both cover 5.5.6.7.
		if len(page.Decisions) != 2 {
			t.Fatalf("target filter: %s", rp.body)
		}
	}

	// Allow, then remove by ID.
	ra := e.bearer(op, http.MethodPost, base+"/allow", map[string]any{"target": "5.5.5.20", "ttl_secs": 3600, "reason": "office"})
	if ra.status != http.StatusNoContent {
		t.Fatalf("allow: %d %s", ra.status, ra.body)
	}
	rl := e.bearer(op, http.MethodGet, base+"?action=allow", nil)
	var allows decisionPage
	rl.json(&allows)
	if len(allows.Decisions) != 1 {
		t.Fatalf("allows: %s", rl.body)
	}
	id := allows.Decisions[0].DecisionID
	if rd := e.bearer(op, http.MethodDelete, base+"/"+id, nil); rd.status != http.StatusNoContent {
		t.Fatalf("remove: %d %s", rd.status, rd.body)
	}
	if rd := e.bearer(op, http.MethodDelete, base+"/"+id, nil); rd.status != http.StatusNotFound {
		t.Fatalf("remove twice: %d", rd.status)
	}
	if rd := e.bearer(op, http.MethodDelete, base+"/not-hex", nil); rd.status != http.StatusNotFound {
		t.Fatalf("malformed id: %d", rd.status)
	}
	if rv := e.bearer(e.addToken("v", store.RoleViewer, "zone:z1", time.Hour), http.MethodPost, base+"/block",
		map[string]any{"target": "5.5.5.30", "ttl_secs": 60, "reason": "x"}); rv.status != http.StatusForbidden {
		t.Fatalf("viewer block: %d", rv.status)
	}
}

func TestAllowlists(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	op := e.addToken("o", store.RoleOperator, "zone:z1", time.Hour)
	admin := e.addToken("a", store.RoleAdmin, "master", time.Hour)
	zonePath := "/api/v1/zones/z1/allowlist"
	if r := e.bearer(op, http.MethodPut, zonePath, map[string]any{"entries": []string{"5.5.6.0/24"}}); r.status != http.StatusOK {
		t.Fatalf("operator zone allowlist: %d %s", r.status, r.body)
	}
	var v allowlistView
	e.bearer(op, http.MethodGet, zonePath, nil).json(&v)
	if len(v.Entries) != 1 || v.Entries[0] != "5.5.6.0/24" {
		t.Fatalf("zone allowlist: %v", v.Entries)
	}
	cases := []struct {
		name, method, path string
		tok                string
		body               any
		want               int
	}{
		{"entries missing", http.MethodPut, zonePath, op, map[string]any{}, http.StatusBadRequest},
		{"entries null", http.MethodPut, zonePath, op, map[string]any{"entries": nil}, http.StatusBadRequest},
		{"invalid entry", http.MethodPut, zonePath, op, map[string]any{"entries": []string{"nope"}}, http.StatusUnprocessableEntity},
		{"operator wider than /24", http.MethodPut, zonePath, op, map[string]any{"entries": []string{"5.0.0.0/16"}}, http.StatusForbidden},
		{"operator reads global", http.MethodGet, "/api/v1/allowlist/global", op, nil, http.StatusForbidden},
		{"operator writes global", http.MethodPut, "/api/v1/allowlist/global", op, map[string]any{"entries": []string{}}, http.StatusForbidden},
		{"admin writes global", http.MethodPut, "/api/v1/allowlist/global", admin, map[string]any{"entries": []string{"5.5.7.0/24"}}, http.StatusOK},
		{"zone allowlist of unknown zone", http.MethodGet, "/api/v1/zones/nope/allowlist", admin, nil, http.StatusNotFound},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if r := e.bearer(c.tok, c.method, c.path, c.body); r.status != c.want {
				t.Fatalf("%d %s, want %d", r.status, r.body, c.want)
			}
		})
	}
	var g allowlistView
	e.bearer(admin, http.MethodGet, "/api/v1/allowlist/global", nil).json(&g)
	if len(g.Entries) != 1 || g.Entries[0] != "5.5.7.0/24" {
		t.Fatalf("global allowlist: %v", g.Entries)
	}
}

func TestKnownServices(t *testing.T) {
	e := newEnv(t, nil)
	admin := e.addToken("root", store.RoleAdmin, "master", time.Hour)
	zoneViewer := e.addToken("zv", store.RoleViewer, "zone:z1", time.Hour)
	e.masterZone("z1")
	var list []knownServiceView
	r := e.bearer(admin, http.MethodGet, "/api/v1/known-services", nil)
	r.json(&list)
	if r.status != http.StatusOK || len(list) != 0 {
		t.Fatalf("list without configured services: %d %s", r.status, r.body)
	}
	if r := e.bearer(zoneViewer, http.MethodGet, "/api/v1/known-services", nil); r.status != http.StatusForbidden {
		t.Fatalf("zone viewer lists known services: %d", r.status)
	}
	confirm := "/api/v1/known-services/cdn/confirm"
	if r := e.bearer(admin, http.MethodPost, confirm, map[string]string{"hash": "00"}); r.status != http.StatusNotFound {
		t.Fatalf("confirm unknown service: %d %s", r.status, r.body)
	}
	if r := e.bearer(admin, http.MethodPost, confirm, map[string]any{"hash": "00", "x": 1}); r.status != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", r.status)
	}
	op := e.addToken("o", store.RoleOperator, "master", time.Hour)
	if r := e.bearer(op, http.MethodPost, confirm, map[string]string{"hash": "00"}); r.status != http.StatusForbidden {
		t.Fatalf("operator confirms: %d", r.status)
	}
}
