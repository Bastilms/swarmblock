package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// failReplaceStore refuses to cut blocks, as a failing store would; everything else works.
type failReplaceStore struct{ store.Store }

func (failReplaceStore) ReplaceDecision(context.Context, string, string, []wire.Decision, int64,
	*store.AuditEvent) (store.Replacement, error) {
	return store.Replacement{}, errors.New("disk full")
}

func TestApproveAnswers200WhenBlocksCannotBeAdjusted(t *testing.T) {
	e := newEnvWrapped(t, nil, func(s store.Store) store.Store { return failReplaceStore{s} })
	e.masterZone("z1")
	if _, err := e.m.ManualBlock(context.Background(), adminActor, "z1", netip.MustParsePrefix("93.184.100.0/24"),
		"r", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	e.pendingClient("z1", "c1", "93.184.100.10")
	op := e.addToken("o", store.RoleOperator, "zone:z1", time.Hour)
	r := e.bearer(op, http.MethodPost, "/api/v1/zones/z1/clients/c1/approve",
		map[string]string{"expected_address": "93.184.100.10"})
	var body adjustView
	r.json(&body)
	if r.status != http.StatusOK || body.Failed != 1 {
		t.Fatalf("approve with failing store: %d %s; want 200 and failed 1", r.status, r.body)
	}
	if c := e.bearer(op, http.MethodGet, "/api/v1/zones/z1/clients", nil); c.status != http.StatusOK {
		t.Fatalf("client approved despite the failed adjustment: %d", c.status)
	}
}

func TestProtectAddressAnswers200WhenBlocksCannotBeAdjusted(t *testing.T) {
	e := newEnvWrapped(t, nil, func(s store.Store) store.Store { return failReplaceStore{s} })
	e.masterZone("z1")
	if _, err := e.m.ManualBlock(context.Background(), adminActor, "z1", netip.MustParsePrefix("93.184.100.0/24"),
		"r", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	e.pendingClient("z1", "c1", "93.184.100.10")
	op := e.addToken("o", store.RoleOperator, "zone:z1", time.Hour)
	if r := e.bearer(op, http.MethodPost, "/api/v1/zones/z1/clients/c1/approve", nil); r.status != http.StatusOK {
		t.Fatalf("approve: %d %s", r.status, r.body)
	}
	r := e.bearer(op, http.MethodPost, "/api/v1/zones/z1/clients/c1/protect-address",
		map[string]string{"address": "93.184.100.10"})
	var body adjustView
	r.json(&body)
	if r.status != http.StatusOK || body.Failed != 1 {
		t.Fatalf("protect-address with failing store: %d %s; want 200 and failed 1", r.status, r.body)
	}
}

func TestAllowlistPutAnswers200WithFailedCount(t *testing.T) {
	e := newEnvWrapped(t, nil, func(s store.Store) store.Store { return failReplaceStore{s} })
	e.masterZone("z1")
	if _, err := e.m.ManualBlock(context.Background(), adminActor, "z1", netip.MustParsePrefix("93.184.100.0/24"),
		"r", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	op := e.addToken("o", store.RoleOperator, "zone:z1", time.Hour)
	r := e.bearer(op, http.MethodPut, "/api/v1/zones/z1/allowlist", map[string]any{"entries": []string{"93.184.100.10/32"}})
	var body allowlistView
	r.json(&body)
	if r.status != http.StatusOK || body.Adjust == nil || body.Adjust.Failed != 1 {
		t.Fatalf("allowlist with failing store: %d %s; want 200 and adjust.failed 1", r.status, r.body)
	}
	if len(body.Entries) != 1 || body.Entries[0] != "93.184.100.10/32" {
		t.Fatalf("entries not stored: %v", body.Entries)
	}
}

func TestAllowlistWideEntryNeedsAdminAndReason(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	op := e.addToken("o", store.RoleOperator, "zone:z1", time.Hour)
	admin := e.addToken("a", store.RoleAdmin, "zone:z1", time.Hour)
	wide := map[string]any{"entries": []string{"93.184.0.0/16"}}
	if r := e.bearer(op, http.MethodPut, "/api/v1/zones/z1/allowlist", wide); r.status != http.StatusForbidden {
		t.Fatalf("operator with a wide entry: %d %s", r.status, r.body)
	}
	if r := e.bearer(admin, http.MethodPut, "/api/v1/zones/z1/allowlist", wide); r.status != http.StatusUnprocessableEntity {
		t.Fatalf("wide entry without reason: %d %s", r.status, r.body)
	}
	wide["reason"] = "office network"
	if r := e.bearer(admin, http.MethodPut, "/api/v1/zones/z1/allowlist", wide); r.status != http.StatusOK {
		t.Fatalf("wide entry with reason: %d %s", r.status, r.body)
	}
	if r := e.bearer(admin, http.MethodPut, "/api/v1/zones/z1/allowlist",
		map[string]any{"entries": []string{}, "reasn": "typo"}); r.status != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", r.status)
	}
}

func TestMasterDryRunReadAndWrite(t *testing.T) {
	e := newEnv(t, nil)
	master := e.addToken("mv", store.RoleViewer, "master", time.Hour)
	zoneView := e.addToken("zv", store.RoleViewer, "zone:z1", time.Hour)
	admin := e.addToken("ma", store.RoleAdmin, "master", time.Hour)
	var dry struct {
		Enabled bool   `json:"enabled"`
		UntilMs *int64 `json:"until_ms"`
	}
	r := e.bearer(master, http.MethodGet, "/api/v1/master/dry-run", nil)
	r.json(&dry)
	if r.status != http.StatusOK || dry.Enabled || dry.UntilMs != nil {
		t.Fatalf("initial dry run: %d %s", r.status, r.body)
	}
	if r := e.bearer(zoneView, http.MethodGet, "/api/v1/master/dry-run", nil); r.status != http.StatusForbidden {
		t.Fatalf("zone viewer reads master dry run: %d", r.status)
	}
	until := e.now.Add(time.Hour).UnixMilli()
	if r := e.bearer(admin, http.MethodPut, "/api/v1/master/dry-run",
		map[string]any{"enabled": true, "until_ms": until}); r.status != http.StatusNoContent {
		t.Fatalf("set master dry run: %d %s", r.status, r.body)
	}
	r = e.bearer(master, http.MethodGet, "/api/v1/master/dry-run", nil)
	r.json(&dry)
	if r.status != http.StatusOK || !dry.Enabled || dry.UntilMs == nil || *dry.UntilMs != until {
		t.Fatalf("after set: %d %s", r.status, r.body)
	}
}

func TestActorCarriesAuthScopeAndSource(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.7")
	tok := &call{ip: ip, p: &principal{kind: "token", name: "bot", role: store.RoleOperator,
		scope: scope{zone: "z1"}}}
	if got := tok.actor(); got.Auth != "api_token" || got.Scope != "z1" || got.Source != "203.0.113.7" ||
		got.Name != "bot" || got.Role != store.RoleOperator {
		t.Fatalf("token actor: %+v", got)
	}
	ses := &call{ip: ip, p: &principal{kind: "session", name: "ann", role: store.RoleAdmin,
		scope: scope{master: true}}}
	if got := ses.actor(); got.Auth != "session" || got.Scope != "" {
		t.Fatalf("session actor: %+v", got)
	}
}

func TestClientListAddressAlarmFields(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	e.pendingClient("z1", "c1", "5.5.5.7")
	op := e.addToken("o", store.RoleOperator, "zone:z1", time.Hour)
	viewer := e.addToken("v", store.RoleViewer, "zone:z1", time.Hour)
	if _, err := e.m.ManualBlock(context.Background(), adminActor, "z1", netip.MustParsePrefix("6.6.6.0/24"),
		"r", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	if r := e.bearer(op, http.MethodPost, "/api/v1/zones/z1/clients/c1/approve", nil); r.status != http.StatusOK {
		t.Fatalf("approve: %d %s", r.status, r.body)
	}
	// The client moves into the blocked network after it was confirmed: the alarm opens.
	if err := e.st.SetClientLastAddr(context.Background(), "z1", "c1", "6.6.6.9"); err != nil {
		t.Fatal(err)
	}
	var oc, vc []clientView
	ro := e.bearer(op, http.MethodGet, "/api/v1/zones/z1/clients", nil)
	ro.json(&oc)
	if ro.status != http.StatusOK || len(oc) != 1 || !oc[0].AddressAlarmOpen || oc[0].ConfirmedAddr == nil ||
		*oc[0].ConfirmedAddr != "5.5.5.7" || oc[0].CoveringBlocks == nil || *oc[0].CoveringBlocks != 1 {
		t.Fatalf("operator, alarm open: %d %s", ro.status, ro.body)
	}
	rv := e.bearer(viewer, http.MethodGet, "/api/v1/zones/z1/clients", nil)
	rv.json(&vc)
	if rv.status != http.StatusOK || len(vc) != 1 || vc[0].AddressAlarmOpen || vc[0].ConfirmedAddr != nil ||
		vc[0].CoveringBlocks != nil {
		t.Fatalf("viewer: %d %s", rv.status, rv.body)
	}
	if r := e.bearer(op, http.MethodPost, "/api/v1/zones/z1/clients/c1/protect-address",
		map[string]string{"address": "6.6.6.9"}); r.status != http.StatusOK {
		t.Fatalf("protect-address: %d %s", r.status, r.body)
	}
	oc = nil
	ro = e.bearer(op, http.MethodGet, "/api/v1/zones/z1/clients", nil)
	ro.json(&oc)
	if ro.status != http.StatusOK || len(oc) != 1 || oc[0].AddressAlarmOpen || oc[0].CoveringBlocks != nil ||
		oc[0].ConfirmedAddr == nil || *oc[0].ConfirmedAddr != "6.6.6.9" {
		t.Fatalf("operator, confirmed: %d %s", ro.status, ro.body)
	}
}

func TestZoneStatsFullShape(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	if _, err := e.m.ManualBlock(context.Background(), adminActor, "z1", netip.MustParsePrefix("5.5.5.0/24"),
		"r", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	viewer := e.addToken("v", store.RoleViewer, "master", time.Hour)
	op := e.addToken("o", store.RoleOperator, "master", time.Hour)
	var vs, os statsView
	rv := e.bearer(viewer, http.MethodGet, "/api/v1/zones/z1/stats", nil)
	rv.json(&vs)
	if rv.status != http.StatusOK || vs.Decisions.Total != 1 || vs.Decisions.Block != 1 || vs.Decisions.AdminWide != 0 ||
		vs.Version == 0 || vs.TopTargets == nil || len(vs.TopTargets) != 0 || vs.Signals == nil {
		t.Fatalf("viewer: %d %s", rv.status, rv.body)
	}
	if vs.SinceMs != vs.GeneratedAtMs-int64(24*time.Hour/time.Millisecond) {
		t.Fatalf("since_ms %d, generated_at_ms %d", vs.SinceMs, vs.GeneratedAtMs)
	}
	ro := e.bearer(op, http.MethodGet, "/api/v1/zones/z1/stats", nil)
	ro.json(&os)
	if ro.status != http.StatusOK || len(os.TopTargets) != 1 || os.TopTargets[0].Target != "5.5.5.0/24" {
		t.Fatalf("operator top targets: %d %s", ro.status, ro.body)
	}
}

func TestProtectAddressRefusesViewerBadAndStaleAddresses(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	e.pendingClient("z1", "c1", "5.5.5.7")
	op := e.addToken("o", store.RoleOperator, "zone:z1", time.Hour)
	viewer := e.addToken("v", store.RoleViewer, "zone:z1", time.Hour)
	if r := e.bearer(op, http.MethodPost, "/api/v1/zones/z1/clients/c1/approve", nil); r.status != http.StatusOK {
		t.Fatalf("approve: %d %s", r.status, r.body)
	}
	if err := e.st.SetClientLastAddr(context.Background(), "z1", "c1", "6.6.6.9"); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/zones/z1/clients/c1/protect-address"
	if r := e.bearer(viewer, http.MethodPost, path, map[string]string{"address": "6.6.6.9"}); r.status != http.StatusForbidden {
		t.Fatalf("viewer: %d", r.status)
	}
	if r := e.bearer(op, http.MethodPost, path, map[string]string{"address": "not-an-ip"}); r.status != http.StatusBadRequest {
		t.Fatalf("bad address: %d", r.status)
	}
	if r := e.bearer(op, http.MethodPost, path, map[string]string{"address": "5.5.5.7"}); r.status != http.StatusConflict {
		t.Fatalf("stale address: %d %s", r.status, r.body)
	}
	if r := e.bearer(op, http.MethodPost, path, map[string]string{"address": "6.6.6.9"}); r.status != http.StatusOK {
		t.Fatalf("current address: %d %s", r.status, r.body)
	}
}

func TestMasterDryRunRefusesOperatorAndZoneScope(t *testing.T) {
	e := newEnv(t, nil)
	op := e.addToken("op", store.RoleOperator, "master", time.Hour)
	zoneAdmin := e.addToken("za", store.RoleAdmin, "zone:z1", time.Hour)
	if r := e.bearer(op, http.MethodPut, "/api/v1/master/dry-run", map[string]any{"enabled": true}); r.status != http.StatusForbidden {
		t.Fatalf("operator: %d", r.status)
	}
	if r := e.bearer(zoneAdmin, http.MethodPut, "/api/v1/master/dry-run", map[string]any{"enabled": true}); r.status != http.StatusForbidden {
		t.Fatalf("zone admin: %d", r.status)
	}
}
