package api

import (
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// TestScenarioRolesAndAnswers covers who may upload and read the scenario package, and the answers for an
// invalid, empty or oversized source.
func TestScenarioRolesAndAnswers(t *testing.T) {
	e := newEnv(t, nil)
	src, err := os.ReadFile("../../../scenarios/default.toml")
	if err != nil {
		t.Fatal(err)
	}
	viewer := e.addToken("view", store.RoleViewer, "master", time.Hour)
	operator := e.addToken("op", store.RoleOperator, "master", time.Hour)
	zoneAdmin := e.addToken("zadm", store.RoleAdmin, "zone:z1", time.Hour)
	admin := e.addToken("adm", store.RoleAdmin, "master", time.Hour)
	e.zone("z1")

	if r := e.bearer(viewer, http.MethodGet, "/api/v1/scenarios", nil); r.status != http.StatusOK {
		t.Fatalf("viewer read: %d", r.status)
	}
	var none scenarioPackageView
	e.bearer(viewer, http.MethodGet, "/api/v1/scenarios", nil).json(&none)
	if none.Version != 0 || none.Scenarios == nil {
		t.Fatalf("no package set: %+v", none)
	}
	body := map[string]any{"source": string(src)}
	for name, tok := range map[string]string{"viewer": viewer, "operator": operator, "zone admin": zoneAdmin} {
		if r := e.bearer(tok, http.MethodPut, "/api/v1/scenarios", body); r.status != http.StatusForbidden {
			t.Errorf("%s upload: %d, want 403", name, r.status)
		}
	}
	if r := e.bearer(admin, http.MethodPut, "/api/v1/scenarios", map[string]any{"source": "[[scenario"}); r.status != http.StatusUnprocessableEntity {
		t.Errorf("malformed source: %d, want 422", r.status)
	} else if !strings.Contains(string(r.body), "message") {
		t.Errorf("422 without message: %s", r.body)
	}
	if r := e.bearer(admin, http.MethodPut, "/api/v1/scenarios", map[string]any{"source": "  "}); r.status != http.StatusUnprocessableEntity {
		t.Errorf("empty source: %d, want 422", r.status)
	}
	if r := e.bearer(admin, http.MethodPut, "/api/v1/scenarios", map[string]any{"source": "x", "extra": 1}); r.status != http.StatusBadRequest {
		t.Errorf("unknown field: %d, want 400", r.status)
	}
	if r := e.bearer(admin, http.MethodPut, "/api/v1/scenarios", map[string]any{"source": strings.Repeat("a", 2<<20)}); r.status != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: %d, want 413", r.status)
	}
	if r := e.bearer(admin, http.MethodPut, "/api/v1/scenarios", body); r.status != http.StatusOK {
		t.Fatalf("admin upload: %d %s", r.status, r.body)
	}
	var set scenarioPackageView
	e.bearer(viewer, http.MethodGet, "/api/v1/scenarios", nil).json(&set)
	if set.Version != uint64(set.IssuedAtMs/1000) || set.IssuedAtMs == 0 || len(set.Scenarios) == 0 {
		t.Fatalf("package after upload: %+v", set)
	}
}
