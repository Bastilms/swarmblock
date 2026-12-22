package api

import (
	"net/http"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// TestCommunityRolesOnTheAdminAPI checks the roles of the community routes: viewers read the status, withdrawals
// need admin at master scope, and a zone token gets 403. A master without [community] has no decisions to withdraw.
func TestCommunityRolesOnTheAdminAPI(t *testing.T) {
	e := newEnv(t, nil)
	e.zone("z1")
	viewer := e.addToken("view", store.RoleViewer, "master", time.Hour)
	operator := e.addToken("op", store.RoleOperator, "master", time.Hour)
	admin := e.addToken("adm", store.RoleAdmin, "master", time.Hour)
	zoneAdmin := e.addToken("zadm", store.RoleAdmin, "zone:z1", time.Hour)
	const id = "00000000000000000000000000000001"
	withdraw := "/api/v1/community/decisions/" + id + "/withdraw"

	if r := e.bearer(viewer, http.MethodGet, "/api/v1/community", nil); r.status != http.StatusOK {
		t.Errorf("viewer status: %d %s", r.status, r.body)
	}
	if r := e.bearer(zoneAdmin, http.MethodGet, "/api/v1/community", nil); r.status != http.StatusForbidden {
		t.Errorf("zone token status: %d, want 403", r.status)
	}
	if r := e.bearer(operator, http.MethodPost, withdraw, map[string]any{"reason": "x"}); r.status != http.StatusForbidden {
		t.Errorf("operator withdraw: %d, want 403", r.status)
	}
	if r := e.bearer(admin, http.MethodPost, withdraw, map[string]any{"reason": "x"}); r.status != http.StatusNotFound {
		t.Errorf("admin withdraw without community: %d, want 404", r.status)
	}
	if r := e.bearer(admin, http.MethodPost, "/api/v1/community/decisions/zz/withdraw", nil); r.status != http.StatusBadRequest {
		t.Errorf("malformed id: %d, want 400", r.status)
	}
}
