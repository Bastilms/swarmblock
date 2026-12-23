package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// TestCommunityJoinRolesBodiesAndLeave: only a master-wide admin joins or leaves; a bad body or settings are refused
// before the token is used; the token never comes back in an answer; leaving a master that has not joined is 404.
func TestCommunityJoinRolesBodiesAndLeave(t *testing.T) {
	e := newEnv(t, nil)
	e.zone("z1")
	viewer := e.addToken("view", store.RoleViewer, "master", time.Hour)
	operator := e.addToken("op", store.RoleOperator, "master", time.Hour)
	admin := e.addToken("adm", store.RoleAdmin, "master", time.Hour)
	zoneAdmin := e.addToken("zadm", store.RoleAdmin, "zone:z1", time.Hour)
	const join = "/api/v1/community/join"
	const token = "swba1.not-a-real-token"

	for name, tok := range map[string]string{"viewer": viewer, "operator": operator, "zone admin": zoneAdmin} {
		if r := e.bearer(tok, http.MethodPost, join, map[string]any{"token": token}); r.status != http.StatusForbidden {
			t.Errorf("%s join: %d, want 403", name, r.status)
		}
		if r := e.bearer(tok, http.MethodDelete, join, nil); r.status != http.StatusForbidden {
			t.Errorf("%s leave: %d, want 403", name, r.status)
		}
	}
	cases := []struct {
		name string
		body any
		want int
	}{
		{"unknown field", map[string]any{"token": token, "bogus": 1}, http.StatusBadRequest},
		{"no token", map[string]any{"send_enabled": true}, http.StatusBadRequest},
		{"receive mode", map[string]any{"token": token, "receive_mode": "always"}, http.StatusUnprocessableEntity},
		{"accept policy is no object", map[string]any{"token": token, "accept_policy": []int{1}}, http.StatusUnprocessableEntity},
		{"accept policy unknown field", map[string]any{"token": token, "accept_policy": map[string]any{"x": 1}},
			http.StatusUnprocessableEntity},
		{"token", map[string]any{"token": token}, http.StatusUnprocessableEntity},
	}
	for _, tc := range cases {
		r := e.bearer(admin, http.MethodPost, join, tc.body)
		if r.status != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, r.status, r.body, tc.want)
		}
		if strings.Contains(string(r.body), token) {
			t.Errorf("%s: the token appears in the answer", tc.name)
		}
	}
	if r := e.bearer(admin, http.MethodDelete, join, nil); r.status != http.StatusNotFound {
		t.Errorf("leave without a join: %d %s, want 404", r.status, r.body)
	}
	if n := e.auditCountAPI(t, "community.join_intended"); n != 0 {
		t.Errorf("join intent audited for refused requests: %d", n)
	}
}

// auditCountAPI counts audit events with the action.
func (e *testEnv) auditCountAPI(t *testing.T, action string) int {
	t.Helper()
	evs, err := e.st.AuditEvents(context.Background(), store.AuditFilter{Action: action}, 500, 0)
	if err != nil {
		t.Fatal(err)
	}
	return len(evs)
}
