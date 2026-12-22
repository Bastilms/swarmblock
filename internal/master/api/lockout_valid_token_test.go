package api

import (
	"net/http"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// A source locked by failed credentials still uses a valid token; guessing stays throttled.
func TestLockedSourceStillUsesValidToken(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.Limits.AuthFailPerMinute, o.Limits.AuthFailBurst = 6, 3 })
	good := e.addToken("ci", store.RoleViewer, "master", time.Hour)
	for i := 0; i < 4; i++ {
		e.do(http.MethodGet, "/api/v1/health", nil, "Authorization", "Bearer swbt1.abcdefghijkl.AAAA")
	}
	if r := e.do(http.MethodGet, "/api/v1/health", nil, "Authorization", "Bearer swbt1.abcdefghijkl.AAAA"); r.status != http.StatusTooManyRequests {
		t.Fatalf("guessing while locked: %d, want 429", r.status)
	}
	if r := e.bearer(good, http.MethodGet, "/api/v1/health", nil); r.status != http.StatusOK {
		t.Fatalf("valid token of a locked source: %d, want 200", r.status)
	}
}
