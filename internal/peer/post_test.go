package peer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// TestPostAcceptsCountsAnswerAndRefusesOthers: the access master answers a batch with 200 and counts, a peer with 204.
// Any other status is an error.
func TestPostAcceptsCountsAnswerAndRefusesOthers(t *testing.T) {
	for _, tc := range []struct {
		status int
		ok     bool
	}{{http.StatusOK, true}, {http.StatusNoContent, true}, {http.StatusTooManyRequests, false}, {http.StatusForbidden, false}} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != wire.PathPeer {
				t.Errorf("path %s", r.URL.Path)
			}
			w.WriteHeader(tc.status)
		}))
		err := Post(context.Background(), srv.Client(), strings.TrimPrefix(srv.URL, "https://"), wire.PeerBatch{})
		srv.Close()
		if (err == nil) != tc.ok {
			t.Fatalf("status %d: err %v, want ok=%v", tc.status, err, tc.ok)
		}
	}
}
