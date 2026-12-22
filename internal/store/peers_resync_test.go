package store

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A peer that lists IDs without end must not fill the database, and a malformed ID must not stop the run.
func TestStageResyncKeepsOnlyAdoptedDecisions(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	ev := AuditEvent{AtMs: 1, Actor: "t", Action: "a", Details: json.RawMessage("{}")}
	if err := st.PutPeer(ctx, testPeer("beta"), ev); err != nil {
		t.Fatal(err)
	}
	d := wire.Decision{ID: peerDecisionID, Target: prefixOf("203.0.113.7/32"), Action: wire.Block,
		Source: wire.Peer, CreatedAtMs: 1, ExpiresAtMs: 1 << 40, Origin: "alpha"}
	if ok, err := st.AdoptPeerDecision(ctx, "zone1", d, "beta", []byte(`{}`), ev); err != nil || !ok {
		t.Fatalf("adopt: %v, %v", ok, err)
	}
	if err := st.StartRxRun(ctx, "beta", "run1"); err != nil {
		t.Fatal(err)
	}
	if refs, err := st.ActiveFromUnlisted(ctx, "beta"); err != nil || len(refs) != 1 {
		t.Fatalf("before staging: %v, %v, want one unlisted decision", refs, err)
	}
	ids := []string{"not-hex", peerDecisionID}
	for i := range 50 {
		ids = append(ids, fmt.Sprintf("%032x", i+1))
	}
	if err := st.StageResync(ctx, "beta", ids); err != nil {
		t.Fatal(err)
	}
	if refs, err := st.ActiveFromUnlisted(ctx, "beta"); err != nil || len(refs) != 0 {
		t.Fatalf("after staging: %v, %v, want none", refs, err)
	}
	var n int
	if err := st.(*sqliteStore).r.QueryRowContext(ctx, `SELECT count(*) FROM peer_resync`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("staged rows = %d, %v, want 1", n, err)
	}
}
