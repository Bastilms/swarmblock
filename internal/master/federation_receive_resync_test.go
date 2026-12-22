package master

import (
	"context"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A decision that a peer delivers during its resync run survives the end of the run, even though the run's
// listing was taken before the decision existed (regression: the run withdrew it).
func TestDecisionDeliveredDuringResyncRunSurvivesRunEnd(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	if err := r.m.receiveBatch(ctx, "alpha", wire.PeerBatch{Resync: &wire.Resync{Run: "run-1"}}); err != nil {
		t.Fatal(err)
	}
	d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.240/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if !r.active(d.ID) {
		t.Fatal("the decision was not adopted")
	}
	if err := r.m.receiveBatch(ctx, "alpha", wire.PeerBatch{Resync: &wire.Resync{Run: "run-1", End: true}}); err != nil {
		t.Fatal(err)
	}
	if !r.active(d.ID) {
		t.Fatal("a decision received during the resync run was withdrawn at its end")
	}
}
