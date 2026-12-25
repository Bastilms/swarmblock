package master

import (
	"context"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A decision refused by the source limit is counted as source_limit, costs the sender nothing, and does not stop the
// batch: a revocation after it is still processed.
func TestSourceLimitRefusalIsCountedAndBatchGoesOn(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	now := clk.Now().UnixMilli()

	old := blockDecision(t, a, now, "91.198.174.200/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, old))); err != nil {
		t.Fatal(err)
	}
	if !stored(t, r, old.ID) {
		t.Fatal("setup: the first decision was not adopted")
	}

	r.m.fed.sources["alpha"] = &sourceCount{start: now, n: sourceMaxNewPerHour}
	next := blockDecision(t, a, now, "91.198.174.201/32")
	rev := revocationOf(t, a, old.ID, now)
	if err := deliver(r, "alpha", decMsg(relayed(t, a, next)), wire.PeerMessage{Revocation: &rev}); err != nil {
		t.Fatalf("batch with a source limit refusal: %v, want nil", err)
	}
	if stored(t, r, next.ID) {
		t.Fatal("a decision over the source limit was adopted")
	}
	revoked, err := r.m.revoked(ctx, old.ID, a.cfg.MasterID, now)
	if err != nil {
		t.Fatal(err)
	}
	if !revoked {
		t.Fatal("the revocation after the refused decision was not processed")
	}
	view, err := r.m.PeerInfo(ctx, admin(), "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if got := view.DecisionResult[string(peer.ReasonSourceLimit)]; got != 1 {
		t.Fatalf("decision_results[%s] = %d, want 1", peer.ReasonSourceLimit, got)
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 1) {
		t.Fatalf("trust after a source limit refusal = %v, want 1", got)
	}
}

// A decision refused by the source limit in one zone is reported even when another zone handles it as covered.
func TestSourceLimitInOneZoneIsReportedWhenAnotherZoneHandles(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	pol := scoring.DefaultPolicy()
	pol.Peer.KPeer = 1
	if err := r.m.CreateZone(ctx, admin(), "zone2", pol); err != nil {
		t.Fatal(err)
	}
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	addPeer(t, r, a, "apply", `{"scenarios":["ssh-bruteforce"],"target_zones":["zone1","zone2"]}`)
	addPeer(t, r, b, "apply", `{"scenarios":["ssh-bruteforce"],"target_zones":["zone2"]}`)
	now := clk.Now().UnixMilli()

	// beta's block covers the target in zone2 only, so alpha's decision is covered there and not in zone1.
	cover := blockDecision(t, b, now, "91.198.174.0/24")
	if err := deliver(r, "beta", decMsg(relayed(t, b, cover))); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := r.m.st.DecisionAny(ctx, "zone2", cover.ID); err != nil || !ok {
		t.Fatalf("setup: the covering block is not in zone2: %v, %v", ok, err)
	}

	r.m.fed.sources["alpha"] = &sourceCount{start: now, n: sourceMaxNewPerHour}
	d := blockDecision(t, a, now, "91.198.174.9/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatalf("batch with a source limit refusal: %v, want nil", err)
	}
	if stored(t, r, d.ID) {
		t.Fatal("a decision over the source limit was adopted in zone1")
	}
	view, err := r.m.PeerInfo(ctx, admin(), "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if got := view.DecisionResult[string(peer.ReasonSourceLimit)]; got != 1 {
		t.Fatalf("decision_results[%s] = %d, want 1", peer.ReasonSourceLimit, got)
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 1) {
		t.Fatalf("trust after a source limit refusal = %v, want 1", got)
	}
}
