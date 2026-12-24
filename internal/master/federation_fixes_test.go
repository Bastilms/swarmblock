package master

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// hookStore runs hook once, after the first call of method returned, so that a message can be delivered at that
// point of another message's processing, as a concurrent peer would deliver it.
type hookStore struct {
	store.Store
	method string
	hook   func()
	fired  bool
}

func (s *hookStore) fire(method string) {
	if s.method == method && !s.fired {
		s.fired = true
		s.hook()
	}
}

func (s *hookStore) ActiveByID(ctx context.Context, id string) ([]wire.Decision, error) {
	out, err := s.Store.ActiveByID(ctx, id)
	s.fire("ActiveByID")
	return out, err
}

func (s *hookStore) Tombstone(ctx context.Context, id, origin string) (store.Tombstone, bool, error) {
	t, ok, err := s.Store.Tombstone(ctx, id, origin)
	s.fire("Tombstone")
	return t, ok, err
}

// A decision with a negative creation time and a far expiry overflows the TTL the receiver computes; it is refused.
func TestNegativeCreationTimeIsRefused(t *testing.T) {
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	setZoneKPeer(t, r, 1)
	addPeer(t, r, a, "apply", recvAccept)
	evil := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.41/32")
	evil.CreatedAtMs, evil.ExpiresAtMs = -5e18, math.MaxInt64-1
	if err := deliver(r, "alpha", decMsg(relayed(t, a, evil))); err != nil {
		t.Fatal(err)
	}
	if stored(t, r, evil.ID) || votes(t, r, evil.Target) != 0 {
		t.Fatal("a decision with a negative creation time was adopted or counted")
	}
}

// A block that a peer delivered is confirmed by an own block once, and the confirmation does not come back when the
// own block is stored again or the confirmations are pruned. A peer decision that an own block covers at delivery
// confirms nothing: the peer knows our blocks and could send them back for trust.
func TestOwnConfirmationRaisesTrustOnce(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	target := "91.198.174.40/32"
	d := blockDecision(t, a, clk.Now().UnixMilli(), target)
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if !r.active(d.ID) {
		t.Fatal("the peer decision was not adopted")
	}
	if _, err := r.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Trust: ptrFloat(0.5)}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		own := blockDecision(t, r, clk.Now().UnixMilli(), target)
		if _, err := r.m.st.PutDecision(ctx, "zone1", own, nil, nil); err != nil {
			t.Fatal(err)
		}
		if err := r.m.confirmPeerDecisionsFor(ctx, "zone1", netip.MustParsePrefix(target)); err != nil {
			t.Fatal(err)
		}
		r.m.pruneFederation(ctx)
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.52) {
		t.Fatalf("trust after two own blocks over one adopted decision = %v, want 0.52", got)
	}
}

func TestDeliveryCoveredByOwnBlockRaisesNoTrust(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	if _, err := r.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Trust: ptrFloat(0.5)}); err != nil {
		t.Fatal(err)
	}
	target := "91.198.174.42/32"
	own := blockDecision(t, r, clk.Now().UnixMilli(), target)
	if _, err := r.m.st.PutDecision(ctx, "zone1", own, nil, nil); err != nil {
		t.Fatal(err)
	}
	d := blockDecision(t, a, clk.Now().UnixMilli(), target)
	rd := relayed(t, a, d)
	for range 2 {
		if err := deliver(r, "alpha", decMsg(rd)); err != nil {
			t.Fatal(err)
		}
	}
	if stored(t, r, d.ID) {
		t.Fatal("a peer decision covered by an own block was stored")
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.5) {
		t.Fatalf("trust after deliveries covered by an own block = %v, want 0.5", got)
	}
}

// A revocation that a peer signs for the ID of another origin's decision revokes nothing of that origin, and the
// origin's own revocation still works. A removal that is forwarded carries the revocation of the decision's origin.
func TestForgedRevocationDoesNotTouchAnotherOriginsDecision(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	addPeer(t, r, a, "apply", recvAccept)
	addPeer(t, r, b, "apply", recvAccept)
	now := clk.Now().UnixMilli()
	d := blockDecision(t, b, now, "91.198.174.43/32")
	if err := deliver(r, "beta", decMsg(relayed(t, b, d))); err != nil {
		t.Fatal(err)
	}
	forged := revocationOf(t, a, d.ID, now)
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &forged}); err != nil {
		t.Fatal(err)
	}
	if !r.active(d.ID) {
		t.Fatal("a revocation by alpha withdrew the decision of beta")
	}
	genuine := revocationOf(t, b, d.ID, now)
	if err := deliver(r, "beta", wire.PeerMessage{Revocation: &genuine}); err != nil {
		t.Fatal(err)
	}
	if r.active(d.ID) {
		t.Fatal("the revocation by beta did not withdraw its decision")
	}
	msg, ok, err := r.m.outboundMessage(ctx, store.Peer{MasterID: "gamma"}, peer.ForwardPolicy{},
		store.OutboxEntry{Kind: store.OutboxRemove, Zone: "zone1", DecisionID: d.ID})
	if err != nil || !ok || msg.Revocation == nil {
		t.Fatalf("removal forwarded: %v, %v", ok, err)
	}
	pb, err := r.m.st.Peer(ctx, "beta")
	if err != nil {
		t.Fatal(err)
	}
	if msg.Revocation.KeyID != pb.KeyID {
		t.Fatal("the removal forwards the revocation of another origin")
	}
}

// The decide lock is held while a revocation reads the decisions of the origin and writes its tombstone, so a
// decision cannot be adopted between the two.
func TestRevocationHoldsTheDecideLock(t *testing.T) {
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.44/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	rev := revocationOf(t, a, d.ID, clk.Now().UnixMilli())
	orig := r.m.st
	r.m.st = &hookStore{Store: orig, method: "ActiveByID", hook: func() {
		if r.m.decide.TryLock() {
			r.m.decide.Unlock()
			t.Error("the decide lock was free while the revocation read the decisions of its origin")
		}
	}}
	err := deliver(r, "alpha", wire.PeerMessage{Revocation: &rev})
	r.m.st = orig
	if err != nil {
		t.Fatal(err)
	}
	if r.active(d.ID) {
		t.Fatal("the revoked decision is still active")
	}
}

// A revocation that arrives while a decision of the same ID is being checked stops its adoption: the tombstone is
// checked again under the decide lock.
func TestRevocationArrivingDuringAdmissionStopsTheDecision(t *testing.T) {
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.45/32")
	rev := revocationOf(t, a, d.ID, clk.Now().UnixMilli())
	var revErr error
	orig := r.m.st
	r.m.st = &hookStore{Store: orig, method: "Tombstone", hook: func() {
		revErr = deliver(r, "alpha", wire.PeerMessage{Revocation: &rev})
	}}
	err := deliver(r, "alpha", decMsg(relayed(t, a, d)))
	r.m.st = orig
	if revErr != nil || err != nil {
		t.Fatalf("revocation: %v, decision: %v", revErr, err)
	}
	if stored(t, r, d.ID) {
		t.Fatal("a decision revoked while it was checked was adopted")
	}
}

// A block adopted from a peer that an allowlist change cuts keeps its chain on the parts, so the origin's revocation
// by the original ID withdraws them.
func TestCutBlockIsRevokedByItsOriginalID(t *testing.T) {
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	d := adoptAndCut(t, r, a, clk.Now().UnixMilli(), "91.198.174.46/32")
	rev := revocationOf(t, a, d.ID, clk.Now().UnixMilli())
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &rev}); err != nil {
		t.Fatal(err)
	}
	// Every active block of the zone, not only those with a chain: a part without one would be invisible to ActiveFrom.
	active, err := r.m.activeDecisions(context.Background(), "zone1", wire.Block)
	if err != nil || len(active) != 0 {
		t.Fatalf("parts of the revoked block still active: %d, %v", len(active), err)
	}
}

// The parts of a cut block are withdrawn when their peer is removed, and the removal of a part as administrator
// penalizes the peer that delivered the block.
func TestCutBlockFollowsItsPeer(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	adoptAndCut(t, r, a, clk.Now().UnixMilli(), "91.198.174.47/32")
	parts, err := r.m.activeDecisions(ctx, "zone1", wire.Block)
	if err != nil || len(parts) < 2 {
		t.Fatalf("parts of the cut block: %d, %v", len(parts), err)
	}
	if err := r.m.peerDecisionRemoved(ctx, "zone1", parts[0]); err != nil {
		t.Fatal(err)
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.9) {
		t.Fatalf("trust after the administrator removed a part = %v, want 0.9", got)
	}
	if err := r.m.RemovePeer(ctx, admin(), "alpha", false); err != nil {
		t.Fatal(err)
	}
	if active, err := r.m.activeDecisions(ctx, "zone1", wire.Block); err != nil || len(active) != 0 {
		t.Fatalf("parts left after the peer was removed: %d, %v", len(active), err)
	}
}

// In a resync the original relay of a part is sent; in the ordinary outbox the parts are not sent at all, and the
// removal caused by the cut sends nothing.
func TestCutPartIsSentAsTheOriginalOnly(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	d := adoptAndCut(t, r, a, clk.Now().UnixMilli(), "91.198.174.48/32")
	parts, err := r.m.activeDecisions(ctx, "zone1", wire.Block)
	if err != nil || len(parts) < 2 {
		t.Fatalf("parts: %d, %v", len(parts), err)
	}
	body, err := json.Marshal(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	msg, ok, err := r.m.outboundMessage(ctx, store.Peer{MasterID: "gamma"}, peer.ForwardPolicy{},
		store.OutboxEntry{Kind: store.OutboxUpsert, Zone: "zone1", DecisionID: parts[0].ID, Body: body})
	if err != nil || !ok || msg.Decision == nil {
		t.Fatalf("resync of a part: %v, %v", ok, err)
	}
	var sent wire.Decision
	if err := json.Unmarshal(msg.Decision.Origin.Payload, &sent); err != nil {
		t.Fatal(err)
	}
	if sent.ID != d.ID {
		t.Fatalf("resync sent %s, want the original %s", sent.ID, d.ID)
	}
	_, ok, err = r.m.outboundMessage(ctx, store.Peer{MasterID: "gamma"}, peer.ForwardPolicy{},
		store.OutboxEntry{Kind: store.OutboxRemove, Zone: "zone1", DecisionID: d.ID})
	if err != nil || ok {
		t.Fatalf("removal caused by the cut was sent: %v, %v", ok, err)
	}
}

// Tombstones of unseen decisions are capped per origin and per sender; a revocation of a known decision is always
// accepted.
func TestRevocationsOfUnseenDecisionsAreCapped(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	now := clk.Now().UnixMilli()
	known := blockDecision(t, a, now, "91.198.174.49/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, known))); err != nil {
		t.Fatal(err)
	}
	for i := range reportPerSender {
		tomb := store.Tombstone{Revocation: []byte(`{}`), UntilMs: now + 1_000_000, Sender: "alpha", Pending: true}
		if err := r.m.st.PutTombstone(ctx, fmt.Sprintf("%032x", i+1), "alpha", tomb, now, reportPerSender); err != nil {
			t.Fatal(err)
		}
	}
	unseen := revocationOf(t, a, "ffffffffffffffffffffffffffffffff", now)
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &unseen}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := r.m.st.Tombstone(ctx, "ffffffffffffffffffffffffffffffff", "alpha"); ok {
		t.Fatal("a revocation of an unseen decision over the limit was stored")
	}
	view, err := r.m.PeerInfo(ctx, admin(), "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if view.DecisionResult[string(peer.ReasonSenderLimit)] != 1 {
		t.Fatalf("refusals %v, want one sender_limit", view.DecisionResult)
	}
	kr := revocationOf(t, a, known.ID, now)
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &kr}); err != nil {
		t.Fatal(err)
	}
	if r.active(known.ID) {
		t.Fatal("a revocation of a known decision was refused at the cap")
	}
}

// A decision that is only a vote does not lift the cap: otherwise a peer fills the disk with pairs of a decision and
// its revocation. The vote is gone all the same.
func TestRevokedVoteCountsTowardTheTombstoneCap(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	setZoneKPeer(t, r, 2)
	now := clk.Now().UnixMilli()
	for i := range reportPerSender {
		tomb := store.Tombstone{Revocation: []byte(`{}`), UntilMs: now + 1_000_000, Sender: "alpha", Pending: true}
		if err := r.m.st.PutTombstone(ctx, fmt.Sprintf("%032x", i+1), "alpha", tomb, now, reportPerSender); err != nil {
			t.Fatal(err)
		}
	}
	d := blockDecision(t, a, now, "91.198.174.51/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if n := votes(t, r, d.Target); n != 1 {
		t.Fatalf("%d votes, want 1", n)
	}
	rev := revocationOf(t, a, d.ID, now)
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &rev}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := r.m.st.Tombstone(ctx, d.ID, "alpha"); ok {
		t.Fatal("the revocation of a mere vote passed the cap")
	}
	if n := votes(t, r, d.Target); n != 0 {
		t.Fatalf("%d votes after the revocation, want 0", n)
	}
}

// The votes of a removed peer do not count again when the master is imported again with its old key.
func TestReimportedPeerCountsNoOldVotes(t *testing.T) {
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	setZoneKPeer(t, r, 2)
	addPeer(t, r, a, "apply", recvAccept)
	target := netip.MustParsePrefix("91.198.174.50/32")
	d := blockDecision(t, a, clk.Now().UnixMilli(), target.String())
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if votes(t, r, target) != 1 {
		t.Fatal("the vote of alpha was not counted")
	}
	if err := r.m.RemovePeer(context.Background(), admin(), "alpha", true); err != nil {
		t.Fatal(err)
	}
	addPeer(t, r, a, "apply", recvAccept)
	if n := votes(t, r, target); n != 0 {
		t.Fatalf("votes of the old key count after re-import: %d", n)
	}
}

// The parts of a cut block confirm it once: an own block over all of them raises the trust of the delivering master
// once, not once per part.
func TestCutBlockConfirmsOnce(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	now := clk.Now().UnixMilli()
	adoptAndCut(t, r, a, now, "91.198.174.51/32")
	if _, err := r.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Trust: ptrFloat(0.5)}); err != nil {
		t.Fatal(err)
	}
	own := blockDecision(t, r, now, "91.198.174.0/24")
	if _, err := r.m.st.PutDecision(ctx, "zone1", own, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.m.confirmPeerDecisionsFor(ctx, "zone1", netip.MustParsePrefix("91.198.174.0/24")); err != nil {
		t.Fatal(err)
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.52) {
		t.Fatalf("trust after an own block over all parts = %v, want 0.52", got)
	}
}

// adoptAndCut adopts a block of origin from its peer and cuts it into parts with an allowlist entry inside it. It
// returns the adopted block.
func adoptAndCut(t *testing.T, r, origin *fedNode, nowMs int64, allowed string) wire.Decision {
	t.Helper()
	d := blockDecision(t, origin, nowMs, "91.198.174.0/24")
	if err := deliver(r, origin.cfg.MasterID, decMsg(relayed(t, origin, d))); err != nil {
		t.Fatal(err)
	}
	if !r.active(d.ID) {
		t.Fatal("the block was not adopted")
	}
	if _, err := r.m.SetAllowlist(context.Background(), admin(), "global", []string{allowed}, "test"); err != nil {
		t.Fatal(err)
	}
	// r.active counts the parts of a block too, so the original is looked up by its ID here.
	active, err := r.m.activeDecisions(context.Background(), "zone1", wire.Block)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range active {
		if x.ID == d.ID {
			t.Fatal("the block was not cut")
		}
	}
	if len(active) < 2 {
		t.Fatalf("the block was cut into %d active parts, want at least 2", len(active))
	}
	return d
}
