package master

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// activeBy reports whether the node has an active decision with the ID that the origin signed.
func activeBy(t *testing.T, n *fedNode, id, origin string) bool {
	t.Helper()
	ds, err := n.m.st.ActiveByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range ds {
		if d.Origin == origin {
			return true
		}
	}
	return false
}

// removalsOf counts the outbox entries that remove the decision ID in any zone.
func removalsOf(t *testing.T, n *fedNode, id string) int {
	t.Helper()
	entries, err := n.m.st.Outbox(context.Background(), 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	for _, e := range entries {
		if e.Kind == store.OutboxRemove && e.DecisionID == id {
			count++
		}
	}
	return count
}

// revocationsFor counts the revocations of the decision ID that the node sends to the peer.
func revocationsFor(t *testing.T, n *fedNode, peerID, id string) int {
	t.Helper()
	var count int
	for _, m := range sentTo(t, n, peerID) {
		if m.Revocation == nil {
			continue
		}
		var rev wire.Revocation
		if err := json.Unmarshal(m.Revocation.Payload, &rev); err != nil {
			t.Fatal(err)
		}
		if rev.DecisionID == id {
			count++
		}
	}
	return count
}

// Two origins that use the same decision ID both keep their decision. The revocation of each removes only its own.
func TestCollidingDecisionOfAnotherOriginIsAdoptedUnderOwnID(t *testing.T) {
	r, clk := recvNode(t, "recv")
	x := newFedNode(t, "xray", false)
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, x, "apply", recvAccept)
	addPeer(t, r, a, "apply", recvAccept)
	now := clk.Now().UnixMilli()

	xd := blockDecision(t, x, now, "91.198.174.7/32")
	if err := deliver(r, "xray", decMsg(relayed(t, x, xd))); err != nil {
		t.Fatal(err)
	}
	ad := blockDecision(t, a, now, "91.198.174.9/32")
	ad.ID = xd.ID
	if err := deliver(r, "alpha", decMsg(relayed(t, a, ad))); err != nil {
		t.Fatal(err)
	}
	if !activeBy(t, r, xd.ID, "xray") {
		t.Fatal("xray's decision was not adopted")
	}
	if !activeBy(t, r, xd.ID, "alpha") {
		t.Fatal("alpha's decision with the held ID was not adopted under its own ID")
	}

	rev := revocationOf(t, a, xd.ID, now)
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &rev}); err != nil {
		t.Fatal(err)
	}
	if activeBy(t, r, xd.ID, "alpha") {
		t.Fatal("alpha's revocation did not withdraw alpha's decision")
	}
	if !activeBy(t, r, xd.ID, "xray") {
		t.Fatal("alpha's revocation withdrew xray's decision")
	}

	own := revocationOf(t, x, xd.ID, now)
	if err := deliver(r, "xray", wire.PeerMessage{Revocation: &own}); err != nil {
		t.Fatal(err)
	}
	if activeBy(t, r, xd.ID, "xray") {
		t.Fatal("xray's revocation did not withdraw xray's decision")
	}
}

// The relay sends alpha's decision as alpha signed it: its original ID and signature, with the relay's hop added.
func TestCollidingDecisionIsForwardedWithItsOriginalSignature(t *testing.T) {
	r, clk := recvNode(t, "recv")
	x := newFedNode(t, "xray", false)
	a := newFedNode(t, "alpha", false)
	g := newFedNode(t, "gamma", false)
	addPeer(t, r, x, "apply", recvAccept)
	addPeer(t, r, a, "apply", recvAccept)
	r.peer(g, "none", `{"only_local":false}`)
	now := clk.Now().UnixMilli()

	xd := blockDecision(t, x, now, "91.198.174.7/32")
	if err := deliver(r, "xray", decMsg(relayed(t, x, xd))); err != nil {
		t.Fatal(err)
	}
	ad := blockDecision(t, a, now, "91.198.174.9/32")
	ad.ID = xd.ID
	rd := relayed(t, a, ad)
	if err := deliver(r, "alpha", decMsg(rd)); err != nil {
		t.Fatal(err)
	}
	var found int
	for _, m := range sentTo(t, r, "gamma") {
		if m.Decision == nil {
			continue
		}
		var d wire.Decision
		if err := json.Unmarshal(m.Decision.Origin.Payload, &d); err != nil {
			t.Fatal(err)
		}
		if d.Origin != "alpha" {
			continue
		}
		found++
		if !bytes.Equal(m.Decision.Origin.Payload, rd.Origin.Payload) || !bytes.Equal(m.Decision.Origin.Ed25519, rd.Origin.Ed25519) {
			t.Fatal("the decision sent to gamma is not alpha's signed decision")
		}
		if d.ID != xd.ID || len(m.Decision.Hops) != 1 {
			t.Fatalf("sent ID %s with %d hops, want %s with one hop", d.ID, len(m.Decision.Hops), xd.ID)
		}
	}
	if found != 1 {
		t.Fatalf("%d decisions of alpha sent to gamma, want 1", found)
	}
}

// A colliding decision of another origin is limited like any other new decision of its source. The receive path
// returns no refusal for a decision it has handled, so the limits are checked directly.
func TestCollidingDecisionIsLimitedBySourceLimits(t *testing.T) {
	r, clk := recvNode(t, "recv")
	x := newFedNode(t, "xray", false)
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, x, "apply", recvAccept)
	addPeer(t, r, a, "apply", recvAccept)
	now := clk.Now().UnixMilli()

	xd := blockDecision(t, x, now, "91.198.174.7/32")
	if err := deliver(r, "xray", decMsg(relayed(t, x, xd))); err != nil {
		t.Fatal(err)
	}
	// alpha reaches its hourly limit of new decisions with other prefixes.
	for i := 0; i < sourceMaxNewPerHour; i++ {
		d := blockDecision(t, a, now, fmt.Sprintf("91.199.%d.0/24", i))
		if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
			t.Fatal(err)
		}
	}
	ad := blockDecision(t, a, now, "91.198.174.9/32")
	ad.ID = xd.ID
	err := r.m.sourceAllows(context.Background(), "alpha", "zone1", ad, now)
	var rej *peer.Rejected
	if !errors.As(err, &rej) || rej.Reason != peer.ReasonSourceLimit {
		t.Fatalf("source limits for the colliding decision = %v, want source_limit", err)
	}
}

// B removed its copy of alpha's decision. The removal queued an entry that found no tombstone when it was sent. When
// alpha's revocation arrives, one more removal is queued for gamma; a repeated revocation queues nothing.
func TestRevocationOfARemovedCopyIsQueuedForPeers(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	g := newFedNode(t, "gamma", false)
	addPeer(t, r, a, "apply", recvAccept)
	r.peer(g, "none", `{"only_local":false}`)
	now := clk.Now().UnixMilli()

	d := blockDecision(t, a, now, "91.198.174.7/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if err := r.m.RemoveDecision(ctx, operator(), "zone1", d.ID); err != nil {
		t.Fatal(err)
	}
	if n := removalsOf(t, r, d.ID); n != 1 {
		t.Fatalf("%d removal entries before alpha revoked, want 1", n)
	}

	rev := revocationOf(t, a, d.ID, now)
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &rev}); err != nil {
		t.Fatal(err)
	}
	if n := removalsOf(t, r, d.ID); n != 2 {
		t.Fatalf("%d removal entries after alpha revoked, want 2", n)
	}
	if n := revocationsFor(t, r, "gamma", d.ID); n < 1 {
		t.Fatal("no revocation for gamma after alpha revoked")
	}
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &rev}); err != nil {
		t.Fatal(err)
	}
	if n := removalsOf(t, r, d.ID); n != 2 {
		t.Fatalf("%d removal entries after a repeated revocation, want 2", n)
	}
}

// The operator withdrew alpha's decisions while alpha still applies. Alpha's later revocation still reaches gamma.
func TestRevocationAfterWithdrawAllFromIsQueuedForPeers(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	g := newFedNode(t, "gamma", false)
	addPeer(t, r, a, "apply", recvAccept)
	r.peer(g, "none", `{"only_local":false}`)
	now := clk.Now().UnixMilli()

	d := blockDecision(t, a, now, "91.198.174.7/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if n, err := r.m.WithdrawPeer(ctx, admin(), "alpha"); err != nil || n != 1 {
		t.Fatalf("withdraw = %d, %v; want 1", n, err)
	}
	rev := revocationOf(t, a, d.ID, now)
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &rev}); err != nil {
		t.Fatal(err)
	}
	if n := revocationsFor(t, r, "gamma", d.ID); n != 1 {
		t.Fatalf("%d revocations for gamma, want 1", n)
	}
}

// A removed copy that expired has nothing to send: alpha's revocation queues no removal for it.
func TestRevocationOfExpiredCopyQueuesNothing(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	g := newFedNode(t, "gamma", false)
	addPeer(t, r, a, "apply", recvAccept)
	r.peer(g, "none", `{"only_local":false}`)
	now := clk.Now().UnixMilli()

	d := blockDecision(t, a, now, "91.198.174.7/32")
	d.ExpiresAtMs = now + 1000
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if err := r.m.RemoveDecision(ctx, operator(), "zone1", d.ID); err != nil {
		t.Fatal(err)
	}
	before := removalsOf(t, r, d.ID)
	clk.advance(2 * time.Hour)
	rev := revocationOf(t, a, d.ID, now)
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &rev}); err != nil {
		t.Fatal(err)
	}
	if n := removalsOf(t, r, d.ID); n != before {
		t.Fatalf("%d removal entries after an expired copy's revocation, want %d", n, before)
	}
}
