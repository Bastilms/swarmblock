package master

import (
	"context"
	"math"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// An old revocation of a decision this master does not know would only fill the pending tombstones of its sender.
// It is refused without a fault, and no tombstone is stored.
func TestOldRevocationOfUnknownDecisionIsRefusedWithoutPenalty(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	until, err := r.m.maxPeerTTLms(ctx)
	if err != nil {
		t.Fatal(err)
	}
	before, err := r.m.st.Peer(ctx, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	const id = "ffffffffffffffffffffffffffffffff"
	old := revocationOf(t, a, id, clk.Now().UnixMilli()-until-clockSkewMs-1)
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &old}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := r.m.st.Tombstone(ctx, id, "alpha"); ok {
		t.Fatal("an old revocation of an unknown decision stored a tombstone")
	}
	after, err := r.m.st.Peer(ctx, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if after.Trust != before.Trust {
		t.Fatalf("trust %v, was %v: the refusal was counted as a fault", after.Trust, before.Trust)
	}
	view, err := r.m.PeerInfo(ctx, admin(), "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if view.DecisionResult[string(peer.ReasonExpired)] != 1 {
		t.Fatalf("refusals %v, want one expired", view.DecisionResult)
	}
}

// An old revocation of an adopted decision still withdraws it: the age check applies to unknown decisions only.
func TestOldRevocationWithdrawsAnAdoptedDecision(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	until, err := r.m.maxPeerTTLms(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := clk.Now().UnixMilli()
	d := blockDecision(t, a, now, "91.198.174.50/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if !r.active(d.ID) {
		t.Fatal("decision was not adopted")
	}
	old := revocationOf(t, a, d.ID, now-until-clockSkewMs-1)
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &old}); err != nil {
		t.Fatal(err)
	}
	if r.active(d.ID) {
		t.Fatal("old revocation of an adopted decision did not withdraw it")
	}
}

// The revocation time comes from the peer. Negative, zero and the largest value must neither overflow the age check
// nor pass it wrongly: the first two are old and refused, the last is not old and is stored.
func TestRevocationTimeFromPeerDoesNotOverflow(t *testing.T) {
	cases := []struct {
		name   string
		at     int64
		stored bool
	}{
		{"negative", math.MinInt64, false},
		{"zero", 0, false},
		{"largest", math.MaxInt64, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			r, _ := recvNode(t, "recv")
			a := newFedNode(t, "alpha", false)
			addPeer(t, r, a, "apply", recvAccept)
			const id = "ffffffffffffffffffffffffffffffff"
			rev := revocationOf(t, a, id, c.at)
			if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &rev}); err != nil {
				t.Fatal(err)
			}
			if _, ok, _ := r.m.st.Tombstone(ctx, id, "alpha"); ok != c.stored {
				t.Fatalf("tombstone stored %v, want %v", ok, c.stored)
			}
		})
	}
}
