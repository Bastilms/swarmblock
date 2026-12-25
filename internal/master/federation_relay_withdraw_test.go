package master

import (
	"bytes"
	"context"
	"net/netip"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// relayWorld is a receiving master r that pins the origin c and the relay p as peers, and holds a block of c that p
// delivered. A cut block is split into two parts of the block's target; the parts keep the chain of the original.
type relayWorld struct {
	r, c, p *fedNode
	d       wire.Decision
	now     int64
}

func newRelayWorld(t *testing.T, cut bool) relayWorld {
	t.Helper()
	return newWorld(t, cut, false)
}

// newWorld delivers the block from its origin gamma when fromOrigin is set, otherwise from the relay alpha.
func newWorld(t *testing.T, cut, fromOrigin bool) relayWorld {
	t.Helper()
	r, clk := recvNode(t, "recv")
	p := newFedNode(t, "alpha", false)
	c := newFedNode(t, "gamma", false)
	addPeer(t, r, p, "apply", recvAccept)
	addPeer(t, r, c, "apply", recvAccept)
	now := clk.Now().UnixMilli()
	d := blockDecision(t, c, now, "91.198.174.0/24")
	sender, senders := "alpha", []*fedNode{p}
	if fromOrigin {
		sender, senders = "gamma", nil
	}
	if err := deliver(r, sender, decMsg(relayed(t, c, d, senders...))); err != nil {
		t.Fatal(err)
	}
	if !r.active(d.ID) {
		t.Fatal("the relayed decision was not adopted")
	}
	if cut {
		lo, hi := d, d
		lo.ID, lo.Target = newIDOrFail(t), netip.MustParsePrefix("91.198.174.0/25")
		hi.ID, hi.Target = newIDOrFail(t), netip.MustParsePrefix("91.198.174.128/25")
		if _, err := r.m.st.ReplaceDecision(context.Background(), "zone1", d.ID, []wire.Decision{lo, hi}, now,
			nil); err != nil {
			t.Fatal(err)
		}
		if !r.active(d.ID) {
			t.Fatal("the parts of the cut block are not active")
		}
	}
	return relayWorld{r: r, c: c, p: p, d: d, now: now}
}

// relayWithdrawals are the ways in which the relay alpha makes its delivery go away (ADR-0023 findings).
var relayWithdrawals = []struct {
	name string
	do   func(t *testing.T, w relayWorld)
	// back restores the relay so that its delivery can be made again; nil if it cannot come back.
	back func(t *testing.T, w relayWorld)
}{
	{"empty resync", func(t *testing.T, w relayWorld) { emptyResync(t, w.r, "alpha") },
		func(t *testing.T, w relayWorld) {}},
	{"disabled",
		func(t *testing.T, w relayWorld) {
			updatePeerOrFail(t, w.r, "alpha", PeerChange{Enabled: ptrBool(false)})
		},
		func(t *testing.T, w relayWorld) {
			updatePeerOrFail(t, w.r, "alpha", PeerChange{Enabled: ptrBool(true)})
		}},
	{"left apply",
		func(t *testing.T, w relayWorld) {
			updatePeerOrFail(t, w.r, "alpha", PeerChange{Receive: ptrString("observe")})
		},
		func(t *testing.T, w relayWorld) {
			updatePeerOrFail(t, w.r, "alpha", PeerChange{Receive: ptrString("apply")})
		}},
	{"removed", func(t *testing.T, w relayWorld) {
		if err := w.r.m.RemovePeer(context.Background(), admin(), "alpha", false); err != nil {
			t.Fatal(err)
		}
	}, nil},
}

// TestRelayWithdrawalDoesNotBlockTheDecision: a decision that the relay withdrew is adopted again when the origin or
// the relay delivers it again.
func TestRelayWithdrawalDoesNotBlockTheDecision(t *testing.T) {
	for _, cut := range []bool{false, true} {
		shape := map[bool]string{false: "whole", true: "cut"}[cut]
		for _, w := range relayWithdrawals {
			t.Run(shape+", "+w.name+", origin delivers again", func(t *testing.T) {
				world := newRelayWorld(t, cut)
				w.do(t, world)
				if world.r.active(world.d.ID) {
					t.Fatal("the decision is still active after the relay withdrew it")
				}
				if err := deliver(world.r, "gamma", decMsg(relayed(t, world.c, world.d))); err != nil {
					t.Fatal(err)
				}
				if !world.r.active(world.d.ID) {
					t.Fatal("the origin's own delivery did not bring the decision back")
				}
			})
			if w.back == nil {
				continue
			}
			t.Run(shape+", "+w.name+", relay delivers again", func(t *testing.T) {
				world := newRelayWorld(t, cut)
				w.do(t, world)
				w.back(t, world)
				if err := deliver(world.r, "alpha", decMsg(relayed(t, world.c, world.d, world.p))); err != nil {
					t.Fatal(err)
				}
				if !world.r.active(world.d.ID) {
					t.Fatal("the relay's delivery after it was enabled again did not bring the decision back")
				}
			})
		}
	}
}

// TestFinalWithdrawalsStayFinal: an administrator removal, a revocation by the origin and the operator's withdrawal of
// all decisions of the peer are final: the origin's delivery afterwards does not bring the decision back.
func TestFinalWithdrawalsStayFinal(t *testing.T) {
	cases := []struct {
		name  string
		final func(t *testing.T, w relayWorld)
	}{
		{"administrator removal", func(t *testing.T, w relayWorld) {
			for _, d := range activeWithID(t, w) {
				if err := w.r.m.RemoveDecision(context.Background(), operator(), "zone1", d.ID); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"revocation by the origin", func(t *testing.T, w relayWorld) {
			rev := revocationOf(t, w.c, w.d.ID, w.now)
			if err := deliver(w.r, "gamma", wire.PeerMessage{Revocation: &rev}); err != nil {
				t.Fatal(err)
			}
		}},
		{"operator withdraws the peer", func(t *testing.T, w relayWorld) {
			if _, err := w.r.m.WithdrawPeer(context.Background(), admin(), "alpha"); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, cut := range []bool{false, true} {
		shape := map[bool]string{false: "whole", true: "cut"}[cut]
		for _, c := range cases {
			t.Run(shape+", "+c.name, func(t *testing.T) {
				world := newRelayWorld(t, cut)
				c.final(t, world)
				if world.r.active(world.d.ID) {
					t.Fatalf("%s left the decision active", c.name)
				}
				if err := deliver(world.r, "gamma", decMsg(relayed(t, world.c, world.d))); err != nil {
					t.Fatal(err)
				}
				if world.r.active(world.d.ID) {
					t.Fatalf("the origin's delivery after %s brought the decision back", c.name)
				}
			})
		}
	}
}

// TestReadoptedDecisionIsForwardedAndRevoked: a decision adopted again after a relay withdrawal goes on to the peers
// with the origin's original signature, and the origin's revocation removes it there.
func TestReadoptedDecisionIsForwardedAndRevoked(t *testing.T) {
	world := newRelayWorld(t, false)
	delta := newFedNode(t, "delta", false)
	// Adopted decisions are relayed only when the forward policy says so (only_local defaults to true).
	world.r.peer(delta, "none", `{"only_local":false}`)
	updatePeerOrFail(t, world.r, "alpha", PeerChange{Enabled: ptrBool(false)})
	direct := relayed(t, world.c, world.d)
	if err := deliver(world.r, "gamma", decMsg(direct)); err != nil {
		t.Fatal(err)
	}
	if !world.r.active(world.d.ID) {
		t.Fatal("the origin's delivery did not adopt the decision again")
	}
	forwarded := false
	for _, msg := range sentTo(t, world.r, "delta") {
		if msg.Decision != nil && bytes.Equal(msg.Decision.Origin.Ed25519, direct.Origin.Ed25519) &&
			bytes.Equal(msg.Decision.Origin.MLDSA65, direct.Origin.MLDSA65) {
			forwarded = true
		}
	}
	if !forwarded {
		t.Fatal("the re-adopted decision was not forwarded with the origin's signature")
	}
	rev := revocationOf(t, world.c, world.d.ID, world.now)
	if err := deliver(world.r, "gamma", wire.PeerMessage{Revocation: &rev}); err != nil {
		t.Fatal(err)
	}
	if world.r.active(world.d.ID) {
		t.Fatal("the origin's revocation did not remove the re-adopted decision")
	}
	revoked := false
	for _, msg := range sentTo(t, world.r, "delta") {
		if msg.Revocation != nil {
			revoked = true
		}
	}
	if !revoked {
		t.Fatal("the revocation of the re-adopted decision was not forwarded to delta")
	}
}

// activeWithID returns the active decisions with the origin's ID: the block or its parts.
func activeWithID(t *testing.T, w relayWorld) []wire.Decision {
	t.Helper()
	ds, err := w.r.m.st.ActiveByID(context.Background(), w.d.ID)
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

// emptyResync runs a resync from the peer whose listing names no decision.
func emptyResync(t *testing.T, r *fedNode, from string) {
	t.Helper()
	ctx := context.Background()
	if err := r.m.receiveBatch(ctx, from, wire.PeerBatch{Resync: &wire.Resync{Run: "run-empty"}}); err != nil {
		t.Fatal(err)
	}
	if err := r.m.receiveBatch(ctx, from, wire.PeerBatch{Resync: &wire.Resync{Run: "run-empty", End: true}}); err != nil {
		t.Fatal(err)
	}
}

func updatePeerOrFail(t *testing.T, r *fedNode, id string, ch PeerChange) {
	t.Helper()
	if _, err := r.m.UpdatePeer(context.Background(), admin(), id, ch); err != nil {
		t.Fatal(err)
	}
}

// TestAdministratorRemovedPartStaysRemovedAfterRelayWithdrawal: a part the administrator removed does not come back
// when the relay withdraws the other part and the origin delivers the block again.
func TestAdministratorRemovedPartStaysRemovedAfterRelayWithdrawal(t *testing.T) {
	world := newRelayWorld(t, true)
	// The removal lowers the trust of both masters, and so the weight of the origin's vote. A quorum of one vote of
	// weight 1 keeps the outcome to the marking of the chains.
	setZonePeerQuorum(t, world.r, 1, 0.5)
	parts := activeWithID(t, world)
	if len(parts) != 2 {
		t.Fatalf("the cut block has %d active parts, want 2", len(parts))
	}
	if err := world.r.m.RemoveDecision(context.Background(), operator(), "zone1", parts[0].ID); err != nil {
		t.Fatal(err)
	}
	emptyResync(t, world.r, "alpha")
	if world.r.active(world.d.ID) {
		t.Fatal("the relay's withdrawal left a part active")
	}
	if err := deliver(world.r, "gamma", decMsg(relayed(t, world.c, world.d))); err != nil {
		t.Fatal(err)
	}
	if world.r.active(world.d.ID) {
		t.Fatal("the origin's delivery brought back a block with a part the administrator removed")
	}
}

// TestBlockWithdrawnByRelayComesBackAfterSecondCut: the relay withdraws every part of a block that was cut twice, and
// the origin's delivery brings the block back.
func TestBlockWithdrawnByRelayComesBackAfterSecondCut(t *testing.T) {
	world := newRelayWorld(t, true)
	part := activeWithID(t, world)[0]
	again := part
	again.ID = newIDOrFail(t)
	if _, err := world.r.m.st.ReplaceDecision(context.Background(), "zone1", part.ID, []wire.Decision{again},
		world.now+1, nil); err != nil {
		t.Fatal(err)
	}
	emptyResync(t, world.r, "alpha")
	if world.r.active(world.d.ID) {
		t.Fatal("the relay's withdrawal left a part active")
	}
	if err := deliver(world.r, "gamma", decMsg(relayed(t, world.c, world.d))); err != nil {
		t.Fatal(err)
	}
	if !world.r.active(world.d.ID) {
		t.Fatal("the origin's delivery did not bring back the block after its parts were withdrawn by the relay")
	}
}

// setZonePeerQuorum sets the number of strong peer votes and the weight sum that adopt a peer decision in zone1.
func setZonePeerQuorum(t *testing.T, r *fedNode, k uint32, sum float64) {
	t.Helper()
	pol := scoring.DefaultPolicy()
	pol.Peer.KPeer, pol.Peer.TPeer = k, sum
	if err := r.m.SetZonePolicy(context.Background(), admin(), "zone1", pol); err != nil {
		t.Fatal(err)
	}
}

// TestOriginRemovalStaysFinalAfterResync: the origin's own resync omits its block, so the block stays removed; the
// relay's delivery of the old signed block does not bring it back.
func TestOriginRemovalStaysFinalAfterResync(t *testing.T) {
	world := newWorld(t, false, true)
	setZonePeerQuorum(t, world.r, 1, 0.5)
	emptyResync(t, world.r, "gamma")
	if world.r.active(world.d.ID) {
		t.Fatal("the origin's resync left the block active")
	}
	if err := deliver(world.r, "alpha", decMsg(relayed(t, world.c, world.d, world.p))); err != nil {
		t.Fatal(err)
	}
	if world.r.active(world.d.ID) {
		t.Fatal("the relay's delivery brought back a block the origin's resync had removed")
	}
}

// TestOriginResyncOmissionStaysFinalForCutBlock: the origin's resync omits a cut block, so all its parts stay removed
// when the relay delivers the block again.
func TestOriginResyncOmissionStaysFinalForCutBlock(t *testing.T) {
	world := newWorld(t, true, true)
	setZonePeerQuorum(t, world.r, 1, 0.5)
	emptyResync(t, world.r, "gamma")
	if ds := activeWithID(t, world); len(ds) != 0 {
		t.Fatalf("the origin's resync left %d parts active", len(ds))
	}
	if err := deliver(world.r, "alpha", decMsg(relayed(t, world.c, world.d, world.p))); err != nil {
		t.Fatal(err)
	}
	if ds := activeWithID(t, world); len(ds) != 0 {
		t.Fatalf("the relay's delivery brought back %d parts the origin's resync had removed", len(ds))
	}
}
