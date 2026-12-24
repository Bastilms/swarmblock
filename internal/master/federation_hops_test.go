package master

import (
	"context"
	"encoding/json"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A stored vote counts only while every master that relayed it is still an enabled peer: a vote whose chain has a
// hop from a disabled or removed peer is dropped when the quorum is read, as the chain check drops such a message on
// arrival. An unparsable relay does not count.
func TestVotesWithAHopFromADisabledOrRemovedPeerDoNotCount(t *testing.T) {
	ctx := context.Background()
	r, _ := recvNode(t, "recv")
	alpha := newFedNode(t, "alpha", false)
	beta := newFedNode(t, "beta", false)
	gamma := newFedNode(t, "gamma", false)
	addPeer(t, r, alpha, "apply", recvAccept)
	addPeer(t, r, beta, "apply", recvAccept)
	addPeer(t, r, gamma, "apply", recvAccept)
	betaRow, err := r.m.st.Peer(ctx, "beta")
	if err != nil {
		t.Fatal(err)
	}
	// The vote is delivered by alpha and originates from gamma, and its chain has one hop, signed by beta.
	viaBeta := func() []byte {
		b, err := json.Marshal(wire.RelayedDecision{Hops: []wire.Signed{{KeyID: betaRow.KeyID}}})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}()
	vote := store.Report{Zone: "zone1", Sender: "alpha", Origin: "gamma", Relay: viaBeta}
	counted := func(t *testing.T) int {
		t.Helper()
		out, err := r.m.countedVotes(ctx, []store.Report{vote})
		if err != nil {
			t.Fatal(err)
		}
		return len(out)
	}

	if n := counted(t); n != 1 {
		t.Fatalf("vote with an enabled hop: %d counted, want 1", n)
	}
	if _, err := r.m.UpdatePeer(ctx, admin(), "beta", PeerChange{Enabled: ptrBool(false)}); err != nil {
		t.Fatal(err)
	}
	if n := counted(t); n != 0 {
		t.Fatalf("vote with a hop from a disabled peer: %d counted, want 0", n)
	}
	if _, err := r.m.UpdatePeer(ctx, admin(), "beta", PeerChange{Enabled: ptrBool(true)}); err != nil {
		t.Fatal(err)
	}
	if n := counted(t); n != 1 {
		t.Fatalf("vote after the hop peer was enabled again: %d counted, want 1", n)
	}
	if err := r.m.RemovePeer(ctx, admin(), "beta", true); err != nil {
		t.Fatal(err)
	}
	if n := counted(t); n != 0 {
		t.Fatalf("vote with a hop from a removed peer: %d counted, want 0", n)
	}

	unparsable := store.Report{Zone: "zone1", Sender: "alpha", Origin: "gamma", Relay: []byte("not json")}
	out, err := r.m.countedVotes(ctx, []store.Report{unparsable})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 0 {
		t.Fatalf("vote with an unparsable relay: %d counted, want 0", len(out))
	}
}
