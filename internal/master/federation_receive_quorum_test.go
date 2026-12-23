package master

import (
	"context"
	"errors"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
)

// A source over its limit is refused both when a decision enters the quorum and when it is adopted (ADR-0022).
func TestSourceLimitRefusesOnCollectionAndAdoption(t *testing.T) {
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	now := clk.Now().UnixMilli()

	r.m.fed.sources["alpha"] = &sourceCount{start: now, n: sourceMaxNewPerHour}
	d := blockDecision(t, a, now, "91.198.174.100/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if stored(t, r, d.ID) || votes(t, r, d.Target) != 0 {
		t.Fatal("a decision over the source limit entered the quorum")
	}

	r.m.fed.sources["alpha"].n = 0
	adopt := blockDecision(t, a, now, "91.198.174.101/32")
	rd := relayed(t, a, adopt)
	b, err := peer.EncodeRelay(rd)
	if err != nil {
		t.Fatal(err)
	}
	p, err := r.m.st.Peer(context.Background(), "alpha")
	if err != nil {
		t.Fatal(err)
	}
	r.m.fed.sources["alpha"].n = sourceMaxNewPerHour
	r.m.decide.Lock()
	err = r.m.adoptLocked(context.Background(), "zone1", adopt, p, b, "peer_quorum")
	r.m.decide.Unlock()
	var rej *peer.Rejected
	if !errors.As(err, &rej) || rej.Reason != peer.ReasonSourceLimit {
		t.Fatalf("adoption over the source limit: %v, want %s", err, peer.ReasonSourceLimit)
	}
	if stored(t, r, adopt.ID) {
		t.Fatal("a decision over the source limit was adopted")
	}
}

// A vote that waits for quorum is not adopted once its target is allowlisted (ADR-0016, ADR-0022).
func TestPendingVoteNotAdoptedOnceTargetAllowlisted(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	addPeer(t, r, a, "apply", recvAccept)
	addPeer(t, r, b, "apply", recvAccept)
	setZoneKPeer(t, r, 2)
	now := clk.Now().UnixMilli()
	target := "91.198.174.110/32"

	d := blockDecision(t, a, now, target)
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if stored(t, r, d.ID) || votes(t, r, d.Target) != 1 {
		t.Fatalf("first vote: stored=%v votes=%d, want a pending vote", stored(t, r, d.ID), votes(t, r, d.Target))
	}
	if _, err := r.m.SetAllowlist(ctx, admin(), "global", []string{target}, "test"); err != nil {
		t.Fatal(err)
	}
	second := blockDecision(t, b, now, target)
	if err := deliver(r, "beta", decMsg(relayed(t, b, second))); err != nil {
		t.Fatal(err)
	}
	if stored(t, r, d.ID) || stored(t, r, second.ID) {
		t.Fatal("a pending vote was adopted after its target was allowlisted")
	}

	// The adoption path checks the protection on its own, too.
	p, err := r.m.st.Peer(ctx, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	rd, err := peer.EncodeRelay(relayed(t, a, d))
	if err != nil {
		t.Fatal(err)
	}
	r.m.decide.Lock()
	err = r.m.adoptLocked(ctx, "zone1", d, p, rd, "peer_quorum")
	r.m.decide.Unlock()
	if err == nil {
		t.Fatal("adoption of an allowlisted target was accepted")
	}
	if stored(t, r, d.ID) {
		t.Fatal("adoption stored an allowlisted target")
	}
}

// Masters of one operator are one vote, also when they relay the same decision (ADR-0012).
func TestSameOperatorCountsOnce(t *testing.T) {
	for _, tc := range []struct {
		name   string
		opB    string
		adopts bool
	}{
		{"same operator", "op-a", false},
		{"different operators", "op-b", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, clk := recvNode(t, "recv")
			a := newFedNode(t, "alpha", false)
			b := newFedNode(t, "beta", false)
			a.cfg.OperatorID = "op-a"
			b.cfg.OperatorID = tc.opB
			addPeer(t, r, a, "apply", recvAccept)
			addPeer(t, r, b, "apply", recvAccept)
			setZoneKPeer(t, r, 2)

			now := clk.Now().UnixMilli()
			d := blockDecision(t, a, now, "91.198.174.120/32")
			if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
				t.Fatal(err)
			}
			// Each master makes its own decision with its own ID: the quorum must not depend on a shared ID.
			second := blockDecision(t, b, now, "91.198.174.120/32")
			if err := deliver(r, "beta", decMsg(relayed(t, b, second))); err != nil {
				t.Fatal(err)
			}
			if got := stored(t, r, d.ID) || stored(t, r, second.ID); got != tc.adopts {
				t.Fatalf("adopted = %v, want %v", got, tc.adopts)
			}
		})
	}
}

// A peer that is cut off after its vote does not help to reach the quorum any more.
func TestVotesOfACutOffPeerDoNotCount(t *testing.T) {
	no, observe := false, "observe"
	for name, cut := range map[string]func(t *testing.T, r *fedNode) error{
		"still a peer": func(*testing.T, *fedNode) error { return nil },
		"disabled": func(t *testing.T, r *fedNode) error {
			_, err := r.m.UpdatePeer(t.Context(), admin(), "alpha", PeerChange{Enabled: &no})
			return err
		},
		"only observed": func(t *testing.T, r *fedNode) error {
			_, err := r.m.UpdatePeer(t.Context(), admin(), "alpha", PeerChange{Receive: &observe})
			return err
		},
		"removed": func(t *testing.T, r *fedNode) error {
			return r.m.RemovePeer(t.Context(), admin(), "alpha", false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, clk := recvNode(t, "recv")
			a, b := newFedNode(t, "alpha", false), newFedNode(t, "beta", false)
			a.cfg.OperatorID, b.cfg.OperatorID = "op-a", "op-b"
			addPeer(t, r, a, "apply", recvAccept)
			addPeer(t, r, b, "apply", recvAccept)
			setZoneKPeer(t, r, 2)
			now := clk.Now().UnixMilli()
			first := blockDecision(t, a, now, "91.198.174.125/32")
			if err := deliver(r, "alpha", decMsg(relayed(t, a, first))); err != nil {
				t.Fatal(err)
			}
			if err := cut(t, r); err != nil {
				t.Fatal(err)
			}
			second := blockDecision(t, b, now, "91.198.174.125/32")
			if err := deliver(r, "beta", decMsg(relayed(t, b, second))); err != nil {
				t.Fatal(err)
			}
			if got, want := stored(t, r, first.ID) || stored(t, r, second.ID), name == "still a peer"; got != want {
				t.Fatalf("adopted = %v, want %v", got, want)
			}
		})
	}
}

// A single source counts toward the peer quorum only with its weight, never as a voter on its own (ADR-0012).
func TestSingleSourceNeverCountsAlone(t *testing.T) {
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.130/32")
	d.SingleSource = true
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if stored(t, r, d.ID) {
		t.Fatal("a single source alone was adopted")
	}
}

// The vote weight is the lower trust of the sender and the origin: a trusted relay does not lift a weak origin.
func TestVoteWeightIsLowerTrustOfSenderAndOrigin(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	addPeer(t, r, a, "apply", recvAccept)
	addPeer(t, r, b, "apply", recvAccept)
	now := clk.Now().UnixMilli()

	if _, err := r.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Trust: ptrFloat(0.6)}); err != nil {
		t.Fatal(err)
	}
	weak := blockDecision(t, a, now, "91.198.174.140/32")
	if err := deliver(r, "beta", decMsg(relayed(t, a, weak, b))); err != nil {
		t.Fatal(err)
	}
	if stored(t, r, weak.ID) {
		t.Fatal("a weak origin with a trusted relay reached the quorum alone")
	}
	if _, err := r.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Trust: ptrFloat(1)}); err != nil {
		t.Fatal(err)
	}
	strong := blockDecision(t, a, now, "91.198.174.141/32")
	if err := deliver(r, "beta", decMsg(relayed(t, a, strong, b))); err != nil {
		t.Fatal(err)
	}
	if !stored(t, r, strong.ID) {
		t.Fatal("a trusted origin with a trusted relay was not adopted")
	}
}

// Copies of one origin's decision that come by different paths are one vote: the vote is the origin's, not the
// relay's (ADR-0012, dedup independent of the forwarding path).
func TestRelayedCopyOfSameOriginCountsOnce(t *testing.T) {
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	addPeer(t, r, a, "apply", recvAccept)
	addPeer(t, r, b, "apply", recvAccept)
	setZoneKPeer(t, r, 2)

	d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.150/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if err := deliver(r, "beta", decMsg(relayed(t, a, d, b))); err != nil {
		t.Fatal(err)
	}
	if stored(t, r, d.ID) {
		t.Fatal("two copies of one origin's decision reached a quorum of two")
	}
	if got := votes(t, r, d.Target); got != 1 {
		t.Fatalf("votes = %d, want 1", got)
	}
}
