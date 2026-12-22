package master

import (
	"context"
	"errors"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A decision against an allowlisted address costs the sender trust once per penalty interval (ADR-0022).
func TestAllowlistHitPenalizesSenderOncePerWindow(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	target := "91.198.174.20/32"
	if _, err := r.m.SetAllowlist(ctx, admin(), "global", []string{target}, "test"); err != nil {
		t.Fatal(err)
	}
	hit := func() {
		t.Helper()
		d := blockDecision(t, a, clk.Now().UnixMilli(), target)
		if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
			t.Fatal(err)
		}
		if stored(t, r, d.ID) {
			t.Fatal("a decision against an allowlisted address was stored")
		}
	}
	hit()
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.9) {
		t.Fatalf("trust after the first hit = %v, want 0.9", got)
	}
	hit()
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.9) {
		t.Fatalf("trust after a second hit in the window = %v, want still 0.9", got)
	}
	clk.t = clk.t.Add(peer.PenaltyIntervalMs * time.Millisecond)
	hit()
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.8) {
		t.Fatalf("trust after the window = %v, want 0.8", got)
	}
}

// A changed own allowlist withdraws or cuts blocks of the peer, and costs the peer nothing.
func TestOwnAllowlistChangeCostsPeerNothing(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.30/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if !r.active(d.ID) {
		t.Fatal("the peer decision was not adopted")
	}
	if _, err := r.m.SetAllowlist(ctx, admin(), "global", []string{"91.198.174.0/24"}, "test"); err != nil {
		t.Fatal(err)
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 1) {
		t.Fatalf("trust after an own allowlist change = %v, want 1", got)
	}
}

// Removing a peer decision as administrator costs the master that delivered it (ADR-0012).
func TestAdminRemovalPenalizesDeliveringPeer(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.31/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	adopted, err := r.m.st.ActiveByID(ctx, d.ID)
	if err != nil || len(adopted) != 1 {
		t.Fatalf("adopted decision: %d, %v", len(adopted), err)
	}
	if err := r.m.peerDecisionRemoved(ctx, "zone1", adopted[0]); err != nil {
		t.Fatal(err)
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.9) {
		t.Fatalf("trust after the administrator removed its decision = %v, want 0.9", got)
	}
}

// An own block that covers a peer decision confirms it: the delivering master gains trust, once per decision.
func TestOwnConfirmationRaisesTrustOnce(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	if _, err := r.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Trust: ptrFloat(0.5)}); err != nil {
		t.Fatal(err)
	}
	target := "91.198.174.40/32"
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
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.52) {
		t.Fatalf("trust after two deliveries of one confirmed decision = %v, want 0.52", got)
	}
}

func ptrFloat(v float64) *float64 { return &v }

// A flood of invalid messages costs one penalty, and then the peer is in cooldown (ADR-0022).
func TestFloodCostsOnePenaltyAndCooldown(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	p, err := r.m.st.Peer(ctx, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	var flood []wire.PeerMessage
	for range peer.AbuseThreshold + 10 {
		d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.50/32")
		s, err := r.m.keys.Sign(sign.ContextDecision, d) // not the origin's key
		if err != nil {
			t.Fatal(err)
		}
		s.KeyID = p.KeyID
		flood = append(flood, wire.PeerMessage{Decision: &wire.RelayedDecision{Origin: s}})
	}
	if err := deliver(r, "alpha", flood...); !errors.Is(err, peer.ErrRetry) {
		t.Fatalf("flood batch: %v, want ErrRetry", err)
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.9) {
		t.Fatalf("trust after the flood = %v, want one penalty (0.9)", got)
	}
	good := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.51/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, good))); !errors.Is(err, peer.ErrRetry) {
		t.Fatalf("message during cooldown: %v, want ErrRetry", err)
	}
	if stored(t, r, good.ID) {
		t.Fatal("a message during cooldown was processed")
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.9) {
		t.Fatalf("trust during cooldown = %v, want no further penalty", got)
	}
}

// A message whose origin key is unknown is not the sender's fault; a broken chain of pinned masters is.
func TestUnknownOriginIsNotCountedButBrokenChainIs(t *testing.T) {
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	stranger := newFedNode(t, "stranger", false)
	addPeer(t, r, a, "apply", recvAccept)

	unknown := blockDecision(t, stranger, clk.Now().UnixMilli(), "91.198.174.60/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, stranger, unknown, a))); err != nil {
		t.Fatal(err)
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 1) {
		t.Fatalf("trust after an unknown origin = %v, want 1 (not counted)", got)
	}

	broken := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.61/32")
	rd := signedDecision(t, a, broken)
	h, err := peer.SignHop(a.m.keys, []byte("not the payload"), "alpha")
	if err != nil {
		t.Fatal(err)
	}
	rd.Hops = []wire.Signed{h}
	if err := deliver(r, "alpha", decMsg(rd)); err != nil {
		t.Fatal(err)
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.9) {
		t.Fatalf("trust after a broken chain = %v, want 0.9 (counted)", got)
	}
}

// A revocation before the decision leaves a tombstone, so the late decision is refused.
func TestRevocationBeforeDecisionLeavesTombstone(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.70/32")
	rev := revocationOf(t, a, d.ID, clk.Now().UnixMilli())
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &rev}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := r.m.st.Tombstone(ctx, d.ID); err != nil || !ok {
		t.Fatalf("tombstone after the revocation: %v, %v", ok, err)
	}
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if stored(t, r, d.ID) {
		t.Fatal("a decision revoked before it arrived was adopted")
	}
}

// Each store step of a revocation may fail; the repeat completes the withdrawal and the tombstone stays.
func TestRevocationStepFailuresAreRepeated(t *testing.T) {
	for _, step := range []string{"ActiveByID", "PutTombstone", "DeleteReports", "WithdrawPeerDecision"} {
		t.Run(step, func(t *testing.T) {
			ctx := context.Background()
			r, clk := recvNode(t, "recv")
			a := newFedNode(t, "alpha", false)
			addPeer(t, r, a, "apply", recvAccept)
			d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.80/32")
			if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
				t.Fatal(err)
			}
			rev := revocationOf(t, a, d.ID, clk.Now().UnixMilli())
			orig := r.m.st
			r.m.st = &storeStep{Store: orig, step: step}
			if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &rev}); err == nil {
				t.Fatalf("the revocation succeeded although %s failed", step)
			}
			r.m.st = orig
			if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &rev}); err != nil {
				t.Fatalf("repeat of the revocation: %v", err)
			}
			if r.active(d.ID) {
				t.Fatal("the revoked decision is still active")
			}
			if _, ok, err := r.m.st.Tombstone(ctx, d.ID); err != nil || !ok {
				t.Fatalf("tombstone: %v, %v", ok, err)
			}
		})
	}
}

// A block withdrawn by a revocation does not come back when a later allowlist change cuts its range.
func TestWithdrawnBlockDoesNotReturnInLaterCut(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.90/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	rev := revocationOf(t, a, d.ID, clk.Now().UnixMilli())
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &rev}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.m.SetAllowlist(ctx, admin(), "global", []string{"91.198.174.0/24"}, "test"); err != nil {
		t.Fatal(err)
	}
	if active, err := r.m.st.ActiveFrom(ctx, "alpha"); err != nil || len(active) != 0 {
		t.Fatalf("active decisions of alpha after the cut: %v, %v", active, err)
	}
	if r.active(d.ID) {
		t.Fatal("a withdrawn block came back in a later cut")
	}
}

// Only refusals that are the sender's fault cost trust: client, allowlist, network and peer hits, not built-in or
// own addresses (ADR-0022).
func TestShieldPenaltyClassification(t *testing.T) {
	for reason, want := range map[string]bool{
		ReasonClient: true, ReasonAllowlist: true, ReasonKnownService: true, ReasonAdminNetwork: true,
		ReasonPeer: true, ReasonManualAllow: true, ReasonBuiltin: false, ReasonOwnAddress: false,
	} {
		if got := shieldPenalized(reason); got != want {
			t.Errorf("shieldPenalized(%s) = %v, want %v", reason, got, want)
		}
	}
}

// A refused message is counted per peer and reason in the peer view (decision_results).
func TestRefusedMessagesAreCountedInPeerView(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	p, err := r.m.st.Peer(ctx, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.230/32")
	s, err := r.m.keys.Sign(sign.ContextDecision, d) // not the origin's key
	if err != nil {
		t.Fatal(err)
	}
	s.KeyID = p.KeyID
	if err := deliver(r, "alpha", wire.PeerMessage{Decision: &wire.RelayedDecision{Origin: s}}); err != nil {
		t.Fatal(err)
	}
	view, err := r.m.PeerInfo(ctx, admin(), "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if got := view.DecisionResult[string(peer.ReasonBadSignature)]; got != 1 {
		t.Fatalf("decision_results[%s] = %d, want 1", peer.ReasonBadSignature, got)
	}
}
