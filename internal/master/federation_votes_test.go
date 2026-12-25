package master

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// blockFor is a shareable block of origin for target that lives ttl from nowMs.
func blockFor(t *testing.T, origin *fedNode, nowMs int64, target string, ttl time.Duration) wire.Decision {
	t.Helper()
	d := blockDecision(t, origin, nowMs, target)
	d.ExpiresAtMs = nowMs + ttl.Milliseconds()
	return d
}

// adoptedAt reports whether the zone of r lists a decision with the ID among its active blocks.
func adoptedAt(t *testing.T, r *fedNode, id string) bool {
	t.Helper()
	ds, err := r.m.activeDecisions(context.Background(), "zone1", wire.Block)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range ds {
		if d.ID == id {
			return true
		}
	}
	return false
}

// Two masters that report one target with their own decision IDs, over the real connection, reach the quorum of two.
// The third master adopts only after the second report, and its client list then contains the block.
func TestQuorumOfTwoMastersOverTheConnection(t *testing.T) {
	const target = "91.198.174.7/32"
	a := newFedNode(t, "alpha", true)
	g := newFedNode(t, "gamma", true)
	b := newFedNode(t, "beta", true)
	a.peer(b, "none", "{}")
	g.peer(b, "none", "{}")
	b.peer(a, "apply", "{}")
	b.peer(g, "apply", "{}")
	setZoneKPeer(t, b, 2)
	a.start(listenAgain(t, a.addr))
	g.start(listenAgain(t, g.addr))
	b.start(listenAgain(t, b.addr))

	ida := a.share(target)
	fedWait(t, "beta holds alpha's vote", func() bool { return votes(t, b, netip.MustParsePrefix(target)) == 1 })
	if b.active(ida) {
		t.Fatal("one vote reached the quorum of two")
	}
	idg := g.share(target)
	fedWait(t, "beta adopts the block", func() bool { return b.active(ida) || b.active(idg) })
	adopted := 0
	for _, id := range []string{ida, idg} {
		if b.active(id) {
			adopted++
			if !adoptedAt(t, b, id) {
				t.Fatalf("adopted block %s is not in the client list", id)
			}
		}
	}
	if adopted != 1 {
		t.Fatalf("%d blocks adopted for one target, want one", adopted)
	}
	// The votes are cleared right after the adoption, in a transaction of its own.
	fedWait(t, "the votes are cleared", func() bool { return votes(t, b, netip.MustParsePrefix(target)) == 0 })
}

// Votes count only within the zone window: a vote seen before it does not join a new one.
func TestVoteOutsideWindowDoesNotCount(t *testing.T) {
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	addPeer(t, r, a, "apply", recvAccept)
	addPeer(t, r, b, "apply", recvAccept)
	setZoneKPeer(t, r, 2)
	ttl := 6 * time.Hour

	control := blockFor(t, a, clk.Now().UnixMilli(), "91.198.174.20/32", ttl)
	if err := deliver(r, "alpha", decMsg(relayed(t, a, control))); err != nil {
		t.Fatal(err)
	}
	controlPeer := blockFor(t, b, clk.Now().UnixMilli(), "91.198.174.20/32", ttl)
	if err := deliver(r, "beta", decMsg(relayed(t, b, controlPeer))); err != nil {
		t.Fatal(err)
	}
	if !stored(t, r, controlPeer.ID) && !stored(t, r, control.ID) {
		t.Fatal("control: two votes inside the window did not reach the quorum")
	}

	target := "91.198.174.21/32"
	old := blockFor(t, a, clk.Now().UnixMilli(), target, ttl)
	if err := deliver(r, "alpha", decMsg(relayed(t, a, old))); err != nil {
		t.Fatal(err)
	}
	clk.t = clk.t.Add(2 * time.Hour) // beyond the one hour window of the zone
	fresh := blockFor(t, b, clk.Now().UnixMilli(), target, ttl)
	if err := deliver(r, "beta", decMsg(relayed(t, b, fresh))); err != nil {
		t.Fatal(err)
	}
	if stored(t, r, old.ID) || stored(t, r, fresh.ID) {
		t.Fatal("a vote outside the window counted towards the quorum")
	}
}

// A stale vote does not count when its voter votes again: the insertion of a vote drops the stale votes of the zone,
// but a replacement does not, so the window must be checked when the quorum is read.
func TestStaleVoteDoesNotCountWhenItsVoterVotesAgain(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	addPeer(t, r, a, "apply", recvAccept)
	addPeer(t, r, b, "apply", recvAccept)
	setZoneKPeer(t, r, 2)
	setTrust := func(id string, v float64) {
		if _, err := r.m.UpdatePeer(ctx, admin(), id, PeerChange{Trust: ptrFloat(v)}); err != nil {
			t.Fatal(err)
		}
	}
	setTrust("alpha", 0.3)
	target := netip.MustParsePrefix("91.198.174.45/32")
	now := clk.Now().UnixMilli()
	first := blockFor(t, a, now, target.String(), 6*time.Hour)
	if err := deliver(r, "alpha", decMsg(relayed(t, a, first))); err != nil {
		t.Fatal(err)
	}
	setTrust("beta", 0.5)
	old := blockFor(t, b, now, target.String(), 6*time.Hour)
	if err := deliver(r, "beta", decMsg(relayed(t, b, old))); err != nil {
		t.Fatal(err)
	}
	if stored(t, r, first.ID) || stored(t, r, old.ID) {
		t.Fatal("the first two votes weigh 0.8 and must stay pending")
	}
	// Beta's vote is now outside the window; alpha's new vote alone is 0.5, so the sum 1.0 of the old votes must not
	// count.
	setTrust("alpha", 0.5)
	clk.t = clk.t.Add(2 * time.Hour)
	second := blockFor(t, a, clk.Now().UnixMilli(), target.String(), 6*time.Hour)
	if err := deliver(r, "alpha", decMsg(relayed(t, a, second))); err != nil {
		t.Fatal(err)
	}
	if stored(t, r, second.ID) || stored(t, r, old.ID) {
		t.Fatal("a vote outside the window counted towards the quorum")
	}
}

// A revocation removes the vote of its own decision, and no other: a newer vote of the same voter stays.
func TestRevocationRemovesExactlyItsVote(t *testing.T) {
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	addPeer(t, r, a, "apply", recvAccept)
	addPeer(t, r, b, "apply", recvAccept)
	setZoneKPeer(t, r, 2)
	now := clk.Now().UnixMilli()
	target := netip.MustParsePrefix("91.198.174.30/32")

	first := blockFor(t, a, now, target.String(), time.Hour)
	if err := deliver(r, "alpha", decMsg(relayed(t, a, first))); err != nil {
		t.Fatal(err)
	}
	// Alpha's next decision for the target replaces its vote, so the first decision has no vote left.
	second := blockFor(t, a, now, target.String(), time.Hour)
	if err := deliver(r, "alpha", decMsg(relayed(t, a, second))); err != nil {
		t.Fatal(err)
	}
	rev := revocationOf(t, a, first.ID, now)
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &rev}); err != nil {
		t.Fatal(err)
	}
	if got := votes(t, r, target); got != 1 {
		t.Fatalf("votes after revoking the replaced decision = %d, want the newer vote kept", got)
	}
	rev2 := revocationOf(t, a, second.ID, now)
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &rev2}); err != nil {
		t.Fatal(err)
	}
	if got := votes(t, r, target); got != 0 {
		t.Fatalf("votes after revoking the vote's own decision = %d, want 0", got)
	}
	third := blockFor(t, b, now, target.String(), time.Hour)
	if err := deliver(r, "beta", decMsg(relayed(t, b, third))); err != nil {
		t.Fatal(err)
	}
	if stored(t, r, third.ID) {
		t.Fatal("a revoked vote still counted towards the quorum")
	}
}

// Forged and mismatching revocations are refused and leave the votes as they are.
func TestForgedAndMismatchingRevocationsKeepVotes(t *testing.T) {
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	addPeer(t, r, a, "apply", recvAccept)
	addPeer(t, r, b, "apply", recvAccept)
	setZoneKPeer(t, r, 2)
	now := clk.Now().UnixMilli()
	target := netip.MustParsePrefix("91.198.174.40/32")
	d := blockFor(t, a, now, target.String(), time.Hour)
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}

	// Signed by beta but presented under alpha's key ID.
	forged := revocationOf(t, b, d.ID, now)
	pa, err := r.m.st.Peer(context.Background(), "alpha")
	if err != nil {
		t.Fatal(err)
	}
	forged.KeyID = pa.KeyID
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &forged}); err != nil {
		t.Fatal(err)
	}
	// Signed by alpha, but naming beta as origin.
	mismatch, err := a.m.keys.Sign(sign.ContextRevocation, wire.Revocation{DecisionID: d.ID,
		Origin: "beta", RevokedAtMs: now, Reason: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &mismatch}); err != nil {
		t.Fatal(err)
	}
	if got := votes(t, r, target); got != 1 {
		t.Fatalf("votes after refused revocations = %d, want 1", got)
	}
	second := blockFor(t, b, now, target.String(), time.Hour)
	if err := deliver(r, "beta", decMsg(relayed(t, b, second))); err != nil {
		t.Fatal(err)
	}
	if !stored(t, r, d.ID) && !stored(t, r, second.ID) {
		t.Fatal("the vote of alpha did not survive the refused revocations")
	}
}

// A flooding peer cannot push out the votes of others: when the zone is full, its oldest vote goes, not the
// vote of the honest peer.
func TestFloodingPeerCannotFillOthersVotes(t *testing.T) {
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	addPeer(t, r, a, "apply", recvAccept)
	addPeer(t, r, b, "apply", recvAccept)
	pol := scoring.DefaultPolicy()
	pol.Peer.KPeer = 2
	pol.Peer.MaxEntries = 3
	if err := r.m.SetZonePolicy(context.Background(), admin(), "zone1", pol); err != nil {
		t.Fatal(err)
	}
	targets := []netip.Prefix{netip.MustParsePrefix("91.198.10.1/32"), netip.MustParsePrefix("91.198.10.2/32"),
		netip.MustParsePrefix("91.198.10.3/32")}
	for _, target := range targets {
		d := blockFor(t, a, clk.Now().UnixMilli(), target.String(), time.Hour)
		if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
			t.Fatal(err)
		}
		clk.t = clk.t.Add(time.Second)
	}
	honest := netip.MustParsePrefix("91.198.10.9/32")
	h := blockFor(t, b, clk.Now().UnixMilli(), honest.String(), time.Hour)
	if err := deliver(r, "beta", decMsg(relayed(t, b, h))); err != nil {
		t.Fatal(err)
	}
	if got := votes(t, r, honest); got != 1 {
		t.Fatalf("the honest vote was refused or displaced: %d votes", got)
	}
	if got := votes(t, r, targets[0]); got != 0 {
		t.Fatalf("the flooder's oldest vote survived a full zone: %d", got)
	}
	if got := votes(t, r, targets[2]); got != 1 {
		t.Fatalf("the flooder's newer vote was displaced too: %d", got)
	}
}

// Quorum adoption takes the strongest vote and adopts its decision with the signed chain of its origin. The votes of
// the target are spent.
func TestQuorumAdoptsStrongestVoteWithItsChain(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	addPeer(t, r, a, "apply", recvAccept)
	addPeer(t, r, b, "apply", recvAccept)
	setZoneKPeer(t, r, 2)
	if _, err := r.m.UpdatePeer(ctx, admin(), "beta", PeerChange{Trust: ptrFloat(0.6)}); err != nil {
		t.Fatal(err)
	}
	now := clk.Now().UnixMilli()
	target := "91.198.174.50/32"
	strong := blockDecision(t, a, now, target)
	if err := deliver(r, "alpha", decMsg(relayed(t, a, strong))); err != nil {
		t.Fatal(err)
	}
	weak := blockDecision(t, b, now, target)
	if err := deliver(r, "beta", decMsg(relayed(t, b, weak))); err != nil {
		t.Fatal(err)
	}
	if !stored(t, r, strong.ID) || stored(t, r, weak.ID) {
		t.Fatalf("adopted strong=%v weak=%v, want the strongest vote only", stored(t, r, strong.ID), stored(t, r, weak.ID))
	}
	c, ok, err := r.m.st.PeerChain(ctx, "zone1", strong.ID)
	if err != nil || !ok || c.From != "alpha" {
		t.Fatalf("chain of the adopted decision: %+v, %v, %v; want alpha", c, ok, err)
	}
	var rd wire.RelayedDecision
	if err := json.Unmarshal(c.Relay, &rd); err != nil {
		t.Fatal(err)
	}
	if string(rd.Origin.Payload) != string(relayed(t, a, strong).Origin.Payload) {
		t.Fatal("the adopted decision lost the payload its origin signed")
	}
	if got := votes(t, r, netip.MustParsePrefix(target)); got != 0 {
		t.Fatalf("%d votes left after the adoption", got)
	}
}

// A revoked adopted decision is withdrawn and does not come back from a late copy. A new pair of votes for the same
// target, with its own IDs, can still be adopted.
func TestRevokedAdoptedDecisionIsNotReadopted(t *testing.T) {
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	addPeer(t, r, a, "apply", recvAccept)
	addPeer(t, r, b, "apply", recvAccept)
	setZoneKPeer(t, r, 2)
	if _, err := r.m.UpdatePeer(context.Background(), admin(), "beta", PeerChange{Trust: ptrFloat(0.6)}); err != nil {
		t.Fatal(err)
	}
	now := clk.Now().UnixMilli()
	target := "91.198.174.60/32"

	d := blockDecision(t, a, now, target)
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if err := deliver(r, "beta", decMsg(relayed(t, b, blockDecision(t, b, now, target)))); err != nil {
		t.Fatal(err)
	}
	if !stored(t, r, d.ID) {
		t.Fatal("the quorum did not adopt alpha's decision")
	}
	rev := revocationOf(t, a, d.ID, now)
	if err := deliver(r, "alpha", wire.PeerMessage{Revocation: &rev}); err != nil {
		t.Fatal(err)
	}
	if adoptedAt(t, r, d.ID) {
		t.Fatal("the revoked decision is still active")
	}
	if err := deliver(r, "beta", decMsg(relayed(t, a, d, b))); err != nil {
		t.Fatal(err)
	}
	if adoptedAt(t, r, d.ID) {
		t.Fatal("a late copy of the revoked decision was adopted again")
	}
	if err := deliver(r, "alpha", decMsg(relayed(t, a, blockDecision(t, a, now, target)))); err != nil {
		t.Fatal(err)
	}
	fresh := blockDecision(t, b, now, target)
	if err := deliver(r, "beta", decMsg(relayed(t, b, fresh))); err != nil {
		t.Fatal(err)
	}
	if got := votes(t, r, netip.MustParsePrefix(target)); got != 0 {
		t.Fatalf("%d votes left after a new quorum", got)
	}
}

// A single source never reaches the quorum on its own, not even at k_peer = 1, including a manual block without
// scenarios (reference: single sources never count towards k_peer).
func TestSingleSourceManualBlockIsNotAdoptedAtKOne(t *testing.T) {
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", `{"scenarios":["ssh-bruteforce","manual"],"target_zones":["zone1"]}`)
	// The weight of a single source (0.1) passes t_peer here, so only the rule for k_peer can refuse it.
	pol := scoring.DefaultPolicy()
	pol.Peer.KPeer = 1
	pol.Peer.TPeer = 0.05
	if err := r.m.SetZonePolicy(context.Background(), admin(), "zone1", pol); err != nil {
		t.Fatal(err)
	}
	d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.70/32")
	d.Scenarios = nil
	d.SingleSource = true
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if stored(t, r, d.ID) {
		t.Fatal("a single-source manual block was adopted at k_peer = 1")
	}
}

// A peer whose accept policy names no target zone is refused before the signature is checked. The same forged
// decision from a peer with zones is counted against the sender.
func TestPeerWithoutTargetZonesIsRejectedBeforeSignature(t *testing.T) {
	r, clk := recvNode(t, "recv")
	noZone := newFedNode(t, "alpha", false)
	withZone := newFedNode(t, "beta", false)
	addPeer(t, r, noZone, "apply", `{"scenarios":["ssh-bruteforce"]}`)
	addPeer(t, r, withZone, "apply", recvAccept)
	forge := func(id string, nowMs int64) wire.RelayedDecision {
		p, err := r.m.st.Peer(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		d := blockDecision(t, withZone, nowMs, "91.198.174.80/32")
		s, err := r.m.keys.Sign(sign.ContextDecision, d) // signed by the wrong key
		if err != nil {
			t.Fatal(err)
		}
		s.KeyID = p.KeyID
		return wire.RelayedDecision{Origin: s}
	}
	now := clk.Now().UnixMilli()
	if err := deliver(r, "alpha", decMsg(forge("alpha", now))); err != nil {
		t.Fatal(err)
	}
	if !sameTrust(trustOf(t, r, "alpha"), 1) {
		t.Fatal("a peer without target zones was checked after the signature")
	}
	if err := deliver(r, "beta", decMsg(forge("beta", now))); err != nil {
		t.Fatal(err)
	}
	if !sameTrust(trustOf(t, r, "beta"), 0.9) {
		t.Fatal("the forged signature of a peer with target zones was not counted")
	}
}

// A decision against the address of an active client of the master costs the delivering peer trust.
func TestDecisionAgainstOwnClientCostsTrust(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	// Enrollment comes from loopback, which is never blocked; the confirmed address is set to a public one.
	addr := "91.198.174.200"
	audit := e.m.audit("system", "client.test", "z1/"+c.id, map[string]any{})
	if err := e.m.st.UpdateClient(ctx, "z1", c.id, store.ClientChange{ConfirmedAddr: &addr}, *audit); err != nil {
		t.Fatal(err)
	}
	r := &fedNode{t: t, m: e.m}
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", `{"scenarios":["ssh-bruteforce"],"target_zones":["z1"]}`)
	d := blockDecision(t, a, e.m.Now(), "91.198.174.200/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if stored(t, r, d.ID) {
		t.Fatal("a block against an active client was adopted")
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.9) {
		t.Fatalf("trust after a block against an own client = %v, want 0.9", got)
	}
}

// An administrator removal of an adopted decision penalizes the delivering peer, through the removal itself.
func TestRemoveDecisionPenalizesDeliveringPeer(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.90/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if !stored(t, r, d.ID) {
		t.Fatal("the decision was not adopted")
	}
	if err := r.m.RemoveDecision(ctx, operator(), "zone1", d.ID); err != nil {
		t.Fatal(err)
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.9) {
		t.Fatalf("trust after the administrator removed its decision = %v, want 0.9", got)
	}
}

// A failed penalty does not undo the removal of the decision.
func TestRemovalSurvivesFailedPenalty(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.95/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	r.m.st = &storeStep{Store: r.m.st, step: "AdjustPeerTrust"}
	if err := r.m.RemoveDecision(ctx, operator(), "zone1", d.ID); err != nil {
		t.Fatalf("removal failed with its penalty: %v", err)
	}
	if adoptedAt(t, r, d.ID) {
		t.Fatal("the removed decision is still active")
	}
}

// An own block confirms the peer decisions it overlaps, once, and raises the trust of their deliverer. A decision
// without a chain is skipped, and the decisions after it are still confirmed.
func TestOwnBlockConfirmsOverlappingPeerDecisions(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	if _, err := r.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Trust: ptrFloat(0.5)}); err != nil {
		t.Fatal(err)
	}
	pol := scoring.DefaultPolicy()
	pol.Peer.KPeer = 1
	pol.Peer.TPeer = 0.4
	if err := r.m.SetZonePolicy(ctx, admin(), "zone1", pol); err != nil {
		t.Fatal(err)
	}
	now := clk.Now().UnixMilli()
	// A peer decision in the zone without a chain comes first in version order.
	chainless := blockDecision(t, a, now, "91.198.174.100/32")
	chainless.Source = wire.Peer
	if _, err := r.m.st.PutDecision(ctx, "zone1", chainless, nil, nil); err != nil {
		t.Fatal(err)
	}
	adopted := blockDecision(t, a, now, "91.198.174.101/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, adopted))); err != nil {
		t.Fatal(err)
	}
	if !stored(t, r, adopted.ID) {
		t.Fatal("the peer decision was not adopted")
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.5) {
		t.Fatalf("trust after adoption = %v, want 0.5: adoption is no confirmation", got)
	}
	if _, err := r.m.ManualBlock(ctx, operator(), "zone1", netip.MustParsePrefix("91.198.174.0/24"), "own", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.52) {
		t.Fatalf("trust after the own block = %v, want 0.52", got)
	}
	if _, err := r.m.ManualBlock(ctx, operator(), "zone1", netip.MustParsePrefix("91.198.174.0/25"), "again", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.52) {
		t.Fatalf("a second own block confirmed the same decision again: %v", got)
	}
}

// A failed confirmation does not undo the own block.
func TestConfirmationFailureKeepsOwnBlock(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.110/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	r.m.st = &storeStep{Store: r.m.st, step: "ConfirmPeerDecision"}
	target := netip.MustParsePrefix("91.198.174.110/32")
	if _, err := r.m.ManualBlock(ctx, operator(), "zone1", target, "own", time.Hour, false); err != nil {
		t.Fatalf("own block failed with its confirmation: %v", err)
	}
	found := false
	ds, err := r.m.activeDecisions(ctx, "zone1", wire.Block)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range ds {
		found = found || (x.Source != wire.Peer && x.Target == target)
	}
	if !found {
		t.Fatal("the own block was not stored")
	}
}

// Confirmations of decisions that are gone are pruned by the periodic federation prune.
func TestPruneFederationDropsConfirmationsOfGoneDecisions(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.120/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if _, err := r.m.ManualBlock(ctx, operator(), "zone1", netip.MustParsePrefix("91.198.174.120/32"), "own", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	ev := store.AuditEvent{AtMs: 1, Actor: "t", Action: "x", Details: []byte("{}")}
	if ok, _ := r.m.st.ConfirmPeerDecision(ctx, "zone1", d.ID, []string{"alpha"}, 0, 1, 1, ev); ok {
		t.Fatal("the decision was confirmed before the prune")
	}
	if _, err := r.m.st.RemoveDecision(ctx, "zone1", d.ID, clk.Now().UnixMilli(), &ev); err != nil {
		t.Fatal(err)
	}
	r.m.pruneFederation(ctx)
	if ok, _ := r.m.st.ConfirmPeerDecision(ctx, "zone1", d.ID, []string{"alpha"}, 0, 1, 1, ev); !ok {
		t.Fatal("the confirmation of a gone decision was kept")
	}
}

// A block that scoring issues confirms the peer decisions it overlaps, like an administrator's block.
func TestIssuedBlockConfirmsOverlappingPeerDecision(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	if _, err := r.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Trust: ptrFloat(0.5)}); err != nil {
		t.Fatal(err)
	}
	pol := scoring.DefaultPolicy()
	pol.Peer.KPeer = 1
	pol.Peer.TPeer = 0.4
	if err := r.m.SetZonePolicy(ctx, admin(), "zone1", pol); err != nil {
		t.Fatal(err)
	}
	now := clk.Now().UnixMilli()
	d := blockDecision(t, a, now, "91.198.174.130/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	// The /24 is not covered by a block, so scoring issues it; it overlaps the peer decision.
	props := []scoring.Proposal{{Targets: []netip.Prefix{netip.MustParsePrefix("91.198.174.0/24")}, Score: 5, TTLSecs: 600}}
	if err := r.m.issueDecisions(ctx, "zone1", props, now); err != nil {
		t.Fatal(err)
	}
	if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.52) {
		t.Fatalf("trust after an issued block over the peer decision = %v, want 0.52", got)
	}
}
