package master

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// setCommunityCounts sets the zone policy of r: one peer vote reaches the peer quorum, and a community block counts
// alone when on is set (community_counts_as_quorum).
func setCommunityCounts(t *testing.T, r *fedNode, on bool) {
	t.Helper()
	setKPeerAndCounts(t, r, 1, on)
}

// setKPeerAndCounts sets the peer quorum of r to k and community_counts_as_quorum to on.
func setKPeerAndCounts(t *testing.T, r *fedNode, k uint32, on bool) {
	t.Helper()
	pol := scoring.DefaultPolicy()
	pol.Peer.KPeer = k
	pol.Peer.CommunityCountsAsQuorum = on
	if err := r.m.SetZonePolicy(context.Background(), admin(), "zone1", pol); err != nil {
		t.Fatal(err)
	}
}

// activeBlockOf reports whether r has an active block of the target in zone1.
func activeBlockOf(t *testing.T, r *fedNode, target string) []wire.Decision {
	t.Helper()
	bs, err := r.m.activeDecisions(context.Background(), "zone1", wire.Block)
	if err != nil {
		t.Fatal(err)
	}
	var out []wire.Decision
	p := netip.MustParsePrefix(target)
	for _, b := range bs {
		if b.Target == p {
			out = append(out, b)
		}
	}
	return out
}

// Step 10: with the policy off, a community block is one vote of the peer quorum: with k_peer 2 it does not count
// alone, and the vote stands.
func TestCommunityBlockIsOneVoteWithoutThePolicy(t *testing.T) {
	com, _ := newCommunityNode(t, "com-q1")
	sub, _ := recvNode(t, "sub-q1")
	addUpstream(t, sub, com)
	setKPeerAndCounts(t, sub, 2, false)
	const target = "45.33.32.0/24"
	if err := deliver(sub, com.cfg.MasterID, upstreamVersion(t, com, target, wire.Block)); err != nil {
		t.Fatal(err)
	}
	if n := len(activeBlockOf(t, sub, target)); n != 0 {
		t.Fatalf("community block without the policy adopted alone: %d blocks", n)
	}
	if n := votes(t, sub, netip.MustParsePrefix(target)); n != 1 {
		t.Fatalf("votes = %d, want the community block as one vote", n)
	}
}

// Step 10: with the policy on, the origin community block of trusted sender counts alone and is adopted as a
// community decision, and the audit says so.
func TestCommunityBlockCountsAloneWithThePolicy(t *testing.T) {
	ctx := context.Background()
	com, _ := newCommunityNode(t, "com-q2")
	sub, _ := recvNode(t, "sub-q2")
	addUpstream(t, sub, com)
	setKPeerAndCounts(t, sub, 2, true)
	const target = "45.33.32.0/24"
	if err := deliver(sub, com.cfg.MasterID, upstreamVersion(t, com, target, wire.Block)); err != nil {
		t.Fatal(err)
	}
	blocks := activeBlockOf(t, sub, target)
	if len(blocks) != 1 || blocks[0].Source != wire.Community {
		t.Fatalf("blocks = %+v, want one community block", blocks)
	}
	audits, err := sub.m.st.AuditEvents(ctx, store.AuditFilter{Action: "decision.adopt"}, 10, 0)
	if err != nil || len(audits) != 1 {
		t.Fatalf("adoption audits = %d, %v", len(audits), err)
	}
	var details struct {
		Quorum string `json:"quorum"`
	}
	if err := json.Unmarshal(audits[0].Details, &details); err != nil || details.Quorum != "community_counts_as_quorum" {
		t.Fatalf("audit quorum = %q, %v; want community_counts_as_quorum", details.Quorum, err)
	}
}

// Step 10: a community block whose sender has less trust than t_peer does not count alone.
func TestCommunityBlockNeedsTrustOfTPeer(t *testing.T) {
	ctx := context.Background()
	com, _ := newCommunityNode(t, "com-q3")
	sub, _ := recvNode(t, "sub-q3")
	raw := com.offer()
	_, prints, err := PreviewPeerOffer(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sub.m.AddPeer(ctx, admin(), raw, prints, PeerSpec{
		Role: RoleUpstreamCommunity, Receive: "apply", SendEnabled: true, TrustLevel: "trusted", Trust: 0.5,
		AcceptPolicy: recvAccept, ForwardPolicy: "{}",
	}); err != nil {
		t.Fatal(err)
	}
	setKPeerAndCounts(t, sub, 1, true)
	const target = "45.33.32.0/24"
	if err := deliver(sub, com.cfg.MasterID, upstreamVersion(t, com, target, wire.Block)); err != nil {
		t.Fatal(err)
	}
	if n := len(activeBlockOf(t, sub, target)); n != 0 {
		t.Fatalf("block of a sender below t_peer adopted alone: %d blocks", n)
	}
	if n := votes(t, sub, netip.MustParsePrefix(target)); n != 1 {
		t.Fatalf("votes = %d, want one vote of the normal quorum", n)
	}
}

// Step 10: an observe version of the upstream community stays observe, with the policy on or off.
func TestCommunityObserveStaysObserveWithThePolicy(t *testing.T) {
	com, _ := newCommunityNode(t, "com-q4")
	sub, _ := recvNode(t, "sub-q4")
	addUpstream(t, sub, com)
	setKPeerAndCounts(t, sub, 1, true)
	const target = "45.33.32.0/24"
	if err := deliver(sub, com.cfg.MasterID, upstreamVersion(t, com, target, wire.Observe)); err != nil {
		t.Fatal(err)
	}
	if n := len(activeBlockOf(t, sub, target)); n != 0 {
		t.Fatalf("observe version enforced with the policy on: %d blocks", n)
	}
}

// Step 9: an upstream community may send block and observe versions only. An allow is refused before anything is
// stored, and the peer is not counted for it.
func TestUpstreamCommunityCannotSendAllow(t *testing.T) {
	ctx := context.Background()
	com, _ := newCommunityNode(t, "com-q5")
	sub, _ := recvNode(t, "sub-q5")
	addUpstream(t, sub, com)
	setCommunityCounts(t, sub, true)
	const target = "45.33.32.0/24"
	msg := upstreamVersion(t, com, target, wire.Allow)
	if err := deliver(sub, com.cfg.MasterID, msg); err != nil {
		t.Fatal(err)
	}
	var d wire.Decision
	if err := json.Unmarshal(msg.Decision.Origin.Payload, &d); err != nil {
		t.Fatal(err)
	}
	if stored(t, sub, d.ID) {
		t.Fatal("allow from the upstream community was stored")
	}
	allows, err := sub.m.activeDecisions(ctx, "zone1", wire.Allow)
	if err != nil || len(allows) != 0 {
		t.Fatalf("active allows = %d, %v", len(allows), err)
	}
}

// Step 11: an automatic dispute goes only to the upstream community that sent the decision.
func TestAutomaticDisputeGoesOnlyToTheSender(t *testing.T) {
	ctx := context.Background()
	com1, _ := newCommunityNode(t, "com-q6a")
	com2, _ := newCommunityNode(t, "com-q6b")
	sub, _ := recvNode(t, "sub-q6")
	addUpstream(t, sub, com1)
	addUpstream(t, sub, com2)
	if _, err := sub.m.SetAllowlist(ctx, admin(), "global", []string{"45.33.32.0/24"}, "test"); err != nil {
		t.Fatal(err)
	}
	if err := deliver(sub, com1.cfg.MasterID, upstreamVersion(t, com1, "45.33.32.0/24", wire.Block)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*fedNode{com1, com2} {
		p, err := sub.m.st.Peer(ctx, c.cfg.MasterID)
		if err != nil {
			t.Fatal(err)
		}
		b, err := sub.m.peerBatch(ctx, p, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		var disputes int
		for _, m := range b.Messages {
			if m.Dispute != nil {
				disputes++
			}
		}
		want := 0
		if c == com1 {
			want = 1
		}
		if disputes != want {
			t.Fatalf("disputes to %s = %d, want %d", c.cfg.MasterID, disputes, want)
		}
	}
}
