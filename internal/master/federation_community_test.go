package master

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// addUpstream makes sub pin com as the upstream community master that its versions come from.
func addUpstream(t *testing.T, sub, com *fedNode) {
	t.Helper()
	raw := com.offer()
	_, prints, err := PreviewPeerOffer(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, err = sub.m.AddPeer(context.Background(), admin(), raw, prints, PeerSpec{
		Role: RoleUpstreamCommunity, Receive: "apply", SendEnabled: true, TrustLevel: "trusted", Trust: 1,
		AcceptPolicy: recvAccept, ForwardPolicy: "{}",
	})
	if err != nil {
		t.Fatal(err)
	}
}

// upstreamVersion is a version of the community master for target, signed by it as a community decision.
func upstreamVersion(t *testing.T, com *fedNode, target string, action wire.Action) wire.PeerMessage {
	t.Helper()
	now := com.m.Now()
	d := wire.Decision{ID: newIDOrFail(t), Target: netip.MustParsePrefix(target), Action: action, Source: wire.Community,
		Shareable: true, Score: 5, Confidence: 1, Scenarios: []string{"ssh-bruteforce"}, CreatedAtMs: now,
		ExpiresAtMs: now + time.Hour.Milliseconds(), Origin: com.cfg.MasterID}
	return decMsg(signedDecision(t, com, d))
}

// Step 7: a block version of the upstream community is adopted as a block with source community, without a local
// quorum.
func TestSubmasterAdoptsCommunityBlockWithoutQuorum(t *testing.T) {
	com, _ := newCommunityNode(t, "com-z")
	sub, _ := recvNode(t, "sub-x")
	addUpstream(t, sub, com)
	setCommunityCounts(t, sub, true)
	if err := deliver(sub, com.cfg.MasterID, upstreamVersion(t, com, "45.33.32.0/24", wire.Block)); err != nil {
		t.Fatal(err)
	}
	blocks, err := sub.m.activeDecisions(context.Background(), "zone1", wire.Block)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 || blocks[0].Source != wire.Community {
		t.Fatalf("active blocks = %+v, want one block with source community", blocks)
	}
}

// Step 7: an observe version of the upstream community is stored as observe and is never enforced.
func TestCommunityObserveVersionIsNeverEnforced(t *testing.T) {
	ctx := context.Background()
	com, _ := newCommunityNode(t, "com-y2")
	sub, _ := recvNode(t, "sub-y")
	addUpstream(t, sub, com)
	msg := upstreamVersion(t, com, "45.33.32.0/24", wire.Observe)
	if err := deliver(sub, com.cfg.MasterID, msg); err != nil {
		t.Fatal(err)
	}
	var d wire.Decision
	if err := json.Unmarshal(msg.Decision.Origin.Payload, &d); err != nil {
		t.Fatal(err)
	}
	stored, ok, err := sub.m.st.DecisionAny(ctx, "zone1", d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || stored.Action != wire.Observe {
		t.Fatalf("stored = %+v (known %v), want the observe version", stored, ok)
	}
	blocks, err := sub.m.activeDecisions(ctx, "zone1", wire.Block)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 0 {
		t.Fatalf("observe version is enforced: %d active blocks", len(blocks))
	}
}

// Step 7: a community decision that hits the local allowlist is refused, and one automatic dispute of it is queued for
// the upstream community master; a second hit queues nothing.
func TestSubmasterDisputesCommunityDecisionOnAllowlistHit(t *testing.T) {
	ctx := context.Background()
	com, _ := newCommunityNode(t, "com-x2")
	sub, _ := recvNode(t, "sub-v")
	addUpstream(t, sub, com)
	if _, err := sub.m.SetAllowlist(ctx, admin(), "global", []string{"45.33.32.0/24"}, "test"); err != nil {
		t.Fatal(err)
	}
	msg := upstreamVersion(t, com, "45.33.32.0/24", wire.Block)
	for i := 0; i < 2; i++ {
		if err := deliver(sub, com.cfg.MasterID, msg); err != nil {
			t.Fatal(err)
		}
	}
	disputes := outboxDisputes(t, sub)
	if len(disputes) != 1 {
		t.Fatalf("queued disputes = %d, want one", len(disputes))
	}
	var d wire.Dispute
	if err := json.Unmarshal(disputes[0].Payload, &d); err != nil {
		t.Fatal(err)
	}
	if !d.Automatic || d.Reason != "allowlisted" || d.Origin != sub.cfg.MasterID {
		t.Fatalf("dispute = %+v, want an automatic allowlisted dispute by the sub-master", d)
	}
	p, err := sub.m.st.Peer(ctx, com.cfg.MasterID)
	if err != nil {
		t.Fatal(err)
	}
	b, err := sub.m.peerBatch(ctx, p, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Messages) != 1 || b.Messages[0].Dispute == nil {
		t.Fatalf("exchange with the upstream carries %d messages, want the dispute", len(b.Messages))
	}
}

// outboxDisputes returns the signed disputes in the outbox of the master.
func outboxDisputes(t *testing.T, n *fedNode) []wire.Signed {
	t.Helper()
	es, err := n.m.st.Outbox(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []wire.Signed
	for _, e := range es {
		if e.Kind != store.OutboxDispute {
			continue
		}
		var s wire.Signed
		if err := json.Unmarshal(e.Body, &s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

// Step 8: an access master queues the verified community versions for its small masters, in the order they came.
func TestAccessMasterForwardsCommunityVersionsToSmallMasters(t *testing.T) {
	ctx := context.Background()
	com, _ := newCommunityNode(t, "com-acc")
	acc, _ := recvNode(t, "acc-b")
	addUpstream(t, acc, com)
	ks, err := pki.NewFileKeyStore(filepath.Join(t.TempDir(), "keys"), []byte("test passphrase, long enough"))
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "community.pub")
	if err := os.WriteFile(keyFile, com.m.keys.Public().Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := acc.m.StartAccess(ctx, ks, AccessConfig{Enabled: true, Endpoint: "localhost:7444",
		ClientEndpoint: "localhost:7443", CommunityID: com.cfg.MasterID, CommunityKeyFile: keyFile}); err != nil {
		t.Fatal(err)
	}
	if err := deliver(acc, com.cfg.MasterID, upstreamVersion(t, com, "45.33.32.0/24", wire.Block)); err != nil {
		t.Fatal(err)
	}
	entries, err := acc.m.st.Downstream(ctx, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("small masters get %d community messages, want 1", len(entries))
	}
	var msg wire.PeerMessage
	if err := json.Unmarshal(entries[0].Body, &msg); err != nil || msg.Decision == nil {
		t.Fatalf("queued message = %s (%v), want the signed decision", entries[0].Body, err)
	}
}

// Security: a community block that is the lead vote of a peer quorum is stored as a community decision. It is not
// relayed to another peer, and the revocation of the community removes it.
func TestCommunityLeadVoteIsStoredAsCommunity(t *testing.T) {
	ctx := context.Background()
	com, _ := newCommunityNode(t, "com-l1")
	sub, _ := recvNode(t, "sub-l1")
	other, _ := recvNode(t, "oth-l1")
	third, _ := recvNode(t, "thr-l1")
	addUpstream(t, sub, com)
	addPeer(t, sub, other, "apply", recvAccept)
	addPeer(t, sub, third, "apply", recvAccept)
	setKPeerAndCounts(t, sub, 2, false)
	const target = "45.33.32.0/24"
	if err := deliver(sub, other.cfg.MasterID, decMsg(signedDecision(t, other, blockDecision(t, other, sub.m.Now(), target)))); err != nil {
		t.Fatal(err)
	}
	// The community's vote comes last, so it is the newest of the two and leads the quorum.
	if err := deliver(sub, com.cfg.MasterID, upstreamVersion(t, com, target, wire.Block)); err != nil {
		t.Fatal(err)
	}
	blocks := activeBlockOf(t, sub, target)
	if len(blocks) != 1 {
		t.Fatalf("active blocks = %d, want the quorum's block", len(blocks))
	}
	if blocks[0].Source != wire.Community {
		t.Fatalf("source = %s, want community", blocks[0].Source)
	}
	p, err := sub.m.st.Peer(ctx, third.cfg.MasterID)
	if err != nil {
		t.Fatal(err)
	}
	if _, relay, err := sub.m.forwardRelay(ctx, p, peer.ForwardPolicy{}, "zone1", blocks[0]); err != nil {
		t.Fatal(err)
	} else if relay {
		t.Fatal("community decision relayed to a third peer")
	}
	rev := revocationOf(t, com, blocks[0].ID, sub.m.Now())
	if err := deliver(sub, com.cfg.MasterID, wire.PeerMessage{Revocation: &rev}); err != nil {
		t.Fatal(err)
	}
	if n := len(activeBlockOf(t, sub, target)); n != 0 {
		t.Fatalf("active blocks after the community's revocation = %d, want 0", n)
	}
}
