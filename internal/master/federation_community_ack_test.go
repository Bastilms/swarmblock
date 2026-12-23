package master

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A revocation is sent until the decision expires, and it does not depend on what the sub-master recorded: a
// restart of the community master between the batch and the acknowledgement sends it again, and once acknowledged
// it is not sent again.
func TestRevocationSurvivesRestartBeforeAcknowledgement(t *testing.T) {
	ctx := context.Background()
	com, clock := newCommunityNode(t, "com-ack1")
	subs := newSubmasters(t, "sub-ack-a", "sub-ack-b", "sub-ack-c")
	for i, s := range subs {
		addSubmaster(t, com, s, i == 0)
	}
	rec := distributedDecision(t, com, clock, subs, "45.33.32.0/24")
	if err := com.m.WithdrawCommunity(ctx, admin(), rec.ObserveID, "false positive"); err != nil {
		t.Fatal(err)
	}
	const sub = "sub-ack-b"
	if n := len(batchFor(t, com, sub)); n != 2 {
		t.Fatalf("revocations before the restart = %d, want 2 (observe and block)", n)
	}
	restart(t, com, clock)
	if n := len(batchFor(t, com, sub)); n != 2 {
		t.Fatalf("revocations after the restart = %d, want the same 2", n)
	}
	accepted(t, com, sub)
	if n := len(batchFor(t, com, sub)); n != 0 {
		t.Fatalf("acknowledged revocations sent again: %d", n)
	}
}

// A pause neutralizes the outbox entries of a decision. A sub-master that holds the block keeps it listed in a resync
// during the pause, and the end of the pause sends it nothing again.
func TestPausedBlockHeldByPeerStaysListedAndIsNotResent(t *testing.T) {
	com, clock := newCommunityNode(t, "com-ack2")
	subs := newSubmasters(t, "sub-p-a", "sub-p-b", "sub-p-c")
	for i, s := range subs {
		addSubmaster(t, com, s, i == 0)
	}
	rec := distributedDecision(t, com, clock, subs, "45.33.32.0/24")
	disputeFrom(t, com, subs[1], rec, false)
	if got := decisionIDs(batchFor(t, com, subs[0].cfg.MasterID)); len(got) != 0 {
		t.Fatalf("paused decision sent to a peer that holds it: %v", got)
	}
	if got := resyncBlocks(t, com, subs[0].cfg.MasterID); len(got) != 1 || got[0] != hex.EncodeToString(rec.BlockID) {
		t.Fatalf("resync during the pause lists %v, want the held block", got)
	}
	clock.t = clock.t.Add(31 * time.Minute)
	if err := com.m.communityJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := decisionIDs(batchFor(t, com, subs[0].cfg.MasterID)); len(got) != 0 {
		t.Fatalf("end of the pause resends the block to a peer that holds it: %v", got)
	}
}

// A pause keeps a block from a peer that never received it out of a resync, and the end of the pause queues it once
// for that peer.
func TestPausedBlockNotHeldIsSentOnceAfterThePause(t *testing.T) {
	com, clock := newCommunityNode(t, "com-ack3")
	subs := newSubmasters(t, "sub-u-a", "sub-u-b", "sub-u-c")
	for i, s := range subs {
		addSubmaster(t, com, s, i == 0)
	}
	rec := contributeThree(t, com, subs, "45.33.32.0/24")
	accepted(t, com, subs[0].cfg.MasterID)
	clock.t = clock.t.Add(time.Hour + time.Minute)
	if err := com.m.communityJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	accepted(t, com, subs[1].cfg.MasterID)
	disputeFrom(t, com, subs[1], rec, false)
	const lacking = "sub-u-c"
	if got := resyncBlocks(t, com, lacking); len(got) != 0 {
		t.Fatalf("resync during the pause lists a block the peer never got: %v", got)
	}
	if got := decisionIDs(batchFor(t, com, lacking)); len(got) != 0 {
		t.Fatalf("paused block sent: %v", got)
	}
	clock.t = clock.t.Add(31 * time.Minute)
	if err := com.m.communityJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := decisionIDs(batchFor(t, com, lacking))
	if len(got) != 1 || got[0] != hex.EncodeToString(rec.BlockID) {
		t.Fatalf("after the pause the peer gets %v, want the block once", got)
	}
	accepted(t, com, lacking)
	if got := decisionIDs(batchFor(t, com, lacking)); len(got) != 0 {
		t.Fatalf("queued block sent again: %v", got)
	}
}

// resyncBlocks runs a full resync for the sub-master and returns the wire IDs of the community decisions it lists.
func resyncBlocks(t *testing.T, com *fedNode, sub string) []string {
	t.Helper()
	ctx := context.Background()
	p, err := com.m.st.Peer(ctx, sub)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	req := &wire.Resync{}
	for i := 0; i < 10; i++ {
		b, err := com.m.peerBatch(ctx, p, 0, req)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, decisionIDs(b.Messages)...)
		if b.Resync == nil || b.Resync.End {
			break
		}
		req = &wire.Resync{Run: b.Resync.Run}
	}
	return got
}

// Only downstream sub-masters get community versions and revocations: a plain peer gets neither in an exchange or a
// resync.
func TestPlainPeerGetsNoCommunityVersions(t *testing.T) {
	ctx := context.Background()
	com, clock := newCommunityNode(t, "com-ack4")
	subs := newSubmasters(t, "sub-w-a", "sub-w-b", "sub-w-c")
	for i, s := range subs {
		addSubmaster(t, com, s, i == 0)
	}
	distributedDecision(t, com, clock, subs, "45.33.32.0/24")
	plain := newFedNode(t, "plain-w", false)
	raw := plain.offer()
	_, prints, err := PreviewPeerOffer(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := com.m.AddPeer(ctx, admin(), raw, prints, PeerSpec{
		Receive: "apply", SendEnabled: true, TrustLevel: "trusted", Trust: 1, AcceptPolicy: recvAccept,
		ForwardPolicy: "{}",
	}); err != nil {
		t.Fatal(err)
	}
	if got := decisionIDs(batchFor(t, com, "plain-w")); len(got) != 0 {
		t.Fatalf("plain peer exchange carries %v", got)
	}
	if got := resyncBlocks(t, com, "plain-w"); len(got) != 0 {
		t.Fatalf("plain peer resync carries %v", got)
	}
}

// countingStore counts the scans of the active community decisions.
type countingStore struct {
	store.Store
	scans int
}

func (s *countingStore) ActiveCommunityDecisions(ctx context.Context, nowMs int64) ([]store.CommunityDecision, error) {
	s.scans++
	return s.Store.ActiveCommunityDecisions(ctx, nowMs)
}

// An exchange without new outbox entries does not scan the community decisions, however many there are.
func TestIdleExchangeDoesNotScanCommunityDecisions(t *testing.T) {
	ctx := context.Background()
	com, clock := newCommunityNode(t, "com-ack5")
	subs := newSubmasters(t, "sub-x-a", "sub-x-b", "sub-x-c")
	for i, s := range subs {
		addSubmaster(t, com, s, i == 0)
	}
	now := clock.t.UnixMilli()
	for i := 0; i < 2000; i++ {
		o := make([]byte, 16)
		o[12], o[13], o[14], o[15] = byte(i>>24), byte(i>>16), byte(i>>8), byte(i)
		b := append([]byte{1}, o[1:]...)
		addr := netip.AddrFrom4([4]byte{45, byte(i >> 16), byte(i >> 8), byte(i)})
		if _, err := com.m.st.AddCommunityDecision(ctx, store.CommunityDecision{
			ObserveID: o, BlockID: b, Target: netip.PrefixFrom(addr, 32), State: store.CommunityCanary,
			CreatedAtMs: now, CanaryUntilMs: now + time.Hour.Milliseconds(),
			ExpiresAtMs: now + (24 * time.Hour).Milliseconds(), Score: 3, Confidence: 0.7,
			Scenarios: []string{"ssh-bruteforce"}, Voters: []string{"op-a"}, Covered: 1,
			SignedObserve: json.RawMessage(`{"key_id":"k"}`),
		}, store.AuditEvent{AtMs: now, Actor: "test", Action: "community.decision_created", Details: []byte("{}")}); err != nil {
			t.Fatal(err)
		}
	}
	const sub = "sub-x-b"
	accepted(t, com, sub)
	counting := &countingStore{Store: com.m.st}
	com.m.st = counting
	p, err := com.m.st.Peer(ctx, sub)
	if err != nil {
		t.Fatal(err)
	}
	head, err := com.m.st.OutboxHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	const rounds = 200
	for i := 0; i < rounds; i++ {
		if err := com.m.st.RecordCommunityAck(ctx, sub, head, com.m.Now()); err != nil {
			t.Fatal(err)
		}
		b, err := com.m.peerBatch(ctx, p, head, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(b.Messages) != 0 {
			t.Fatalf("idle exchange carries %d messages", len(b.Messages))
		}
	}
	t.Logf("idle exchange with 2000 community decisions: %v per exchange, %d scans in %d exchanges",
		time.Since(start)/rounds, counting.scans, rounds)
	if counting.scans != 0 {
		t.Fatalf("idle exchanges scanned the community decisions %d times", counting.scans)
	}
}

// A revocation is not sent once its decision has expired: the sub-master drops the decision by its own expiry.
func TestRevocationOfExpiredDecisionIsNotSent(t *testing.T) {
	ctx := context.Background()
	com, clock := newCommunityNode(t, "com-ack6")
	subs := newSubmasters(t, "sub-e-a", "sub-e-b", "sub-e-c")
	for i, s := range subs {
		addSubmaster(t, com, s, i == 0)
	}
	rec := distributedDecision(t, com, clock, subs, "45.33.32.0/24")
	if err := com.m.WithdrawCommunity(ctx, admin(), rec.ObserveID, "false positive"); err != nil {
		t.Fatal(err)
	}
	const sub = "sub-e-b"
	if n := revocationCount(batchFor(t, com, sub)); n != 2 {
		t.Fatalf("revocations before the expiry = %d, want 2 (observe and block)", n)
	}
	clock.t = time.UnixMilli(rec.ExpiresAtMs)
	if n := revocationCount(batchFor(t, com, sub)); n != 0 {
		t.Fatalf("revocations of an expired decision sent: %d", n)
	}
}

// revocationCount counts the revocation messages in msgs.
func revocationCount(msgs []wire.PeerMessage) int {
	n := 0
	for _, m := range msgs {
		if m.Revocation != nil {
			n++
		}
	}
	return n
}

// A targeted community entry goes only to its sub-master: another sub-master gets nothing for it, the target gets it,
// and a broadcast entry goes to every downstream sub-master that is entitled to it.
func TestTargetedEntryIsSentOnlyToItsPeer(t *testing.T) {
	ctx := context.Background()
	com, _ := newCommunityNode(t, "com-ack7")
	subs := newSubmasters(t, "sub-t-a", "sub-t-b", "sub-t-c")
	for i, s := range subs {
		addSubmaster(t, com, s, i == 0)
	}
	rec := contributeThree(t, com, subs, "45.33.32.0/24")
	canary, err := com.m.st.Peer(ctx, subs[0].cfg.MasterID)
	if err != nil {
		t.Fatal(err)
	}
	entry := store.OutboxEntry{Kind: store.OutboxCommunity, DecisionID: hex.EncodeToString(rec.ObserveID),
		CommunityID: rec.ID, Body: json.RawMessage(`{"version":"observe"}`)}
	for _, c := range []struct {
		target string
		want   bool
	}{{"", true}, {canary.MasterID, true}, {subs[1].cfg.MasterID, false}} {
		e := entry
		e.Peer = c.target
		_, ok, err := com.m.communityEntry(ctx, canary, e)
		if err != nil || ok != c.want {
			t.Fatalf("entry targeted at %q sent to the canary = %v, %v; want %v", c.target, ok, err, c.want)
		}
	}
}
