package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

func prefixOf(s string) netip.Prefix { return netip.MustParsePrefix(s) }

const peerDecisionID = "00112233445566778899aabbccddeeff"

// openPeerStore opens a private in-memory store with one zone.
func openPeerStore(t *testing.T) Store {
	t.Helper()
	ctx := context.Background()
	st, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.CreateZone(ctx, "zone1", json.RawMessage(`{}`), 1000); err != nil {
		t.Fatal(err)
	}
	return st
}

func testPeer(id string) Peer {
	return Peer{
		MasterID: id, OperatorID: "op-" + id, CA: []byte("ca"), PublicKey: make([]byte, 1984),
		KeyID:   fakeKeyID(id),
		Enabled: true, SendEnabled: true, Receive: "apply", Trust: 1, TrustLevel: "trusted", Role: "peer",
		RateLimits:   json.RawMessage(`{}`),
		AcceptPolicy: json.RawMessage(`{}`), ForwardPolicy: json.RawMessage(`{}`), AddedAtMs: 1,
	}
}

func TestPeerRowsAreUniqueAndCursorsMove(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	p := testPeer("alpha")
	if err := st.PutPeer(ctx, p, AuditEvent{AtMs: 1, Actor: "t", Action: "peer.add", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutPeer(ctx, p, AuditEvent{AtMs: 1, Actor: "t", Action: "peer.add", Details: []byte("{}")}); !errors.Is(err, ErrExists) {
		t.Fatalf("second add: %v, want ErrExists", err)
	}
	got, err := st.PeerByKeyID(ctx, p.KeyID)
	if err != nil || got.MasterID != "alpha" || !got.SendEnabled {
		t.Fatalf("by key: %+v, %v", got, err)
	}
	if err := st.SetPeerOutCursor(ctx, "alpha", 42); err != nil {
		t.Fatal(err)
	}
	if err := st.SetPeerInCursor(ctx, "alpha", 7); err != nil {
		t.Fatal(err)
	}
	got, _ = st.Peer(ctx, "alpha")
	if got.OutCursor != 42 || got.InCursor != 7 {
		t.Fatalf("cursors = %d/%d, want 42/7", got.OutCursor, got.InCursor)
	}
	if err := st.DeletePeer(ctx, "alpha", AuditEvent{AtMs: 2, Actor: "t", Action: "peer.remove", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Peer(ctx, "alpha"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted peer: %v", err)
	}
}

func TestAdoptOnceWithdrawForwardsInOneTransaction(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	d := wire.Decision{ID: peerDecisionID, Target: prefixOf("91.198.174.7/32"), Action: wire.Block,
		Source: wire.Local, Shareable: true, CreatedAtMs: 1, ExpiresAtMs: 1 << 40, Origin: "alpha"}
	d.Source = wire.Peer
	stored, err := st.AdoptPeerDecision(ctx, "zone1", d, "beta", []byte(`{"origin":{}}`), AuditEvent{AtMs: 1, Actor: "t", Action: "a", Details: []byte("{}")})
	if err != nil || !stored {
		t.Fatalf("first adopt: %v, %v", stored, err)
	}
	again, err := st.AdoptPeerDecision(ctx, "zone1", d, "beta", []byte(`{}`), AuditEvent{AtMs: 1, Actor: "t", Action: "a", Details: []byte("{}")})
	if err != nil || again {
		t.Fatalf("repeat adopt stored again: %v, %v", again, err)
	}
	c, ok, err := st.PeerChain(ctx, "zone1", peerDecisionID)
	if err != nil || !ok || c.From != "beta" {
		t.Fatalf("chain = %+v, %v, %v", c, ok, err)
	}
	refs, err := st.ActiveFrom(ctx, "beta")
	if err != nil || len(refs) != 1 {
		t.Fatalf("active from beta = %v, %v", refs, err)
	}
	// The shareable adoption is queued for the peers as an upsert.
	entries, err := st.Outbox(ctx, 0, 100)
	if err != nil || len(entries) != 1 || entries[0].Kind != OutboxUpsert {
		t.Fatalf("outbox after adopt = %+v, %v", entries, err)
	}
	done, err := st.WithdrawPeerDecision(ctx, "zone1", peerDecisionID, true, false, 2, AuditEvent{AtMs: 2, Actor: "t", Action: "w", Details: []byte("{}")})
	if err != nil || !done {
		t.Fatalf("withdraw: %v, %v", done, err)
	}
	again2, err := st.WithdrawPeerDecision(ctx, "zone1", peerDecisionID, true, false, 3, AuditEvent{AtMs: 3, Actor: "t", Action: "w", Details: []byte("{}")})
	if err != nil || again2 {
		t.Fatalf("second withdraw: %v, %v", again2, err)
	}
	entries, _ = st.Outbox(ctx, entries[0].ID, 100)
	if len(entries) != 1 || entries[0].Kind != OutboxRemove || entries[0].DecisionID != peerDecisionID {
		t.Fatalf("outbox after withdraw = %+v; want the removal queued", entries)
	}
	if refs, _ := st.ActiveFrom(ctx, "beta"); len(refs) != 0 {
		t.Fatalf("withdrawn decision still active from beta: %v", refs)
	}
}

func TestObserveDecisionIsNotQueuedForPeers(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	d := wire.Decision{ID: peerDecisionID, Target: prefixOf("91.198.174.7/32"), Action: wire.Observe,
		Source: wire.Peer, Shareable: true, CreatedAtMs: 1, ExpiresAtMs: 1 << 40, Origin: "alpha"}
	if _, err := st.AdoptPeerDecision(ctx, "zone1", d, "beta", []byte(`{}`), AuditEvent{AtMs: 1, Actor: "t", Action: "a", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	if entries, _ := st.Outbox(ctx, 0, 100); len(entries) != 0 {
		t.Fatalf("observe decision queued: %+v", entries)
	}
}

// vote is a live vote of voter for target in zone1 that stands for the decision id of origin.
func vote(target, voter, sender, id string, weight float64, seen, expires int64) Report {
	return Report{Zone: "zone1", Target: prefixOf(target), Voter: voter, ID: id, Origin: "o-" + voter,
		Sender: sender, OriginKey: "id:o-" + voter, SenderKey: "id:" + sender, Weight: weight,
		ExpiresMs: expires, SeenMs: seen, Relay: []byte(`{}`)}
}

var bigLimits = ReportLimits{PerSender: 100, PerVoter: 100, MaxEntries: 100}

func TestVotesOfOneVoterReplaceEachOtherPerTarget(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	if err := st.AddReport(ctx, vote("91.198.174.0/24", "op:a", "alpha", peerDecisionID, 1, 100, 9000), 0, bigLimits); err != nil {
		t.Fatal(err)
	}
	newer := vote("91.198.174.0/24", "op:a", "alpha", fmt.Sprintf("%032x", 2), 2, 200, 9000)
	if err := st.AddReport(ctx, newer, 0, bigLimits); err != nil {
		t.Fatal(err)
	}
	reps, err := st.Reports(ctx, "zone1", prefixOf("91.198.174.0/24"), 150, 0)
	if err != nil || len(reps) != 1 {
		t.Fatalf("reports = %+v, %v; want the one vote of op:a", reps, err)
	}
	if reps[0].ID != newer.ID || reps[0].Weight != 2 {
		t.Fatalf("newer vote did not replace the older one: %+v", reps[0])
	}
}

func TestVotesAreKeyedByTarget(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	if err := st.AddReport(ctx, vote("91.198.174.0/24", "op:a", "alpha", peerDecisionID, 1, 100, 9000), 0, bigLimits); err != nil {
		t.Fatal(err)
	}
	if err := st.AddReport(ctx, vote("91.198.174.7/32", "op:b", "beta", fmt.Sprintf("%032x", 2), 1, 100, 9000), 0, bigLimits); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"91.198.174.0/24", "91.198.174.7/32"} {
		if reps, _ := st.Reports(ctx, "zone1", prefixOf(target), 150, 0); len(reps) != 1 {
			t.Fatalf("votes for %s = %d, want 1: an overlapping target must not add to another quorum", target, len(reps))
		}
	}
}

func TestRelayOfLowerWeightDoesNotReplaceLiveVote(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	if err := st.AddReport(ctx, vote("91.198.174.7/32", "op:a", "direct", peerDecisionID, 2, 100, 9000), 0, bigLimits); err != nil {
		t.Fatal(err)
	}
	if err := st.AddReport(ctx, vote("91.198.174.7/32", "op:a", "relay", fmt.Sprintf("%032x", 2), 1, 101, 9000), 0, bigLimits); err != nil {
		t.Fatal(err)
	}
	reps, _ := st.Reports(ctx, "zone1", prefixOf("91.198.174.7/32"), 150, 0)
	if len(reps) != 1 || reps[0].Weight != 2 || reps[0].Sender != "direct" {
		t.Fatalf("relay weakened the direct vote: %+v", reps)
	}
}

func TestReportsCountOnlyWithinWindowAndBeforeExpiry(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	if err := st.AddReport(ctx, vote("91.198.174.7/32", "op:a", "alpha", peerDecisionID, 1, 100, 1000), 0, bigLimits); err != nil {
		t.Fatal(err)
	}
	target := prefixOf("91.198.174.7/32")
	for _, c := range []struct {
		name          string
		now, windowAt int64
		want          int
	}{
		{"live", 500, 50, 1},
		{"seen before the window", 500, 150, 0},
		{"decision expired", 1000, 0, 0},
	} {
		reps, err := st.Reports(ctx, "zone1", target, c.now, c.windowAt)
		if err != nil || len(reps) != c.want {
			t.Errorf("%s: %d reports, %v; want %d", c.name, len(reps), err, c.want)
		}
	}
}

func TestPruneReportsDropsExpiredVotes(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	if err := st.AddReport(ctx, vote("91.198.174.7/32", "op:a", "alpha", peerDecisionID, 1, 100, 1000), 0, bigLimits); err != nil {
		t.Fatal(err)
	}
	if err := st.AddReport(ctx, vote("91.198.174.8/32", "op:b", "alpha", fmt.Sprintf("%032x", 2), 1, 100, 5000), 0, bigLimits); err != nil {
		t.Fatal(err)
	}
	if n, err := st.PruneReports(ctx, 1000); err != nil || n != 1 {
		t.Fatalf("pruned %d, %v; want the expired vote only", n, err)
	}
}

func TestDeleteReportsRemovesOnlyTheVoteOfTheOrigin(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	if err := st.AddReport(ctx, vote("91.198.174.7/32", "op:a", "alpha", peerDecisionID, 1, 100, 9000), 0, bigLimits); err != nil {
		t.Fatal(err)
	}
	if n, err := st.DeleteReports(ctx, "someone-else", peerDecisionID); err != nil || n != 0 {
		t.Fatalf("revocation by another origin removed %d votes, %v", n, err)
	}
	if n, err := st.DeleteReports(ctx, "o-op:a", peerDecisionID); err != nil || n != 1 {
		t.Fatalf("revocation by the origin removed %d votes, %v; want 1", n, err)
	}
	if n, err := st.DeleteReports(ctx, "o-op:a", peerDecisionID); err != nil || n != 0 {
		t.Fatalf("repeat removed %d votes, %v", n, err)
	}
	if reps, _ := st.Reports(ctx, "zone1", prefixOf("91.198.174.7/32"), 150, 0); len(reps) != 0 {
		t.Fatalf("vote left after revocation: %+v", reps)
	}
}

func TestClearReportsEndsTheQuorumOfATarget(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	if err := st.AddReport(ctx, vote("91.198.174.7/32", "op:a", "alpha", peerDecisionID, 1, 100, 9000), 0, bigLimits); err != nil {
		t.Fatal(err)
	}
	if err := st.ClearReports(ctx, "zone1", prefixOf("91.198.174.7/32")); err != nil {
		t.Fatal(err)
	}
	if reps, _ := st.Reports(ctx, "zone1", prefixOf("91.198.174.7/32"), 150, 0); len(reps) != 0 {
		t.Fatalf("votes left after adoption: %+v", reps)
	}
}

func TestPruneConfirmationsKeepsOnlyActiveDecisions(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	ev := AuditEvent{AtMs: 1, Actor: "t", Action: "peer.trust", Details: []byte("{}")}
	if err := st.PutPeer(ctx, testPeer("alpha"), AuditEvent{AtMs: 1, Actor: "t", Action: "peer.add", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	live, gone := fmt.Sprintf("%032x", 1), fmt.Sprintf("%032x", 2)
	for _, id := range []string{live, gone} {
		d := wire.Decision{ID: id, Target: prefixOf("91.198.174.7/32"), Action: wire.Block, Source: wire.Local,
			Shareable: true, Score: 5, Confidence: 1, Scenarios: []string{"s"}, CreatedAtMs: 1, ExpiresAtMs: 10_000, Origin: "o"}
		if _, err := st.PutDecision(ctx, "zone1", d, nil, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := st.ConfirmPeerDecision(ctx, "zone1", id, []string{"alpha"}, 0.02, 0.8, 2, ev); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.RemoveDecision(ctx, "zone1", gone, 3, &ev); err != nil {
		t.Fatal(err)
	}
	if n, err := st.PruneConfirmations(ctx, 5); err != nil || n != 1 {
		t.Fatalf("pruned %d, %v; want the confirmation of the removed decision", n, err)
	}
	if n, err := st.PruneConfirmations(ctx, 10_000); err != nil || n != 1 {
		t.Fatalf("pruned %d, %v; want the confirmation of the decision that expired", n, err)
	}
}

func TestTombstoneKeepsFirstRevocation(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	first := Tombstone{Revocation: []byte(`{"key_id":"a"}`), UntilMs: 500, Sender: "alpha"}
	if err := st.PutTombstone(ctx, peerDecisionID, "beta", first, 0, 10); err != nil {
		t.Fatal(err)
	}
	if err := st.PutTombstone(ctx, peerDecisionID, "beta", Tombstone{Revocation: []byte(`{}`), UntilMs: 900, Sender: "alpha"}, 0, 10); err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.Tombstone(ctx, peerDecisionID, "beta")
	if err != nil || !ok || got.UntilMs != 500 {
		t.Fatalf("tombstone = %+v, %v, %v; the first one must stay", got, ok, err)
	}
	if n, _ := st.PruneTombstones(ctx, 600); n != 1 {
		t.Fatalf("pruned %d tombstones, want 1", n)
	}
}

// A revocation of the same ID by another origin is another tombstone: it cannot block the decision of the first.
func TestTombstonesAreKeyedByOrigin(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	forged := Tombstone{Revocation: []byte(`{"origin":"alpha"}`), UntilMs: 500, Sender: "alpha"}
	if err := st.PutTombstone(ctx, peerDecisionID, "alpha", forged, 0, 10); err != nil {
		t.Fatal(err)
	}
	real := Tombstone{Revocation: []byte(`{"origin":"beta"}`), UntilMs: 900, Sender: "beta"}
	if err := st.PutTombstone(ctx, peerDecisionID, "beta", real, 0, 10); err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.Tombstone(ctx, peerDecisionID, "beta")
	if err != nil || !ok || string(got.Revocation) != `{"origin":"beta"}` {
		t.Fatalf("tombstone of beta = %+v, %v, %v; want beta's own revocation", got, ok, err)
	}
	if _, ok, _ := st.Tombstone(ctx, peerDecisionID, "gamma"); ok {
		t.Fatal("a tombstone of gamma appeared for an ID nobody of gamma revoked")
	}
}

// Revocations of decisions that are not known here are capped per origin and per sender, so a peer cannot fill the
// disk with random IDs. A known decision is not pending and is never refused.
func TestPendingTombstonesAreCappedPerOriginAndSender(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	put := func(n int, origin, sender string, pending bool) error {
		return st.PutTombstone(ctx, fmt.Sprintf("%032x", n), origin,
			Tombstone{Revocation: []byte(`{}`), UntilMs: 900, Sender: sender, Pending: pending}, 0, 2)
	}
	for _, n := range []int{1, 2} {
		if err := put(n, "beta", "alpha", true); err != nil {
			t.Fatalf("pending %d: %v", n, err)
		}
	}
	if err := put(3, "beta", "gamma", true); !errors.Is(err, ErrTombstoneLimit) {
		t.Fatalf("third pending tombstone of the origin: %v, want ErrTombstoneLimit", err)
	}
	if err := put(4, "delta", "alpha", true); !errors.Is(err, ErrTombstoneLimit) {
		t.Fatalf("third pending tombstone of the sender: %v, want ErrTombstoneLimit", err)
	}
	if err := put(5, "delta", "gamma", true); err != nil {
		t.Fatalf("other origin and sender: %v", err)
	}
	if err := put(6, "beta", "alpha", false); err != nil {
		t.Fatalf("known decision refused at the cap: %v", err)
	}
}

// The votes of a removed peer go with it: a master imported again with a new key must not count the old key's votes.
func TestDeletePeerDropsVotesOfTheSenderAndTheOrigin(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	if err := st.PutPeer(ctx, testPeer("alpha"), AuditEvent{AtMs: 1, Actor: "t", Action: "peer.add", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	bySender := vote("91.198.174.7/32", "op:a", "alpha", peerDecisionID, 1, 100, 9000)
	byOrigin := vote("91.198.174.8/32", "op:b", "gamma", peerDecisionID, 1, 100, 9000)
	byOrigin.Origin = "alpha"
	kept := vote("91.198.174.9/32", "op:c", "gamma", peerDecisionID, 1, 100, 9000)
	for _, r := range []Report{bySender, byOrigin, kept} {
		if err := st.AddReport(ctx, r, 0, bigLimits); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.DeletePeer(ctx, "alpha", AuditEvent{AtMs: 2, Actor: "t", Action: "peer.remove", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"91.198.174.7/32", "91.198.174.8/32"} {
		if reps, _ := st.Reports(ctx, "zone1", prefixOf(target), 150, 0); len(reps) != 0 {
			t.Fatalf("votes of the removed peer left for %s: %+v", target, reps)
		}
	}
	if reps, _ := st.Reports(ctx, "zone1", prefixOf("91.198.174.9/32"), 150, 0); len(reps) != 1 {
		t.Fatalf("vote of another master removed: %+v", reps)
	}
}

// A block adopted from a peer and cut into parts keeps its chain on every part, and the parts are not queued for the
// peers: they have the block. Resync and withdrawal find the parts through the ID of the block.
func TestCutPeerBlockKeepsChainOnParts(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	ev := AuditEvent{AtMs: 1, Actor: "t", Action: "a", Details: []byte("{}")}
	block := peerBlock(peerDecisionID, "91.198.174.0/24")
	if _, err := st.AdoptPeerDecision(ctx, "zone1", block, "beta", []byte(`{"origin":{}}`), ev); err != nil {
		t.Fatal(err)
	}
	first, second := "10112233445566778899aabbccddeeff", "20112233445566778899aabbccddeeff"
	if _, err := st.ReplaceDecision(ctx, "zone1", peerDecisionID, []wire.Decision{
		peerBlock(first, "91.198.174.0/25"), peerBlock(second, "91.198.174.128/25")}, 2, nil); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{first, second} {
		c, ok, err := st.PeerChain(ctx, "zone1", id)
		if err != nil || !ok || c.From != "beta" || c.OriginID != peerDecisionID {
			t.Fatalf("chain of part %s = %+v, %v, %v; want beta with origin %s", id, c, ok, err, peerDecisionID)
		}
	}
	if refs, err := st.ActiveFrom(ctx, "beta"); err != nil || len(refs) != 2 {
		t.Fatalf("active from beta = %v, %v; want the two parts", refs, err)
	}
	entries, err := st.Outbox(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Kind == OutboxUpsert && e.DecisionID != peerDecisionID {
			t.Fatalf("part %s queued for the peers as a new decision", e.DecisionID)
		}
	}
	if err := st.StageResync(ctx, "beta", []string{peerDecisionID}); err != nil {
		t.Fatal(err)
	}
	if unlisted, err := st.ActiveFromUnlisted(ctx, "beta"); err != nil || len(unlisted) != 0 {
		t.Fatalf("parts unlisted by a resync that lists the block: %v, %v", unlisted, err)
	}
	third := "30112233445566778899aabbccddeeff"
	if _, err := st.ReplaceDecision(ctx, "zone1", first, []wire.Decision{peerBlock(third, "91.198.174.0/25")}, 3, nil); err != nil {
		t.Fatal(err)
	}
	if c, ok, err := st.PeerChain(ctx, "zone1", third); err != nil || !ok || c.OriginID != peerDecisionID {
		t.Fatalf("chain of a part cut again = %+v, %v, %v", c, ok, err)
	}
	if active, err := st.ActiveByID(ctx, peerDecisionID); err != nil || len(active) != 2 {
		t.Fatalf("active parts of the block = %d, %v; want 2", len(active), err)
	}
}

// A confirmation of an adopted block lasts while one of its parts is active, so the parts cannot confirm it again.
func TestPruneConfirmationsKeepsCutBlockWhileAPartIsActive(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	ev := AuditEvent{AtMs: 1, Actor: "t", Action: "a", Details: []byte("{}")}
	if _, err := st.AdoptPeerDecision(ctx, "zone1", peerBlock(peerDecisionID, "91.198.174.0/24"), "beta",
		[]byte(`{"origin":{}}`), ev); err != nil {
		t.Fatal(err)
	}
	if done, err := st.ConfirmPeerDecision(ctx, "zone1", peerDecisionID, []string{"beta"}, 0.02, 0.8, 3, ev); err != nil || !done {
		t.Fatalf("first confirmation: %v, %v", done, err)
	}
	part := "10112233445566778899aabbccddeeff"
	if _, err := st.ReplaceDecision(ctx, "zone1", peerDecisionID, []wire.Decision{peerBlock(part, "91.198.174.0/25")}, 4, nil); err != nil {
		t.Fatal(err)
	}
	if n, err := st.PruneConfirmations(ctx, 5); err != nil || n != 0 {
		t.Fatalf("pruned %d confirmations of a block with an active part, %v", n, err)
	}
	if done, err := st.ConfirmPeerDecision(ctx, "zone1", peerDecisionID, []string{"beta"}, 0.02, 0.8, 6, ev); err != nil || done {
		t.Fatalf("second confirmation of the block: %v, %v; want none", done, err)
	}
}

// peerBlock is a shareable block adopted from alpha, as the receiver stores it.
func peerBlock(id, target string) wire.Decision {
	return wire.Decision{ID: id, Target: prefixOf(target), Action: wire.Block, Source: wire.Peer, Shareable: true,
		CreatedAtMs: 1, ExpiresAtMs: 1 << 40, Origin: "alpha"}
}

// fakeKeyID is a 64-character hex string for a test peer; the store does not check that it is a hash.
func fakeKeyID(id string) string {
	k := make([]byte, 32)
	copy(k, id)
	return fmt.Sprintf("%x", k)
}

func TestFloodingSenderHitsItsLimitAndOthersStay(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	lim := ReportLimits{PerSender: 3, PerVoter: 100, MaxEntries: 100}
	for i := range 3 {
		if err := st.AddReport(ctx, vote(fmt.Sprintf("91.198.%d.0/24", i), fmt.Sprintf("op:v%d", i), "evil",
			fmt.Sprintf("%032x", i+1), 1, 10, 9000), 0, lim); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.AddReport(ctx, vote("91.198.9.0/24", "op:v9", "evil", fmt.Sprintf("%032x", 9), 1, 10, 9000), 0, lim); !errors.Is(err, ErrReportLimit) {
		t.Fatalf("fourth vote of evil: %v, want ErrReportLimit", err)
	}
	if err := st.AddReport(ctx, vote("91.198.9.0/24", "op:w", "good", fmt.Sprintf("%032x", 9), 1, 10, 9000), 0, lim); err != nil {
		t.Fatalf("vote of another sender refused: %v", err)
	}
}

func TestVoterLimitRefusesNewVotesOnly(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	lim := ReportLimits{PerSender: 100, PerVoter: 1, MaxEntries: 100}
	if err := st.AddReport(ctx, vote("91.198.174.7/32", "op:x", "s1", peerDecisionID, 1, 10, 9000), 0, lim); err != nil {
		t.Fatal(err)
	}
	if err := st.AddReport(ctx, vote("91.198.174.8/32", "op:x", "s2", fmt.Sprintf("%032x", 2), 1, 10, 9000), 0, lim); !errors.Is(err, ErrReportLimit) {
		t.Fatalf("second vote of voter: %v, want ErrReportLimit", err)
	}
	// Replacing the voter's own vote for the target is not a new one.
	if err := st.AddReport(ctx, vote("91.198.174.7/32", "op:x", "s1", fmt.Sprintf("%032x", 3), 1, 11, 9000), 0, lim); err != nil {
		t.Fatalf("replacement refused: %v", err)
	}
}

func TestGlobalOverflowEvictsOldestOfBiggestSender(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	lim := ReportLimits{PerSender: 100, PerVoter: 100, MaxEntries: 3}
	targets := []string{"91.198.1.0/24", "91.198.2.0/24", "91.198.3.0/24"}
	for i, target := range targets {
		if err := st.AddReport(ctx, vote(target, fmt.Sprintf("op:v%d", i), "evil", fmt.Sprintf("%032x", i+1), 1, int64(10+i), 9000), 0, lim); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.AddReport(ctx, vote("91.198.4.0/24", "op:w", "good", fmt.Sprintf("%032x", 4), 1, 50, 9000), 0, lim); err != nil {
		t.Fatal(err)
	}
	if reps, _ := st.Reports(ctx, "zone1", prefixOf(targets[0]), 60, 0); len(reps) != 0 {
		t.Fatalf("oldest vote of the flooder survived: %+v", reps)
	}
	if reps, _ := st.Reports(ctx, "zone1", prefixOf(targets[2]), 60, 0); len(reps) != 1 {
		t.Fatalf("newer vote of the flooder was displaced too: %+v", reps)
	}
	if reps, _ := st.Reports(ctx, "zone1", prefixOf("91.198.4.0/24"), 60, 0); len(reps) != 1 || reps[0].Sender != "good" {
		t.Fatalf("vote of another sender lost: %+v", reps)
	}
}
