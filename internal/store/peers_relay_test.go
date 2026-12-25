package store

import (
	"context"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Parts of the block peerDecisionID that the cuts in these tests create.
const (
	partA = "10112233445566778899aabbccddeeff"
	partB = "20112233445566778899aabbccddeeff"
	partC = "30112233445566778899aabbccddeeff"
	partD = "40112233445566778899aabbccddeeff"
)

var relayEv = AuditEvent{AtMs: 1, Actor: "t", Action: "a", Details: []byte("{}")}

// adoptBlockFromBeta adopts the block peerDecisionID of alpha, delivered by beta.
func adoptBlockFromBeta(t *testing.T, st Store) {
	t.Helper()
	if stored, err := st.AdoptPeerDecision(context.Background(), "zone1", peerBlock(peerDecisionID, "91.198.174.0/24"),
		"beta", []byte(`{"origin":{}}`), relayEv); err != nil || !stored {
		t.Fatalf("adopt block: %v, %v", stored, err)
	}
}

// cutInTwo replaces the decision id with the halves a and b.
func cutInTwo(t *testing.T, st Store, id, a, b string, now int64) {
	t.Helper()
	if _, err := st.ReplaceDecision(context.Background(), "zone1", id, []wire.Decision{
		peerBlock(a, "91.198.174.0/25"), peerBlock(b, "91.198.174.128/25")}, now, nil); err != nil {
		t.Fatal(err)
	}
}

// withdrawByRelay withdraws an active decision the way a relay's withdrawal does.
func withdrawByRelay(t *testing.T, st Store, id string, now int64) {
	t.Helper()
	done, err := st.WithdrawPeerDecision(context.Background(), "zone1", id, false, true, now, relayEv)
	if err != nil || !done {
		t.Fatalf("withdraw %s by relay: %v, %v", id, done, err)
	}
}

// A relay withdrawal of one part does not touch the other part of the block.
func TestRelayWithdrawalOfOnePartKeepsTheOther(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	adoptBlockFromBeta(t, st)
	cutInTwo(t, st, peerDecisionID, partA, partB, 2)
	withdrawByRelay(t, st, partA, 3)
	if refs, err := st.ActiveFrom(ctx, "beta"); err != nil || len(refs) != 1 || refs[0].ID != partB {
		t.Fatalf("active from beta after one part was withdrawn = %v, %v; want part B only", refs, err)
	}
	if ok, err := st.AdoptedDecision(ctx, "zone1", peerDecisionID, "alpha"); err != nil || !ok {
		t.Fatalf("block not adopted while part B is active: %v, %v", ok, err)
	}
	withdrawByRelay(t, st, partB, 4)
	if ok, err := st.AdoptedDecision(ctx, "zone1", peerDecisionID, "alpha"); err != nil || ok {
		t.Fatalf("block still adopted after every part was withdrawn by the relay: %v, %v", ok, err)
	}
}

// A part that an administrator removed stays removed when the relay withdraws its sibling, and the origin's delivery
// does not bring the block back.
func TestAdministratorRemovedPartStaysRemoved(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	adoptBlockFromBeta(t, st)
	cutInTwo(t, st, peerDecisionID, partA, partB, 2)
	if _, err := st.RemoveDecision(ctx, "zone1", partA, 3, nil); err != nil {
		t.Fatal(err)
	}
	withdrawByRelay(t, st, partB, 4)
	if ok, err := st.AdoptedDecision(ctx, "zone1", peerDecisionID, "alpha"); err != nil || !ok {
		t.Fatalf("block adoptable again after the administrator removed a part: %v, %v", ok, err)
	}
	if stored, err := st.AdoptPeerDecision(ctx, "zone1", peerBlock(peerDecisionID, "91.198.174.0/24"), "gamma",
		[]byte(`{"origin":{}}`), relayEv); err != nil || stored {
		t.Fatalf("origin's delivery stored the block again: %v, %v", stored, err)
	}
	if refs, err := st.ActiveFrom(ctx, "beta"); err != nil || len(refs) != 0 {
		t.Fatalf("active from beta = %v, %v; want none", refs, err)
	}
}

// A block whose parts were all withdrawn by the relay is adopted again, also when a part was cut a second time.
func TestBlockWithdrawnByRelayIsAdoptedAgainAfterSecondCut(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	adoptBlockFromBeta(t, st)
	cutInTwo(t, st, peerDecisionID, partA, partB, 2)
	cutInTwo(t, st, partA, partC, partD, 3)
	if refs, err := st.ActiveFrom(ctx, "beta"); err != nil || len(refs) != 3 {
		t.Fatalf("active from beta after the second cut = %v, %v; want 3 parts", refs, err)
	}
	for i, id := range []string{partC, partD, partB} {
		withdrawByRelay(t, st, id, int64(4+i))
	}
	if ok, err := st.AdoptedDecision(ctx, "zone1", peerDecisionID, "alpha"); err != nil || ok {
		t.Fatalf("block still adopted after every part was withdrawn by the relay: %v, %v", ok, err)
	}
	if stored, err := st.AdoptPeerDecision(ctx, "zone1", peerBlock(peerDecisionID, "91.198.174.0/24"), "beta",
		[]byte(`{"origin":{}}`), relayEv); err != nil || !stored {
		t.Fatalf("block not adopted again: %v, %v", stored, err)
	}
}

// A resync that lists a cut block keeps its parts active: the listed ID is the origin's ID of all of them.
func TestResyncListingCutBlockKeepsItsParts(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	adoptBlockFromBeta(t, st)
	cutInTwo(t, st, peerDecisionID, partA, partB, 2)
	if err := st.StageResync(ctx, "beta", []string{peerDecisionID}); err != nil {
		t.Fatal(err)
	}
	if unlisted, err := st.ActiveFromUnlisted(ctx, "beta"); err != nil || len(unlisted) != 0 {
		t.Fatalf("parts unlisted by a resync that lists the block: %v, %v", unlisted, err)
	}
	if refs, err := st.ActiveFrom(ctx, "beta"); err != nil || len(refs) != 2 {
		t.Fatalf("active from beta = %v, %v; want both parts", refs, err)
	}
}

// The votes relayed through the key of a removed peer go with it, not only the votes it sent or originated.
func TestDeletePeerDropsVotesRelayedThroughItsKey(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	if err := st.PutPeer(ctx, testPeer("alpha"), relayEv); err != nil {
		t.Fatal(err)
	}
	viaAlpha := vote("91.198.174.7/32", "op:a", "gamma", peerDecisionID, 1, 100, 9000)
	viaAlpha.Relay = []byte(`{"hops":[{"key_id":"` + fakeKeyID("beta") + `"},{"key_id":"` + fakeKeyID("alpha") + `"}]}`)
	viaBeta := vote("91.198.174.9/32", "op:c", "gamma", peerDecisionID, 1, 100, 9000)
	viaBeta.Relay = []byte(`{"hops":[{"key_id":"` + fakeKeyID("beta") + `"}]}`)
	for _, r := range []Report{viaAlpha, viaBeta} {
		if err := st.AddReport(ctx, r, 0, bigLimits); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.DeletePeer(ctx, "alpha", AuditEvent{AtMs: 2, Actor: "t", Action: "peer.remove", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	if reps, _ := st.Reports(ctx, "zone1", prefixOf("91.198.174.7/32"), 150, 0); len(reps) != 0 {
		t.Fatalf("vote relayed through the removed peer's key left: %+v", reps)
	}
	if reps, _ := st.Reports(ctx, "zone1", prefixOf("91.198.174.9/32"), 150, 0); len(reps) != 1 {
		t.Fatalf("vote relayed through another key removed: %+v", reps)
	}
}
