package store

import (
	"context"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// relayWithHop is a relay JSON whose only hop is signed with the key of the master.
func relayWithHop(master string) []byte {
	return []byte(`{"origin":{},"hops":[{"key_id":"` + fakeKeyID(master) + `"}]}`)
}

// adoptVia adopts a block of origin, delivered by from, whose chain has the given relay.
func adoptVia(t *testing.T, st Store, id string, origin, from string, relay []byte) {
	t.Helper()
	d := peerBlock(id, "91.198.174.0/24")
	d.Origin = origin
	if stored, err := st.AdoptPeerDecision(context.Background(), "zone1", d, from, relay, relayEv); err != nil || !stored {
		t.Fatalf("adopt %s: %v, %v", id, stored, err)
	}
}

func mustDecodeID(t *testing.T, id string) []byte {
	t.Helper()
	raw, err := decodeDecisionID(id)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func refIDs(refs []DecisionRef) map[string]bool {
	out := map[string]bool{}
	for _, r := range refs {
		out[r.ID] = true
	}
	return out
}

// ActiveThrough finds the blocks whose origin or hop is the master, whoever delivered them.
func TestActiveThroughFollowsOriginAndHops(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	for _, m := range []string{"alpha", "beta", "gamma"} {
		if err := st.PutPeer(ctx, testPeer(m), AuditEvent{AtMs: 1, Actor: "t", Action: "peer.add", Details: []byte("{}")}); err != nil {
			t.Fatal(err)
		}
	}
	const (
		byOrigin = "10112233445566778899aabbccddeeff"
		byHop    = "20112233445566778899aabbccddeeff"
		other    = "30112233445566778899aabbccddeeff"
	)
	// Origin alpha, delivered by beta over the hop of gamma.
	adoptVia(t, st, byOrigin, "alpha", "beta", []byte(`{"origin":{},"hops":[]}`))
	// Origin delta, relayed by beta, with gamma as the hop.
	adoptVia(t, st, byHop, "delta", "beta", relayWithHop("gamma"))
	// Origin delta, delivered by beta, unrelated to alpha and gamma.
	adoptVia(t, st, other, "delta", "beta", relayWithHop("beta"))

	cases := []struct {
		master string
		want   []string
	}{
		{"alpha", []string{byOrigin}},
		{"gamma", []string{byHop}},
		{"beta", []string{byOrigin, byHop, other}},
		{"unknown", nil},
	}
	for _, c := range cases {
		refs, err := st.ActiveThrough(ctx, c.master)
		if err != nil {
			t.Fatalf("%s: %v", c.master, err)
		}
		got := refIDs(refs)
		if len(got) != len(c.want) {
			t.Fatalf("%s: %d decisions, want %d", c.master, len(got), len(c.want))
		}
		for _, id := range c.want {
			if !got[id] {
				t.Fatalf("%s: decision %s missing", c.master, id)
			}
		}
	}
}

// Withdrawn decisions and decisions of other zones' state are not returned.
func TestActiveThroughSkipsWithdrawn(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	if err := st.PutPeer(ctx, testPeer("gamma"), AuditEvent{AtMs: 1, Actor: "t", Action: "peer.add", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	adoptVia(t, st, peerDecisionID, "delta", "beta", relayWithHop("gamma"))
	withdrawByRelay(t, st, peerDecisionID, 2)
	if refs, err := st.ActiveThrough(ctx, "gamma"); err != nil || len(refs) != 0 {
		t.Fatalf("withdrawn decision returned: %v, %v", refs, err)
	}
}

// A community decision counts only for the peer that delivered it, not for its origin or hops.
func TestActiveThroughKeepsCommunityDecisions(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	for _, m := range []string{"gamma", "beta"} {
		if err := st.PutPeer(ctx, testPeer(m), AuditEvent{AtMs: 1, Actor: "t", Action: "peer.add", Details: []byte("{}")}); err != nil {
			t.Fatal(err)
		}
	}
	d := peerBlock(peerDecisionID, "91.198.174.0/24")
	d.Origin, d.Source = "gamma", wire.Community
	if stored, err := st.AdoptPeerDecision(ctx, "zone1", d, "beta", relayWithHop("gamma"), relayEv); err != nil || !stored {
		t.Fatalf("adopt: %v, %v", stored, err)
	}
	if refs, err := st.ActiveThrough(ctx, "gamma"); err != nil || len(refs) != 0 {
		t.Fatalf("community decision of a hop withdrawn: %v, %v", refs, err)
	}
	if refs, err := st.ActiveThrough(ctx, "beta"); err != nil || len(refs) != 1 {
		t.Fatalf("community decision of its delivering peer not returned: %v, %v", refs, err)
	}
}

// A relay that is empty, a list or not valid JSON has no hops; it must not fail the query for the other decisions.
// The schema refuses such rows, so the test writes them with the constraint checks off.
func TestActiveThroughIgnoresBrokenRelays(t *testing.T) {
	skipOnPostgres(t, "PostgreSQL cannot switch the check constraints off")
	ctx := context.Background()
	st := openPeerStore(t)
	if err := st.PutPeer(ctx, testPeer("gamma"), AuditEvent{AtMs: 1, Actor: "t", Action: "peer.add", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	adoptVia(t, st, peerDecisionID, "delta", "beta", relayWithHop("gamma"))
	adoptVia(t, st, partA, "delta", "beta", relayWithHop("beta"))
	adoptVia(t, st, partB, "delta", "beta", relayWithHop("beta"))

	// The connection is released before the queries: an in-memory store has one connection for reads and writes.
	func() {
		conn, err := st.(*sqlStore).w.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.ExecContext(ctx, `PRAGMA ignore_check_constraints = ON`); err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = conn.ExecContext(ctx, `PRAGMA ignore_check_constraints = OFF`) }()
		for id, relay := range map[string]string{peerDecisionID: "", partA: "{not json", partB: "[]"} {
			if _, err := conn.ExecContext(ctx, `UPDATE peer_chains SET relay = ? WHERE decision_id = ?`,
				relay, mustDecodeID(t, id)); err != nil {
				t.Fatal(err)
			}
		}
	}()
	refs, err := st.ActiveThrough(ctx, "gamma")
	if err != nil {
		t.Fatalf("broken relays fail the query: %v", err)
	}
	if len(refs) != 0 {
		t.Fatalf("decisions with broken or empty relays matched: %v", refs)
	}
	if refs, err := st.ActiveThrough(ctx, "beta"); err != nil || len(refs) != 3 {
		t.Fatalf("delivering peer's decisions with broken relays: %v, %v; want 3", refs, err)
	}
}
