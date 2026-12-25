package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// collisionAudit is the audit event of the adoptions in these tests.
var collisionAudit = AuditEvent{AtMs: 1, Actor: "t", Action: "a", Details: []byte("{}")}

// fromOrigin is a peer block with the given ID and origin.
func fromOrigin(id, origin, target string) wire.Decision {
	d := peerBlock(id, target)
	d.Origin = origin
	return d
}

// adoptFrom stores d as adopted from the peer and reports whether it was stored.
func adoptFrom(t *testing.T, st Store, d wire.Decision, from string) bool {
	t.Helper()
	stored, err := st.AdoptPeerDecision(context.Background(), "zone1", d, from, []byte(`{}`), collisionAudit)
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// localIDOf returns the local ID of the active decision that origin signed with originID, the ID the zone's peer
// decision was stored under.
func localIDOf(t *testing.T, st Store, originID, origin string) string {
	t.Helper()
	ds, err := st.ActiveByID(context.Background(), originID)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range ds {
		if d.Origin == origin {
			return d.ID
		}
	}
	t.Fatalf("no active decision of %s with origin ID %s", origin, originID)
	return ""
}

// formerDerivedID is the local ID that an earlier version stored a colliding decision under. A peer could compute
// it, so the store must not depend on it.
func formerDerivedID(origin, id string) string {
	raw, _ := hex.DecodeString(id)
	sum := sha256.Sum256(append(append([]byte(origin), 0), raw...))
	return hex.EncodeToString(sum[:16])
}

// A decision of origin alpha whose ID another origin holds in the zone is stored under a random local ID, with the
// original ID as origin_id. The holder is left as it was.
func TestCollidingIDIsStoredUnderOwnIDWhenHeldByAnotherOrigin(t *testing.T) {
	cases := []struct {
		name   string
		holder string
		hold   func(t *testing.T, st Store)
	}{
		{"other origin's row", "xray", func(t *testing.T, st Store) {
			adoptFrom(t, st, fromOrigin(peerDecisionID, "xray", "91.198.174.7/32"), "beta")
		}},
		{"other origin's removed row", "xray", func(t *testing.T, st Store) {
			adoptFrom(t, st, fromOrigin(peerDecisionID, "xray", "91.198.174.7/32"), "beta")
			if _, err := st.WithdrawPeerDecision(context.Background(), "zone1", peerDecisionID, false, false, 5, collisionAudit); err != nil {
				t.Fatal(err)
			}
		}},
		{"own local row", "beta", func(t *testing.T, st Store) {
			d := wire.Decision{ID: peerDecisionID, Target: prefixOf("91.198.174.7/32"), Action: wire.Block,
				Source: wire.Local, Shareable: true, CreatedAtMs: 1, ExpiresAtMs: 1 << 40, Origin: "beta"}
			if _, err := st.PutDecision(context.Background(), "zone1", d, nil, nil); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			st := openPeerStore(t)
			c.hold(t, st)
			a := fromOrigin(peerDecisionID, "alpha", "10.0.0.0/8")
			if !adoptFrom(t, st, a, "beta") {
				t.Fatal("alpha's decision with a held ID was not stored")
			}
			local := localIDOf(t, st, peerDecisionID, "alpha")
			if local == peerDecisionID {
				t.Fatal("alpha's decision was stored under the held ID")
			}
			got, ok, err := st.DecisionAny(ctx, "zone1", local)
			if err != nil || !ok || got.ID != local || got.Origin != "alpha" {
				t.Fatalf("local row = %+v, %v, %v; want alpha's decision under %s", got, ok, err, local)
			}
			c2, ok, err := st.PeerChain(ctx, "zone1", local)
			if err != nil || !ok || c2.OriginID != peerDecisionID || c2.From != "beta" {
				t.Fatalf("chain of local row = %+v, %v, %v", c2, ok, err)
			}
			held, ok, err := st.DecisionAny(ctx, "zone1", peerDecisionID)
			if err != nil || !ok || held.Origin != c.holder || held.Target != prefixOf("91.198.174.7/32") {
				t.Fatalf("holder row = %+v, %v, %v; want origin %s unchanged", held, ok, err, c.holder)
			}
			if again := adoptFrom(t, st, a, "beta"); again {
				t.Fatal("repeated adoption of the colliding decision stored it again")
			}
		})
	}
}

// A peer that knows the ID cannot block alpha's decision by holding the ID that the earlier version derived from it:
// alpha's decision is still stored, under its own random ID.
func TestCollidingDecisionIsStoredWhenFormerDerivedIDIsHeld(t *testing.T) {
	st := openPeerStore(t)
	// xray holds the ID that alpha's former derived ID would be, so the earlier version refused alpha's decision.
	derived := formerDerivedID("alpha", peerDecisionID)
	if !adoptFrom(t, st, fromOrigin(peerDecisionID, "xray", "91.198.174.7/32"), "beta") {
		t.Fatal("xray's decision was not stored")
	}
	if !adoptFrom(t, st, fromOrigin(derived, "xray", "91.198.174.9/32"), "beta") {
		t.Fatal("xray's decision under alpha's former derived ID was not stored")
	}
	a := fromOrigin(peerDecisionID, "alpha", "10.0.0.0/8")
	if !adoptFrom(t, st, a, "beta") {
		t.Fatal("alpha's decision was refused because the former derived ID was held")
	}
	local := localIDOf(t, st, peerDecisionID, "alpha")
	if local == derived || local == peerDecisionID {
		t.Fatalf("alpha's decision stored under %s, want a random ID", local)
	}
	if again := adoptFrom(t, st, a, "beta"); again {
		t.Fatal("repeated adoption of alpha's decision stored it again")
	}
}

// Adoption and the lookups are origin-aware: another origin's chain under the ID does not make a decision known.
func TestKnownAndAdoptedAreOriginAware(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	if !adoptFrom(t, st, fromOrigin(peerDecisionID, "xray", "91.198.174.7/32"), "beta") {
		t.Fatal("xray's decision was not stored")
	}
	known, err := st.KnownDecision(ctx, "alpha", peerDecisionID)
	if err != nil || known {
		t.Fatalf("alpha's ID known through xray's chain: %v, %v", known, err)
	}
	adopted, err := st.AdoptedDecision(ctx, "zone1", peerDecisionID, "alpha")
	if err != nil || adopted {
		t.Fatalf("alpha's decision adopted through xray's row: %v, %v", adopted, err)
	}
	known, err = st.KnownDecision(ctx, "xray", peerDecisionID)
	if err != nil || !known {
		t.Fatalf("xray's decision not known: %v, %v", known, err)
	}
	adopted, err = st.AdoptedDecision(ctx, "zone1", peerDecisionID, "xray")
	if err != nil || !adopted {
		t.Fatalf("xray's decision not adopted: %v, %v", adopted, err)
	}
	if !adoptFrom(t, st, fromOrigin(peerDecisionID, "alpha", "10.0.0.0/8"), "beta") {
		t.Fatal("alpha's decision was not stored")
	}
	known, err = st.KnownDecision(ctx, "alpha", peerDecisionID)
	if err != nil || !known {
		t.Fatalf("alpha's decision not known after adoption: %v, %v", known, err)
	}
}

// removals returns the outbox entries of kind remove.
func removals(t *testing.T, st Store) []OutboxEntry {
	t.Helper()
	entries, err := st.Outbox(context.Background(), 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []OutboxEntry
	for _, e := range entries {
		if e.Kind == OutboxRemove {
			out = append(out, e)
		}
	}
	return out
}

// A new tombstone queues one removal per zone for a copy of the origin's decision that was removed here, so the
// revocation reaches the peers. Repeats queue nothing, and copies that cannot be sent queue nothing either.
func TestNewTombstoneRequeuesRemovedCopies(t *testing.T) {
	const now = 5000
	cases := []struct {
		name      string
		origin    string
		expires   int64
		shareable bool
		withdraw  bool
		pending   bool
		limit     int
		wantErr   error
		want      int
	}{
		{name: "removed copy", origin: "alpha", expires: 1 << 40, shareable: true, withdraw: true, limit: 10, want: 1},
		{name: "expired copy", origin: "alpha", expires: now - 1, shareable: true, withdraw: true, limit: 10, want: 0},
		{name: "not shareable", origin: "alpha", expires: 1 << 40, shareable: false, withdraw: true, limit: 10, want: 0},
		{name: "active copy", origin: "alpha", expires: 1 << 40, shareable: true, withdraw: false, limit: 10, want: 0},
		{name: "other origin", origin: "gamma", expires: 1 << 40, shareable: true, withdraw: true, limit: 10, want: 0},
		{name: "refused at limit", origin: "alpha", expires: 1 << 40, shareable: true, withdraw: true,
			pending: true, limit: 0, wantErr: ErrTombstoneLimit, want: 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			st := openPeerStore(t)
			d := fromOrigin(peerDecisionID, "alpha", "91.198.174.7/32")
			d.Shareable = c.shareable
			d.ExpiresAtMs = c.expires
			if !adoptFrom(t, st, d, "beta") {
				t.Fatal("decision was not stored")
			}
			if c.withdraw {
				if _, err := st.WithdrawPeerDecision(ctx, "zone1", peerDecisionID, false, false, now-1, collisionAudit); err != nil {
					t.Fatal(err)
				}
			}
			tomb := Tombstone{Revocation: []byte(`{}`), UntilMs: 1 << 40, Sender: "beta", Pending: c.pending}
			err := st.PutTombstone(ctx, peerDecisionID, c.origin, tomb, now, c.limit)
			if !errors.Is(err, c.wantErr) && !(err == nil && c.wantErr == nil) {
				t.Fatalf("PutTombstone = %v, want %v", err, c.wantErr)
			}
			if got := len(removals(t, st)); got != c.want {
				t.Fatalf("removals queued = %d, want %d", got, c.want)
			}
			if c.wantErr != nil {
				return
			}
			if err := st.PutTombstone(ctx, peerDecisionID, c.origin, tomb, now, c.limit); err != nil {
				t.Fatal(err)
			}
			if got := len(removals(t, st)); got != c.want {
				t.Fatalf("after a repeated revocation: %d removals, want %d", got, c.want)
			}
		})
	}
}

// With about 30,000 decisions in the table, 200 revocations of known, already removed decisions are queued within a
// generous limit: the search starts at the chains of the ID, not at the table.
func TestRevocationsWithManyDecisionsStayBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("bulk setup")
	}
	ctx := context.Background()
	st := openPeerStore(t)
	s := st.(*sqliteStore)
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	const bulk = 30000
	for i := 0; i < bulk; i++ {
		id := make([]byte, 16)
		id[0], id[14], id[15] = 0xff, byte(i>>8), byte(i)
		zero := make([]byte, 16)
		if _, err := tx.ExecContext(ctx, `INSERT INTO decisions (zone, id, version, action, source, family, target,
			net_start, net_end, expires_at_ms, removed_at_ms, body) VALUES ('zone1', ?, ?, 'block', 'peer', 4,
			'203.0.113.1/32', ?, ?, ?, 1, '{"origin":"bulk","shareable":true}')`,
			id, int64(i+1), zero, zero, int64(1)<<40); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	const n = 200
	const now = 5000
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("%032x", i+1)
		if !adoptFrom(t, st, fromOrigin(id, "alpha", fmt.Sprintf("10.%d.0.1/32", i)), "beta") {
			t.Fatal("decision was not stored")
		}
		if _, err := st.WithdrawPeerDecision(ctx, "zone1", id, false, false, now-1, collisionAudit); err != nil {
			t.Fatal(err)
		}
	}

	start := time.Now()
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("%032x", i+1)
		tomb := Tombstone{Revocation: []byte(`{}`), UntilMs: 1 << 40, Sender: "beta"}
		if err := st.PutTombstone(ctx, id, "alpha", tomb, now, 1000); err != nil {
			t.Fatal(err)
		}
	}
	elapsed := time.Since(start)
	t.Logf("%d revocations took %v", n, elapsed)
	if elapsed > time.Second {
		t.Fatalf("%d revocations took %v with %d decisions in the table", n, elapsed, bulk)
	}
	if got := len(removals(t, st)); got != n {
		t.Fatalf("removals queued = %d, want %d", got, n)
	}
}
