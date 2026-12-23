package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
)

// communityPeer is a sub-master that applies community versions; canary makes it a canary sub-master.
func communityPeer(t *testing.T, st Store, id string, canary bool) {
	t.Helper()
	p := testPeer(id)
	p.Role, p.Canary = "downstream_submaster", canary
	if err := st.PutPeer(context.Background(), p, testAudit("peer.add")); err != nil {
		t.Fatal(err)
	}
}

func outboxCommunity(t *testing.T, st Store) []OutboxEntry {
	t.Helper()
	entries, err := st.Outbox(context.Background(), 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []OutboxEntry
	for _, e := range entries {
		if e.Kind == OutboxCommunity {
			out = append(out, e)
		}
	}
	return out
}

// An acknowledgement records the versions a peer is entitled to: the observe version for a canary peer while the
// decision is a canary, the block version for every downstream sub-master once it is distributed.
func TestAckRecordsOnlyEntitledVersions(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	communityPeer(t, st, "canary", true)
	communityPeer(t, st, "plain-sub", false)
	if err := st.PutPeer(ctx, testPeer("plain"), testAudit("peer.add")); err != nil {
		t.Fatal(err)
	}
	id := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	if err := st.RecordCommunityAck(ctx, "plain", 1, 10); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordCommunityAck(ctx, "plain-sub", 1, 10); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordCommunityAck(ctx, "canary", 1, 10); err != nil {
		t.Fatal(err)
	}
	ds, err := st.CommunityDeliveries(ctx, id)
	if err != nil || len(ds) != 1 || ds[0].PeerID != "canary" || ds[0].Kind != CommunityObserve {
		t.Fatalf("deliveries after the canary acknowledged = %+v, %v; want the observe version of canary only", ds, err)
	}
	if ok, err := st.PromoteCommunityDecision(ctx, id, 500, json.RawMessage(`{"key_id":"b"}`),
		testAudit("community.decision_promoted")); err != nil || !ok {
		t.Fatalf("promotion = %v, %v", ok, err)
	}
	if err := st.RecordCommunityAck(ctx, "plain-sub", 2, 600); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordCommunityAck(ctx, "plain", 2, 600); err != nil {
		t.Fatal(err)
	}
	ds, err = st.CommunityDeliveries(ctx, id)
	if err != nil || len(ds) != 2 {
		t.Fatalf("deliveries after promotion = %+v, %v", ds, err)
	}
	for _, d := range ds {
		if d.PeerID == "plain" {
			t.Fatalf("plain peer recorded a community version: %+v", d)
		}
	}
}

// A position beyond the head of the outbox records nothing and moves nothing.
func TestAckBeyondHeadRecordsNothing(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	communityPeer(t, st, "canary", true)
	id := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	if err := st.RecordCommunityAck(ctx, "canary", 99, 10); err != nil {
		t.Fatal(err)
	}
	if ds, _ := st.CommunityDeliveries(ctx, id); len(ds) != 0 {
		t.Fatalf("deliveries for a cursor beyond the head = %+v", ds)
	}
	if err := st.RecordCommunityAck(ctx, "canary", 1, 20); err != nil {
		t.Fatal(err)
	}
	if ds, _ := st.CommunityDeliveries(ctx, id); len(ds) != 1 {
		t.Fatalf("the cursor did not move back to a valid position: %+v", ds)
	}
}

// A pause neutralizes the entries of the decision: they are never recorded, and the pause end queues the due version
// once.
func TestPauseVoidsEntriesAndResumeQueuesOnce(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	communityPeer(t, st, "canary", true)
	id := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	e := CommunityEvent{DecisionID: id, Kind: CommunityDispute, OperatorID: "op-x", PeerID: "canary", AtMs: 100,
		Weight: 0.1}
	if _, _, err := st.RecordCommunityDispute(ctx, e, CommunityPause{UntilMs: 500, MaxMs: 1000}, false, 0,
		[]AuditEvent{testAudit("community.dispute")}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordCommunityAck(ctx, "canary", 1, 200); err != nil {
		t.Fatal(err)
	}
	if ds, _ := st.CommunityDeliveries(ctx, id); len(ds) != 0 {
		t.Fatalf("a voided entry was recorded: %+v", ds)
	}
	if n, err := st.ResumeCommunityPauses(ctx, 400); err != nil || n != 0 {
		t.Fatalf("resume during the pause = %d, %v", n, err)
	}
	if n, err := st.ResumeCommunityPauses(ctx, 600); err != nil || n != 1 {
		t.Fatalf("resume after the pause = %d, %v; want one queued version", n, err)
	}
	if n, err := st.ResumeCommunityPauses(ctx, 700); err != nil || n != 0 {
		t.Fatalf("second resume = %d, %v; want none", n, err)
	}
	entries := outboxCommunity(t, st)
	last := entries[len(entries)-1]
	if last.CommunityID != id || string(last.Body) != `{"version":"observe"}` || last.Void {
		t.Fatalf("queued entry = %+v, want the observe version of the decision", last)
	}
	if err := st.RecordCommunityAck(ctx, "canary", last.ID, 800); err != nil {
		t.Fatal(err)
	}
	if ds, _ := st.CommunityDeliveries(ctx, id); len(ds) != 1 {
		t.Fatalf("the queued version was not recorded: %+v", ds)
	}
}

// A withdrawn decision is no longer a canary or distributed: its versions are not recorded afterwards.
func TestWithdrawnDecisionRecordsNoVersion(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	communityPeer(t, st, "canary", true)
	id := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	withdrawDecision(t, st, id, 50, "admin_withdraw")
	if err := st.RecordCommunityAck(ctx, "canary", 3, 60); err != nil {
		t.Fatal(err)
	}
	if ds, _ := st.CommunityDeliveries(ctx, id); len(ds) != 0 {
		t.Fatalf("withdrawn decision recorded: %+v", ds)
	}
}

// setSubmaster writes the settings of sub-master id at time atMs: a downstream sub-master, canary or not.
func setSubmaster(t *testing.T, st Store, id string, canary bool, atMs int64) {
	t.Helper()
	p := testPeer(id)
	p.Role, p.Canary = "downstream_submaster", canary
	if err := st.UpdatePeer(context.Background(), p, AuditEvent{AtMs: atMs, Actor: "test", Action: "peer.update",
		Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
}

// targetedFor returns the community outbox entries queued for one peer.
func targetedFor(t *testing.T, st Store, peer string) []OutboxEntry {
	t.Helper()
	var out []OutboxEntry
	for _, e := range outboxCommunity(t, st) {
		if e.Peer == peer {
			out = append(out, e)
		}
	}
	return out
}

// A sub-master that becomes a canary gets the observe version of the live canary decisions as a targeted entry.
func TestNewCanaryGetsTargetedObserve(t *testing.T) {
	st := openCommunityStore(t)
	communityPeer(t, st, "sub", false)
	id := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	setSubmaster(t, st, "sub", true, 1)
	got := targetedFor(t, st, "sub")
	if len(got) != 1 || got[0].CommunityID != id || string(got[0].Body) != `{"version":"observe"}` || got[0].Void {
		t.Fatalf("targeted entries = %+v, want one observe entry of the decision", got)
	}
}

// Updates that do not change the role or the canary flag queue nothing.
func TestUnrelatedUpdateQueuesNothing(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	communityPeer(t, st, "sub", true)
	addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	p := testPeer("sub")
	p.Role, p.Canary, p.Trust = "downstream_submaster", true, 0.5
	if err := st.UpdatePeer(ctx, p, testAudit("peer.update")); err != nil {
		t.Fatal(err)
	}
	if got := targetedFor(t, st, "sub"); len(got) != 0 {
		t.Fatalf("trust change queued %+v", got)
	}
}

// Setting the canary flag again, while it is already set, queues nothing more.
func TestSettingCanaryTwiceQueuesOnce(t *testing.T) {
	st := openCommunityStore(t)
	communityPeer(t, st, "sub", false)
	addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	setSubmaster(t, st, "sub", true, 1)
	setSubmaster(t, st, "sub", true, 2)
	if got := targetedFor(t, st, "sub"); len(got) != 1 {
		t.Fatalf("targeted entries after two canary updates = %d, want 1", len(got))
	}
}

// A peer that is not a downstream sub-master gets no targeted entry, even as a canary.
func TestPlainPeerQueuesNothing(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	if err := st.PutPeer(ctx, testPeer("plain"), testAudit("peer.add")); err != nil {
		t.Fatal(err)
	}
	addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	p := testPeer("plain")
	p.Canary = true
	if err := st.UpdatePeer(ctx, p, testAudit("peer.update")); err != nil {
		t.Fatal(err)
	}
	if got := targetedFor(t, st, "plain"); len(got) != 0 {
		t.Fatalf("plain peer queued %+v", got)
	}
}

// A new downstream sub-master that is not a canary gets the block of the distributed decisions, and no observe
// version of the canary decisions.
func TestNewDownstreamGetsBlockOfDistributedOnly(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	distributed := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	if ok, err := st.PromoteCommunityDecision(ctx, distributed, 500, json.RawMessage(`{"key_id":"b"}`),
		testAudit("community.decision_promoted")); err != nil || !ok {
		t.Fatalf("promotion = %v, %v", ok, err)
	}
	addDecision(t, st, communityDecision(3, 4, "10.0.0.2/32", 100_000))
	if err := st.PutPeer(ctx, testPeer("sub"), testAudit("peer.add")); err != nil {
		t.Fatal(err)
	}
	setSubmaster(t, st, "sub", false, 600)
	got := targetedFor(t, st, "sub")
	if len(got) != 1 || got[0].CommunityID != distributed || string(got[0].Body) != `{"version":"block"}` {
		t.Fatalf("targeted entries = %+v, want the block of the distributed decision only", got)
	}
}

// A targeted entry is recorded only for its peer: another sub-master's acknowledgement over it records nothing.
// The other canary's own observe entry is void here (a dispute paused the decision), so the targeted entry is the
// only one that could put a record in place.
func TestAckOfAnotherPeerDoesNotRecordTargetedEntry(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	communityPeer(t, st, "other", true)
	id := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	pauseDecision(t, st, id, 100, 500)
	communityPeer(t, st, "sub", false)
	setSubmaster(t, st, "sub", true, 600)
	got := targetedFor(t, st, "sub")
	if len(got) != 1 {
		t.Fatalf("targeted entries for sub = %+v, want one", got)
	}
	if err := st.RecordCommunityAck(ctx, "other", got[0].ID, 700); err != nil {
		t.Fatal(err)
	}
	if ds, _ := st.CommunityDeliveries(ctx, id); len(ds) != 0 {
		t.Fatalf("ack of another peer recorded %+v", ds)
	}
	if err := st.RecordCommunityAck(ctx, "sub", got[0].ID, 700); err != nil {
		t.Fatal(err)
	}
	if ds, _ := st.CommunityDeliveries(ctx, id); len(ds) != 1 || ds[0].PeerID != "sub" {
		t.Fatalf("ack of the target = %+v, want one delivery to sub", ds)
	}
}

// A dispute that pauses a decision voids the targeted entries of that decision too.
func TestPauseVoidsTargetedEntry(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	communityPeer(t, st, "sub", false)
	id := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	setSubmaster(t, st, "sub", true, 1)
	pauseDecision(t, st, id, 100, 500)
	if got := targetedFor(t, st, "sub"); len(got) != 1 || !got[0].Void {
		t.Fatalf("targeted entry after the pause = %+v, want one void entry", got)
	}
	// After the pause the entry would be recorded, were it not void.
	if err := st.RecordCommunityAck(ctx, "sub", firstEntryID(t, st, "sub"), 600); err != nil {
		t.Fatal(err)
	}
	if ds, _ := st.CommunityDeliveries(ctx, id); len(ds) != 0 {
		t.Fatalf("voided targeted entry recorded: %+v", ds)
	}
}

// A paused decision gets no targeted entry: the end of the pause queues its version for all peers.
func TestPausedDecisionQueuesNoTargetedEntry(t *testing.T) {
	st := openCommunityStore(t)
	communityPeer(t, st, "sub", false)
	id := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	pauseDecision(t, st, id, 100, 500)
	setSubmaster(t, st, "sub", true, 200)
	if got := targetedFor(t, st, "sub"); len(got) != 0 {
		t.Fatalf("paused decision queued %+v", got)
	}
}

// firstEntryID returns the ID of the first community entry queued for one peer.
func firstEntryID(t *testing.T, st Store, peer string) int64 {
	t.Helper()
	got := targetedFor(t, st, peer)
	if len(got) == 0 {
		t.Fatalf("no entry for %s", peer)
	}
	return got[0].ID
}

// pauseDecision pauses decision id by a manual dispute at atMs for 1000 ms, until untilMs.
func pauseDecision(t *testing.T, st Store, id, atMs, untilMs int64) {
	t.Helper()
	e := CommunityEvent{DecisionID: id, Kind: CommunityDispute, OperatorID: "op-x", PeerID: "sub", AtMs: atMs,
		Weight: 0.1}
	if _, _, err := st.RecordCommunityDispute(context.Background(), e,
		CommunityPause{UntilMs: untilMs, MaxMs: 1000}, false, 0, []AuditEvent{testAudit("community.dispute")}); err != nil {
		t.Fatal(err)
	}
}

// The outbox of an existing database keeps its entries and IDs through the rebuild, and the new columns default.
func TestOutboxRebuildKeepsFilledOutbox(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, name := range []string{"0001_init.sql", "0002_outbox.sql", "0003_peers.sql", "0004_access.sql",
		"0005_community.sql"} {
		if _, err := db.ExecContext(ctx, readMigration(t, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO zones (zone, policy, created_at_ms) VALUES ('z', '{}', 1)`); err != nil {
		t.Fatal(err)
	}
	const id = "00000000000000000000000000000001"
	for _, kind := range []string{"upsert", "upsert", "remove"} {
		if _, err := db.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms)
			VALUES (?, 'z', ?, '{"a":1}', 7)`, kind, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, readMigration(t, "0006_outbox_community.sql")); err != nil {
		t.Fatal(err)
	}
	var n int
	var kinds, bodies string
	if err := db.QueryRowContext(ctx, `SELECT count(*), group_concat(kind), group_concat(body)
		FROM (SELECT * FROM outbox ORDER BY id)`).Scan(&n, &kinds, &bodies); err != nil {
		t.Fatal(err)
	}
	if n != 3 || kinds != "upsert,upsert,remove" || bodies != `{"a":1},{"a":1},{"a":1}` {
		t.Fatalf("rebuilt outbox = %d rows %q %q", n, kinds, bodies)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms, community_id)
		VALUES ('community', NULL, ?, '{"version":"block"}', 8, 1)`, id); err != nil {
		t.Fatal(err)
	}
	var last int64
	var void int
	var ack int64
	if err := db.QueryRowContext(ctx, `SELECT id, void FROM outbox ORDER BY id DESC LIMIT 1`).Scan(&last, &void); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT community_ack FROM peers`).Scan(&ack); err != nil && err != sql.ErrNoRows {
		t.Fatal(err)
	}
	if last != 4 || void != 0 {
		t.Fatalf("new entry = ID %d void %d, want ID 4 not void: the sequence must go on", last, void)
	}
}

// Security: a sub-master that becomes a canary and polls with a cursor from before the change records nothing for the
// observe version it never got. The targeted entry is recorded only once the peer acknowledges it.
func TestLateCanaryWithOldCursorRecordsNothing(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	communityPeer(t, st, "sub", false)
	id := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	old, err := st.OutboxHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	setSubmaster(t, st, "sub", true, 60)
	got := targetedFor(t, st, "sub")
	if len(got) != 1 {
		t.Fatalf("targeted entries = %+v, want one observe entry", got)
	}
	if err := st.RecordCommunityAck(ctx, "sub", old, 70); err != nil {
		t.Fatal(err)
	}
	if ds, _ := st.CommunityDeliveries(ctx, id); len(ds) != 0 {
		t.Fatalf("ack with the old cursor recorded %+v", ds)
	}
	if err := st.RecordCommunityAck(ctx, "sub", got[0].ID, 80); err != nil {
		t.Fatal(err)
	}
	if ds, _ := st.CommunityDeliveries(ctx, id); len(ds) != 1 || ds[0].PeerID != "sub" {
		t.Fatalf("ack over the targeted entry = %+v, want one delivery to sub", ds)
	}
}

// Security: a sub-master that was changed to another role while a decision was withdrawn gets the revocations of the
// withdrawn decisions, both IDs, when it is a downstream sub-master again. Expired decisions get none.
func TestRoleBackToDownstreamGetsTargetedRevocations(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	communityPeer(t, st, "sub", false)
	live := communityDecision(1, 2, "10.0.0.1/32", 100_000)
	liveID := addDecision(t, st, live)
	expiredID := addDecision(t, st, communityDecision(3, 4, "10.0.0.2/32", 70))
	withdrawDecision(t, st, liveID, 50, "admin_withdraw")
	withdrawDecision(t, st, expiredID, 50, "admin_withdraw")
	p := testPeer("sub")
	p.Role = "peer"
	if err := st.UpdatePeer(ctx, p, testAudit("peer.update")); err != nil {
		t.Fatal(err)
	}
	setSubmaster(t, st, "sub", false, 80)
	want := map[string]bool{hex.EncodeToString(live.ObserveID): true, hex.EncodeToString(live.BlockID): true}
	var got []string
	for _, e := range targetedFor(t, st, "sub") {
		if string(e.Body) == `{"version":"revoked"}` {
			got = append(got, e.DecisionID)
		}
	}
	if len(got) != 2 || !want[got[0]] || !want[got[1]] || got[0] == got[1] {
		t.Fatalf("targeted revocations = %v, want the observe and block IDs of the live decision", got)
	}
}

// A mere canary change of a sub-master queues no revocation: it has been downstream all along.
func TestCanaryChangeQueuesNoRevocation(t *testing.T) {
	st := openCommunityStore(t)
	communityPeer(t, st, "sub", false)
	id := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	withdrawDecision(t, st, id, 50, "admin_withdraw")
	setSubmaster(t, st, "sub", true, 60)
	for _, e := range targetedFor(t, st, "sub") {
		if string(e.Body) == `{"version":"revoked"}` {
			t.Fatalf("revocation queued for a canary change: %+v", e)
		}
	}
}
