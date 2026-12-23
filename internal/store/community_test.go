package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// openCommunityStore opens a private database in a 0700 directory.
func openCommunityStore(t *testing.T) Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "db")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := Open(context.Background(), filepath.Join(dir, "master.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func testAudit(action string) AuditEvent {
	return AuditEvent{AtMs: 1, Actor: "test", Action: action, Details: []byte("{}")}
}

func communityDecision(observe, block byte, target string, expires int64) CommunityDecision {
	o := make([]byte, 16)
	o[15] = observe
	b := make([]byte, 16)
	b[15] = block
	return CommunityDecision{
		ObserveID: o, BlockID: b, Target: netip.MustParsePrefix(target), State: CommunityCanary,
		CreatedAtMs: 100, CanaryUntilMs: 200, ExpiresAtMs: expires, Score: 3, Confidence: 0.7,
		Scenarios: []string{"ssh"}, Voters: []string{"op-a", "op-b"},
		Votes:   []CommunityVote{{Operator: "op-a", Sender: "s1", Origin: "s1", Weight: 0.5, Strong: true}},
		Covered: 1, SignedObserve: json.RawMessage(`{"key_id":"k"}`),
	}
}

func addDecision(t *testing.T, st Store, d CommunityDecision) int64 {
	t.Helper()
	id, err := st.AddCommunityDecision(context.Background(), d, testAudit("community.decision_created"))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func withdrawDecision(t *testing.T, st Store, id, nowMs int64, reason string) bool {
	t.Helper()
	ok, err := st.WithdrawCommunityDecision(context.Background(), id, nowMs, reason, nil, nil,
		[]AuditEvent{testAudit("community.decision_withdrawn")})
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestCommunityDecisionRoundTripAndWireIDLookup(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	d := communityDecision(1, 2, "10.0.0.1/32", 1000)
	id := addDecision(t, st, d)
	got, err := st.CommunityDecision(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Target != d.Target || got.State != CommunityCanary || got.Score != 3 || got.Confidence != 0.7 ||
		len(got.Scenarios) != 1 || len(got.Voters) != 2 || len(got.Votes) != 1 || got.Votes[0].Weight != 0.5 ||
		got.Covered != 1 || !bytes.Equal(got.ObserveID, d.ObserveID) {
		t.Fatalf("round trip = %+v", got)
	}
	byObserve, err := st.CommunityDecisionByWireID(ctx, d.ObserveID)
	if err != nil || byObserve.ID != id {
		t.Fatalf("by observe id: %v, %v", byObserve.ID, err)
	}
	if _, err := st.CommunityDecisionByWireID(ctx, d.BlockID); err != nil {
		t.Fatalf("by block id before promotion: %v", err)
	}
	if _, err := st.CommunityDecisionByWireID(ctx, make([]byte, 16)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown id: %v, want ErrNotFound", err)
	}
	if _, err := st.AddCommunityDecision(ctx, communityDecision(1, 3, "10.0.0.2/32", 1000),
		testAudit("community.decision_created")); err == nil {
		t.Fatal("duplicate observe ID accepted")
	}
	raw, err := st.CommunitySignedVersion(ctx, id, CommunityObserve)
	if err != nil || string(raw) != `{"key_id":"k"}` {
		t.Fatalf("signed observe = %s, %v", raw, err)
	}
	if _, err := st.CommunitySignedVersion(ctx, id, CommunityBlock); !errors.Is(err, ErrNotFound) {
		t.Fatalf("block before promotion: %v, want ErrNotFound", err)
	}
}

// An audit event that cannot be written rolls the whole change back: no state change without its audit row.
func TestStateChangeAndAuditAreOneTransaction(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	bad := AuditEvent{AtMs: 1, Details: []byte("{}")} // no actor and action: refused by the audit log
	if _, err := st.AddCommunityDecision(ctx, communityDecision(1, 2, "10.0.0.1/32", 1000), bad); err == nil {
		t.Fatal("creation accepted without audit")
	}
	if all, _ := st.ActiveCommunityDecisions(ctx, 0); len(all) != 0 {
		t.Fatal("decision stored although its audit failed")
	}
	id := addDecision(t, st, communityDecision(3, 4, "10.0.0.2/32", 1000))
	if _, err := st.WithdrawCommunityDecision(ctx, id, 5, "admin_withdraw", nil, nil,
		[]AuditEvent{bad}); err == nil {
		t.Fatal("withdrawal accepted without audit")
	}
	if d, _ := st.CommunityDecision(ctx, id); d.State != CommunityCanary {
		t.Fatalf("state %s after failed withdrawal", d.State)
	}
	if _, err := st.PromoteCommunityDecision(ctx, id, 5, json.RawMessage(`{}`), bad); err == nil {
		t.Fatal("promotion accepted without audit")
	}
	if d, _ := st.CommunityDecision(ctx, id); d.State != CommunityCanary {
		t.Fatalf("promoted without audit: %+v", d)
	}
	if _, err := st.CommunitySignedVersion(ctx, id, CommunityBlock); !errors.Is(err, ErrNotFound) {
		t.Fatalf("block stored without audit: %v", err)
	}
}

// The signed revocations are stored with the withdrawal, and each of the two IDs gets one revocation entry in the
// outbox: the entries go to every sub-master until the decision expires (the master checks the expiry).
func TestRevocationsAreStoredWithTheWithdrawal(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	id := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 1000))
	revs := json.RawMessage(`[{"key_id":"r"}]`)
	if ok, err := st.WithdrawCommunityDecision(ctx, id, 150, "dispute_quorum", revs, nil,
		[]AuditEvent{testAudit("community.decision_withdrawn")}); err != nil || !ok {
		t.Fatalf("withdraw: %v, %v", ok, err)
	}
	got, err := st.CommunityRevocations(ctx, id)
	if err != nil || string(got) != string(revs) {
		t.Fatalf("revocations = %q, %v", got, err)
	}
	entries, err := st.Outbox(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var revoked []string
	for _, e := range entries {
		if e.Kind == OutboxCommunity && string(e.Body) == `{"version":"revoked"}` {
			revoked = append(revoked, e.DecisionID)
		}
	}
	if len(revoked) != 2 {
		t.Fatalf("revocation entries = %v, want one per ID", revoked)
	}
	if evs, _ := st.AuditEvents(ctx, AuditFilter{Action: "community.decision_withdrawn"}, 10, 0); len(evs) != 1 {
		t.Fatalf("withdrawal audit events = %d", len(evs))
	}
}

func TestActiveExcludesWithdrawnAndExpired(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	live := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 1000))
	addDecision(t, st, communityDecision(3, 4, "10.0.0.2/32", 300))
	gone := addDecision(t, st, communityDecision(5, 6, "10.0.0.3/32", 1000))
	if !withdrawDecision(t, st, gone, 150, "admin_withdraw") {
		t.Fatal("withdraw refused")
	}
	active, err := st.ActiveCommunityDecisions(ctx, 400)
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 1 || active[0].ID != live {
		t.Fatalf("active = %+v, want only %d", active, live)
	}
	if n, err := st.CountActiveCommunityDecisions(ctx, 400); err != nil || n != 1 {
		t.Fatalf("count = %d, %v; want 1", n, err)
	}
	// Lists never load the signed versions.
	if active[0].SignedObserve != nil {
		t.Fatal("listing loaded the signed observe version")
	}
}

// Overlap is decided by the range lookup on net_start: decisions inside the target and its supernets, nothing else.
func TestOverlappingDecisionsAreExact(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	nets := map[string]byte{
		"10.0.0.0/8": 1, "10.1.0.0/16": 2, "10.1.2.0/24": 3, "10.1.2.7/32": 4, "10.9.0.0/16": 5,
		"2001:db8::/32": 6, "2001:db8:1::/48": 7,
	}
	for n, b := range nets {
		d := communityDecision(b, b+100, n, 1000)
		addDecision(t, st, d)
	}
	cases := []struct {
		target string
		want   []string
	}{
		{"10.1.2.7/32", []string{"10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.2.7/32"}},
		{"10.1.2.0/24", []string{"10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.2.7/32"}},
		{"10.1.0.0/16", []string{"10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.2.7/32"}},
		{"10.1.2.8/32", []string{"10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24"}},
		{"11.0.0.0/8", nil},
		{"2001:db8:1::/64", []string{"2001:db8::/32", "2001:db8:1::/48"}},
		{"2001:db9::/32", nil},
	}
	for _, c := range cases {
		got, err := st.OverlappingCommunityDecisions(ctx, netip.MustParsePrefix(c.target), 500)
		if err != nil {
			t.Fatal(err)
		}
		var have []string
		for _, d := range got {
			have = append(have, d.Target.String())
		}
		sort.Strings(have)
		want := append([]string(nil), c.want...)
		sort.Strings(want)
		if strings.Join(have, " ") != strings.Join(want, " ") {
			t.Errorf("overlapping %s = %v, want %v", c.target, have, want)
		}
	}
}

// Several thousand active decisions with signed versions of about 5 KB each: an overlap lookup uses the index and
// reads one row, not the table (as in TestIssueDecisionsWithManyBlocksIsBounded).
func TestOverlapLookupWithManyDecisionsIsBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("bulk setup")
	}
	ctx := context.Background()
	st := openCommunityStore(t)
	s := st.(*sqliteStore)
	signed := `{"key_id":"` + strings.Repeat("a", 5000) + `"}`
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	const n = 5000
	for i := 0; i < n; i++ {
		target := netip.PrefixFrom(netip.AddrFrom4([4]byte{45, byte(i >> 8), byte(i), 7}), 32)
		lo, _ := prefixRange(target)
		id := make([]byte, 16)
		id[14], id[15] = byte(i>>8), byte(i)
		block := make([]byte, 16)
		block[0], block[14], block[15] = 1, byte(i>>8), byte(i)
		if _, err := tx.ExecContext(ctx, `INSERT INTO community_decisions (observe_id, block_id, target, net_start,
			state, created_at_ms, canary_until_ms, expires_at_ms, score, confidence, scenarios, voters, votes, covered,
			signed_observe) VALUES (?, ?, ?, ?, 'canary', 1, 1, 1000000, 3, 0.5, '[]', '[]', '[]', 1, ?)`,
			id, block, target.String(), lo, signed); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	cond, args := overlapFilter(netip.MustParsePrefix("45.0.7.7/32"))
	rows, err := s.r.QueryContext(ctx, "EXPLAIN QUERY PLAN SELECT id FROM community_decisions WHERE state != 'withdrawn'"+
		" AND expires_at_ms > ? AND "+cond, append([]any{int64(500)}, args...)...)
	if err != nil {
		t.Fatal(err)
	}
	var plan strings.Builder
	for rows.Next() {
		var a, b, c int
		var detail string
		if err := rows.Scan(&a, &b, &c, &detail); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(detail + "\n")
	}
	rows.Close()
	if strings.Contains(plan.String(), "SCAN community_decisions") || !strings.Contains(plan.String(), "community_decisions_net") {
		t.Fatalf("overlap lookup is not indexed:\n%s", plan.String())
	}
	start := time.Now()
	got, err := st.OverlappingCommunityDecisions(ctx, netip.MustParsePrefix("45.0.7.7/32"), 500)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second || len(got) != 1 {
		t.Fatalf("lookup took %v and returned %d rows among %d", d, len(got), n)
	}
	if c, err := st.CountActiveCommunityDecisions(ctx, 500); err != nil || c != n {
		t.Fatalf("count = %d, %v; want %d", c, err, n)
	}
}

// Retention: an old decision goes once it expired, a withdrawn one once its cooldown and its revocations are over;
// a withdrawn decision whose revocation is still relevant stays, and so does one in its cooldown.
func TestPruneKeepsWithdrawnDecisionsWhileRelevant(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	const before, now = 1000, 2000
	expired := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 500))
	gone := addDecision(t, st, communityDecision(3, 4, "10.0.0.2/32", 1500))
	revoking := addDecision(t, st, communityDecision(5, 6, "10.0.0.3/32", 3000))
	cooling := addDecision(t, st, communityDecision(7, 8, "10.0.0.4/32", 3000))
	live := addDecision(t, st, communityDecision(9, 10, "10.0.0.5/32", 3000))
	withdrawDecision(t, st, gone, 900, "admin_withdraw")
	withdrawDecision(t, st, revoking, 900, "admin_withdraw")
	withdrawDecision(t, st, cooling, 1500, "dispute_quorum")
	// Each withdrawn decision ends at expiry: gone (1500) is past its revocation, revoking (3000) is not.
	n, err := st.PruneCommunityDecisions(ctx, before, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("pruned %d, want the expired and the withdrawn-and-expired ones", n)
	}
	for id, keep := range map[int64]bool{expired: false, gone: false, revoking: true, cooling: true, live: true} {
		_, err := st.CommunityDecision(ctx, id)
		if exists := err == nil; exists != keep {
			t.Fatalf("decision %d exists = %v, want %v (err %v)", id, exists, keep, err)
		}
	}
}

func TestEventsAreUniquePerOperatorKindAndAutomatic(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	id := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 1000))
	dispute := CommunityEvent{DecisionID: id, Kind: CommunityDispute, OperatorID: "op-a", PeerID: "s1", AtMs: 1,
		Weight: 0.5, Keys: []string{"op:op-a"}}
	if ok, _, err := st.RecordCommunityDispute(ctx, dispute, CommunityPause{}, false, 0,
		[]AuditEvent{testAudit("community.dispute")}); err != nil || !ok {
		t.Fatalf("first dispute: %v, %v", ok, err)
	}
	if ok, _, err := st.RecordCommunityDispute(ctx, dispute, CommunityPause{}, false, 0,
		[]AuditEvent{testAudit("community.dispute")}); err != nil || ok {
		t.Fatalf("duplicate dispute: %v, %v; want refused", ok, err)
	}
	// A hint of the same operator has its own budget and does not block the manual dispute.
	hint := dispute
	hint.Automatic = true
	if ok, _, err := st.RecordCommunityDispute(ctx, hint, CommunityPause{}, false, 0,
		[]AuditEvent{testAudit("community.dispute")}); err != nil || !ok {
		t.Fatalf("hint of same operator: %v, %v", ok, err)
	}
	evs, err := st.CommunityEvents(ctx, id)
	if err != nil || len(evs) != 2 || evs[0].Automatic || !evs[1].Automatic {
		t.Fatalf("events = %+v, %v", evs, err)
	}
	if len(evs[0].Keys) != 1 || evs[0].Keys[0] != "op:op-a" {
		t.Fatalf("keys = %v, want the identity key", evs[0].Keys)
	}
}

func TestDeliveryKeepsTheFirstAndPauseIsCapped(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	s1 := testPeer("s1")
	s1.Role, s1.Canary = "downstream_submaster", true
	if err := st.PutPeer(ctx, s1, testAudit("peer.add")); err != nil {
		t.Fatal(err)
	}
	id := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	// The observe entry is the first outbox entry; the peer acknowledges it at 10, and again at 99: the first counts.
	if err := st.RecordCommunityAck(ctx, "s1", 1, 10); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordCommunityAck(ctx, "s1", 1, 99); err != nil {
		t.Fatal(err)
	}
	ds, err := st.CommunityDeliveries(ctx, id)
	if err != nil || len(ds) != 1 || ds[0].AtMs != 10 {
		t.Fatalf("deliveries = %+v, %v", ds, err)
	}
	// First dispute at 1000: pause until 1300, capped at 200 after it.
	pause := func(at, until int64) {
		t.Helper()
		e := CommunityEvent{DecisionID: id, Kind: CommunityDispute, OperatorID: fmt.Sprint("op-", at), PeerID: "s1",
			AtMs: at, Weight: 0.1}
		if _, _, err := st.RecordCommunityDispute(ctx, e, CommunityPause{UntilMs: until, MaxMs: 200}, false, 0,
			[]AuditEvent{testAudit("community.dispute")}); err != nil {
			t.Fatal(err)
		}
	}
	pause(1000, 1300)
	d, _ := st.CommunityDecision(ctx, id)
	if d.DisputedAtMs != 1000 || d.PausedUntilMs != 1200 {
		t.Fatalf("pause = disputed %d until %d, want 1000 and 1200", d.DisputedAtMs, d.PausedUntilMs)
	}
	// A later dispute never shortens the pause, and never extends it beyond the cap.
	pause(1100, 1400)
	d, _ = st.CommunityDecision(ctx, id)
	if d.DisputedAtMs != 1000 || d.PausedUntilMs != 1200 {
		t.Fatalf("second pause = disputed %d until %d", d.DisputedAtMs, d.PausedUntilMs)
	}
}

func TestStateTransitionsHappenOnce(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	id := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	confirm := func(op string, at int64, quorum bool) bool {
		t.Helper()
		ok, _, err := st.ConfirmCommunityDecision(ctx, CommunityEvent{DecisionID: id, Kind: CommunityConfirm,
			OperatorID: op, PeerID: "s9", AtMs: at, Weight: 0.5, Keys: []string{"op:" + op}}, quorum, 0,
			[]AuditEvent{testAudit("community.confirmation")})
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !confirm("op-b", 5, true) {
		t.Fatal("first confirmation not stored")
	}
	confirm("op-c", 6, true)
	if d, _ := st.CommunityDecision(ctx, id); d.ConfirmedAtMs != 5 {
		t.Fatalf("confirmed at %d, want the first time 5", d.ConfirmedAtMs)
	}
	review := func() bool {
		t.Helper()
		ok, _, err := st.RecordCommunityDispute(ctx, CommunityEvent{DecisionID: id, Kind: CommunityDispute,
			OperatorID: "op-r", PeerID: "s8", AtMs: 7, Weight: 0.1, Keys: []string{"op:op-r"}}, CommunityPause{}, true, 0,
			[]AuditEvent{testAudit("community.dispute_review")})
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	review()
	if d, _ := st.CommunityDecision(ctx, id); !d.ReviewNeeded {
		t.Fatal("review not marked")
	}
	if ok, err := st.PromoteCommunityDecision(ctx, id, 7, json.RawMessage(`{"key_id":"b"}`),
		testAudit("community.decision_promoted")); err != nil || !ok {
		t.Fatalf("promote: %v, %v", ok, err)
	}
	if ok, _ := st.PromoteCommunityDecision(ctx, id, 8, json.RawMessage(`{}`), testAudit("x")); ok {
		t.Fatal("promoted twice")
	}
	d, _ := st.CommunityDecision(ctx, id)
	if d.State != CommunityDistributed || d.PromotedAtMs != 7 {
		t.Fatalf("promoted decision = %+v", d)
	}
	if raw, err := st.CommunitySignedVersion(ctx, id, CommunityBlock); err != nil || string(raw) != `{"key_id":"b"}` {
		t.Fatalf("signed block = %s, %v", raw, err)
	}
	// Only a dispute-quorum withdrawal locks its target; others do not.
	if !withdrawDecision(t, st, id, 9, "dispute_quorum") {
		t.Fatal("withdraw refused")
	}
	if withdrawDecision(t, st, id, 10, "dispute_quorum") {
		t.Fatal("withdrawn twice")
	}
	if cool, err := st.CoolingCommunityTarget(ctx, netip.MustParsePrefix("10.0.0.1/32"), 0); err != nil || !cool {
		t.Fatalf("cooling = %v, %v; want true", cool, err)
	}
	confirm("op-d", 11, true)
	if d, _ := st.CommunityDecision(ctx, id); d.ConfirmedAtMs != 5 {
		t.Fatalf("withdrawn decision changed: confirmed at %d", d.ConfirmedAtMs)
	}
}

func TestOtherWithdrawalReasonsDoNotLockTheTarget(t *testing.T) {
	ctx := context.Background()
	st := openCommunityStore(t)
	id := addDecision(t, st, communityDecision(1, 2, "10.0.0.1/32", 100_000))
	withdrawDecision(t, st, id, 9, "admin_withdraw")
	if cool, err := st.CoolingCommunityTarget(ctx, netip.MustParsePrefix("10.0.0.1/32"), 0); err != nil || cool {
		t.Fatalf("admin withdrawal locked the target: %v, %v", cool, err)
	}
}
