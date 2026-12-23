package community

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

const baseMs = int64(1_000_000_000)

// fixture is a community master with sub-masters in a real SQLite store and a fake clock.
type fixture struct {
	t     *testing.T
	ctx   context.Context
	st    store.Store
	c     *Consensus
	now   int64
	guard map[netip.Prefix]string
	ops   map[string]string
	key   *sign.KeyPair
}

func newFixture(t *testing.T, cfg Config, subs ...store.Peer) *fixture {
	t.Helper()
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "db")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, filepath.Join(dir, "master.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f := &fixture{t: t, ctx: ctx, st: st, now: baseMs, guard: map[netip.Prefix]string{}, ops: map[string]string{}}
	for _, p := range subs {
		f.ops[p.MasterID] = p.OperatorID
		if err := st.PutPeer(ctx, p, store.AuditEvent{AtMs: 1, Actor: "test", Action: "peer.add", Details: []byte("{}")}); err != nil {
			t.Fatal(err)
		}
	}
	key, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	f.key = key
	f.c, err = New("com-c", key, st, cfg, func() int64 { return f.now }, f.protect)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// protect is the guard of the test master: the reason is that of the first guarded prefix that overlaps.
func (f *fixture) protect(p netip.Prefix) string {
	for g, reason := range f.guard {
		if g.Overlaps(p) {
			return reason
		}
	}
	return ""
}

// sub makes a sub-master with the given operator (empty: none), trust and canary flag.
func sub(id, op string, trust float64, canary bool) store.Peer {
	k := sha256.Sum256([]byte(id))
	return store.Peer{
		MasterID: id, OperatorID: op, CA: []byte("ca"), PublicKey: make([]byte, 1984),
		KeyID: hex.EncodeToString(k[:]), Enabled: true, Receive: "apply", Trust: trust, TrustLevel: "trusted",
		Role: "downstream_submaster", Canary: canary, RateLimits: []byte(`{}`), AcceptPolicy: []byte(`{}`),
		ForwardPolicy: []byte(`{}`), AddedAtMs: 1,
	}
}

func id16(n byte) []byte {
	id := make([]byte, 16)
	id[15] = n
	return id
}

// report is a decision of sub's own (origin = sender) for ip, with the operator the directory gives.
func (f *fixture) report(from string, n byte, ip string) Report {
	return Report{
		Sender: from, Origin: from, OriginOperator: f.ops[from], DecisionID: id16(n),
		Target: netip.MustParsePrefix(ip), Score: 3, Scenarios: []string{"ssh-bruteforce"},
		// Longer than the canary period; MaxTTL caps the decision at 24 hours.
		ExpiresAtMs: f.now + 48*3_600_000,
	}
}

func (f *fixture) contribute(from string, n byte, ip string) Result {
	f.t.Helper()
	res, err := f.c.Contribute(f.ctx, f.report(from, n, ip))
	if err != nil {
		f.t.Fatal(err)
	}
	return res
}

func (f *fixture) want(got, want Outcome) {
	f.t.Helper()
	if got != want {
		f.t.Fatalf("outcome = %q, want %q", got, want)
	}
}

// active returns the single active community decision.
func (f *fixture) active() store.CommunityDecision {
	f.t.Helper()
	all, err := f.st.ActiveCommunityDecisions(f.ctx, f.now)
	if err != nil {
		f.t.Fatal(err)
	}
	if len(all) != 1 {
		f.t.Fatalf("active decisions = %d, want 1", len(all))
	}
	return all[0]
}

func (f *fixture) decisions() int {
	f.t.Helper()
	all, err := f.st.ActiveCommunityDecisions(f.ctx, f.now)
	if err != nil {
		f.t.Fatal(err)
	}
	return len(all)
}

// deliver records what sub-master sub received from the outbox: its exchange acknowledges the outbox up to the head,
// and the store records the versions it was entitled to (RecordCommunityAck). The version kind is the one the
// decision is in when the outbox is acknowledged.
func (f *fixture) deliver(rec store.CommunityDecision, sub, kind string) {
	f.t.Helper()
	head, err := f.st.OutboxHead(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.RecordCommunityAck(f.ctx, sub, head, f.now); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) dispute(from string, rec store.CommunityDecision, id []byte, automatic bool, reason string) Result {
	f.t.Helper()
	res, err := f.c.HandleDispute(f.ctx, Dispute{
		Sender: from, Origin: from, DecisionID: id, Target: rec.Target, Reason: reason, Automatic: automatic,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return res
}

// dispatch wraps Consensus.Dispatch for the tests.
func (f *fixture) dispatch(rec store.CommunityDecision, canary bool) (string, []byte, bool) {
	f.t.Helper()
	kind, signed, ok, err := f.c.Dispatch(f.ctx, rec, canary)
	if err != nil {
		f.t.Fatal(err)
	}
	return kind, signed, ok
}

// signedLen is the size of the stored signed version of a decision (0 if there is none).
func (f *fixture) signedLen(rec store.CommunityDecision, kind string) int {
	raw, err := f.st.CommunitySignedVersion(f.ctx, rec.ID, kind)
	if err != nil {
		return 0
	}
	return len(raw)
}

func (f *fixture) maintain() Result {
	f.t.Helper()
	res, err := f.c.Maintain(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	return res
}

func (f *fixture) audits(action string) int {
	f.t.Helper()
	evs, err := f.st.AuditEvents(f.ctx, store.AuditFilter{Action: action}, 100, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	return len(evs)
}

// trustDelta sums the trust effects of a result per sub-master.
func trustDelta(res Result) map[string]float64 {
	out := map[string]float64{}
	for _, e := range res.Trust {
		out[e.Peer] += e.Delta
	}
	return out
}

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

const ip = "45.67.89.9/32"

// threeOps are three sub-masters with independent operators.
func threeOps() []store.Peer {
	return []store.Peer{sub("com-s1", "op-a", 0.5, false), sub("com-s2", "op-b", 0.5, false), sub("com-s3", "op-c", 0.5, false)}
}

// decideWithThree creates a canary decision for ip from the three sub-masters.
func decideWithThree(t *testing.T, cfg Config, subs ...store.Peer) (*fixture, store.CommunityDecision) {
	f := newFixture(t, cfg, subs...)
	f.contribute("com-s1", 1, ip)
	f.contribute("com-s2", 2, ip)
	f.want(f.contribute("com-s3", 3, ip).Outcome, OutcomeApplied)
	return f, f.active()
}

// Port of k_c_needs_three_independent_operators_and_duplicates_count_once.
func TestQuorumNeedsThreeIndependentOperatorsAndDuplicatesCountOnce(t *testing.T) {
	peers := append(threeOps(), sub("com-s4", "op-a", 0.5, false))
	f := newFixture(t, DefaultConfig(), peers...)
	f.want(f.contribute("com-s1", 1, ip).Outcome, OutcomePending)
	f.want(f.contribute("com-s4", 2, ip).Outcome, OutcomePending)
	f.want(f.contribute("com-s2", 3, ip).Outcome, OutcomePending)
	if f.decisions() != 0 {
		t.Fatal("decision before the third operator")
	}
	cands := f.c.Candidates()
	if len(cands) != 1 || cands[0].Voters != 2 {
		t.Fatalf("candidates = %+v, want one target with 2 voters", cands)
	}
	f.want(f.contribute("com-s3", 4, ip).Outcome, OutcomeApplied)
	d := f.active()
	if d.State != store.CommunityCanary || d.Target.String() != "45.67.89.9/32" {
		t.Fatalf("decision = %+v", d)
	}
	if got := d.Voters; len(got) != 3 || got[0] != "op-a" || got[1] != "op-b" || got[2] != "op-c" {
		t.Fatalf("voters = %v", got)
	}
	if !(d.Confidence > 0.5 && d.Confidence <= 1) {
		t.Fatalf("confidence = %v", d.Confidence)
	}
	if len(f.c.Candidates()) != 0 {
		t.Fatal("candidates remain after the quorum")
	}
}

// Port of a_single_vote_cannot_form_a_quorum_alone: the weight is capped, the threshold is not reached alone.
func TestSingleVoteCannotFormQuorumAloneWeightIsCapped(t *testing.T) {
	cfg := DefaultConfig()
	cfg.K, cfg.KDispute = 2, 2
	f := newFixture(t, cfg, sub("com-s1", "op-a", 5.0, false), sub("com-s2", "op-b", 0.1, false),
		sub("com-s3", "op-c", 0.5, false))
	f.want(f.contribute("com-s1", 1, ip).Outcome, OutcomePending)
	f.want(f.contribute("com-s2", 2, ip).Outcome, OutcomePending)
	if f.decisions() != 0 {
		t.Fatal("0.6 (capped) + 0.1 reached the threshold")
	}
	if c := f.c.Candidates(); len(c) != 1 || !near(c[0].Weight, 0.7) {
		t.Fatalf("candidate weight = %+v, want 0.7", c)
	}
	f.want(f.contribute("com-s3", 3, ip).Outcome, OutcomeApplied)
}

// Port of contributions_without_operator_id_and_single_source_never_count.
func TestContributionWithoutOperatorAndSingleSourceNeverCount(t *testing.T) {
	f := newFixture(t, DefaultConfig(), append(threeOps(), sub("com-s5", "", 0.5, false))...)
	f.want(f.contribute("com-s5", 1, ip).Outcome, OutcomeNoOperator)
	f.contribute("com-s1", 2, ip)
	f.contribute("com-s2", 3, ip)
	if f.decisions() != 0 {
		t.Fatal("contribution without operator counted")
	}
	// Three contributions, two of them not single_source: below k_c.
	ip2 := "45.67.89.10/32"
	f.contribute("com-s1", 4, ip2)
	f.contribute("com-s2", 5, ip2)
	rep := f.report("com-s3", 6, ip2)
	rep.SingleSource = true
	f.want(mustContribute(t, f, rep).Outcome, OutcomePending)
	if f.decisions() != 0 {
		t.Fatal("two strong votes and one single_source formed a quorum")
	}
	// Many single sources alone never form a quorum.
	ip3 := "45.67.89.11/32"
	for n, s := range []string{"com-s1", "com-s2", "com-s3", "com-s1", "com-s2", "com-s3"} {
		rep := f.report(s, byte(10+n), ip3)
		rep.SingleSource = true
		mustContribute(t, f, rep)
	}
	if f.decisions() != 0 {
		t.Fatal("single sources alone formed a quorum")
	}
}

func mustContribute(t *testing.T, f *fixture, r Report) Result {
	t.Helper()
	res, err := f.c.Contribute(f.ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// Security: the same operator reporting twice is one vote, its weight is not doubled.
func TestOperatorCountedOnceAndReplayCountsOnce(t *testing.T) {
	f := newFixture(t, DefaultConfig(), append(threeOps(), sub("com-s4", "op-a", 0.5, false))...)
	f.contribute("com-s1", 1, ip)
	f.contribute("com-s4", 2, ip)
	// A replay of the same decision by the same sub-master is one vote too.
	f.contribute("com-s1", 1, ip)
	c := f.c.Candidates()
	if len(c) != 1 || c[0].Voters != 1 || !near(c[0].Weight, 0.5) {
		t.Fatalf("candidates = %+v, want one vote of weight 0.5", c)
	}
}

// Security: a protected target is never collected, and a sub-master that offers one is penalized once.
func TestProtectedTargetIsNeverCollectedOrDistributed(t *testing.T) {
	f := newFixture(t, DefaultConfig(), threeOps()...)
	f.guard[netip.MustParsePrefix("45.67.89.0/24")] = "allowlisted"
	for n, s := range []string{"com-s1", "com-s2", "com-s3"} {
		res := f.contribute(s, byte(n+1), ip)
		f.want(res.Outcome, "allowlisted")
	}
	if len(f.c.Candidates()) != 0 || f.decisions() != 0 {
		t.Fatal("protected target was collected")
	}
	res := f.contribute("com-s1", 9, "45.67.89.20/32")
	f.want(res.Outcome, "allowlisted")
	if trustDelta(res)["com-s1"] != 0 {
		t.Fatal("second offence within the penalty interval was penalized again")
	}
	// One row per peer and reason: the repeat of com-s1 within ten minutes is not audited again.
	if f.audits("community.contribution_rejected") != 3 {
		t.Fatal("rejections are not audited")
	}
}

// Port of community_decision_on_own_active_client_ip_is_not_applied.
func TestOwnClientTargetIsNotApplied(t *testing.T) {
	f := newFixture(t, DefaultConfig(), threeOps()...)
	f.guard[netip.MustParsePrefix(ip)] = "own_client"
	for n, s := range []string{"com-s1", "com-s2", "com-s3"} {
		f.want(f.contribute(s, byte(n+1), ip).Outcome, "own_client")
	}
	if f.decisions() != 0 || len(f.c.Candidates()) != 0 {
		t.Fatal("own client target was applied")
	}
}

// Port of canary_peers_get_observe_first_then_block_goes_to_everyone (decision part).
func TestCanaryObserveFirstThenBlockGoesToEveryone(t *testing.T) {
	peers := threeOps()
	peers[0].Canary = true
	f, rec := decideWithThree(t, DefaultConfig(), peers...)
	if kind, _, ok := f.dispatch(rec, false); ok {
		t.Fatalf("non-canary got %s during the canary stage", kind)
	}
	kind, signed, ok := f.dispatch(rec, true)
	if !ok || kind != KindObserve || len(signed) == 0 {
		t.Fatalf("canary dispatch = %q, %v", kind, ok)
	}
	f.deliver(rec, "com-s1", KindObserve)
	f.now += DefaultConfig().CanaryPeriod.Milliseconds()
	res := f.maintain()
	if len(res.Promoted) != 1 {
		t.Fatalf("promoted = %v, want the decision", res.Promoted)
	}
	rec = f.active()
	if rec.State != store.CommunityDistributed || f.signedLen(rec, KindBlock) == 0 {
		t.Fatalf("state %s, block version %d bytes", rec.State, f.signedLen(rec, KindBlock))
	}
	for _, s := range []bool{false, true} {
		kind, _, ok := f.dispatch(rec, s)
		if !ok || kind != KindBlock {
			t.Fatalf("after promotion dispatch(canary=%v) = %q, %v", s, kind, ok)
		}
	}
}

// Port of promotion_waits_for_a_delivered_canary_observation.
func TestPromotionWaitsForDeliveredCanaryObservation(t *testing.T) {
	cfg := DefaultConfig()
	f, rec := decideWithThree(t, cfg, threeOps()...)
	f.now += cfg.CanaryPeriod.Milliseconds()
	res := f.maintain()
	if len(res.Promoted) != 0 || len(res.Waiting) != 1 {
		t.Fatalf("without canary peer: promoted %v, waiting %v", res.Promoted, res.Waiting)
	}
	if f.active().State != store.CommunityCanary {
		t.Fatal("promoted without canary peer")
	}
	// A canary peer gets the observe version; the period counts from that delivery.
	if err := f.st.PutPeer(f.ctx, sub("com-s9", "op-z", 0.5, true), store.AuditEvent{AtMs: 1, Actor: "t", Action: "peer.add", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	f.deliver(rec, "com-s9", KindObserve)
	f.now += cfg.CanaryPeriod.Milliseconds() - 1
	if len(f.maintain().Promoted) != 0 {
		t.Fatal("promoted before the observation period ended")
	}
	f.now++
	if len(f.maintain().Promoted) != 1 {
		t.Fatal("not promoted after the observation period")
	}
}

// Without canary_required the observation time alone counts.
func TestCanaryRequiredFalsePromotesWithoutDelivery(t *testing.T) {
	cfg := DefaultConfig()
	cfg.CanaryRequired = false
	f, _ := decideWithThree(t, cfg, threeOps()...)
	f.now += cfg.CanaryPeriod.Milliseconds()
	if len(f.maintain().Promoted) != 1 {
		t.Fatal("not promoted without canary peer although canary_required = false")
	}
}

// Port of canary/distributed scenario intersection; the score is the median of the strong votes (see take).
func TestDecisionTakesMedianScoreAndScenarioIntersection(t *testing.T) {
	f := newFixture(t, DefaultConfig(), threeOps()...)
	scores := map[string]float64{"com-s1": 3, "com-s2": 9, "com-s3": 5}
	for n, s := range []string{"com-s1", "com-s2", "com-s3"} {
		rep := f.report(s, byte(n+1), ip)
		rep.Score = scores[s]
		mustContribute(t, f, rep)
	}
	if d := f.active(); d.Score != 5 || len(d.Scenarios) != 1 || d.Scenarios[0] != "ssh-bruteforce" {
		t.Fatalf("score %v, scenarios %v", d.Score, d.Scenarios)
	}
	// Without a common scenario no decision arises.
	ip2 := "45.67.90.9/32"
	for n, sc := range []struct{ s, scen string }{{"com-s1", "ssh-bruteforce"}, {"com-s2", "http-scan"}, {"com-s3", "ssh-bruteforce"}} {
		rep := f.report(sc.s, byte(10+n), ip2)
		rep.Scenarios = []string{sc.scen}
		res := mustContribute(t, f, rep)
		if n == 2 {
			f.want(res.Outcome, OutcomeScenarioDisagreement)
		}
	}
	if f.decisions() != 1 {
		t.Fatal("decision created without a common scenario")
	}
}

// Security: only sub-masters with receive_mode = apply count; losing a voter withdraws the decision.
func TestObserveReceiverDoesNotCountAndLosingVoterWithdraws(t *testing.T) {
	peers := append(threeOps(), sub("com-s4", "op-d", 0.5, false))
	f := newFixture(t, DefaultConfig(), peers...)
	s3, ok := f.findPeer("com-s3")
	if !ok {
		t.Fatal("peer missing")
	}
	s3.Receive = "observe"
	if err := f.st.UpdatePeer(f.ctx, s3, store.AuditEvent{AtMs: 2, Actor: "t", Action: "peer.update", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	f.contribute("com-s1", 1, ip)
	f.contribute("com-s2", 2, ip)
	f.want(f.contribute("com-s3", 3, ip).Outcome, OutcomeReceiveObserve)
	s3.Receive = "apply"
	if err := f.st.UpdatePeer(f.ctx, s3, store.AuditEvent{AtMs: 3, Actor: "t", Action: "peer.update", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	f.want(f.contribute("com-s3", 4, ip).Outcome, OutcomeApplied)
	// s4 has no vote: disabling it keeps the decision.
	f.setEnabled("com-s4", false)
	f.maintain()
	if d := f.active(); d.State != store.CommunityCanary {
		t.Fatalf("state %s after removing a non-voter", d.State)
	}
	// s3 drops out: two strong votes remain, below k_c.
	f.setEnabled("com-s3", false)
	f.maintain()
	if f.decisions() != 0 {
		t.Fatal("decision remains without its quorum")
	}
	if f.audits("community.decision_withdrawn") != 1 {
		t.Fatal("withdrawal not audited")
	}
}

func (f *fixture) findPeer(id string) (store.Peer, bool) {
	f.t.Helper()
	p, err := f.st.Peer(f.ctx, id)
	return p, err == nil
}

func (f *fixture) setEnabled(id string, enabled bool) {
	f.t.Helper()
	p, err := f.st.Peer(f.ctx, id)
	if err != nil {
		f.t.Fatal(err)
	}
	p.Enabled = enabled
	if err := f.st.UpdatePeer(f.ctx, p, store.AuditEvent{AtMs: 4, Actor: "t", Action: "peer.update", Details: []byte("{}")}); err != nil {
		f.t.Fatal(err)
	}
}

// Port of single_dispute_pauses_and_dispute_quorum_withdraws: one dispute pauses, the quorum withdraws.
func TestSingleDisputePausesAndDisputeQuorumWithdraws(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PenalizeContributorsOnWithdraw = false
	peers := threeOps()
	for i := range peers {
		peers[i].Canary = true
	}
	f, rec := decideWithThree(t, cfg, peers...)
	for _, s := range []string{"com-s1", "com-s2", "com-s3"} {
		f.deliver(rec, s, KindObserve)
	}
	f.want(f.dispute("com-s2", rec, rec.ObserveID, false, "legit traffic").Outcome, OutcomePaused)
	rec = f.active()
	if rec.DisputedAtMs == 0 || rec.PausedUntilMs <= f.now+60_000 {
		t.Fatalf("not paused: disputed %d, paused until %d", rec.DisputedAtMs, rec.PausedUntilMs)
	}
	f.now += 3_000
	f.maintain()
	if got := f.active().State; got != store.CommunityCanary {
		t.Fatalf("state %s during the pause", got)
	}
	f.want(f.dispute("com-s3", rec, rec.ObserveID, false, "x").Outcome, OutcomePaused)
	res := f.dispute("com-s1", rec, rec.ObserveID, false, "x")
	f.want(res.Outcome, OutcomeWithdrawn)
	if len(res.Withdrawn) != 1 || len(res.Revocations) != 1 {
		t.Fatalf("withdrawn %v, revocations %d", res.Withdrawn, len(res.Revocations))
	}
	if f.decisions() != 0 {
		t.Fatal("withdrawn decision still active")
	}
	if got := f.findDecision(rec.ID); got.WithdrawnReason != ReasonDisputeQuorum {
		t.Fatalf("reason %q", got.WithdrawnReason)
	}
	// Eligible disputes do not increase trust, and penalty by withdrawal is limited to contributors.
	if d := trustDelta(res); d["com-s1"] != 0 || d["com-s2"] != 0 || d["com-s3"] != 0 {
		t.Fatalf("disputers changed: %v", d)
	}
}

func (f *fixture) findDecision(id int64) store.CommunityDecision {
	f.t.Helper()
	d, err := f.st.CommunityDecision(f.ctx, id)
	if err != nil {
		f.t.Fatal(err)
	}
	return d
}

// Port of dispute_quorum_removes_a_distributed_decision: a withdrawal of a promoted decision revokes both versions.
func TestDisputeQuorumRevokesBothVersionsOfPromotedDecision(t *testing.T) {
	cfg := DefaultConfig()
	cfg.CanaryRequired = false
	f, rec := decideWithThree(t, cfg, threeOps()...)
	f.now += cfg.CanaryPeriod.Milliseconds()
	f.maintain()
	rec = f.active()
	for _, s := range []string{"com-s1", "com-s2", "com-s3"} {
		f.deliver(rec, s, KindBlock)
	}
	f.dispute("com-s1", rec, rec.BlockID, false, "x")
	f.dispute("com-s2", rec, rec.BlockID, false, "x")
	res := f.dispute("com-s3", rec, rec.BlockID, false, "x")
	f.want(res.Outcome, OutcomeWithdrawn)
	if len(res.Revocations) != 2 {
		t.Fatalf("revocations = %d, want observe and block", len(res.Revocations))
	}
}

// Port of disputes_need_delivery_and_trust_and_the_pause_is_capped.
func TestDisputeNeedsDeliveryTrustAndPauseIsCapped(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DisputePause = time.Hour
	cfg.DisputePauseMax = time.Hour
	peers := threeOps()
	peers[0].Canary, peers[1].Canary = true, true
	f, rec := decideWithThree(t, cfg, peers...)
	f.deliver(rec, "com-s1", KindObserve)
	f.deliver(rec, "com-s2", KindObserve)
	f.want(f.dispute("com-s3", rec, rec.ObserveID, false, "x").Outcome, OutcomeNotDelivered)
	f.reputation("com-s1", 0.1)
	f.want(f.dispute("com-s1", rec, rec.ObserveID, false, "x").Outcome, OutcomeDisputeLowTrust)
	f.reputation("com-s1", 0.5)
	f.want(f.dispute("com-s1", rec, rec.ObserveID, false, "x").Outcome, OutcomePaused)
	first := f.active().PausedUntilMs
	f.now += 100
	f.want(f.dispute("com-s2", rec, rec.ObserveID, false, "x").Outcome, OutcomePaused)
	if got := f.active().PausedUntilMs; got != first {
		t.Fatalf("second dispute extended the pause: %d -> %d", first, got)
	}
}

func (f *fixture) reputation(id string, trust float64) {
	f.t.Helper()
	p, err := f.st.Peer(f.ctx, id)
	if err != nil {
		f.t.Fatal(err)
	}
	p.Trust = trust
	if err := f.st.UpdatePeer(f.ctx, p, store.AuditEvent{AtMs: 5, Actor: "t", Action: "peer.update", Details: []byte("{}")}); err != nil {
		f.t.Fatal(err)
	}
}

// Port of three_automatic_hints_from_high_trust_operators_do_not_withdraw (and hints cost nothing).
func TestAutomaticHintsCostNothingAndNeverWithdraw(t *testing.T) {
	peers := []store.Peer{sub("com-s1", "op-a", 0.5, false), sub("com-s2", "op-b", 0.5, false),
		sub("com-s3", "op-c", 0.9, true), sub("com-s4", "op-d", 0.9, true), sub("com-s5", "op-e", 0.9, true)}
	cfg := DefaultConfig()
	cfg.K, cfg.KDispute = 2, 2
	f := newFixture(t, cfg, peers...)
	f.contribute("com-s1", 1, ip)
	f.contribute("com-s2", 2, ip)
	rec := f.active()
	for _, s := range []string{"com-s3", "com-s4", "com-s5"} {
		f.deliver(rec, s, KindObserve)
		f.want(f.dispute(s, rec, rec.ObserveID, true, "allowlisted").Outcome, OutcomeHint)
	}
	f.maintain()
	rec = f.active()
	if rec.State != store.CommunityCanary || rec.DisputedAtMs != 0 || rec.PausedUntilMs != 0 || rec.WithdrawnReason != "" {
		t.Fatalf("hints changed the decision: %+v", rec)
	}
	if d := trustDelta(f.dispute("com-s3", rec, rec.ObserveID, true, "x")); len(d) != 0 {
		t.Fatalf("hint cost trust: %v", d)
	}
}

// Security: duplicates do not use the budget; unknown decisions do; the budget is per operator.
func TestDisputeBudgetPerOperatorAndDuplicates(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DisputeMaxPerHour = 2
	peers := threeOps()
	peers[0].Canary = true
	f, rec := decideWithThree(t, cfg, peers...)
	f.deliver(rec, "com-s1", KindObserve)
	f.want(f.dispute("com-s1", rec, rec.ObserveID, false, "x").Outcome, OutcomePaused)
	for i := 0; i < 3; i++ {
		f.want(f.dispute("com-s1", rec, rec.ObserveID, false, "x").Outcome, OutcomeDuplicate)
	}
	// The duplicates were refunded: one more attempt is still within the budget of 2.
	unknown := f.dispute("com-s1", rec, id16(99), false, "x")
	f.want(unknown.Outcome, OutcomeUnknownDecision)
	f.want(f.dispute("com-s1", rec, rec.ObserveID, false, "x").Outcome, OutcomeDisputeRateLimited)
}

// Port of exhausted_hint_budget_leaves_manual_disputes_accepted and its counterpart: budgets are separate.
func TestHintAndManualBudgetsAreSeparate(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DisputeMaxPerHour = 1
	peers := threeOps()
	peers[0].Canary = true
	f, rec := decideWithThree(t, cfg, peers...)
	f.deliver(rec, "com-s1", KindObserve)
	f.want(f.dispute("com-s1", rec, rec.ObserveID, true, "allowlisted").Outcome, OutcomeHint)
	// The budget is checked before the duplicate check, as in the reference: the second hint is limited.
	f.want(f.dispute("com-s1", rec, rec.ObserveID, true, "allowlisted").Outcome, OutcomeDisputeRateLimited)
	ip2 := "45.67.89.30/32"
	for n, s := range []string{"com-s1", "com-s2", "com-s3"} {
		mustContribute(t, f, f.report(s, byte(50+n), ip2))
	}
	second := f.findLatest()
	f.deliver(second, "com-s1", KindObserve)
	f.want(f.dispute("com-s1", second, second.ObserveID, true, "x").Outcome, OutcomeDisputeRateLimited)
	f.want(f.dispute("com-s1", second, second.ObserveID, false, "x").Outcome, OutcomePaused)
}

func (f *fixture) findLatest() store.CommunityDecision {
	f.t.Helper()
	all, err := f.st.ActiveCommunityDecisions(f.ctx, f.now)
	if err != nil {
		f.t.Fatal(err)
	}
	return all[len(all)-1]
}

// Port of false_dispute_lowers_trust_once_independent_reports_confirm and the confirmation weight rules.
func TestFalseDisputePenalizedOnceAndConfirmationNeedsWeight(t *testing.T) {
	cfg := DefaultConfig()
	cfg.K, cfg.KDispute, cfg.T = 2, 2, 0.8
	peers := []store.Peer{sub("com-s1", "op-a", 0.5, false), sub("com-s2", "op-b", 0.5, false),
		sub("com-s3", "op-c", 0.5, true), sub("com-s4", "op-d", 0.5, false), sub("com-s5", "op-e", 0.05, false),
		sub("com-s6", "op-f", 0, false)}
	f := newFixture(t, cfg, peers...)
	f.contribute("com-s1", 1, ip)
	f.contribute("com-s2", 2, ip)
	rec := f.active()
	f.deliver(rec, "com-s3", KindObserve)
	f.dispute("com-s3", rec, rec.ObserveID, false, "legit")
	// 0.5 + 0.05 is below t_dispute; the zero-trust confirmer does not count at all.
	for n, s := range []string{"com-s4", "com-s5", "com-s6"} {
		f.want(f.contribute(s, byte(10+n), ip).Outcome, OutcomeCovered)
	}
	if got := f.findDecision(rec.ID); got.ConfirmedAtMs != 0 {
		t.Fatal("confirmed below the weight threshold")
	}
	// Now the sum reaches t_dispute with a 0.5 confirmer.
	f.want(f.contribute("com-s6", 20, ip).Outcome, OutcomeCovered)
	f.setTrust("com-s6", 0.5)
	res := f.contribute("com-s6", 21, ip)
	f.want(res.Outcome, OutcomeCovered)
	if got := f.findDecision(rec.ID); got.ConfirmedAtMs == 0 {
		t.Fatal("not confirmed although weights reached t_dispute")
	}
	// The false dispute of s3 costs exactly once.
	if d := trustDelta(res)["com-s3"]; !near(d, -0.1) {
		t.Fatalf("false dispute penalty = %v, want -0.1", d)
	}
}

func (f *fixture) setTrust(id string, trust float64) { f.reputation(id, trust) }

// Port of manual_quorum_on_a_confirmed_decision_marks_review_and_admin_withdraw_penalizes_nobody.
func TestConfirmedDecisionGoesToReviewAdminWithdrawPenalizesNobody(t *testing.T) {
	cfg := DefaultConfig()
	cfg.K, cfg.KDispute, cfg.T, cfg.DisputePause = 2, 2, 0.8, 2*time.Hour
	peers := []store.Peer{sub("com-s1", "op-a", 0.5, false), sub("com-s2", "op-b", 0.5, false),
		sub("com-s3", "op-c", 0.5, true), sub("com-s4", "op-d", 0.5, true), sub("com-s5", "op-e", 0.5, true),
		sub("com-s6", "op-f", 0.5, false), sub("com-s7", "op-g", 0.5, false)}
	f := newFixture(t, cfg, peers...)
	f.contribute("com-s1", 1, ip)
	f.contribute("com-s2", 2, ip)
	rec := f.active()
	for _, s := range []string{"com-s3", "com-s4", "com-s5"} {
		f.deliver(rec, s, KindObserve)
	}
	f.dispute("com-s3", rec, rec.ObserveID, false, "x")
	f.contribute("com-s6", 3, ip)
	f.contribute("com-s7", 4, ip)
	if f.findDecision(rec.ID).ConfirmedAtMs == 0 {
		t.Fatal("not confirmed")
	}
	f.want(f.dispute("com-s4", rec, rec.ObserveID, false, "x").Outcome, OutcomeReviewNeeded)
	rec = f.findDecision(rec.ID)
	if !rec.ReviewNeeded || rec.State != store.CommunityCanary {
		t.Fatalf("review_needed %v, state %s", rec.ReviewNeeded, rec.State)
	}
	f.want(f.dispute("com-s5", rec, rec.ObserveID, false, "x").Outcome, OutcomeReviewNeeded)
	if f.audits("community.dispute_review") != 1 {
		t.Fatal("review must be audited once")
	}
	res, ok, err := f.c.WithdrawByAdmin(f.ctx, rec.ID)
	if err != nil || !ok {
		t.Fatalf("admin withdraw: %v, %v", ok, err)
	}
	if len(res.Trust) != 0 {
		t.Fatalf("admin withdrawal changed trust: %v", res.Trust)
	}
	if _, ok, _ := f.c.WithdrawByAdmin(f.ctx, rec.ID); ok {
		t.Fatal("second admin withdrawal reported success")
	}
	if got := f.findDecision(rec.ID).WithdrawnReason; got != ReasonAdminWithdraw {
		t.Fatalf("reason %q", got)
	}
}

// Port of withdrawn_target_is_locked_and_contributors_lose_trust.
func TestWithdrawnTargetIsLockedAndContributorsLoseTrust(t *testing.T) {
	cfg := DefaultConfig()
	cfg.K, cfg.KDispute, cfg.T = 2, 2, 0.8
	peers := []store.Peer{sub("com-s1", "op-a", 0.5, false), sub("com-s2", "op-b", 0.5, false),
		sub("com-s3", "op-c", 0.5, true), sub("com-s4", "op-d", 0.5, true)}
	f := newFixture(t, cfg, peers...)
	f.contribute("com-s1", 1, ip)
	f.contribute("com-s2", 2, ip)
	rec := f.active()
	f.deliver(rec, "com-s3", KindObserve)
	f.deliver(rec, "com-s4", KindObserve)
	f.dispute("com-s3", rec, rec.ObserveID, false, "x")
	res := f.dispute("com-s4", rec, rec.ObserveID, false, "x")
	f.want(res.Outcome, OutcomeWithdrawn)
	d := trustDelta(res)
	if !near(d["com-s1"], -0.1) || !near(d["com-s2"], -0.1) || d["com-s3"] != 0 || d["com-s4"] != 0 {
		t.Fatalf("trust effects %v", d)
	}
	f.want(f.contribute("com-s1", 3, ip).Outcome, OutcomeCooldown)
	f.want(f.contribute("com-s2", 4, ip).Outcome, OutcomeCooldown)
	if f.decisions() != 0 {
		t.Fatal("decision during the cooldown")
	}
}

// Security: a dispute reason is sanitized before it is audited.
func TestDisputeReasonIsSanitizedInTheAudit(t *testing.T) {
	peers := threeOps()
	peers[0].Canary = true
	f, rec := decideWithThree(t, DefaultConfig(), peers...)
	f.deliver(rec, "com-s1", KindObserve)
	f.dispute("com-s1", rec, rec.ObserveID, false, "bad\n\x1b[31mreason")
	evs, err := f.st.AuditEvents(f.ctx, store.AuditFilter{Action: "community.dispute"}, 10, 0)
	if err != nil || len(evs) != 1 {
		t.Fatalf("audit events %d, %v", len(evs), err)
	}
	if got := string(evs[0].Details); !strings.Contains(got, `"reason":"bad[31mreason"`) {
		t.Fatalf("details %s", got)
	}
	f.want(f.dispute("com-s2", rec, rec.ObserveID, false, strings.Repeat("x", 257)).Outcome, OutcomeInvalid)
}

// Security: a dispute must come from the origin of the decision it names.
func TestDisputeFromAnotherMasterIsRefused(t *testing.T) {
	f, rec := decideWithThree(t, DefaultConfig(), threeOps()...)
	res, err := f.c.HandleDispute(f.ctx, Dispute{Sender: "com-s1", Origin: "com-s2", DecisionID: rec.ObserveID,
		Target: rec.Target, Reason: "x"})
	if err != nil {
		t.Fatal(err)
	}
	f.want(res.Outcome, OutcomeWrongSender)
}

// Security: a sub-master cannot withdraw another sub-master's report.
func TestRevokeReportOnlyByItsOrigin(t *testing.T) {
	f := newFixture(t, DefaultConfig(), threeOps()...)
	f.contribute("com-s1", 1, ip)
	n, err := f.c.RevokeReport("com-s2", "com-s1", id16(1))
	if !errors.Is(err, ErrNotOrigin) || n != 0 {
		t.Fatalf("revocation by another master: %d, %v", n, err)
	}
	if c := f.c.Candidates(); len(c) != 1 {
		t.Fatal("report of com-s1 removed by com-s2")
	}
	n, err = f.c.RevokeReport("com-s1", "com-s1", id16(1))
	if err != nil || n != 1 || len(f.c.Candidates()) != 0 {
		t.Fatalf("revocation by origin: %d, %v", n, err)
	}
}

// PurgePeer drops the candidates of a removed sub-master.
func TestRemovedSubmasterCandidatesArePurged(t *testing.T) {
	f := newFixture(t, DefaultConfig(), threeOps()...)
	f.contribute("com-s1", 1, ip)
	f.contribute("com-s2", 2, ip)
	if n := f.c.PurgePeer("com-s1"); n != 1 {
		t.Fatalf("purged %d, want 1", n)
	}
	if c := f.c.Candidates(); len(c) != 1 || c[0].Voters != 1 {
		t.Fatalf("candidates = %+v", c)
	}
}

// Port of community_entry_is_limited_overall_by_addresses_and_per_operator (limit_case).
func TestCommunityLimitsStopASecondDecision(t *testing.T) {
	cases := map[string]func(*Config){
		"new per hour":          func(c *Config) { c.MaxNewPerHour = 1 },
		"covered addresses":     func(c *Config) { c.MaxCoveredAddresses = 1 },
		"new per operator hour": func(c *Config) { c.MaxNewPerOperatorPerHour = 1 },
	}
	for name, tune := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultConfig()
			tune(&cfg)
			f, _ := decideWithThree(t, cfg, append(threeOps(), sub("com-s4", "op-d", 0.5, false))...)
			res := f.contribute("com-s2", 9, "45.67.89.200/32")
			f.want(res.Outcome, OutcomeCommunityLimit)
			if f.decisions() != 1 || len(f.c.Candidates()) != 0 {
				t.Fatal("second decision or candidate created")
			}
			if f.audits("community.limit_exceeded") < 1 {
				t.Fatal("limit not audited")
			}
		})
	}
}

// Expired reports (less than one second of life) are refused.
func TestExpiredReportIsRefused(t *testing.T) {
	f := newFixture(t, DefaultConfig(), threeOps()...)
	rep := f.report("com-s1", 1, ip)
	rep.ExpiresAtMs = f.now + 500
	f.want(mustContribute(t, f, rep).Outcome, OutcomeExpired)
}

// Only sub-masters with the removed or unknown state are refused as peers.
func TestUnknownSenderIsRefused(t *testing.T) {
	f := newFixture(t, DefaultConfig(), threeOps()...)
	f.want(f.contribute("com-nobody", 1, ip).Outcome, OutcomePeerRemoved)
}

// A sub-master whose receive mode is none is refused before anything else.
func TestReceiveModeNoneIsRefused(t *testing.T) {
	f := newFixture(t, DefaultConfig(), threeOps()...)
	p, _ := f.findPeer("com-s1")
	p.Receive = "none"
	if err := f.st.UpdatePeer(f.ctx, p, store.AuditEvent{AtMs: 6, Actor: "t", Action: "peer.update", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	f.want(f.contribute("com-s1", 1, ip).Outcome, OutcomeReceiveNone)
}

// Security: the per-sender limit refuses the flooder only; a full memory evicts the biggest sender.
func TestSenderLimitRefusesFlooderOnly(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxPerSender = 2
	f := newFixture(t, cfg, sub("com-s1", "op-a", 0.5, false), sub("com-s2", "op-b", 0.5, false))
	for n := 0; n < 2; n++ {
		f.contribute("com-s1", byte(n+1), netip.AddrFrom4([4]byte{10, 0, 0, byte(n + 1)}).String()+"/32")
	}
	f.want(f.contribute("com-s1", 3, "10.0.0.3/32").Outcome, OutcomeQuorumSenderLimit)
	f.want(f.contribute("com-s2", 4, "10.0.0.4/32").Outcome, OutcomePending)
}

// Configuration: the invariants of the quorums are checked at start.
func TestConfigValidateRejectsUnsafeThresholds(t *testing.T) {
	cases := map[string]func(*Config){
		"k below 2":             func(c *Config) { c.K = 1 },
		"k_dispute above k":     func(c *Config) { c.KDispute = 4 },
		"single vote reaches t": func(c *Config) { c.MaxWeightPerVote = 1.0 },
		"single dispute reaches": func(c *Config) {
			c.TDispute = 0.5
		},
		"short canary period":   func(c *Config) { c.CanaryPeriod = time.Minute },
		"pause max below pause": func(c *Config) { c.DisputePauseMax = time.Minute; c.DisputePause = time.Hour },
	}
	for name, tune := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultConfig()
			tune(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("unsafe config accepted")
			}
		})
	}
	if err := DefaultConfig().Validate(); err != nil {
		t.Fatalf("defaults rejected: %v", err)
	}
}

// The canary and block versions are only sent while the decision is not paused, expired or protected.
func TestDispatchStopsWhenPausedOrProtected(t *testing.T) {
	peers := threeOps()
	peers[0].Canary = true
	f, rec := decideWithThree(t, DefaultConfig(), peers...)
	f.deliver(rec, "com-s1", KindObserve)
	f.dispute("com-s1", rec, rec.ObserveID, false, "x")
	if _, _, ok := f.dispatch(f.active(), true); ok {
		t.Fatal("paused decision dispatched")
	}
	f.now += DefaultConfig().DisputePause.Milliseconds() + 1
	f.guard[netip.MustParsePrefix("45.67.89.0/24")] = "never_block"
	if _, _, ok := f.dispatch(f.active(), true); ok {
		t.Fatal("protected decision dispatched")
	}
}

// Confidence is half of the summed weight over t_c at the threshold (0.5 at t_c, 1.0 at twice t_c).
func TestConfidenceIsHalfAtThreshold(t *testing.T) {
	cfg := DefaultConfig()
	cfg.K, cfg.KDispute = 2, 2
	f := newFixture(t, cfg, sub("com-s1", "op-a", 0.5, false), sub("com-s2", "op-b", 0.5, false))
	f.contribute("com-s1", 1, ip)
	f.contribute("com-s2", 2, ip)
	if d := f.active(); !near(d.Confidence, 0.5) {
		t.Fatalf("confidence = %v, want 0.5 at the threshold", d.Confidence)
	}
}

// Port of exhausted_manual_budget_leaves_automatic_hints_accepted: a used-up manual budget does not block hints.
func TestManualBudgetExhaustedLeavesHintsAccepted(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DisputeMaxPerHour = 1
	peers := threeOps()
	peers[0].Canary = true
	f, rec := decideWithThree(t, cfg, peers...)
	f.deliver(rec, "com-s1", KindObserve)
	f.want(f.dispute("com-s1", rec, rec.ObserveID, false, "x").Outcome, OutcomePaused)
	// The manual budget is used up: further manual attempts are refused before the decision is looked up.
	f.want(f.dispute("com-s1", rec, id16(99), false, "x").Outcome, OutcomeDisputeRateLimited)
	f.want(f.dispute("com-s1", rec, rec.ObserveID, false, "x").Outcome, OutcomeDisputeRateLimited)
	// The hint budget is untouched.
	f.want(f.dispute("com-s1", rec, rec.ObserveID, true, "allowlisted").Outcome, OutcomeHint)
}

// relay is a report of origin (operator op) that sender passes on: the origin differs from the sender.
func (f *fixture) relay(sender, origin, op string, n byte, ip string) Result {
	f.t.Helper()
	res, err := f.c.Contribute(f.ctx, Report{
		Sender: sender, Origin: origin, OriginOperator: op, DecisionID: id16(n),
		Target: netip.MustParsePrefix(ip), Score: 3, Scenarios: []string{"ssh-bruteforce"},
		ExpiresAtMs: f.now + 48*3_600_000,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return res
}

// disable turns a sub-master off, as an admin does.
func (f *fixture) disable(id string) {
	f.t.Helper()
	p, err := f.st.Peer(f.ctx, id)
	if err != nil {
		f.t.Fatal(err)
	}
	p.Enabled = false
	if err := f.st.UpdatePeer(f.ctx, p, store.AuditEvent{AtMs: 7, Actor: "t", Action: "peer.update", Details: []byte("{}")}); err != nil {
		f.t.Fatal(err)
	}
}

// Point 2: votes that share an identity are one vote in the quorum check after the decision was created. Here
// two of the three votes come from one sender: once the direct sub-master is removed, two groups remain (below K),
// although three votes stand.
func TestVotesSharingAnIdentityCountOnceAfterTheQuorum(t *testing.T) {
	cfg := DefaultConfig()
	peers := []store.Peer{sub("com-s1", "op-a", 0.5, false), sub("com-s2", "op-b", 0.5, false),
		sub("com-s3", "op-c", 0.5, false), sub("com-s4", "op-d", 0.5, false), sub("com-s5", "op-e", 0.5, false)}
	f := newFixture(t, cfg, peers...)
	f.contribute("com-s1", 1, ip)
	f.relay("com-s4", "com-s2", "op-b", 2, ip)
	f.relay("com-s4", "com-s3", "op-c", 3, ip)
	f.want(f.contribute("com-s5", 4, ip).Outcome, OutcomeApplied)
	if res := f.maintain(); len(res.Withdrawn) != 0 {
		t.Fatal("withdrawn although all three groups stand")
	}
	f.disable("com-s1")
	res := f.maintain()
	if len(res.Withdrawn) != 1 {
		t.Fatal("two groups below K still decide: votes were counted instead of identities")
	}
	if got := f.findDecision(res.Withdrawn[0]).WithdrawnReason; got != ReasonSubmasterRemoved {
		t.Fatalf("reason %q", got)
	}
}

// Point 3: a sub-master that relays reports of several origins of different operators is one identity: its
// relayed confirmations do not confirm a decision alone. Independent direct confirmations still do.
func TestRelayedConfirmationsAreOneIdentity(t *testing.T) {
	cfg := DefaultConfig()
	peers := []store.Peer{sub("com-s1", "op-a", 0.5, true), sub("com-s2", "op-b", 0.5, false),
		sub("com-s3", "op-c", 0.5, false), sub("com-s4", "op-d", 0.5, false), sub("com-s5", "op-e", 0.5, false),
		sub("com-s6", "op-f", 0.5, false), sub("com-s7", "op-g", 0.5, false), sub("com-s8", "op-h", 0.5, false),
		sub("com-s9", "op-i", 0.5, false), sub("com-s10", "op-j", 0.5, false)}
	f := newFixture(t, cfg, peers...)
	f.contribute("com-s1", 1, ip)
	f.contribute("com-s2", 2, ip)
	f.contribute("com-s3", 3, ip)
	rec := f.active()
	f.deliver(rec, "com-s1", KindObserve)
	f.dispute("com-s1", rec, rec.ObserveID, false, "legit traffic")
	f.relay("com-s4", "com-s5", "op-e", 10, ip)
	f.relay("com-s4", "com-s6", "op-f", 11, ip)
	f.relay("com-s4", "com-s7", "op-g", 12, ip)
	if f.findDecision(rec.ID).ConfirmedAtMs != 0 {
		t.Fatal("three origins relayed by one sub-master confirmed the decision")
	}
	f.contribute("com-s8", 13, ip)
	f.contribute("com-s9", 14, ip)
	f.contribute("com-s10", 15, ip)
	if f.findDecision(rec.ID).ConfirmedAtMs == 0 {
		t.Fatal("three independent confirmers did not confirm")
	}
}

// Point 3: neither a sub-master that contributed to a decision nor one that disputed it, as origin or as sender,
// can confirm it.
func TestContributorsAndDisputersCannotConfirm(t *testing.T) {
	cfg := DefaultConfig()
	peers := []store.Peer{sub("com-s1", "op-a", 0.5, false), sub("com-s2", "op-b", 0.5, false),
		sub("com-s3", "op-c", 0.5, false), sub("com-s5", "op-e", 0.5, false), sub("com-s6", "op-f", 0.5, false),
		sub("com-s7", "op-g", 0.5, false), sub("com-s8", "op-h", 0.5, false), sub("com-s9", "op-i", 0.5, false)}
	f := newFixture(t, cfg, peers...)
	f.contribute("com-s1", 1, ip)
	f.contribute("com-s2", 2, ip)
	f.contribute("com-s3", 3, ip)
	rec := f.active()
	f.deliver(rec, "com-s3", KindObserve)
	f.dispute("com-s3", rec, rec.ObserveID, false, "legit traffic")
	// s3 disputed: as sender it cannot confirm. s2 contributed: as origin it cannot confirm. Without that rule,
	// s2, s3 and s8 would be three independent confirmers; with it, two remain.
	f.relay("com-s3", "com-s5", "op-e", 10, ip)
	f.contribute("com-s2", 13, ip)
	f.contribute("com-s3", 14, ip)
	f.contribute("com-s8", 15, ip)
	f.contribute("com-s9", 16, ip)
	if f.findDecision(rec.ID).ConfirmedAtMs != 0 {
		t.Fatal("a disputer or a contributor confirmed the decision")
	}
}

// Point 3: two disputes of one operator are one vote, so they do not reach the dispute quorum.
func TestTwoDisputesOfOneOperatorAreOneVote(t *testing.T) {
	cfg := DefaultConfig()
	peers := []store.Peer{sub("com-s1", "op-a", 0.5, true), sub("com-s1b", "op-a", 0.5, true),
		sub("com-s2", "op-b", 0.5, false), sub("com-s3", "op-c", 0.5, false)}
	f := newFixture(t, cfg, peers...)
	f.contribute("com-s2", 2, ip)
	f.contribute("com-s3", 3, ip)
	f.contribute("com-s1", 1, ip)
	rec := f.active()
	f.deliver(rec, "com-s1", KindObserve)
	f.deliver(rec, "com-s1b", KindObserve)
	f.dispute("com-s1", rec, rec.ObserveID, false, "x")
	f.want(f.dispute("com-s1b", rec, rec.ObserveID, false, "x").Outcome, OutcomeDuplicate)
	if f.decisions() != 1 || f.findDecision(rec.ID).State != store.CommunityCanary {
		t.Fatal("one operator's two disputes withdrew the decision")
	}
}

// Point 4: a withdrawal stores its signed revocations with the decision, so that they can be sent after a restart,
// and its audit event is written with it.
func TestWithdrawalRevocationsSurviveARestart(t *testing.T) {
	cfg := DefaultConfig()
	cfg.CanaryRequired = false
	f, rec := decideWithThree(t, cfg, threeOps()...)
	f.now += cfg.CanaryPeriod.Milliseconds()
	f.maintain()
	rec = f.active()
	for _, s := range []string{"com-s1", "com-s2", "com-s3"} {
		f.deliver(rec, s, KindBlock)
	}
	f.dispute("com-s1", rec, rec.BlockID, false, "x")
	f.dispute("com-s2", rec, rec.BlockID, false, "x")
	res := f.dispute("com-s3", rec, rec.BlockID, false, "x")
	f.want(res.Outcome, OutcomeWithdrawn)
	if f.audits("community.decision_withdrawn") != 1 {
		t.Fatal("withdrawal not audited in its transaction")
	}
	// The revocations are stored with the decision, so a restart over the same store finds them.
	raw, err := f.st.CommunityRevocations(f.ctx, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	var pending []wire.Signed
	if err := json.Unmarshal(raw, &pending); err != nil {
		t.Fatal(err)
	}
	if len(pending) != 2 || len(res.Revocations) != 2 {
		t.Fatalf("pending %d, returned %d revocations; want 2 each", len(pending), len(res.Revocations))
	}
	for i := range pending {
		a, _ := json.Marshal(pending[i])
		b, _ := json.Marshal(res.Revocations[i])
		if string(a) != string(b) {
			t.Fatalf("revocation %d after restart differs", i)
		}
	}
}

// Point 4: the trust deduction of a false dispute is stored with the mark that makes the dispute penalized: a
// deduction that the caller has to apply later could diverge from the mark after a crash.
func TestFalseDisputeDeductionIsStoredWithTheMark(t *testing.T) {
	cfg := DefaultConfig()
	cfg.K, cfg.KDispute, cfg.T = 2, 2, 0.8
	peers := []store.Peer{sub("com-s1", "op-a", 0.5, false), sub("com-s2", "op-b", 0.5, false),
		sub("com-s3", "op-c", 0.5, true), sub("com-s4", "op-d", 0.5, false), sub("com-s5", "op-e", 0.5, false)}
	f := newFixture(t, cfg, peers...)
	f.contribute("com-s1", 1, ip)
	f.contribute("com-s2", 2, ip)
	rec := f.active()
	f.deliver(rec, "com-s3", KindObserve)
	f.dispute("com-s3", rec, rec.ObserveID, false, "legit")
	f.contribute("com-s4", 3, ip)
	f.contribute("com-s5", 4, ip)
	if f.findDecision(rec.ID).ConfirmedAtMs == 0 {
		t.Fatal("not confirmed")
	}
	p, err := f.st.Peer(f.ctx, "com-s3")
	if err != nil {
		t.Fatal(err)
	}
	if !near(p.Trust, 0.4) {
		t.Fatalf("stored trust of the false disputer = %v, want 0.4 (deducted with the mark)", p.Trust)
	}
	if f.audits("community.trust_penalty") != 1 {
		t.Fatal("deduction not audited")
	}
}

// Point 5: a protection that arises after promotion withdraws the distributed block as well (ADR-0016), without
// trust deduction; the revocations of both versions go out.
func TestProtectionAfterPromotionWithdrawsTheBlock(t *testing.T) {
	cfg := DefaultConfig()
	cfg.CanaryRequired = false
	f, rec := decideWithThree(t, cfg, threeOps()...)
	f.now += cfg.CanaryPeriod.Milliseconds()
	f.maintain()
	rec = f.active()
	if rec.State != store.CommunityDistributed {
		t.Fatalf("state %s, want distributed", rec.State)
	}
	f.guard[netip.MustParsePrefix("45.67.89.0/24")] = "never_block"
	res := f.maintain()
	if len(res.Withdrawn) != 1 {
		t.Fatal("protected distributed decision stays")
	}
	if len(res.Trust) != 0 {
		t.Fatalf("protection cost trust: %v", res.Trust)
	}
	if len(res.Revocations) != 2 {
		t.Fatalf("revocations = %d, want observe and block", len(res.Revocations))
	}
	if got := f.findDecision(rec.ID).WithdrawnReason; got != "never_block" {
		t.Fatalf("reason %q", got)
	}
	if _, _, ok := f.dispatch(rec, true); ok {
		t.Fatal("withdrawn block dispatched")
	}
}

// Point 6: a withdrawn decision stays while its revocation is relevant (until its expiry), even after the
// retention and the cooldown; it is pruned once neither applies.
func TestPruneKeepsAWithdrawnDecisionWhileItsRevocationIsRelevant(t *testing.T) {
	cfg := DefaultConfig()
	cfg.CanaryRequired = false
	cfg.WithdrawCooldown = time.Hour
	cfg.DecisionRetention = time.Hour
	f, rec := decideWithThree(t, cfg, threeOps()...)
	created := f.now
	f.now = created + 10*3_600_000
	if _, ok, err := f.c.WithdrawByAdmin(f.ctx, rec.ID); err != nil || !ok {
		t.Fatalf("withdraw: %v, %v", ok, err)
	}
	f.now = created + 12*3_600_000
	f.maintain()
	if _, err := f.st.CommunityDecision(f.ctx, rec.ID); err != nil {
		t.Fatalf("pruned while its revocation is relevant: %v", err)
	}
	f.now = created + 25*3_600_000
	f.maintain()
	if _, err := f.st.CommunityDecision(f.ctx, rec.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("not pruned after its revocation expired: %v", err)
	}
}

// Security: a report of an unrelated scenario does not empty the scenario intersection of the honest reports.
func TestUnrelatedScenarioDoesNotSabotageTheDecision(t *testing.T) {
	cfg := DefaultConfig()
	cfg.K, cfg.KDispute = 2, 2
	f := newFixture(t, cfg, threeOps()...)
	rep := f.report("com-s3", 3, ip)
	rep.Scenarios = []string{"http-scan"}
	mustContribute(t, f, rep)
	f.contribute("com-s1", 1, ip)
	f.want(f.contribute("com-s2", 2, ip).Outcome, OutcomeApplied)
	d := f.active()
	if len(d.Scenarios) != 1 || d.Scenarios[0] != "ssh-bruteforce" || len(d.Voters) != 2 {
		t.Fatalf("decision scenarios %v, voters %v; want ssh-bruteforce from com-s1 and com-s2", d.Scenarios, d.Voters)
	}
	if c := f.c.Candidates(); len(c) != 1 || c[0].Voters != 1 {
		t.Fatalf("candidates = %+v, want the unrelated report still open", c)
	}
}

// Security: a report that lives no longer than one canary period cannot lead to an enforced block, so it is refused
// before it becomes a candidate. Without canary_required only the one-second floor applies.
func TestReportWithoutCanaryLifetimeIsRefused(t *testing.T) {
	canary := DefaultConfig().CanaryPeriod.Milliseconds()
	cases := map[string]struct {
		required bool
		life     int64
		want     Outcome
	}{
		"exactly one canary period": {true, canary, OutcomeExpired},
		"two seconds":               {true, 2000, OutcomeExpired},
		"canary period plus 1s":     {true, canary + 1000, OutcomeApplied},
		"two seconds, no canary":    {false, 2000, OutcomeApplied},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.CanaryRequired = tc.required
			f := newFixture(t, cfg, threeOps()...)
			f.contribute("com-s1", 1, ip)
			f.contribute("com-s2", 2, ip)
			rep := f.report("com-s3", 3, ip)
			rep.ExpiresAtMs = f.now + tc.life
			f.want(mustContribute(t, f, rep).Outcome, tc.want)
		})
	}
}

// Security: a relayed vote for a protected target penalizes nobody; the origin of a vote is accountable (ADR-0022).
func TestRelayedRejectionPenalizesNobody(t *testing.T) {
	f := newFixture(t, DefaultConfig(), threeOps()...)
	f.guard[netip.MustParsePrefix("45.67.89.0/24")] = "allowlisted"
	res := f.relay("com-s1", "com-s2", "op-b", 1, ip)
	f.want(res.Outcome, "allowlisted")
	if len(res.Trust) != 0 {
		t.Fatalf("relayed rejection penalized %v", trustDelta(res))
	}
	// The sender's own report is penalized as before.
	if d := trustDelta(f.contribute("com-s1", 2, ip))["com-s1"]; !near(d, -0.1) {
		t.Fatalf("own rejection penalty = %v, want -0.1", d)
	}
}

// Security: a relayed vote of a withdrawn decision penalizes nobody; only the sub-master that voted itself does.
func TestRelayedVoteIsNotPenalizedWhenDecisionIsWithdrawn(t *testing.T) {
	cfg := DefaultConfig()
	cfg.K, cfg.KDispute, cfg.T = 2, 2, 0.8
	peers := []store.Peer{sub("com-s1", "op-a", 0.5, false), sub("com-s2", "op-b", 0.5, false),
		sub("com-s3", "op-c", 0.5, true), sub("com-s4", "op-d", 0.5, true), sub("com-s5", "op-e", 0.5, false)}
	f := newFixture(t, cfg, peers...)
	f.contribute("com-s1", 1, ip)
	f.relay("com-s5", "com-s2", "op-b", 2, ip)
	rec := f.active()
	f.deliver(rec, "com-s3", KindObserve)
	f.deliver(rec, "com-s4", KindObserve)
	f.dispute("com-s3", rec, rec.ObserveID, false, "x")
	res := f.dispute("com-s4", rec, rec.ObserveID, false, "x")
	f.want(res.Outcome, OutcomeWithdrawn)
	d := trustDelta(res)
	if !near(d["com-s1"], -0.1) || d["com-s5"] != 0 {
		t.Fatalf("trust effects %v; want -0.1 for com-s1 and none for the relay com-s5", d)
	}
}

// Security: a wider report overlaps a narrower decision without confirming it, and creates no second decision.
func TestWiderReportDoesNotConfirmNorDuplicateADecision(t *testing.T) {
	peers := append(threeOps(), sub("com-s4", "op-d", 0.5, false), sub("com-s5", "op-e", 0.5, false),
		sub("com-s6", "op-f", 0.5, false))
	f, rec := decideWithThree(t, DefaultConfig(), peers...)
	f.deliver(rec, "com-s1", KindObserve)
	f.dispute("com-s1", rec, rec.ObserveID, false, "legit traffic")
	for n, s := range []string{"com-s4", "com-s5", "com-s6"} {
		f.want(mustContribute(t, f, f.report(s, byte(10+n), "45.67.89.0/24")).Outcome, OutcomeTargetMismatch)
	}
	if f.findDecision(rec.ID).ConfirmedAtMs != 0 {
		t.Fatal("a wider report confirmed the narrower decision")
	}
	if f.decisions() != 1 || len(f.c.Candidates()) != 0 {
		t.Fatal("a wider report created a second decision or a candidate")
	}
}

// Security: refused reports and rate-limited disputes are audited once per peer and reason per ten minutes.
func TestRefusalsAreAuditedOncePerPeerAndReasonPerTenMinutes(t *testing.T) {
	f := newFixture(t, DefaultConfig(), threeOps()...)
	f.guard[netip.MustParsePrefix("45.67.89.0/24")] = "allowlisted"
	for n := byte(1); n <= 5; n++ {
		f.contribute("com-s1", n, ip)
	}
	f.contribute("com-s2", 9, ip)
	if got := f.audits("community.contribution_rejected"); got != 2 {
		t.Fatalf("rejections audited = %d, want one per peer", got)
	}
	f.now += 10 * 60 * 1000
	f.contribute("com-s1", 10, ip)
	if got := f.audits("community.contribution_rejected"); got != 3 {
		t.Fatalf("rejections audited = %d after ten minutes, want 3", got)
	}
}

func TestRateLimitedDisputesAreAuditedOncePerTenMinutes(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DisputeMaxPerHour = 1
	// The observe version goes to canary sub-masters only, so the disputer is one.
	f, rec := decideWithThree(t, cfg, sub("com-s1", "op-a", 0.5, true), sub("com-s2", "op-b", 0.5, false),
		sub("com-s3", "op-c", 0.5, false))
	f.deliver(rec, "com-s1", KindObserve)
	f.want(f.dispute("com-s1", rec, rec.ObserveID, false, "a").Outcome, OutcomePaused)
	for range 3 {
		f.want(f.dispute("com-s1", rec, rec.ObserveID, false, "b").Outcome, OutcomeDisputeRateLimited)
	}
	if got := f.audits("community.dispute_rate_limited"); got != 1 {
		t.Fatalf("rate-limited disputes audited = %d, want 1", got)
	}
}

// Security: a vote with a score of 0.0001 whose life is just over the canary period does not spoil the decision. It
// ages below the minimum life before the others vote, so it counts toward neither K nor the verdict, and the decision
// takes the median of the others: their score and their expiry (the median of three is the middle one).
func TestAgedLowScoreVoteDoesNotSpoilTheDecision(t *testing.T) {
	cfg := DefaultConfig()
	f := newFixture(t, cfg, append(threeOps(), sub("com-s4", "op-d", 0.5, false))...)
	low := f.report("com-s1", 1, ip)
	low.Score = 0.0001
	low.ExpiresAtMs = f.now + cfg.CanaryPeriod.Milliseconds() + 2000
	f.want(mustContribute(t, f, low).Outcome, OutcomePending)
	f.now += 60_000
	f.want(f.contribute("com-s2", 2, ip).Outcome, OutcomePending)
	f.now += 60_000
	f.want(f.contribute("com-s3", 3, ip).Outcome, OutcomePending)
	f.now += 60_000
	f.want(f.contribute("com-s4", 4, ip).Outcome, OutcomeApplied)
	rec := f.active()
	if rec.Score != 3 {
		t.Fatalf("score = %v, want the score 3 of the others", rec.Score)
	}
	// com-s2, com-s3 and com-s4 voted at 60 s steps, each with a 24 h TTL: the median is com-s3's expiry.
	if want := baseMs + 120_000 + 24*hourMs; rec.ExpiresAtMs != want {
		t.Fatalf("expiry = %d, want the median of the others %d", rec.ExpiresAtMs, want)
	}
	if err := f.st.PutPeer(f.ctx, sub("com-s9", "op-z", 0.5, true), store.AuditEvent{AtMs: 1, Actor: "t",
		Action: "peer.add", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	f.deliver(rec, "com-s9", KindObserve)
	f.now += cfg.CanaryPeriod.Milliseconds()
	if n := len(f.maintain().Promoted); n != 1 {
		t.Fatalf("promoted = %d, want the decision promoted after the canary period", n)
	}
}

// Security: a per-operator limit removes the vote of that operator only. A (at its limit) voted on X before it reached
// the limit; D, E and F then vote on X, and the decision is made without A's vote.
func TestOperatorAtLimitIsRemovedFromVerdictNotTheTarget(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxNewPerOperatorPerHour = 1
	subs := append(threeOps(), sub("com-s4", "op-d", 0.5, false), sub("com-s5", "op-e", 0.5, false),
		sub("com-s6", "op-f", 0.5, false))
	f := newFixture(t, cfg, subs...)
	const other = "45.67.99.1/32"
	f.want(f.contribute("com-s1", 1, ip).Outcome, OutcomePending)
	f.contribute("com-s1", 2, other)
	f.contribute("com-s2", 3, other)
	f.want(f.contribute("com-s3", 4, other).Outcome, OutcomeApplied)
	if f.decisions() != 1 {
		t.Fatal("decision for the other target missing")
	}
	f.want(f.contribute("com-s4", 5, ip).Outcome, OutcomePending)
	f.want(f.contribute("com-s5", 6, ip).Outcome, OutcomePending)
	f.want(f.contribute("com-s6", 7, ip).Outcome, OutcomeApplied)
	all, err := f.st.ActiveCommunityDecisions(f.ctx, f.now)
	if err != nil {
		t.Fatal(err)
	}
	var rec store.CommunityDecision
	for _, d := range all {
		if d.Target.String() == ip {
			rec = d
		}
	}
	if rec.ID == 0 {
		t.Fatalf("no decision for %s among %d", ip, len(all))
	}
	for _, v := range rec.Voters {
		if v == "op-a" {
			t.Fatalf("voters = %v: the operator at its limit is in the verdict", rec.Voters)
		}
	}
}

// Security: a repeated refusal of one limit is audited once per interval, however often the same vote comes in.
func TestLimitRefusalIsAuditedOncePerInterval(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxNewPerHour = 1
	f, _ := decideWithThree(t, cfg, append(threeOps(), sub("com-s4", "op-d", 0.5, false))...)
	before := f.audits("community.limit_exceeded")
	for i := 0; i < 20; i++ {
		f.want(f.contribute("com-s4", 40, "45.67.99.1/32").Outcome, OutcomeCommunityLimit)
	}
	if n := f.audits("community.limit_exceeded") - before; n != 1 {
		t.Fatalf("limit audits for 20 repeats = %d, want 1", n)
	}
	f.now += 10 * 60 * 1000
	f.contribute("com-s4", 40, "45.67.99.1/32")
	if n := f.audits("community.limit_exceeded") - before; n != 2 {
		t.Fatalf("limit audits after the interval = %d, want 2", n)
	}
}

// A global limit refuses a new vote and keeps the open candidates: X keeps the votes of com-s1 and com-s2.
func TestGlobalLimitKeepsCandidates(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxNewPerHour = 1
	subs := append(threeOps(), sub("com-s4", "op-d", 0.5, false), sub("com-s5", "op-e", 0.5, false),
		sub("com-s6", "op-f", 0.5, false))
	f := newFixture(t, cfg, subs...)
	const other = "45.67.99.1/32"
	f.contribute("com-s1", 1, ip)
	f.contribute("com-s2", 2, ip)
	f.contribute("com-s4", 3, other)
	f.contribute("com-s5", 4, other)
	f.want(f.contribute("com-s6", 5, other).Outcome, OutcomeApplied)
	f.want(f.contribute("com-s3", 6, ip).Outcome, OutcomeCommunityLimit)
	for _, c := range f.c.Candidates() {
		if c.Target.String() == ip {
			if c.Voters != 2 {
				t.Fatalf("open voters for %s = %d, want the 2 kept votes", ip, c.Voters)
			}
			return
		}
	}
	t.Fatalf("candidates for %s dropped at the global limit", ip)
}
