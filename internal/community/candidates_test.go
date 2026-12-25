package community

import (
	"errors"
	"net/netip"
	"testing"
	"time"
)

// Ports of the unit tests of quorum.rs (needs_k_distinct_voters_and_threshold, single_source_never_counts_towards_k,
// window_expiry_purge_and_capacity, per_sender_and_per_voter_limits_reject_the_flooder_only,
// global_overflow_evicts_the_biggest_sender, shared_origin_or_sender_operator_counts_as_one_vote,
// relay_cannot_downgrade_a_direct_contribution, verdict_takes_minimum_score_and_scenario_intersection).

const testWindowMs = int64(3_600_000)

func quorumCfg(k int, t float64) Config {
	cfg := DefaultConfig()
	cfg.K, cfg.T, cfg.KDispute = k, t, 2
	cfg.Window = time.Hour
	return cfg
}

func target(n int) netip.Prefix {
	return netip.MustParsePrefix(netip.AddrFrom4([4]byte{10, 0, 0, byte(n)}).String() + "/32")
}

// vote makes a contribution of voter, relayed by sender, at time at.
func vote(voter, sender string, weight float64, at int64) *contribution {
	return &contribution{
		voter: voter, sender: sender, origin: voter, keys: []string{"op:" + voter, "op:" + sender},
		at: at, expires: at + 10*testWindowMs, weight: weight, score: 3, scenarios: []string{"ssh"},
	}
}

func TestQuorumNeedsKDistinctVotersAndThreshold(t *testing.T) {
	cfg := quorumCfg(2, 1.0)
	var q candidates
	tg := target(1)
	for _, c := range []*contribution{vote("a", "a", 0.5, 0), vote("a", "a", 0.5, 0)} {
		if _, err := q.add(tg, c, 0, cfg); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, _ := q.take(tg, 0, cfg); ok {
		t.Fatal("one voter reached the quorum")
	}
	if _, err := q.add(tg, vote("b", "b", 0.4, 0), 0, cfg); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := q.take(tg, 0, cfg); ok {
		t.Fatal("weight 0.9 reached t = 1.0")
	}
	if _, err := q.add(tg, vote("c", "c", 0.1, 0), 0, cfg); err != nil {
		t.Fatal(err)
	}
	v, ok, _ := q.take(tg, 0, cfg)
	if !ok || len(v.voters) != 3 || !near(v.weightSum, 1.0) {
		t.Fatalf("verdict = %+v, %v", v, ok)
	}
}

func TestSingleSourceNeverCountsTowardK(t *testing.T) {
	cfg := quorumCfg(2, 0.5)
	var q candidates
	tg := target(1)
	strong := vote("a", "a", 0.5, 0)
	weak1 := vote("b", "b", 0.5, 0)
	weak1.single = true
	weak2 := vote("c", "c", 0.5, 0)
	weak2.single = true
	for _, c := range []*contribution{strong, weak1, weak2} {
		if _, err := q.add(tg, c, 0, cfg); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, _ := q.take(tg, 0, cfg); ok {
		t.Fatal("one strong and two single_source contributions formed a quorum")
	}
}

func TestWindowExpiryPruneAndCandidateCapacity(t *testing.T) {
	cfg := quorumCfg(1, 0.1)
	cfg.MaxCandidates = 2
	var q candidates
	tg := target(1)
	old := vote("a", "a", 0.5, 0)
	old.expires = 10 * testWindowMs
	if _, err := q.add(tg, old, 0, cfg); err != nil {
		t.Fatal(err)
	}
	if got := q.snapshot(testWindowMs, testWindowMs); len(got) != 0 {
		t.Fatalf("contribution outside the window is listed: %+v", got)
	}
	q.prune(testWindowMs, testWindowMs)
	if q.entries != 0 {
		t.Fatal("expired contribution kept")
	}
	// Full memory: a new voter displaces the oldest entry of the largest sender.
	for i, voter := range []string{"a", "b", "c"} {
		if _, err := q.add(target(i+2), vote(voter, "s", 0.1, int64(i)), int64(i), cfg); err != nil && !errors.Is(err, errFull) {
			t.Fatal(err)
		}
	}
	if q.entries != 2 {
		t.Fatalf("entries = %d, want the capacity 2", q.entries)
	}
}

func TestPerSenderAndPerVoterLimitsRejectTheFlooderOnly(t *testing.T) {
	cfg := quorumCfg(2, 1)
	cfg.MaxPerSender, cfg.MaxPerVoter = 2, 2
	var q candidates
	for i := 1; i <= 2; i++ {
		if _, err := q.add(target(i), vote("a", "flood", 0.1, 0), 0, cfg); err != nil {
			t.Fatal(err)
		}
	}
	// The flooding sender has reached its limit: its next contribution is refused.
	if _, err := q.add(target(3), vote("b", "flood", 0.1, 0), 0, cfg); !errors.Is(err, errSenderLimit) {
		t.Fatalf("flood: err = %v, want the sender limit", err)
	}
	// Other senders still get through.
	if _, err := q.add(target(3), vote("c", "other", 0.1, 0), 0, cfg); err != nil {
		t.Fatalf("other sender refused: %v", err)
	}
	// The voter limit counts across targets, so a fourth target for voter a is refused as well.
	cfg2 := cfg
	cfg2.MaxPerSender = 10
	if _, err := q.add(target(4), vote("a", "other2", 0.1, 0), 0, cfg2); !errors.Is(err, errSenderLimit) {
		t.Fatalf("voter a: err = %v, want the voter limit", err)
	}
}

func TestGlobalOverflowEvictsBiggestSender(t *testing.T) {
	cfg := quorumCfg(2, 1)
	cfg.MaxCandidates = 3
	var q candidates
	for i := 1; i <= 3; i++ {
		if _, err := q.add(target(i), vote("v"+string(rune('a'+i)), "big", 0.1, int64(i)), int64(i), cfg); err != nil {
			t.Fatal(err)
		}
	}
	evicted, err := q.add(target(9), vote("x", "small", 0.1, 10), 10, cfg)
	if err != nil || evicted != "big" {
		t.Fatalf("evicted %q, err %v; want the sender with most contributions", evicted, err)
	}
	if q.entries != 3 {
		t.Fatalf("entries = %d", q.entries)
	}
}

// Security: contributions that share an operator (origin) or a sender operator are one vote, with the highest weight.
func TestSharedKeyCountsAsOneVote(t *testing.T) {
	a := vote("op-a", "s1", 0.3, 0)
	a.keys = []string{"op:op-a", "op:s1"}
	b := vote("op-b", "s1", 0.5, 0)
	b.keys = []string{"op:op-b", "op:s1"}
	c := vote("op-c", "s9", 0.2, 0)
	c.keys = []string{"op:op-c", "op:s9"}
	groups := independentGroups(membersOf([]*contribution{a, b, c}))
	if len(groups) != 2 {
		t.Fatalf("groups = %d, want 2 (s1's two origins are one vote)", len(groups))
	}
	total := 0.0
	for _, g := range groups {
		total += g.weight
	}
	if !near(total, 0.7) {
		t.Fatalf("summed weight = %v, want max(0.3,0.5)+0.2", total)
	}
}

// Security: a relayed vote never replaces a live direct vote of the same voter, not even at equal weight. vote(voter,
// sender, ...) is direct when sender is the voter (the origin).
func TestRelayCannotDowngradeDirectContribution(t *testing.T) {
	cfg := quorumCfg(2, 1)
	var q candidates
	tg := target(1)
	if _, err := q.add(tg, vote("a", "a", 0.5, 0), 0, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := q.add(tg, vote("a", "relay", 0.5, 0), 0, cfg); err != nil {
		t.Fatal(err)
	}
	if got := q.byTarget[tg]["a"]; got.sender != "a" || got.weight != 0.5 {
		t.Fatalf("direct contribution replaced by relay: %+v", got)
	}
	// The same sender may replace its own vote, even with a lower weight.
	if _, err := q.add(tg, vote("a", "a", 0.2, 0), 0, cfg); err != nil {
		t.Fatal(err)
	}
	if got := q.byTarget[tg]["a"]; got.weight != 0.2 {
		t.Fatalf("same sender did not replace its vote: %+v", got)
	}
	// A direct vote replaces a relayed one, whatever its weight.
	if _, err := q.add(tg, vote("b", "relay", 0.5, 0), 0, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := q.add(tg, vote("b", "b", 0.1, 0), 0, cfg); err != nil {
		t.Fatal(err)
	}
	if got := q.byTarget[tg]["b"]; got.sender != "b" {
		t.Fatalf("direct vote did not replace the relay: %+v", got)
	}
}

func TestVerdictTakesMinimumScoreAndScenarioIntersection(t *testing.T) {
	cfg := quorumCfg(2, 1)
	var q candidates
	tg := target(1)
	a := vote("a", "a", 0.5, 0)
	a.score, a.scenarios = 3, []string{"ssh", "http"}
	b := vote("b", "b", 0.5, 0)
	b.score, b.scenarios = 9, []string{"ssh"}
	for _, c := range []*contribution{a, b} {
		if _, err := q.add(tg, c, 0, cfg); err != nil {
			t.Fatal(err)
		}
	}
	v, ok, _ := q.take(tg, 0, cfg)
	if !ok || v.score != 3 || len(v.scenarios) != 1 || v.scenarios[0] != "ssh" {
		t.Fatalf("verdict = %+v, %v", v, ok)
	}
	q.drop(tg, v.voters)
	if len(q.byTarget) != 0 {
		t.Fatal("contributions not removed after the verdict")
	}
}

// Security: one scenario that only an attacker lists does not empty the intersection of the honest votes. The
// verdict has the confirmed scenario and its contributors; the other vote stays open.
func TestUnconfirmedScenarioDoesNotSpoilTheVerdict(t *testing.T) {
	cfg := quorumCfg(2, 1)
	var q candidates
	tg := target(1)
	attacker := vote("x", "x", 0.5, 0)
	attacker.scenarios = []string{"http"}
	for _, c := range []*contribution{attacker, vote("a", "a", 0.5, 0), vote("b", "b", 0.5, 0)} {
		if _, err := q.add(tg, c, 0, cfg); err != nil {
			t.Fatal(err)
		}
	}
	v, ok, _ := q.take(tg, 0, cfg)
	if !ok || len(v.scenarios) != 1 || v.scenarios[0] != "ssh" || len(v.voters) != 2 || !near(v.weightSum, 1) {
		t.Fatalf("verdict = %+v, %v; want ssh confirmed by a and b", v, ok)
	}
	q.drop(tg, v.voters)
	if got := q.byTarget[tg]; len(got) != 1 || got["x"] == nil {
		t.Fatalf("open candidates after the verdict = %v, want only the attacker's vote", got)
	}
}

// Security: a single_source vote never confirms a scenario, and a vote of weight 0 counts toward neither K nor T.
func TestZeroWeightVoteDoesNotCountTowardK(t *testing.T) {
	cfg := quorumCfg(2, 0.5)
	var q candidates
	tg := target(1)
	for _, c := range []*contribution{vote("a", "a", 0, 0), vote("b", "b", 0.5, 0)} {
		if _, err := q.add(tg, c, 0, cfg); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, _ := q.take(tg, 0, cfg); ok {
		t.Fatal("a vote of weight 0 counted toward K")
	}
}

// Security: the score of a verdict is the median of the strong groups, so one low score cannot lower it alone, and a
// verdict with K voters does not take the lowest of them.
func TestScoreIsMedianOfStrongGroups(t *testing.T) {
	cfg := quorumCfg(3, 1)
	var q candidates
	tg := target(1)
	for i, s := range []float64{9, 5, 0.0001} {
		c := vote(string(rune('a'+i)), string(rune('a'+i)), 0.5, 0)
		c.score = s
		if _, err := q.add(tg, c, 0, cfg); err != nil {
			t.Fatal(err)
		}
	}
	v, ok, _ := q.take(tg, 0, cfg)
	if !ok || v.score != 5 {
		t.Fatalf("verdict = %+v, %v; want the median score 5", v, ok)
	}
}

// Security: with two independent groups the median is the lower value, and the expiry follows the same rule.
func TestMedianOfTwoGroupsIsTheLowerValue(t *testing.T) {
	cfg := quorumCfg(2, 1)
	var q candidates
	tg := target(1)
	a := vote("a", "a", 0.5, 0)
	a.score, a.expires = 9, 10*testWindowMs
	b := vote("b", "b", 0.5, 0)
	b.score, b.expires = 5, 2*testWindowMs
	for _, c := range []*contribution{a, b} {
		if _, err := q.add(tg, c, 0, cfg); err != nil {
			t.Fatal(err)
		}
	}
	v, ok, _ := q.take(tg, 0, cfg)
	if !ok || v.score != 5 || v.expires != 2*testWindowMs {
		t.Fatalf("verdict = %+v, %v; want the lower score 5 and expiry 2h", v, ok)
	}
}

// Security: one operator with two masters is one group, so its two votes move the median once, and the group takes
// the highest of its strong scores. Two other operators still decide the median.
func TestOneOperatorWithTwoMastersMovesTheMedianOnce(t *testing.T) {
	cfg := quorumCfg(3, 1)
	var q candidates
	tg := target(1)
	x1 := vote("x1", "x1", 0.5, 0)
	x1.score = 0.0001
	x2 := vote("x2", "x1", 0.5, 0) // relayed by a master of operator x1: keys share op:x1
	x2.score = 0.0002
	y := vote("y", "y", 0.5, 0)
	y.score = 9
	z := vote("z", "z", 0.5, 0)
	z.score = 9
	for _, c := range []*contribution{x1, x2, y, z} {
		if _, err := q.add(tg, c, 0, cfg); err != nil {
			t.Fatal(err)
		}
	}
	v, ok, _ := q.take(tg, 0, cfg)
	if !ok || v.score != 9 || len(v.voters) != 4 {
		t.Fatalf("verdict = %+v, %v; want score 9 from y and z", v, ok)
	}
}

// Security: a vote that has aged to the minimum life or below (less than one canary period left) counts toward neither
// K nor the verdict; it is back in once the others make the quorum.
func TestAgedVoteBelowMinimumLifeDoesNotCount(t *testing.T) {
	cfg := quorumCfg(2, 1)
	var q candidates
	tg := target(1)
	const now = int64(60_000)
	aged := vote("a", "a", 0.5, 0)
	aged.expires = now + cfg.minLifeMs() // at now it has exactly one canary period left, not more
	b := vote("b", "b", 0.5, 0)
	if _, err := q.add(tg, aged, 0, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := q.add(tg, b, 0, cfg); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := q.take(tg, now, cfg); ok {
		t.Fatal("aged vote counted toward K")
	}
	if _, err := q.add(tg, vote("c", "c", 0.5, 0), 0, cfg); err != nil {
		t.Fatal(err)
	}
	v, ok, _ := q.take(tg, now, cfg)
	if !ok || len(v.voters) != 2 || v.voters[0] != "b" || v.voters[1] != "c" {
		t.Fatalf("verdict = %+v, %v; want b and c without the aged vote", v, ok)
	}
}

// Security: one operator with two sub-masters is one vote in the memory, with its highest weight, not two.
func TestSameOperatorFromTwoSubmastersIsOneVote(t *testing.T) {
	cfg := quorumCfg(1, 0.1)
	var q candidates
	tg := target(1)
	if _, err := q.add(tg, vote("op-a", "s1", 0.3, 0), 0, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := q.add(tg, vote("op-a", "s4", 0.5, 0), 0, cfg); err != nil {
		t.Fatal(err)
	}
	if len(q.byTarget[tg]) != 1 || q.entries != 1 {
		t.Fatalf("entries = %d, want one vote of the operator", q.entries)
	}
	v, ok, _ := q.take(tg, 0, cfg)
	if !ok || len(v.voters) != 1 || !near(v.weightSum, 0.5) {
		t.Fatalf("verdict = %+v, %v; want one voter of weight 0.5", v, ok)
	}
}
