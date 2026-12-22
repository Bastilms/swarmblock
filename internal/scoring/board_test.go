package scoring

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"testing"
)

// testPolicy is a small policy: t_local 1 and single-scope "ssh", slash64-scope "web".
func testPolicy() Policy {
	p := DefaultPolicy()
	p.TLocal = 1
	p.DedupBucketSecs = 60
	p.MaxCountPerBucket = 3
	p.Scenarios = map[string]Scenario{
		"ssh": {Weight: 1, HalfLifeSecs: 3600, BlockScope: "single"},
		"web": {Weight: 1, HalfLifeSecs: 3600, BlockScope: "slash64"},
	}
	return p
}

// newBoard skips Validate: many cases need one client above t_local, which the zone coupling forbids.
func newBoard(t *testing.T, p Policy) *ScoreBoard {
	t.Helper()
	return &ScoreBoard{p: p, keys: map[netip.Prefix]*keyState{}, clientKeys: map[string]int{},
		strikes: map[netip.Prefix]strike{}}
}

// obs reports from client i (subnet 10.0.i.0/24) about addr.
func obs(i int, trust float64, scenario, addr string, at int64) Observation {
	return Observation{
		ClientID: fmt.Sprintf("c%d", i), ClientTrust: trust,
		Subnet:   netip.MustParsePrefix(fmt.Sprintf("10.0.%d.0/24", i)),
		Scenario: scenario, Target: netip.MustParseAddr(addr), ObservedAt: at,
	}
}

func mustObserve(t *testing.T, b *ScoreBoard, o Observation) {
	t.Helper()
	if _, _, err := b.Observe(o); err != nil {
		t.Fatal(err)
	}
}

func keyOf(addr string) netip.Prefix {
	return netip.PrefixFrom(netip.MustParseAddr(addr), 32)
}

func TestKHysteresis(t *testing.T) {
	b := newBoard(t, testPolicy()) // tiers (0,1) (5,2) (20,3), hysteresis 2
	steps := []struct {
		active uint32
		want   uint32
	}{
		{0, 1}, {5, 2}, {4, 2}, // 5-4 < 2: stays at tier 2
		{3, 1},                    // 5-3 = 2: falls to tier 1
		{20, 3}, {19, 3}, {17, 2}, // 20-17 = 3: falls to tier 2
	}
	for _, s := range steps {
		if got := b.updateK(s.active); got != s.want {
			t.Errorf("active %d: k = %d, want %d", s.active, got, s.want)
		}
	}
}

func TestNextTTLBackoff(t *testing.T) {
	b := newBoard(t, testPolicy()) // base 1 h, factor 4, max 7 days
	u := func(v uint32) *uint32 { return &v }
	tests := []struct {
		prev    *uint32
		wantTTL uint64
		want    uint32
	}{
		{nil, 3_600, 0},
		{u(0), 14_400, 1},
		{u(1), 57_600, 2},
		{u(2), 230_400, 3},
		{u(3), 604_800, 4}, // 921,600 capped at 7 days
	}
	for _, tt := range tests {
		if ttl, s := b.nextTTL(tt.prev); ttl != tt.wantTTL || s != tt.want {
			t.Errorf("prev %v: ttl %d strike %d, want %d %d", tt.prev, ttl, s, tt.wantTTL, tt.want)
		}
	}
}

func TestBurstWithoutMinSpanTriggersNothing(t *testing.T) {
	p := testPolicy()
	b := newBoard(t, p)
	mustObserve(t, b, obs(1, 0.9, "ssh", "203.0.113.5", 0))
	mustObserve(t, b, obs(1, 0.9, "ssh", "203.0.113.5", 1))
	if ev := b.Evaluate(keyOf("203.0.113.5"), 10, 2); ev.Decision != nil {
		t.Error("span below min_span must not decide")
	}
}

func TestSingleClientDecidesOnlyAsSingleSource(t *testing.T) {
	b := newBoard(t, testPolicy())
	mustObserve(t, b, obs(1, 0.9, "ssh", "203.0.113.5", 0))
	mustObserve(t, b, obs(1, 0.9, "ssh", "203.0.113.5", 400))
	ev := b.Evaluate(keyOf("203.0.113.5"), 500, 2)
	if ev.K != 1 || ev.Distinct != 1 || ev.Decision == nil {
		t.Fatalf("evaluation %+v", ev)
	}
	if ev.Decision.Shareable || !ev.Decision.SingleSource {
		t.Errorf("k=1 decision must be neither shareable nor full quorum: %+v", ev.Decision)
	}
}

func TestTwoSubnetsReachFullQuorum(t *testing.T) {
	b := newBoard(t, testPolicy())
	for _, i := range []int{1, 2} {
		mustObserve(t, b, obs(i, 0.9, "ssh", "203.0.113.5", 0))
		mustObserve(t, b, obs(i, 0.9, "ssh", "203.0.113.5", 400))
	}
	ev := b.Evaluate(keyOf("203.0.113.5"), 500, 5) // k = 2
	if ev.Decision == nil || !ev.Decision.Shareable || ev.Decision.SingleSource {
		t.Fatalf("k=2, two subnets: %+v", ev.Decision)
	}
	if ev.Decision.Confidence <= 0.4 {
		t.Errorf("two equal subnets: confidence %v, want about 0.5", ev.Decision.Confidence)
	}
}

func TestSameSubnetGivesNoConfidence(t *testing.T) {
	b := newBoard(t, testPolicy())
	for _, id := range []string{"c1", "c2"} {
		o := obs(1, 0.9, "ssh", "203.0.113.5", 0)
		o.ClientID = id
		mustObserve(t, b, o)
		o.ObservedAt = 400
		mustObserve(t, b, o)
	}
	ev := b.Evaluate(keyOf("203.0.113.5"), 500, 5)
	if ev.Decision == nil || ev.Decision.Confidence != 0 {
		t.Errorf("one subnet: %+v", ev.Decision)
	}
}

func TestNewClientsCannotTrigger(t *testing.T) {
	b := newBoard(t, testPolicy())
	for i := 1; i <= 10; i++ {
		mustObserve(t, b, obs(i, 0.1, "ssh", "203.0.113.5", 0))
		mustObserve(t, b, obs(i, 0.1, "ssh", "203.0.113.5", 400))
	}
	ev := b.Evaluate(keyOf("203.0.113.5"), 500, 25) // k = 3
	if !ev.MeetsThreshold || ev.Trusted || ev.Decision != nil {
		t.Errorf("ten new clients: %+v", ev)
	}
}

func TestPerClientCapAndDedup(t *testing.T) {
	p := testPolicy()
	b := newBoard(t, p)
	var counted int
	for i := 0; i < 10; i++ {
		c, _, err := b.Observe(obs(1, 0.9, "ssh", "203.0.113.5", 400))
		if err != nil {
			t.Fatal(err)
		}
		if c {
			counted++
		}
	}
	if counted != 3 {
		t.Errorf("dedup: %d counted, want max_count_per_bucket 3", counted)
	}
	// Three hits, decay 1 at age 0: raw 3 capped at per_client_cap 2, times trust 0.9.
	if ev := b.Evaluate(keyOf("203.0.113.5"), 400, 2); math.Abs(ev.Score-1.8) > 1e-9 {
		t.Errorf("capped score = %v, want 1.8", ev.Score)
	}
}

func TestDecayHalvesAfterHalfLife(t *testing.T) {
	p := testPolicy()
	p.Scenarios["ssh"] = Scenario{Weight: 1, HalfLifeSecs: 600, BlockScope: "single"}
	b := newBoard(t, p)
	mustObserve(t, b, obs(1, 0.9, "ssh", "203.0.113.5", 0))
	if ev := b.Evaluate(keyOf("203.0.113.5"), 600, 2); math.Abs(ev.Score-0.45) > 1e-9 {
		t.Errorf("score after one half-life = %v, want 0.45", ev.Score)
	}
	if ev := b.Evaluate(keyOf("203.0.113.5"), 3600, 2); ev.Distinct != 0 {
		t.Error("observation outside the window still counts")
	}
}

func TestIPv6SlashAndSingleScopes(t *testing.T) {
	b := newBoard(t, testPolicy())
	mustObserve(t, b, obs(1, 0.9, "web", "2001:db8:1:2::1", 0))
	mustObserve(t, b, obs(1, 0.9, "web", "2001:db8:1:2::2", 400))
	key := netip.MustParsePrefix("2001:db8:1:2::/64")
	ev := b.Evaluate(key, 500, 2)
	if ev.Decision == nil || len(ev.Decision.Targets) != 1 || ev.Decision.Targets[0] != key {
		t.Fatalf("slash64 scope: %+v", ev.Decision)
	}

	mixed := newBoard(t, testPolicy())
	mustObserve(t, mixed, obs(1, 0.9, "ssh", "2001:db8:1:2::1", 0))
	mustObserve(t, mixed, obs(1, 0.9, "web", "2001:db8:1:2::2", 400))
	ev = mixed.Evaluate(key, 500, 2)
	if ev.Decision == nil || len(ev.Decision.Targets) != 2 || ev.Decision.Targets[0] != netip.MustParsePrefix("2001:db8:1:2::1/128") {
		t.Errorf("mixed scopes must block the addresses: %+v", ev.Decision)
	}
}

func TestIPv6TargetsTruncated(t *testing.T) {
	p := testPolicy()
	p.MaxTargetsPerKey = 4
	b := newBoard(t, p)
	for i := 1; i <= 20; i++ {
		mustObserve(t, b, obs(1, 0.9, "ssh", fmt.Sprintf("2001:db8:1:2::%x", i), 0))
	}
	mustObserve(t, b, obs(1, 0.9, "ssh", "2001:db8:1:2::1", 400))
	ev := b.Evaluate(netip.MustParsePrefix("2001:db8:1:2::/64"), 500, 2)
	if ev.Decision == nil || len(ev.Decision.Targets) != 4 || !ev.Decision.TargetsTruncated {
		t.Errorf("address limit: %+v", ev.Decision)
	}
}

func TestEvictionAtMaxKeysDropsLowestScore(t *testing.T) {
	p := testPolicy()
	p.MaxKeys = 2
	b := newBoard(t, p)
	mustObserve(t, b, obs(1, 0.9, "ssh", "192.0.2.1", 0))
	mustObserve(t, b, obs(2, 0.9, "ssh", "192.0.2.1", 0))
	mustObserve(t, b, obs(3, 0.9, "ssh", "192.0.2.2", 0))
	_, evicted, err := b.Observe(obs(4, 0.9, "ssh", "192.0.2.3", 0))
	if err != nil {
		t.Fatal(err)
	}
	if evicted != 1 || b.Evicted != 1 || len(b.keys) != 2 {
		t.Errorf("evicted %d (total %d), keys %d", evicted, b.Evicted, len(b.keys))
	}
	if _, ok := b.keys[keyOf("192.0.2.2")]; ok {
		t.Error("the key with the lowest score must go")
	}
}

func TestPruneRemovesOutsideWindow(t *testing.T) {
	b := newBoard(t, testPolicy())
	mustObserve(t, b, obs(1, 0.9, "ssh", "192.0.2.1", 0))
	entries, keys := b.Prune(3600)
	if entries != 1 || keys != 1 || len(b.keys) != 0 {
		t.Errorf("prune removed %d entries and %d keys", entries, keys)
	}
}

func TestCommittedDecisionBacksOff(t *testing.T) {
	b := newBoard(t, testPolicy())
	for _, i := range []int{1, 2} {
		mustObserve(t, b, obs(i, 0.9, "ssh", "203.0.113.5", 0))
		mustObserve(t, b, obs(i, 0.9, "ssh", "203.0.113.5", 400))
	}
	ev := b.Evaluate(keyOf("203.0.113.5"), 500, 5)
	if ev.Decision.Strike != 0 || ev.Decision.TTLSecs != 3_600 {
		t.Fatalf("first decision %+v", ev.Decision)
	}
	b.CommitDecision(*ev.Decision, 500)
	next := b.Evaluate(keyOf("203.0.113.5"), 1_000, 5)
	if next.Decision.Strike != 1 || next.Decision.TTLSecs != 14_400 {
		t.Errorf("second decision %+v, want strike 1 and 4 h", next.Decision)
	}
}

func TestExternalScoreNeverTriggersAlone(t *testing.T) {
	b := newBoard(t, testPolicy())
	if ev := b.EvaluateWithExternal(keyOf("203.0.113.5"), 500, 2, 5); ev.Score != 0 || ev.Decision != nil {
		t.Errorf("foreign score without local clients: %+v", ev)
	}
	mustObserve(t, b, obs(1, 0.9, "ssh", "203.0.113.5", 0))
	own := b.Evaluate(keyOf("203.0.113.5"), 500, 2).Score
	if ev := b.EvaluateWithExternal(keyOf("203.0.113.5"), 500, 2, 5); ev.Score <= own {
		t.Errorf("external score must raise the score: %v vs %v", ev.Score, own)
	}
}

func TestSingleClientModeIgnoresExternalScore(t *testing.T) {
	p := testPolicy()
	p.AllowSingleClient = true
	b := newBoard(t, p)
	mustObserve(t, b, obs(1, 0.9, "ssh", "203.0.113.5", 0))
	mustObserve(t, b, obs(1, 0.9, "ssh", "203.0.113.5", 400))
	own := b.Evaluate(keyOf("203.0.113.5"), 500, 2)
	ext := b.EvaluateWithExternal(keyOf("203.0.113.5"), 500, 2, 5)
	if ext.Score != own.Score || ext.Decision == nil || ext.Decision.Shareable {
		t.Errorf("single-client mode: own %v, with foreign %v, decision %+v", own.Score, ext.Score, ext.Decision)
	}
}

func TestNewScoreBoardRefusesInvalidPolicy(t *testing.T) {
	p := testPolicy()
	p.KTiers = nil
	if _, err := NewScoreBoard(p); !errors.Is(err, ErrPolicy) {
		t.Errorf("err = %v", err)
	}
	if _, _, err := newBoard(t, testPolicy()).Observe(obs(1, 0.9, "unknown", "192.0.2.1", 0)); !errors.Is(err, ErrUnknownScenario) {
		t.Errorf("unknown scenario: %v", err)
	}
}

func TestAggregatePrefixes(t *testing.T) {
	p := DefaultPolicy() // at least 5 addresses, threshold 3.0 * 2.0 = 6.0
	var v4 []Scored
	for i := 1; i <= 5; i++ {
		v4 = append(v4, Scored{netip.MustParsePrefix(fmt.Sprintf("192.0.2.%d/32", i)), 1.5})
	}
	if got := AggregatePrefixes(v4, p); len(got) != 1 || got[0] != netip.MustParsePrefix("192.0.2.0/24") {
		t.Errorf("five addresses: %v", got)
	}
	if got := AggregatePrefixes(v4[:4], p); len(got) != 0 {
		t.Errorf("four addresses: %v", got)
	}
	low := make([]Scored, 0, 5)
	for _, s := range v4 {
		low = append(low, Scored{s.Net, 1.0})
	}
	if got := AggregatePrefixes(low, p); len(got) != 0 {
		t.Errorf("score below threshold: %v", got)
	}
	dup := make([]Scored, 0, 6)
	for range 6 {
		dup = append(dup, Scored{netip.MustParsePrefix("192.0.2.1/32"), 5})
	}
	if got := AggregatePrefixes(dup, p); len(got) != 0 {
		t.Errorf("duplicates counted twice: %v", got)
	}
	nan := append([]Scored{{netip.MustParsePrefix("192.0.2.9/32"), math.NaN()}}, v4[1:]...)
	if got := AggregatePrefixes(nan, p); len(got) != 0 {
		t.Errorf("NaN must count as nothing (4 valid addresses): %v", got)
	}
	var v6 []Scored
	for i := 1; i <= 5; i++ {
		v6 = append(v6, Scored{netip.MustParsePrefix(fmt.Sprintf("2001:db8:1:2::%x/128", i)), 1.5})
	}
	wide := []Scored{{netip.MustParsePrefix("10.0.0.0/16"), 100}, {netip.MustParsePrefix("2001:db8::/32"), 100}}
	if got := AggregatePrefixes(v6, p); len(got) != 1 || got[0] != netip.MustParsePrefix("2001:db8:1:2::/64") {
		t.Errorf("v6: %v", got)
	}
	if got := AggregatePrefixes(wide, p); len(got) != 0 {
		t.Errorf("wider inputs must be ignored: %v", got)
	}
}
