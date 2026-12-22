package scoring

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
)

// Observation is one report of a client about an address.
type Observation struct {
	ClientID    string
	ClientTrust float64
	Subnet      netip.Prefix // /24 (IPv4) or /48 (IPv6) of the reporting client
	Scenario    string
	Target      netip.Addr
	ObservedAt  int64 // Unix seconds
}

// Proposal is a decision the board would issue for one key.
type Proposal struct {
	Targets          []netip.Prefix // the key, or the reported addresses for single-scope IPv6 keys
	TargetsTruncated bool
	Scenarios        []string
	Score            float64
	Confidence       float64 // 1 - share of the strongest subnet; 0 if everything comes from one subnet
	TTLSecs          uint64
	Strike           uint32
	Shareable        bool // k >= 2: may leave the zone
	SingleSource     bool // the full diversity quorum is not met
}

// Evaluation is the result of evaluating one key.
type Evaluation struct {
	Score          float64
	Distinct       uint32 // contributing clients
	MeetsThreshold bool
	K              uint32
	SpanSecs       uint64
	Trusted        bool // a contributor is above the newcomer threshold
	Decision       *Proposal
}

// Scored is a decision about one address with its score, as input of AggregatePrefixes.
type Scored struct {
	Net   netip.Prefix
	Score float64
}

type entryKey struct {
	client   string
	scenario string
	bucket   int64
}

type entry struct {
	count    uint32
	first    int64
	last     int64
	trust    float64
	subnet   netip.Prefix
	targets  map[netip.Addr]uint32 // reported addresses with their report counts
	overflow bool                  // addresses beyond MaxTargetsPerKey were not stored
}

// recordTarget counts a report for ip. Beyond max addresses only the overflow flag is set.
func (e *entry) recordTarget(ip netip.Addr, max int) {
	if n, ok := e.targets[ip]; ok {
		e.targets[ip] = n + 1
	} else if len(e.targets) < max {
		e.targets[ip] = 1
	} else {
		e.overflow = true
	}
}

type keyState struct {
	entries map[entryKey]*entry
	clients map[string]int // entries per client; a client with none left no longer holds this key
}

// ErrKeyShare is returned for a new key of a client that already holds its share of the board.
var ErrKeyShare = errors.New("client key share exhausted")

type strike struct {
	strike  uint32
	expires int64
}

// ScoreBoard collects the observations of one zone and decides when a key is blocked.
type ScoreBoard struct {
	p          Policy
	k          int // index of the current k tier
	keys       map[netip.Prefix]*keyState
	clientKeys map[string]int // keys each client holds, see keyShare
	strikes    map[netip.Prefix]strike
	// Evicted counts keys removed at MaxKeys since creation.
	Evicted uint64
}

// NewScoreBoard returns an empty board for a validated policy.
func NewScoreBoard(p Policy) (*ScoreBoard, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &ScoreBoard{p: p, keys: map[netip.Prefix]*keyState{}, clientKeys: map[string]int{},
		strikes: map[netip.Prefix]strike{}}, nil
}

// Observe records one report. It returns false if the report did not count because of the dedup limit,
// and the number of keys evicted to make room. A new key of a client beyond its share is refused with
// ErrKeyShare, so that one client cannot push out the keys of the others.
func (b *ScoreBoard) Observe(o Observation) (counted bool, evicted int, err error) {
	if math.IsNaN(o.ClientTrust) || math.IsInf(o.ClientTrust, 0) {
		return false, 0, fmt.Errorf("client trust: %w", ErrNonFinite)
	}
	if _, ok := b.p.Scenarios[o.Scenario]; !ok {
		return false, 0, fmt.Errorf("%w: %q", ErrUnknownScenario, o.Scenario)
	}
	trust := min(max(o.ClientTrust, 0), b.p.MaxTrust)
	target := netset.NormalizeAddr(o.Target)
	key := netset.Key(target)
	ks := b.keys[key]
	if ks == nil || ks.clients[o.ClientID] == 0 {
		if b.clientKeys[o.ClientID] >= b.keyShare() {
			return false, 0, ErrKeyShare
		}
	}
	if ks == nil {
		evicted = b.evictForInsert(o.ObservedAt)
		ks = &keyState{entries: map[entryKey]*entry{}, clients: map[string]int{}}
		b.keys[key] = ks
	}
	ek := entryKey{client: o.ClientID, scenario: o.Scenario, bucket: floorDiv(o.ObservedAt, int64(b.p.DedupBucketSecs))}
	e, ok := ks.entries[ek]
	if !ok {
		e = &entry{count: 1, first: o.ObservedAt, last: o.ObservedAt, trust: trust, subnet: o.Subnet,
			targets: map[netip.Addr]uint32{}}
		e.recordTarget(target, b.p.MaxTargetsPerKey)
		ks.entries[ek] = e
		if ks.clients[o.ClientID]++; ks.clients[o.ClientID] == 1 {
			b.clientKeys[o.ClientID]++
		}
		return true, evicted, nil
	}
	// Addresses are recorded even when the count is full; only the count is limited.
	e.recordTarget(target, b.p.MaxTargetsPerKey)
	if e.count >= b.p.MaxCountPerBucket {
		return false, evicted, nil
	}
	e.count++
	e.first = min(e.first, o.ObservedAt)
	if o.ObservedAt >= e.last {
		e.last, e.trust, e.subnet = o.ObservedAt, trust, o.Subnet
	}
	return true, evicted, nil
}

// Prune removes observations outside the window and strikes past their memory. It returns the removed
// observation entries and keys.
func (b *ScoreBoard) Prune(now int64) (entries, keys int) {
	window := int64(b.p.WindowSecs)
	for key, ks := range b.keys {
		for ek, e := range ks.entries {
			if max(0, now-e.last) >= window {
				b.untrack(ks, ek)
				entries++
			}
		}
		if len(ks.entries) == 0 {
			delete(b.keys, key)
			keys++
		}
	}
	keep := int64(b.p.TTLMaxSecs)
	for key, s := range b.strikes {
		if now >= s.expires+keep {
			delete(b.strikes, key)
		}
	}
	return entries, keys
}

// untrack removes one entry of a key and counts the key off for its client when no entry of the client is left.
func (b *ScoreBoard) untrack(ks *keyState, ek entryKey) {
	delete(ks.entries, ek)
	if ks.clients[ek.client]--; ks.clients[ek.client] == 0 {
		delete(ks.clients, ek.client)
		if b.clientKeys[ek.client]--; b.clientKeys[ek.client] == 0 {
			delete(b.clientKeys, ek.client)
		}
	}
}

// keyShare is the number of keys one client may hold: a tenth of MaxKeys, so that the board is shared.
func (b *ScoreBoard) keyShare() int {
	return max(b.p.MaxKeys/10, 1)
}

// CommitDecision records an issued decision, so that the next one for the same key backs off.
func (b *ScoreBoard) CommitDecision(p Proposal, now int64) {
	if len(p.Targets) == 0 {
		return
	}
	key := netset.Key(p.Targets[0].Addr())
	if _, ok := b.strikes[key]; !ok && len(b.strikes) >= b.p.MaxKeys {
		// Forget the strike that expires first.
		var oldest netip.Prefix
		var found bool
		for k, s := range b.strikes {
			if !found || s.expires < b.strikes[oldest].expires || (s.expires == b.strikes[oldest].expires && netset.Compare(k, oldest) < 0) {
				oldest, found = k, true
			}
		}
		delete(b.strikes, oldest)
	}
	b.strikes[key] = strike{strike: p.Strike, expires: now + int64(p.TTLSecs)}
}

// Evaluate evaluates key at time now, with active clients in status active.
func (b *ScoreBoard) Evaluate(key netip.Prefix, now int64, active uint32) Evaluation {
	return b.EvaluateWithExternal(key, now, active, 0)
}

// EvaluateWithExternal is Evaluate plus an already weighted and capped contribution of foreign aggregates.
// The contribution only raises the score: the number of clients, the span and the trust check come from
// local observations alone, so a foreign signal never triggers a decision by itself. In single-client mode
// foreign contributions are ignored.
func (b *ScoreBoard) EvaluateWithExternal(key netip.Prefix, now int64, active uint32, external float64) Evaluation {
	k := b.updateK(active)
	a := b.analyze(b.keys[key], now)
	if a.distinct > 0 && !b.p.AllowSingleClient {
		a.score += max(finiteOrZero(external), 0)
	}
	ev := Evaluation{Score: a.score, Distinct: a.distinct, MeetsThreshold: a.score >= b.p.TLocal, K: k,
		SpanSecs: a.span, Trusted: a.trusted}
	if !(ev.MeetsThreshold && a.distinct >= k && a.span >= b.p.MinSpanSecs && a.trusted) {
		return ev
	}
	var prev *uint32
	if s, ok := b.strikes[key]; ok && now < s.expires+int64(b.p.TTLMaxSecs) {
		prev = &s.strike
	}
	ttl, strike := b.nextTTL(prev)
	targets, truncated := []netip.Prefix{key}, false
	if key.Addr().Is6() && !a.allSlash64 && len(a.addrContrib) > 0 {
		targets, truncated = b.topAddresses(a)
	}
	full := k >= b.p.FullQuorumK && a.distinct >= b.p.FullQuorumK
	ev.Decision = &Proposal{
		Targets: targets, TargetsTruncated: truncated, Scenarios: a.scenarios, Score: a.score,
		Confidence: a.confidence, TTLSecs: ttl, Strike: strike, Shareable: k >= 2, SingleSource: !full,
	}
	return ev
}

// topAddresses returns the contributing addresses of an IPv6 key, strongest first up to the limit, sorted.
func (b *ScoreBoard) topAddresses(a analysis) ([]netip.Prefix, bool) {
	ips := slices.Collect(maps.Keys(a.addrContrib))
	truncated := a.overflow
	if len(ips) > b.p.MaxTargetsPerKey {
		truncated = true
		slices.SortFunc(ips, func(x, y netip.Addr) int {
			return cmp.Or(cmp.Compare(a.addrContrib[y], a.addrContrib[x]), x.Compare(y))
		})
		ips = ips[:b.p.MaxTargetsPerKey]
	}
	out := make([]netip.Prefix, 0, len(ips))
	for _, ip := range ips {
		out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
	}
	slices.SortFunc(out, netset.Compare)
	return out, truncated
}

// updateK moves the k tier with hysteresis (ADR-0012): up as soon as the tier is reached, down only when
// active clients fall at least KHysteresis below the tier's minimum.
func (b *ScoreBoard) updateK(active uint32) uint32 {
	target := 0
	for i, t := range b.p.KTiers {
		if t.MinClients <= active {
			target = i
		}
	}
	switch {
	case target > b.k:
		b.k = target
	case target < b.k:
		if cur := b.p.KTiers[b.k].MinClients; active < cur && cur-active >= b.p.KHysteresis {
			b.k = target
		}
	}
	return b.p.KTiers[b.k].K
}

// nextTTL returns the TTL and strike of the next decision: the base TTL for the first one, then grows by
// BackoffFactor per strike up to TTLMaxSecs.
func (b *ScoreBoard) nextTTL(prev *uint32) (uint64, uint32) {
	var strike uint32
	if prev != nil {
		strike = *prev + 1
	}
	ttl := b.p.TTLBaseSecs
	for i := uint32(0); i < strike && ttl < b.p.TTLMaxSecs; i++ {
		ttl = min(ttl*uint64(b.p.BackoffFactor), b.p.TTLMaxSecs)
	}
	return ttl, strike
}

// analysis is the state of one key at one time.
type analysis struct {
	score       float64
	distinct    uint32
	span        uint64
	trusted     bool
	confidence  float64
	scenarios   []string
	allSlash64  bool                   // every contributing scenario is slash64 (and there is at least one)
	addrContrib map[netip.Addr]float64 // share of the score per reported address
	overflow    bool
	lastSeen    int64
}

type clientAgg struct {
	raw, trust  float64
	trustAt     int64
	subnet      netip.Prefix
	first, last int64
}

// analyze computes the score of a key from the observations inside the window.
func (b *ScoreBoard) analyze(ks *keyState, now int64) analysis {
	var a analysis
	if ks == nil {
		return a
	}
	window := int64(b.p.WindowSecs)
	windowStart := now - window
	clients := map[string]*clientAgg{}
	a.lastSeen = math.MinInt64
	for ek, e := range ks.entries {
		age := max(0, now-e.last)
		sc, ok := b.p.Scenarios[ek.scenario]
		if age >= window || !ok {
			continue
		}
		a.lastSeen = max(a.lastSeen, e.last)
		raw := float64(e.count) * sc.Weight * math.Pow(0.5, float64(age)/float64(sc.HalfLifeSecs))
		c := clients[ek.client]
		if c == nil {
			c = &clientAgg{trustAt: math.MinInt64, first: e.first, last: e.last}
			clients[ek.client] = c
		}
		c.raw += finiteOrZero(raw)
		c.first, c.last = min(c.first, e.first), max(c.last, e.last)
		if e.last >= c.trustAt {
			c.trustAt, c.trust, c.subnet = e.last, e.trust, e.subnet
		}
	}

	// Sorted by client ID, so that the sums do not depend on map order.
	type contributor struct {
		id      string
		contrib float64
		agg     *clientAgg
	}
	var counted []contributor
	for _, id := range slices.Sorted(maps.Keys(clients)) {
		c := clients[id]
		trust := min(max(finiteOrZero(c.trust), 0), b.p.MaxTrust)
		if contrib := finiteOrZero(min(c.raw, b.p.PerClientCap) * trust); contrib > 0 {
			counted = append(counted, contributor{id, contrib, c})
		}
	}
	if len(counted) == 0 {
		a.confidence = 0
		return a
	}

	// Diversity: clients of one subnet form one independence group, so the group sums come from a map.
	groups := map[netip.Prefix]float64{}
	minFirst, maxLast := int64(math.MaxInt64), int64(math.MinInt64)
	for _, c := range counted {
		a.score += c.contrib
		groups[c.agg.subnet] += c.contrib
		a.trusted = a.trusted || c.agg.trust >= b.p.NewClientTrustThreshold
		minFirst = min(minFirst, max(c.agg.first, windowStart))
		maxLast = max(maxLast, c.agg.last)
	}
	a.distinct = uint32(len(counted))
	a.span = uint64(max(0, maxLast-minFirst))
	var strongest float64
	for _, s := range groups {
		strongest = max(strongest, s)
	}
	if a.score > 0 {
		a.confidence = min(max(finiteOrZero(1-strongest/a.score), 0), 1)
	}

	// Scenarios and addresses of the contributing clients only.
	contributing := make(map[string]bool, len(counted))
	for _, c := range counted {
		contributing[c.id] = true
	}
	scenarios := map[string]bool{}
	a.addrContrib = map[netip.Addr]float64{}
	var anySingle, anySlash64 bool
	for ek, e := range ks.entries {
		age := max(0, now-e.last)
		sc, ok := b.p.Scenarios[ek.scenario]
		if age >= window || !ok || !contributing[ek.client] {
			continue
		}
		scenarios[ek.scenario] = true
		a.overflow = a.overflow || e.overflow
		raw := finiteOrZero(float64(e.count) * sc.Weight * math.Pow(0.5, float64(age)/float64(sc.HalfLifeSecs)))
		var reports float64
		for _, n := range e.targets {
			reports += float64(n)
		}
		for ip, n := range e.targets {
			a.addrContrib[ip] += raw * float64(n) / reports
		}
		if sc.BlockScope == "slash64" {
			anySlash64 = true
		} else {
			anySingle = true
		}
	}
	a.allSlash64 = anySlash64 && !anySingle
	a.scenarios = slices.Sorted(maps.Keys(scenarios))
	return a
}

// evictForInsert makes room for a new key once MaxKeys is reached: the lowest-scoring keys go, down to
// 90 % of the limit, so the work is amortised over many insertions.
func (b *ScoreBoard) evictForInsert(now int64) int {
	limit := b.p.MaxKeys
	if len(b.keys) < limit {
		return 0
	}
	target := min(limit-limit/10, limit-1)
	type scored struct {
		key   netip.Prefix
		score float64
		last  int64
	}
	order := make([]scored, 0, len(b.keys))
	for key, ks := range b.keys {
		a := b.analyze(ks, now)
		order = append(order, scored{key, a.score, a.lastSeen})
	}
	slices.SortFunc(order, func(x, y scored) int {
		return cmp.Or(cmp.Compare(x.score, y.score), cmp.Compare(x.last, y.last), netset.Compare(x.key, y.key))
	})
	n := len(order) - target
	for _, s := range order[:max(n, 0)] {
		b.dropKey(s.key)
	}
	n = max(n, 0)
	b.Evicted += uint64(n)
	return n
}

// dropKey removes a key with all its entries.
func (b *ScoreBoard) dropKey(key netip.Prefix) {
	ks := b.keys[key]
	for ek := range ks.entries {
		b.untrack(ks, ek)
	}
	delete(b.keys, key)
}

// AggregatePrefixes joins single-address decisions into their /24 (IPv4) or /64 (IPv6). A prefix comes out
// if it holds at least MinDistinctIPsPerPrefix different addresses whose total score reaches
// TLocal * PrefixThresholdFactor. Wider inputs are ignored, so the output is never wider than /24 or /64.
func AggregatePrefixes(ds []Scored, p Policy) []netip.Prefix {
	groups := map[netip.Prefix]map[netip.Addr]float64{}
	for _, d := range ds {
		n := netset.Normalize(d.Net)
		if math.IsNaN(d.Score) || math.IsInf(d.Score, 0) {
			continue
		}
		var prefix netip.Prefix
		switch {
		case n.Addr().Is4() && n.Bits() == 32:
			prefix = netip.PrefixFrom(n.Addr(), 24).Masked()
		case n.Addr().Is6() && n.Bits() == 128:
			prefix = netip.PrefixFrom(n.Addr(), 64).Masked()
		default:
			continue
		}
		ips := groups[prefix]
		if ips == nil {
			ips = map[netip.Addr]float64{}
			groups[prefix] = ips
		}
		ips[n.Addr()] = max(ips[n.Addr()], max(d.Score, 0))
	}
	threshold := p.TLocal * p.PrefixThresholdFactor
	var out []netip.Prefix
	for prefix, ips := range groups {
		var sum float64
		for _, s := range ips {
			sum += s
		}
		if uint32(len(ips)) >= p.MinDistinctIPsPerPrefix && finiteOrZero(sum) >= threshold {
			out = append(out, prefix)
		}
	}
	slices.SortFunc(out, netset.Compare)
	return out
}
