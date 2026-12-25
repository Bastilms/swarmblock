package master

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"sync"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
	"golang.org/x/time/rate"
)

// Federation (ADR-0027). The decisions and their chains are in the store; this file holds what is kept in
// memory: the limiters and abuse counters per peer, the aggregates of peers, and the metrics.
//
// shortcut: the per-peer limits are fixed here, the reference makes them configurable.
const (
	peerMessagesPerMin = 600
	peerMessageBurst   = 200
	peerVerifyPerMin   = 6000
	peerVerifyBurst    = 1000
	// clockSkewMs is the tolerance of decision times against the own clock.
	clockSkewMs = 5 * 60 * 1000
	// countFull is the signal count at which an aggregate counts fully (as in the reference).
	countFull = 10
	// aggregateBatchMax bounds the aggregates of one message.
	aggregateBatchMax = 256
	// reportPerSender and reportPerVoter bound the votes that one peer or one voter holds in a zone.
	reportPerSender = 1000
	reportPerVoter  = 1000
	// connectedMs is how long a peer counts as connected after its last successful exchange.
	connectedMs = 60 * 1000
	// auditWindowMs is the time in which a refusal of one reason from one peer is audited once (reference:
	// audit_throttle); auditedMax bounds
	// the memory of these entries.
	auditWindowMs = 60 * 1000
	auditedMax    = 1024
	// aggregateTTLMs is how long an aggregate counts without a new one.
	aggregateTTLMs = 60 * 60 * 1000
)

// federation holds the in-memory state of the peering. The zero value is not usable; see newFederation.
type federation struct {
	mu           sync.Mutex
	abuse        map[string]*peer.Abuse
	msgs         map[string]*rate.Limiter
	budget       map[string]*rate.Limiter
	agg          map[string]map[netip.Prefix]map[string]aggEntry // zone -> target -> peer
	aggSent      map[string]int64                                // last own aggregate batch per peer, ms
	dialing      map[string]context.CancelFunc
	seen         map[string][]netip.Addr     // last resolution of peer host names, sorted
	confirm      map[string][]netip.Addr     // host names with two equal resolutions
	protected    []netip.Prefix              // confirmed peer addresses last given to setPeerAddrsLocked
	protectedNew []netip.Prefix              // all peer addresses last given to setPeerAddrsLocked
	polling      map[string]bool             // a GET of the peer is running
	posting      map[string]bool             // a POST of the peer is running
	pollRates    map[string]*rate.Limiter    // GETs per peer
	runs         map[string]resyncRun        // resync runs of this master in progress, by run ID
	audited      map[string]int64            // last audit entry per peer and refusal reason
	sources      map[string]*sourceCount     // adoptions per peer in the current hour
	rates        map[string]RateLimits       // per-peer limits; a peer without an entry has the defaults
	lastOK       map[string]int64            // last successful exchange per peer
	rejects      map[string]map[string]int64 // refused messages per peer and reason, since start
	disputed     map[string]bool             // community decisions with an automatic dispute queued (federation_community.go)
	outRunDone   map[string]int64            // when our last full run to a peer ended, ms (federation_net.go)
	resyncMu     sync.Mutex                  // guards resyncReqs and the run state writes that check it
	resyncReqs   map[string]uint64           // requests for a full resync per peer (federation_resync.go)

	retryMax time.Duration // longest wait after a failed exchange; tests shorten it

	adopted   *Counter
	withdrawn *Counter
	messages  *Counter
}

// aggEntry is one aggregate of a peer for a target: its strength and when it stops counting.
type aggEntry struct {
	count   int
	trust   float64
	expires int64
}

func newFederation(met *Metrics) *federation {
	return &federation{
		abuse:      map[string]*peer.Abuse{},
		msgs:       map[string]*rate.Limiter{},
		budget:     map[string]*rate.Limiter{},
		agg:        map[string]map[netip.Prefix]map[string]aggEntry{},
		aggSent:    map[string]int64{},
		dialing:    map[string]context.CancelFunc{},
		audited:    map[string]int64{},
		sources:    map[string]*sourceCount{},
		rates:      map[string]RateLimits{},
		lastOK:     map[string]int64{},
		rejects:    map[string]map[string]int64{},
		disputed:   map[string]bool{},
		outRunDone: map[string]int64{},
		resyncReqs: map[string]uint64{},
		seen:       map[string][]netip.Addr{},
		confirm:    map[string][]netip.Addr{},
		polling:    map[string]bool{},
		posting:    map[string]bool{},
		pollRates:  map[string]*rate.Limiter{},
		runs:       map[string]resyncRun{},
		retryMax:   time.Minute,
		adopted:    met.counter("swarmblock_peer_decisions_adopted_total", "Decisions adopted from peers.", "zone"),
		withdrawn:  met.counter("swarmblock_peer_decisions_withdrawn_total", "Adopted decisions withdrawn.", "zone"),
		messages:   met.counter("swarmblock_peer_messages_total", "Messages from peers by result.", "result"),
	}
}

// peerLimiters returns the message and check limiters of a peer, created on first use.
func (f *federation) peerLimiters(id string) (msgs, budget *rate.Limiter) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.msgs[id] == nil {
		rl := f.limitsOf(id)
		f.msgs[id] = rate.NewLimiter(rate.Limit(rl.MessagesPerMinute)/60, rl.MessageBurst)
		f.budget[id] = rate.NewLimiter(rate.Limit(rl.VerifyPerMinute)/60, rl.VerifyBurst)
	}
	return f.msgs[id], f.budget[id]
}

// limitsOf returns the limits of a peer; the caller holds f.mu.
func (f *federation) limitsOf(id string) RateLimits {
	if rl, ok := f.rates[id]; ok {
		return rl
	}
	return defaultRateLimits()
}

// setRates sets the limits of a peer and restarts its limiters with them.
func (f *federation) setRates(id string, rl RateLimits) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rates[id] = rl
	delete(f.msgs, id)
	delete(f.budget, id)
}

// touch records a successful exchange with the peer.
func (f *federation) touch(id string, nowMs int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastOK[id] = nowMs
}

// reject counts a refused message of a peer by its reason.
func (f *federation) reject(id, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rejects[id] == nil {
		f.rejects[id] = map[string]int64{}
	}
	f.rejects[id][reason]++
}

// forget drops the memory of a removed peer.
func (f *federation) forget(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.rates, id)
	delete(f.msgs, id)
	delete(f.budget, id)
	delete(f.lastOK, id)
	delete(f.rejects, id)
	delete(f.abuse, id)
}

// fault records a counted fault of a peer and reports whether it is now in cooldown.
func (f *federation) fault(id string, nowMs int64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.abuse[id]
	if a == nil {
		a = &peer.Abuse{}
		f.abuse[id] = a
	}
	return a.Fault(nowMs)
}

func (f *federation) cooling(id string, nowMs int64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.abuse[id]
	return a != nil && a.Cooling(nowMs)
}

// peerExternal is the score that the aggregates of peers add to a target of zone z. Each peer contributes by its
// trust and its count, the sum is capped by the zone policy, and it never decides a block alone (scoring).
func (m *Master) peerExternal(z *zoneRT, key netip.Prefix, now int64) float64 {
	f := m.fed
	f.mu.Lock()
	defer f.mu.Unlock()
	var sum float64
	for id, e := range f.agg[z.id][key] {
		if now >= e.expires {
			delete(f.agg[z.id][key], id)
			continue
		}
		sum += z.policy.Peer.AggregateWeight * countFactor(e.count) * e.trust
	}
	return min(sum, z.policy.Peer.AggregateMaxScore)
}

func countFactor(count int) float64 {
	return min(1, float64(count)/countFull)
}

// pins returns the enabled peers as keys for the chain check.
func (m *Master) pins(ctx context.Context) (peer.Pins, error) {
	ps, err := m.st.Peers(ctx)
	if err != nil {
		return nil, err
	}
	pins := peer.Pins{}
	for _, p := range ps {
		if !p.Enabled {
			continue
		}
		key, err := sign.ParsePublicKey(p.PublicKey)
		if err != nil {
			return nil, err
		}
		pins[p.KeyID] = peer.Pin{Master: p.MasterID, Operator: p.OperatorID, Trust: p.Trust, Key: key}
	}
	return pins, nil
}

// voterKey is the vote of a master: all masters of one operator count as one voter (ADR-0012).
func voterKey(p store.Peer) string {
	if p.OperatorID != "" {
		return "op:" + p.OperatorID
	}
	return "m:" + p.MasterID
}

// identityKey is the identity of a master for the independence of votes: its operator, or the master itself.
func identityKey(p store.Peer) string {
	if p.OperatorID != "" {
		return "op:" + p.OperatorID
	}
	return "id:" + p.MasterID
}

// countedVotes drops the votes that no longer count: those delivered by a peer, or signed by an origin, that was
// disabled, removed or taken out of apply since, and those with a hop signed by a key that is no longer an enabled
// peer's. A peer that is cut off must not decide with its earlier votes, nor through its relays.
func (m *Master) countedVotes(ctx context.Context, reports []store.Report) ([]store.Report, error) {
	ps, err := m.st.Peers(ctx)
	if err != nil {
		return nil, err
	}
	enabled, applies := map[string]bool{}, map[string]bool{}
	keys := map[string]bool{}
	for _, p := range ps {
		enabled[p.MasterID] = p.Enabled
		applies[p.MasterID] = p.Enabled && p.Receive == "apply"
		if p.Enabled {
			keys[p.KeyID] = true
		}
	}
	return slices.DeleteFunc(reports, func(r store.Report) bool {
		return !applies[r.Sender] || !enabled[r.Origin] || !hopsEnabled(r.Relay, keys)
	}), nil
}

// hopsEnabled reports whether every hop of a stored relay is signed by one of the keys. It is the check that
// peer.VerifyChain makes on arrival, without the signatures, which were checked then. A relay that cannot be parsed
// does not count.
func hopsEnabled(relay []byte, keys map[string]bool) bool {
	var rd wire.RelayedDecision
	if err := json.Unmarshal(relay, &rd); err != nil {
		return false
	}
	for _, h := range rd.Hops {
		if !keys[h.KeyID] {
			return false
		}
	}
	return true
}

// peerVerdict returns the lead vote when the live votes of one target reach the peer quorum (reference quorum.rs).
// Votes that share an identity key (the origin or the delivering master) count as one vote with the highest weight of
// their group. The quorum needs k_peer groups with a vote that is not a single source, and a weight sum of at least
// t_peer; single sources add weight only. The lead is the strongest vote that is not a single source, then the newest.
func peerVerdict(reports []store.Report, pol scoring.PeerPolicy) (store.Report, bool) {
	parent := make([]int, len(reports))
	for i := range parent {
		parent[i] = i
	}
	find := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	for i := range reports {
		for j := i + 1; j < len(reports); j++ {
			if sharesIdentity(reports[i], reports[j]) {
				parent[find(i)] = find(j)
			}
		}
	}
	type group struct {
		weight float64
		strong bool
	}
	groups := map[int]*group{}
	for i, r := range reports {
		g := groups[find(i)]
		if g == nil {
			g = &group{}
			groups[find(i)] = g
		}
		g.weight = max(g.weight, r.Weight)
		g.strong = g.strong || !r.Single
	}
	var strong uint32
	var sum float64
	for _, g := range groups {
		sum += g.weight
		if g.strong {
			strong++
		}
	}
	if strong < pol.KPeer || sum < pol.TPeer {
		return store.Report{}, false
	}
	var lead store.Report
	found := false
	for _, r := range reports {
		if r.Single {
			continue
		}
		if !found || r.Weight > lead.Weight || (r.Weight == lead.Weight && r.SeenMs > lead.SeenMs) {
			lead, found = r, true
		}
	}
	return lead, found
}

// sharesIdentity reports whether two votes come from one origin operator or master, or one delivering master.
func sharesIdentity(a, b store.Report) bool {
	same := func(x, y string) bool { return x != "" && x == y }
	return same(a.OriginKey, b.OriginKey) || same(a.OriginKey, b.SenderKey) ||
		same(a.SenderKey, b.OriginKey) || same(a.SenderKey, b.SenderKey)
}

// shieldReason returns the protection that applies to target in zone, if any.
func (m *Master) shieldReason(ctx context.Context, zone string, target netip.Prefix) (string, bool, error) {
	sh, err := m.shields(ctx, zone, true)
	if err != nil {
		return "", false, err
	}
	reason, ok := firstShield(sh, netset.Normalize(target))
	return reason, ok, nil
}

// peerWindow is the time reports stay valid for a zone.
func peerWindow(pol scoring.PeerPolicy) int64 {
	return int64(pol.WindowSecs) * 1000
}

// shouldAudit reports whether a refusal under key is audited now: once per window, with bounded memory.
func (f *federation) shouldAudit(key string, nowMs int64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if last, ok := f.audited[key]; ok && nowMs-last < auditWindowMs {
		return false
	}
	if len(f.audited) >= auditedMax {
		clear(f.audited)
	}
	f.audited[key] = nowMs
	return true
}
