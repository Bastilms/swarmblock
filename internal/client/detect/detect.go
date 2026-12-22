// Package detect turns log lines into signals: a line matches a scenario, its IP is counted in a bucket per
// scenario and aggregate, and when a bucket reaches the thresholds a signal is produced.
//
// Protections: IPs come only from the anchored group "ip"; lines with newlines or NUL and fields with control
// characters are discarded (log injection); protected addresses are discarded before counting; X-Forwarded-For
// is read only from a trusted peer, right to left; user names and paths are kept only as keyed hashes.
package detect

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"hash/maphash"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/client/source"
	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/scenario"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

const (
	maxLineLen = 16 << 10
	maxIPLen   = 45
	maxXFF     = 32
)

// Config bounds the detector. Zero values take the defaults.
type Config struct {
	TrustedProxies       []netip.Prefix // peers whose X-Forwarded-For is read
	Allowlist            []netip.Prefix // in addition to the built-in never-block set
	MaxBuckets           int            // default 100 000
	MaxEvents            int            // events over all buckets; default 1 000 000
	ImmediateBlockLimit  int            // local immediate blocks per aggregate and period; default 3
	ImmediateBlockPeriod time.Duration  // default 1 h
}

// Detection is a triggered signal. ImmediateBlock is the hint for the local immediate block: the event is
// eligible (unambiguous scenario, structured IP, TCP, trusted source, not from X-Forwarded-For, within the
// per-aggregate limit). The caller applies it. Aggregate is the counted network: the address, or the /64 of an
// IPv6 address for scenarios with ipv6_scope slash64.
type Detection struct {
	Signal         wire.Signal
	Aggregate      netip.Prefix
	ImmediateBlock bool
}

type event struct {
	ts   int64
	user uint64 // keyed hash; 0: absent
	path uint64 // keyed hash; 0: absent
}

type bucketKey struct {
	scenario string
	net      netip.Prefix
}

type bucket struct {
	events []event
}

// Detector is not safe for concurrent use; one goroutine operates it.
type Detector struct {
	cfg       Config
	scenarios []scenario.Scenario
	index     map[string]int // scenario name -> index
	protected *netset.Set
	trusted   []netip.Prefix
	seed      maphash.Seed
	buckets   map[bucketKey]*bucket
	total     int // events over all buckets
	lastPrune int64
	blocks    map[netip.Prefix][]int64
	dropped   uint64
}

// New creates a detector for the scenarios.
func New(scs []scenario.Scenario, cfg Config) *Detector {
	if cfg.MaxBuckets <= 0 {
		cfg.MaxBuckets = 100_000
	}
	if cfg.MaxEvents <= 0 {
		cfg.MaxEvents = 1_000_000
	}
	if cfg.ImmediateBlockLimit <= 0 {
		cfg.ImmediateBlockLimit = 3
	}
	if cfg.ImmediateBlockPeriod <= 0 {
		cfg.ImmediateBlockPeriod = time.Hour
	}
	protected := append(netset.Builtin().Prefixes(), cfg.Allowlist...)
	trusted := make([]netip.Prefix, len(cfg.TrustedProxies))
	for i, p := range cfg.TrustedProxies {
		trusted[i] = netset.Normalize(p)
	}
	d := &Detector{
		cfg:       cfg,
		protected: netset.New(protected...),
		trusted:   trusted,
		seed:      maphash.MakeSeed(),
		buckets:   make(map[bucketKey]*bucket),
		blocks:    make(map[netip.Prefix][]int64),
	}
	d.ReplaceScenarios(scs)
	return d
}

// ReplaceScenarios swaps the scenario set while running. Buckets are kept for each scenario name that is still
// present, even if threshold, window or patterns changed; the new values apply from the next event. Buckets of
// removed scenarios are discarded. Immediate-block counters are unchanged.
func (d *Detector) ReplaceScenarios(scs []scenario.Scenario) {
	index := make(map[string]int, len(scs))
	for i := range scs {
		index[scs[i].Name] = i
	}
	for k, b := range d.buckets {
		if _, ok := index[k.scenario]; !ok {
			d.total -= len(b.events)
			delete(d.buckets, k)
		}
	}
	d.scenarios = scs
	d.index = index
}

// PreloadBlock records a local immediate block that happened before a restart, for the rate limit.
func (d *Detector) PreloadBlock(p netip.Prefix, at time.Time) {
	p = netset.Normalize(p)
	d.blocks[p] = append(d.blocks[p], at.UnixMilli())
}

// Dropped counts events discarded because the bucket table or the event budget was full.
func (d *Detector) Dropped() uint64 {
	return d.dropped
}

// Process handles one line and returns the signals it triggers, one per scenario that fires.
func (d *Detector) Process(line source.Line) []Detection {
	if len(line.Text) > maxLineLen || strings.ContainsAny(line.Text, "\n\r\x00") {
		return nil
	}
	now := line.ReceivedAt.UnixMilli()
	var out []Detection
	for i := range d.scenarios {
		sc := &d.scenarios[i]
		if !sc.MatchesSource(line.SourceID) {
			continue
		}
		if det, ok := d.handle(sc, line, now); ok {
			out = append(out, det)
		}
	}
	return out
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f })
}

// parseIP parses a trimmed address and maps IPv4-mapped IPv6 to IPv4.
func parseIP(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxIPLen {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return netset.NormalizeAddr(a), true
}

func (d *Detector) isTrustedProxy(a netip.Addr) bool {
	return slices.ContainsFunc(d.trusted, func(p netip.Prefix) bool { return p.Contains(a) })
}

// resolveIP returns the client address. Without a trusted peer the peer counts. Otherwise the header is read
// from right to left, and the first untrusted entry is the client. fromXFF reports that the address came from
// the header. ok is false if the event must be discarded.
func (d *Detector) resolveIP(peer netip.Addr, xff string, has bool) (ip netip.Addr, fromXFF, ok bool) {
	header := strings.TrimSpace(xff)
	if !has || header == "" || header == "-" || !d.isTrustedProxy(peer) {
		return peer, false, true
	}
	entries := strings.Split(header, ",")
	if len(entries) > maxXFF {
		return netip.Addr{}, false, false
	}
	for i := len(entries) - 1; i >= 0; i-- {
		a, ok := parseIP(entries[i])
		if !ok {
			return netip.Addr{}, false, false
		}
		if !d.isTrustedProxy(a) {
			return a, true, true
		}
	}
	return netip.Addr{}, false, false // the whole chain is trusted: no client
}

// hashKeyed hashes a user name or path with a per-process random seed (kind separates the two).
func (d *Detector) hashKeyed(kind byte, s string) uint64 {
	var h maphash.Hash
	h.SetSeed(d.seed)
	_ = h.WriteByte(kind)
	_, _ = h.WriteString(s)
	if v := h.Sum64(); v != 0 {
		return v
	}
	return 1
}

func (d *Detector) handle(sc *scenario.Scenario, line source.Line, now int64) (Detection, bool) {
	m, ok := sc.Match(line.Text)
	if !ok {
		return Detection{}, false
	}
	for _, f := range []string{m.IP, m.User, m.Path, m.XFF} {
		if hasControl(f) {
			return Detection{}, false
		}
	}
	peer, ok := parseIP(m.IP)
	if !ok {
		return Detection{}, false
	}
	ip, fromXFF, ok := d.resolveIP(peer, m.XFF, m.HasXFF)
	if !ok {
		return Detection{}, false
	}
	key := netset.Key(ip)
	if sc.IPv6Scope == scenario.Single {
		key = netip.PrefixFrom(ip, ip.BitLen())
	}
	if d.protected.Overlaps(netip.PrefixFrom(ip, ip.BitLen())) || d.protected.Overlaps(key) {
		return Detection{}, false
	}
	var userHash, pathHash uint64
	if m.HasUser {
		userHash = d.hashKeyed(1, m.User)
	}
	if m.HasPath {
		pathHash = d.hashKeyed(2, strings.SplitN(m.Path, "?", 2)[0])
	}

	bk := bucketKey{scenario: sc.Name, net: key}
	if _, exists := d.buckets[bk]; !exists && len(d.buckets) >= d.cfg.MaxBuckets {
		d.prune(now)
		if len(d.buckets) >= d.cfg.MaxBuckets {
			d.dropped++
			return Detection{}, false
		}
	}
	if d.total >= d.cfg.MaxEvents {
		d.prune(now)
		d.evictOldest(bk)
	}

	window := int64(sc.WindowSecs) * 1000
	capacity := 2 * sc.Threshold
	b := d.buckets[bk]
	if b == nil {
		b = &bucket{}
		d.buckets[bk] = b
	}
	before := len(b.events)
	for len(b.events) > 0 && b.events[0].ts < now-window {
		b.events = b.events[1:]
	}
	b.events = append(b.events, event{ts: now, user: userHash, path: pathHash})
	for len(b.events) > capacity {
		b.events = b.events[1:]
	}
	d.total += len(b.events) - before

	count := len(b.events)
	users := distinct(b.events, func(e event) uint64 { return e.user })
	paths := distinct(b.events, func(e event) uint64 { return e.path })
	if count < sc.Threshold ||
		(sc.DistinctUsers > 0 && users < sc.DistinctUsers) ||
		(sc.DistinctPaths > 0 && paths < sc.DistinctPaths) {
		return Detection{}, false
	}

	eligible := sc.Unambiguous && sc.RequiresTCPHandshake && sc.IPFieldTrust == scenario.Structured &&
		!fromXFF && line.Trust.AllowsImmediateBlock() && d.takeBlockSlot(key, now)
	id, err := newSignalID()
	if err != nil {
		slog.Error("cannot create signal id", "error", err)
		return Detection{}, false
	}
	first := b.events[0].ts
	// The bucket resets after a signal: the full threshold is needed again.
	d.total -= len(b.events)
	delete(d.buckets, bk)

	return Detection{
		Signal: wire.Signal{
			ID:             id,
			IP:             ip,
			Scenario:       sc.Name,
			Severity:       sc.Severity,
			Count:          count,
			FirstSeenMs:    first,
			LastSeenMs:     now,
			ObservedAtMs:   now,
			Protocol:       sc.Protocol,
			TCPEstablished: sc.RequiresTCPHandshake,
			Accounts:       users,
			Paths:          paths,
		},
		Aggregate:      key,
		ImmediateBlock: eligible,
	}, true
}

// distinct counts the distinct non-zero values of a field.
func distinct(events []event, field func(event) uint64) int {
	seen := make(map[uint64]struct{}, len(events))
	for _, e := range events {
		if v := field(e); v != 0 {
			seen[v] = struct{}{}
		}
	}
	return len(seen)
}

// takeBlockSlot reserves one local immediate block for the aggregate in the current period.
func (d *Detector) takeBlockSlot(p netip.Prefix, now int64) bool {
	period := d.cfg.ImmediateBlockPeriod.Milliseconds()
	cutoff := now - period
	if len(d.blocks) > d.cfg.MaxBuckets {
		for k, q := range d.blocks {
			if len(q) == 0 || q[len(q)-1] < cutoff {
				delete(d.blocks, k)
			}
		}
	}
	q := d.blocks[p]
	for len(q) > 0 && q[0] < cutoff {
		q = q[1:]
	}
	if len(q) >= d.cfg.ImmediateBlockLimit {
		d.blocks[p] = q
		return false
	}
	d.blocks[p] = append(q, now)
	return true
}

// prune removes expired buckets, at most once per second.
func (d *Detector) prune(now int64) {
	if now-d.lastPrune < 1000 {
		return
	}
	d.lastPrune = now
	for k, b := range d.buckets {
		window := int64(d.scenarios[d.index[k.scenario]].WindowSecs) * 1000
		if len(b.events) == 0 || b.events[len(b.events)-1].ts < now-window {
			d.total -= len(b.events)
			delete(d.buckets, k)
		}
	}
}

// evictOldest drops the buckets with the oldest last event, except keep, until the event budget is 90 %
// used. The hysteresis avoids sorting again on every event.
func (d *Detector) evictOldest(keep bucketKey) {
	if d.total < d.cfg.MaxEvents {
		return
	}
	target := d.cfg.MaxEvents - d.cfg.MaxEvents/10 - 1
	type cand struct {
		last int64
		key  bucketKey
		n    int
	}
	order := make([]cand, 0, len(d.buckets))
	for k, b := range d.buckets {
		if k == keep {
			continue
		}
		c := cand{key: k, n: len(b.events), last: -1 << 62}
		if c.n > 0 {
			c.last = b.events[c.n-1].ts
		}
		order = append(order, c)
	}
	slices.SortFunc(order, func(a, b cand) int { return cmp.Compare(a.last, b.last) })
	for _, c := range order {
		if d.total <= target {
			break
		}
		delete(d.buckets, c.key)
		d.total -= c.n
		d.dropped += uint64(c.n)
	}
}

// newSignalID returns 16 random bytes as lower-case hex.
func newSignalID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
