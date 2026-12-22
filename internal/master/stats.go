package master

import (
	"context"
	"net/netip"
	"sort"
	"sync"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Signal counters are kept in memory: 10-minute buckets for at most 24 hours, lost on restart (as the reference).
const (
	statsBucket    = 10 * time.Minute
	statsRetention = 24 * time.Hour
	maxStatsKeys   = 50_000 // zone, client and scenario triples
	topTargetCount = 10
)

// statKey is one counter: accepted signals of a client for a scenario in a zone.
type statKey struct{ zone, client, scenario string }

type statBucket struct {
	at int64 // Unix milliseconds, start of the bucket
	n  uint64
}

// signalStats is the in-memory signal counter table, guarded by its own mutex (a leaf lock).
type signalStats struct {
	mu sync.Mutex
	by map[statKey][]statBucket
}

// recordSignal counts one accepted signal. Keys beyond maxStatsKeys are not counted.
func (m *Master) recordSignal(zone, client, scenario string, now int64) {
	bucket := now - now%statsBucket.Milliseconds()
	m.stats.mu.Lock()
	defer m.stats.mu.Unlock()
	k := statKey{zone, client, scenario}
	q, ok := m.stats.by[k]
	if !ok && len(m.stats.by) >= maxStatsKeys {
		return
	}
	if n := len(q); n > 0 && q[n-1].at == bucket {
		q[n-1].n++
	} else {
		q = append(q, statBucket{at: bucket, n: 1})
	}
	m.stats.by[k] = q
}

// pruneSignalStats drops buckets older than the retention and the keys left without buckets.
func (m *Master) pruneSignalStats(now int64) {
	oldest := now - statsRetention.Milliseconds()
	m.stats.mu.Lock()
	defer m.stats.mu.Unlock()
	for k, q := range m.stats.by {
		i := 0
		for i < len(q) && q[i].at < oldest {
			i++
		}
		if i == len(q) {
			delete(m.stats.by, k)
		} else {
			m.stats.by[k] = q[i:]
		}
	}
}

// SignalCount is the number of accepted signals of one client for one scenario since a time.
type SignalCount struct {
	ClientID, Scenario string
	Count              uint64
}

// signalCounts returns the counts of a zone since the start of the bucket of since, sorted.
func (m *Master) signalCounts(zone string, since int64) []SignalCount {
	from := since - since%statsBucket.Milliseconds()
	m.stats.mu.Lock()
	defer m.stats.mu.Unlock()
	var out []SignalCount
	for k, q := range m.stats.by {
		if k.zone != zone {
			continue
		}
		var n uint64
		for _, b := range q {
			if b.at >= from {
				n += b.n
			}
		}
		if n > 0 {
			out = append(out, SignalCount{ClientID: k.client, Scenario: k.scenario, Count: n})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ClientID != out[j].ClientID {
			return out[i].ClientID < out[j].ClientID
		}
		return out[i].Scenario < out[j].Scenario
	})
	return out
}

// DecisionCounts counts the active decisions of a zone.
type DecisionCounts struct {
	Total, Block, Allow, AdminWide int
}

// TopTarget is one of the highest-scoring blocks of a zone.
type TopTarget struct {
	Target      netip.Prefix
	Score       float64
	ExpiresAtMs int64
	Scenarios   []string
}

// Stats is the statistics of a zone (see the API zone stats).
type Stats struct {
	Version      uint64
	Clients      map[store.ClientStatus]int
	Decisions    DecisionCounts
	TopTargets   []TopTarget // operator and above only; empty for viewers
	Signals      []SignalCount
	SignalsTotal uint64
}

// Stats returns the statistics of a zone from the last 24 hours (viewer). Top targets need operator.
func (m *Master) Stats(ctx context.Context, actor Actor, zone string) (Stats, error) {
	if err := actor.require(store.RoleViewer); err != nil {
		return Stats{}, err
	}
	z, err := m.st.Zone(ctx, zone)
	if err != nil {
		return Stats{}, mapStoreErr(err)
	}
	active, err := m.activeDecisions(ctx, zone, "") // "" selects every action
	if err != nil {
		return Stats{}, err
	}
	cs, err := m.st.Clients(ctx, zone)
	if err != nil {
		return Stats{}, mapStoreErr(err)
	}
	st := Stats{Version: z.Version, Clients: map[store.ClientStatus]int{}}
	for _, c := range cs {
		st.Clients[c.Status]++
	}
	var blocks []wire.Decision
	st.Decisions.Total = len(active)
	for _, d := range active {
		switch d.Action {
		case wire.Block:
			st.Decisions.Block++
			blocks = append(blocks, d)
			if d.AdminWide {
				st.Decisions.AdminWide++
			}
		case wire.Allow:
			st.Decisions.Allow++
		}
	}
	if actor.Role != store.RoleViewer {
		sort.SliceStable(blocks, func(i, j int) bool { return blocks[i].Score > blocks[j].Score })
		for i := 0; i < len(blocks) && i < topTargetCount; i++ {
			d := blocks[i]
			st.TopTargets = append(st.TopTargets, TopTarget{Target: d.Target, Score: d.Score,
				ExpiresAtMs: d.ExpiresAtMs, Scenarios: d.Scenarios})
		}
	}
	st.Signals = m.signalCounts(zone, m.Now()-statsRetention.Milliseconds())
	for _, s := range st.Signals {
		st.SignalsTotal += s.Count
	}
	return st, nil
}

// ClientAddress is the address state of one client. Pending is true while the address last seen differs from the
// confirmed one. CoveringBlocks counts the active blocks of the zone that cover the address last seen.
type ClientAddress struct {
	ID, LastAddr, ConfirmedAddr string
	Pending                     bool
	CoveringBlocks              int
	// CoveringKnown is false when the blocks could not be read; CoveringBlocks is then 0 and means nothing.
	CoveringKnown bool
}

// ClientAddresses returns the address state of every client of a zone with one store read for the clients and one
// for the blocks (operator): a changed address and the blocks that still cover it are visible at once.
func (m *Master) ClientAddresses(ctx context.Context, actor Actor, zone string) ([]ClientAddress, error) {
	if err := actor.require(store.RoleOperator); err != nil {
		return nil, err
	}
	cs, err := m.st.Clients(ctx, zone)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	// A failed block read must not hide the clients from the operator: the list goes out without the counts.
	blocks, err := m.activeDecisions(ctx, zone, wire.Block)
	known := err == nil
	if err != nil {
		m.log.Error("client addresses: covering blocks unavailable", "zone", zone, "error", err)
	}
	out := make([]ClientAddress, 0, len(cs))
	for _, c := range cs {
		ca := ClientAddress{ID: c.ID, LastAddr: c.LastAddr, ConfirmedAddr: c.ConfirmedAddr,
			Pending: c.LastAddr != "" && c.LastAddr != c.ConfirmedAddr, CoveringKnown: known}
		if addr, err := netip.ParseAddr(c.LastAddr); err == nil && known {
			for _, d := range blocks {
				if d.Target.Contains(addr) {
					ca.CoveringBlocks++
				}
			}
		}
		out = append(out, ca)
	}
	return out, nil
}

// ListDecisions returns active decisions of a zone in version order after the version after (operator). The API
// pages with the last version it got; limit is 1 to 1000 (see store.ListDecisions).
func (m *Master) ListDecisions(ctx context.Context, actor Actor, zone string, f store.DecisionFilter, after uint64,
	limit int) ([]wire.Decision, error) {
	if err := actor.require(store.RoleViewer); err != nil {
		return nil, err
	}
	ds, err := m.st.ListDecisions(ctx, zone, f, m.Now(), after, limit)
	return ds, mapStoreErr(err)
}
