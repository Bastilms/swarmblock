package master

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// The statistics history keeps counters and gauges per UTC hour for statsRetention. Values are collected in
// memory and written once a minute (statsJob) and at Close, in one transaction per flush: no database write per
// signal. A crash loses at most the minute since the last flush. Queries flush first, so their numbers are current.
const (
	statsHourMs     = int64(time.Hour / time.Millisecond)
	statsRetention  = 30 * 24 * time.Hour
	statsWindow     = 24 * time.Hour // the window of the zone statistics (signals)
	activeWindow    = 15 * time.Minute
	maxStatsPending = 200_000 // keys waiting for the next flush; more are dropped and logged
	// Enforcer values above enforcerMaxValue are invalid; an increase above enforcerMaxStep in one report is
	// treated as invalid too. Both keep the sums far from overflow.
	enforcerMaxValue = 1 << 50
	enforcerMaxStep  = 1 << 32
	stateStatsSince  = "stats_since_ms"
)

// statKey is one value of the history: scope and zone, client, metric and label of one hour.
type statKey struct {
	scope, zone, client, metric, label string
	hour                               int64
}

type statVal struct {
	v     float64
	gauge bool
}

// statsBuffer holds the values not yet written. mu is a leaf lock; flushMu serialises the writes.
type statsBuffer struct {
	mu      sync.Mutex
	pending map[statKey]statVal
	dropped int
	flushMu sync.Mutex
}

// hourStart returns the start of the UTC hour of a Unix millisecond time.
func hourStart(ms int64) int64 { return ms - ms%statsHourMs }

// countStat adds v to a counter of the hour of at.
func (m *Master) countStat(at int64, scope, zone, client, metric, label string, v float64) {
	m.putStat(statKey{scope, zone, client, metric, label, hourStart(at)}, statVal{v: v})
}

// setStat sets a gauge of the hour of at; the last sample of an hour wins.
func (m *Master) setStat(at int64, scope, zone, client, metric, label string, v float64) {
	m.putStat(statKey{scope, zone, client, metric, label, hourStart(at)}, statVal{v: v, gauge: true})
}

func (m *Master) putStat(k statKey, add statVal) {
	m.stats.mu.Lock()
	defer m.stats.mu.Unlock()
	if m.stats.pending == nil {
		m.stats.pending = map[statKey]statVal{}
	}
	cur, ok := m.stats.pending[k]
	if !ok && len(m.stats.pending) >= maxStatsPending {
		m.stats.dropped++
		return
	}
	if add.gauge {
		m.stats.pending[k] = add
		return
	}
	cur.v += add.v
	m.stats.pending[k] = cur
}

// flushStats writes the pending values in one transaction. A failed write puts the values back, so they are
// written by the next flush and never twice.
func (m *Master) flushStats(ctx context.Context) error {
	m.stats.flushMu.Lock()
	defer m.stats.flushMu.Unlock()
	m.stats.mu.Lock()
	taken := m.stats.pending
	dropped := m.stats.dropped
	m.stats.pending = map[statKey]statVal{}
	m.stats.dropped = 0
	m.stats.mu.Unlock()
	if dropped > 0 {
		m.log.Error("statistics: values dropped at the pending limit", "count", dropped)
	}
	if len(taken) == 0 {
		return nil
	}
	samples := make([]store.StatSample, 0, len(taken))
	for k, v := range taken {
		samples = append(samples, store.StatSample{Scope: k.scope, Zone: k.zone, Client: k.client,
			Metric: k.metric, Label: k.label, Hour: k.hour, Value: v.v, Gauge: v.gauge})
	}
	if err := m.st.AddStats(ctx, samples); err != nil {
		m.stats.mu.Lock()
		for k, v := range taken {
			cur, ok := m.stats.pending[k]
			switch {
			case !ok:
				m.stats.pending[k] = v
			case v.gauge:
				// the newer sample stays
			default:
				cur.v += v.v
				m.stats.pending[k] = cur
			}
		}
		m.stats.mu.Unlock()
		return fmt.Errorf("write statistics: %w", err)
	}
	return nil
}

// dropClientSeries forgets the trust and enforcer history of a removed client: the values not yet written and the
// stored rows. Its signal and block counts stay, the zone totals include them.
func (m *Master) dropClientSeries(ctx context.Context, zone, client string) error {
	// A flush that already took the pending values writes them while it holds flushMu. Waiting for it keeps those
	// rows from being written after the delete.
	m.stats.flushMu.Lock()
	defer m.stats.flushMu.Unlock()
	m.stats.mu.Lock()
	for k := range m.stats.pending {
		if k.scope == "zone" && k.zone == zone && k.client == client && (k.metric == "trust" || k.metric == "enforcer") {
			delete(m.stats.pending, k)
		}
	}
	m.stats.mu.Unlock()
	return m.st.DropClientSeries(ctx, zone, client)
}

// statsJob samples the gauges and writes the pending values. It runs every flushPeriod.
func (m *Master) statsJob(ctx context.Context) error {
	return errors.Join(m.sampleGauges(ctx), m.flushStats(ctx))
}

// sampleGauges sets the gauges of every zone: active blocks, active clients and the trust of each client.
func (m *Master) sampleGauges(ctx context.Context) error {
	zs, err := m.st.Zones(ctx)
	if err != nil {
		return mapStoreErr(err)
	}
	var errs error
	now := m.Now()
	for _, z := range zs {
		if err := m.sampleZone(ctx, z.ID, now); err != nil {
			errs = errors.Join(errs, err)
		}
	}
	return errs
}

func (m *Master) sampleZone(ctx context.Context, zone string, now int64) error {
	blocks, err := m.activeDecisions(ctx, zone, wire.Block)
	if err != nil {
		return err
	}
	cs, err := m.st.Clients(ctx, zone)
	if err != nil {
		return mapStoreErr(err)
	}
	zrt, err := m.zone(ctx, zone)
	if err != nil {
		return err
	}
	m.setStat(now, "zone", zone, "", "blocks_active", "", float64(len(blocks)))
	active := 0
	for _, c := range cs {
		if c.Status == store.StatusActive && now-c.LastSeenMs <= activeWindow.Milliseconds() {
			active++
		}
		// Until the ledger was seeded in this process it holds the initial trust; the stored one is right then.
		trust := c.Trust
		zrt.mu.Lock()
		if zrt.seeded[c.ID] {
			trust = zrt.ledger.Trust(c.ID)
		}
		zrt.mu.Unlock()
		m.setStat(now, "zone", zone, c.ID, "trust", "", trust)
	}
	m.setStat(now, "zone", zone, "", "clients_active", "", float64(active))
	return nil
}

// enforcerIncrease returns what each cumulative enforcer counter grew by since the previous report, and stores the
// new values in base. A smaller value means the enforcer restarted, so the new value is the increase. The first
// value of a counter only sets the base. Unknown names, negative and absurd values are ignored.
func enforcerIncrease(base map[string]int64, counters map[string]int64) map[string]int64 {
	inc := map[string]int64{}
	for _, name := range wire.CumulativeCounters {
		v, ok := counters[name]
		if !ok || v < 0 || v > enforcerMaxValue {
			continue
		}
		prev, seen := base[name]
		base[name] = v
		if !seen {
			continue
		}
		d := v - prev
		if v < prev {
			d = v
		}
		if d > 0 && d <= enforcerMaxStep {
			inc[name] = d
		}
	}
	return inc
}

// countBlocks counts the new block decisions of a zone by their source. Allow decisions and renewals are not
// new blocks; the callers pass only what they stored as new.
func (m *Master) countBlocks(zone string, ds ...wire.Decision) {
	now := m.Now()
	for _, d := range ds {
		if d.Action == wire.Block {
			m.countStat(now, "zone", zone, "", "blocks_created", string(d.Source), 1)
		}
	}
}

// countPeer counts one peer event: adopted or withdrawn decisions, or messages received from the peer.
func (m *Master) countPeer(metric, peer string, v float64) {
	m.countStat(m.Now(), "peer", "", "", metric, peer, v)
}

// batchTally counts what one signal batch did. It is recorded once the batch is stored, so a batch that is
// forgotten and sent again is not counted twice.
type batchTally struct {
	accepted map[string]float64 // by scenario
	rejected map[string]float64 // by reason
}

func (t *batchTally) accept(scenario string) {
	if t.accepted == nil {
		t.accepted = map[string]float64{}
	}
	t.accepted[scenario]++
}

func (t *batchTally) reject(reason string) {
	if t.rejected == nil {
		t.rejected = map[string]float64{}
	}
	t.rejected[reason]++
}

// recordBatch counts the signals of a stored batch of a client.
func (m *Master) recordBatch(zone, client string, t *batchTally, at int64) {
	for s, n := range t.accepted {
		m.countStat(at, "zone", zone, client, "signals_accepted", s, n)
	}
	for r, n := range t.rejected {
		m.countStat(at, "zone", zone, client, "signals_rejected", r, n)
	}
}

// loadStatsSince reads the start of the history, or stores it at the first start. What came before is unknown, not
// zero.
func (m *Master) loadStatsSince(ctx context.Context) error {
	v, err := m.st.State(ctx, stateStatsSince)
	if errors.Is(err, store.ErrNotFound) {
		since := m.Now()
		if err := m.st.SetState(ctx, stateStatsSince, strconv.FormatInt(since, 10)); err != nil {
			return err
		}
		m.statsSince = since
		return nil
	}
	if err != nil {
		return err
	}
	since, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return fmt.Errorf("statistics start: %w", err)
	}
	m.statsSince = since
	return nil
}
