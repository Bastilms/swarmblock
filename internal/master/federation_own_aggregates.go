package master

import (
	"context"
	"net/netip"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// ownAggregateIntervalMs is the least time between two own aggregate batches to one peer (reference default
// aggregate_send_interval). shortcut: fixed here, the reference makes it configurable.
const ownAggregateIntervalMs = 300_000

// aggregateDue reports whether an own aggregate batch may go to the peer now, and records the time if so.
func (f *federation) aggregateDue(id string, nowMs int64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if at, ok := f.aggSent[id]; ok && nowMs-at < ownAggregateIntervalMs {
		return false
	}
	f.aggSent[id] = nowMs
	return true
}

// ownAggregates builds the aggregate message of this master for a peer whose forward policy asks for it, at most
// once per interval. The aggregates come from the score boards of all zones, counters and times only. Nil means
// nothing is due or nothing qualifies.
func (m *Master) ownAggregates(ctx context.Context, p store.Peer, pol peer.ForwardPolicy) (*wire.PeerMessage, error) {
	if !pol.SendAggregates {
		return nil, nil
	}
	now := m.Now()
	if !m.fed.aggregateDue(p.MasterID, now) {
		return nil, nil
	}
	zones, err := m.st.Zones(ctx)
	if err != nil {
		return nil, err
	}
	type key struct {
		target   netip.Prefix
		scenario string
	}
	seen := map[key]bool{}
	var aggs []wire.Aggregate
	for _, z := range zones {
		zr, err := m.zone(ctx, z.ID)
		if err != nil {
			return nil, err
		}
		zr.mu.Lock()
		outs := zr.board.Aggregates(now/1000, pol.MinScore, aggregateBatchMax)
		zr.mu.Unlock()
		for _, o := range outs {
			if !pol.Permits(o.Score, []string{o.Scenario}) || seen[key{o.Key, o.Scenario}] {
				continue
			}
			// The same key and scenario from several zones goes out once; the first, strongest, wins.
			seen[key{o.Key, o.Scenario}] = true
			aggs = append(aggs, wire.Aggregate{Target: o.Key, Scenario: o.Scenario, Clients: o.Clients,
				Count: o.Count, FirstSeenMs: o.First * 1000, LastSeenMs: o.Last * 1000, SingleSource: o.SingleSource})
		}
	}
	if len(aggs) == 0 {
		return nil, nil
	}
	return &wire.PeerMessage{Aggregates: aggs}, nil
}
