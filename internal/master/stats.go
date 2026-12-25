package master

import (
	"context"
	"math"
	"net/netip"
	"sort"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

const topTargetCount = 10

// SignalCount is the number of accepted signals of one client for one scenario in the statistics window.
type SignalCount struct {
	ClientID, Scenario string
	Count              uint64
}

// signalCounts returns the accepted signals of a zone in the last 24 hours per client and scenario, sorted.
// The history holds whole hours: the window starts at the hour of now minus 24 hours.
func (m *Master) signalCounts(ctx context.Context, zone string, now int64) ([]SignalCount, error) {
	from := hourStart(now - statsWindow.Milliseconds())
	to := hourStart(now) + statsHourMs
	sums, err := m.st.StatSums(ctx, store.StatFilter{Scope: "zone", Zone: zone,
		Metrics: []string{"signals_accepted"}, FromMs: from, ToMs: to}, to-from)
	if err != nil {
		return nil, err
	}
	type key struct{ client, scenario string }
	by := map[key]float64{}
	for _, x := range sums {
		by[key{x.Client, x.Label}] += x.Value
	}
	var out []SignalCount
	for k, v := range by {
		if n := uint64(math.Round(v)); n > 0 {
			out = append(out, SignalCount{ClientID: k.client, Scenario: k.scenario, Count: n})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ClientID != out[j].ClientID {
			return out[i].ClientID < out[j].ClientID
		}
		return out[i].Scenario < out[j].Scenario
	})
	return out, nil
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
	if err := m.flushStats(ctx); err != nil {
		return Stats{}, err
	}
	st.Signals, err = m.signalCounts(ctx, zone, m.Now())
	if err != nil {
		return Stats{}, err
	}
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
