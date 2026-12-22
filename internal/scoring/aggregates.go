package scoring

import (
	"net/netip"
	"sort"
)

// AggregateOut is one counted signal of a key and scenario, as sent to peers (ADR-0013): counters and times only,
// never client identities.
type AggregateOut struct {
	Key          netip.Prefix
	Scenario     string
	Score        float64
	Count        int
	Clients      int // distinct clients, counted here and not exported as identities
	First, Last  int64
	SingleSource bool // fewer clients than the full diversity quorum
}

// Aggregates returns the signals inside the window whose key scores at least minScore, strongest first, at most
// limit of them. It only reads the board: unlike Evaluate it does not move the k tier.
func (b *ScoreBoard) Aggregates(now int64, minScore float64, limit int) []AggregateOut {
	windowStart := now - int64(b.p.WindowSecs)
	var out []AggregateOut
	for key, ks := range b.keys {
		a := b.analyze(ks, now)
		if a.distinct == 0 || a.score < minScore {
			continue
		}
		type acc struct {
			count       int
			clients     map[string]struct{}
			first, last int64
		}
		per := map[string]*acc{}
		for ek, e := range ks.entries {
			if e.last < windowStart {
				continue
			}
			ac := per[ek.scenario]
			if ac == nil {
				ac = &acc{clients: map[string]struct{}{}, first: e.first, last: e.last}
				per[ek.scenario] = ac
			}
			ac.count += int(e.count)
			ac.clients[ek.client] = struct{}{}
			ac.first = min(ac.first, e.first)
			ac.last = max(ac.last, e.last)
		}
		for sc, ac := range per {
			out = append(out, AggregateOut{Key: key, Scenario: sc, Score: a.score, Count: ac.count,
				Clients: len(ac.clients), First: ac.first, Last: ac.last,
				SingleSource: uint32(len(ac.clients)) < b.p.FullQuorumK})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].Key != out[j].Key {
			return out[i].Key.String() < out[j].Key.String()
		}
		return out[i].Scenario < out[j].Scenario
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
