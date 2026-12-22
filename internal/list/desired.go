package list

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Kinds of EnforcerCase reported by DesiredBlocks.
const (
	CaseCut          = "cut"                 // entry trimmed by protected or allowed addresses
	CaseRejectedPart = "rejected_budget"     // entry not enforced: partial-prefix budget exhausted
	CaseRejectedWide = "rejected_wide_limit" // entry not enforced: wide-block limit reached
)

// Limits bound the desired set.
type Limits struct {
	MaxParts  int // partial prefixes from cutting, in total
	MaxWide   int // admin_wide decisions that may be enforced
	MaxBlocks int // blocks in the result; the lowest scores go first
}

// Block is a prefix to set, enforced until ExpiresMs. Blocks of equal prefixes are merged: latest
// expiry and highest score.
type Block struct {
	Net       netip.Prefix
	ExpiresMs int64
	Score     float64
}

// Desired is the effective block set of the current list at one point in time.
type Desired struct {
	Blocks  []Block // sorted by prefix
	Cases   []wire.EnforcerCase
	Evicted int // blocks dropped at MaxBlocks
}

// DesiredBlocks computes the blocks at time now. Only block decisions that have not reached their own
// expiry count, also after the list itself has expired (ADR-0025). Allow decisions and the master
// allowlist are cut out, as are the protected prefixes given by the caller. Decisions that do not fit
// the budgets are not enforced at all; they are reported, never partly set.
func (r *Receiver) DesiredBlocks(now int64, protected *netset.Set, lim Limits) Desired {
	shieldNets := append(protected.Prefixes(), r.allowlist...)
	for _, e := range r.entries {
		if e.Action == wire.Allow && e.ExpiresAtMs > now {
			shieldNets = append(shieldNets, e.Target)
		}
	}
	shield := netset.New(shieldNets...)

	type group struct {
		e       Entry
		parts   []netip.Prefix
		dropped bool
	}
	var groups []group
	var out Desired
	budget := lim.MaxParts
	for _, id := range slices.Sorted(maps.Keys(r.entries)) {
		e := r.entries[id]
		if e.Action != wire.Block || e.ExpiresAtMs <= now {
			continue
		}
		parts := []netip.Prefix{e.Target}
		if shield.Overlaps(e.Target) {
			var err error
			parts, err = shield.Cut(e.Target, budget)
			if err != nil {
				out.Cases = append(out.Cases, evCase(CaseRejectedPart, e, now))
				continue
			}
			budget -= len(parts)
			out.Cases = append(out.Cases, evCase(CaseCut, e, now))
		}
		groups = append(groups, group{e: e, parts: parts})
	}

	// Wide blocks over the limit go first by score, then by expiry, then by ID.
	var wide []*group
	for i := range groups {
		if g := &groups[i]; g.e.Wide && len(g.parts) > 0 {
			wide = append(wide, g)
		}
	}
	if excess := len(wide) - lim.MaxWide; excess > 0 {
		slices.SortFunc(wide, func(a, b *group) int {
			return cmp.Or(
				cmp.Compare(a.e.Score, b.e.Score),
				cmp.Compare(a.e.ExpiresAtMs, b.e.ExpiresAtMs),
				cmp.Compare(a.e.ID, b.e.ID),
			)
		})
		for _, g := range wide[:excess] {
			g.dropped = true
			out.Cases = append(out.Cases, evCase(CaseRejectedWide, g.e, now))
		}
	}

	merged := make(map[netip.Prefix]Block)
	for _, g := range groups {
		if g.dropped {
			continue
		}
		for _, p := range g.parts {
			b, ok := merged[p]
			if !ok {
				b = Block{Net: p, ExpiresMs: g.e.ExpiresAtMs, Score: g.e.Score}
			}
			b.ExpiresMs = max(b.ExpiresMs, g.e.ExpiresAtMs)
			b.Score = max(b.Score, g.e.Score)
			merged[p] = b
		}
	}
	blocks := slices.Collect(maps.Values(merged))
	if excess := len(blocks) - lim.MaxBlocks; excess > 0 {
		slices.SortFunc(blocks, func(a, b Block) int {
			return cmp.Or(
				cmp.Compare(a.Score, b.Score),
				cmp.Compare(a.ExpiresMs, b.ExpiresMs),
				netset.Compare(a.Net, b.Net),
			)
		})
		blocks = blocks[excess:]
		out.Evicted = excess
	}
	slices.SortFunc(blocks, func(a, b Block) int { return netset.Compare(a.Net, b.Net) })
	out.Blocks = blocks
	return out
}

func evCase(kind string, e Entry, now int64) wire.EnforcerCase {
	return wire.EnforcerCase{
		Kind:       kind,
		Target:     e.Target,
		DecisionID: e.ID,
		TimeMs:     now,
	}
}
