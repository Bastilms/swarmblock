package master

import (
	"context"
	"net/netip"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Source limits per peer (ADR-0022, reference defaults): new decisions adopted per hour and covered address units
// of all active decisions from the peer. They are checked when a decision enters the quorum and when it is adopted.
//
// shortcut: the limits are fixed here, the reference makes them configurable per peer.
const (
	sourceMaxNewPerHour = 100
	sourceMaxCovered    = 65_536
	sourceWindowMs      = 60 * 60 * 1000
)

// sourceCount is the number of decisions a peer got adopted in the current hour.
type sourceCount struct {
	start int64
	n     int
}

// addressUnits is the size of a target in address units: an IPv4 address is 1, an IPv6 entry counts at most 256.
func addressUnits(p netip.Prefix) uint64 {
	bits := p.Bits()
	if p.Addr().Is4() {
		return 1 << (32 - bits)
	}
	if 128-bits >= 8 {
		return 256
	}
	return 1 << (128 - bits)
}

// hourCount returns the adoptions of the peer in the current hour, starting a new hour when the old one is over.
// The caller holds f.mu.
func (f *federation) hourCount(from string, now int64) *sourceCount {
	c := f.sources[from]
	if c == nil {
		c = &sourceCount{start: now}
		f.sources[from] = c
	}
	if now-c.start >= sourceWindowMs {
		c.start, c.n = now, 0
	}
	return c
}

// sourceAllows refuses a decision of a peer that would exceed the source limits. A decision that is already
// adopted in the zone adds nothing and always passes.
func (m *Master) sourceAllows(ctx context.Context, from, zone string, d wire.Decision, now int64) error {
	known, err := m.st.AdoptedDecision(ctx, zone, d.ID, d.Origin)
	if err != nil || known {
		return err
	}
	f := m.fed
	f.mu.Lock()
	full := f.hourCount(from, now).n >= sourceMaxNewPerHour
	f.mu.Unlock()
	if full {
		return peer.Reject(peer.ReasonSourceLimit, "more than %d new decisions per hour", sourceMaxNewPerHour)
	}
	refs, err := m.st.ActiveFrom(ctx, from)
	if err != nil {
		return err
	}
	covered := addressUnits(d.Target)
	for _, r := range refs {
		covered += addressUnits(r.Target)
	}
	if covered > sourceMaxCovered {
		return peer.Reject(peer.ReasonSourceLimit, "covered address units %d", covered)
	}
	return nil
}

// countAdopted counts one adoption of the peer in the current hour.
func (f *federation) countAdopted(from string, now int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hourCount(from, now).n++
}

// aggregateMaxPerPeer bounds the foreign aggregates one peer may hold across zones and targets (reference default
// aggregate_max_entries_per_peer). shortcut: fixed here, the reference makes it configurable.
const aggregateMaxPerPeer = 1000

// aggregateRoom reports whether the peer may hold the new aggregates on top of the ones it holds. Expired entries
// do not count and are deleted. The caller holds f.mu.
func (f *federation) aggregateRoom(from string, zones []string, aggs []wire.Aggregate, now int64) bool {
	held := f.expireAggregates(now, from)
	fresh := 0
	for _, zone := range zones {
		for _, a := range aggs {
			if e, ok := f.agg[zone][a.Target][from]; !ok || now >= e.expires {
				fresh++
			}
		}
	}
	return held+fresh <= aggregateMaxPerPeer
}

// expireAggregates deletes the expired aggregates of all peers and returns how many live ones the peer from holds.
// The caller holds f.mu.
func (f *federation) expireAggregates(now int64, from string) int {
	held := 0
	for zone, targets := range f.agg {
		for target, peers := range targets {
			for id, e := range peers {
				if now >= e.expires {
					delete(peers, id)
				} else if id == from {
					held++
				}
			}
			if len(peers) == 0 {
				delete(targets, target)
			}
		}
		if len(targets) == 0 {
			delete(f.agg, zone)
		}
	}
	return held
}

// dropAggregates deletes the aggregates of a peer that is disabled, removed or no longer applied. The caller holds f.mu.
func (f *federation) dropAggregates(from string) {
	for zone, targets := range f.agg {
		for target, peers := range targets {
			delete(peers, from)
			if len(peers) == 0 {
				delete(targets, target)
			}
		}
		if len(targets) == 0 {
			delete(f.agg, zone)
		}
	}
}
