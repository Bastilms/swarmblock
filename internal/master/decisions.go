package master

import (
	"context"
	"fmt"
	"net/netip"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// issueDecisions stores the block decisions of the proposals of one zone. A target is skipped when a block
// already covers it, an allow decision overlaps it, or a protection applies to it; each skip is audited.
// Protections are checked for creation (see shields), so the addresses of active clients are included.
func (m *Master) issueDecisions(ctx context.Context, zone string, props []scoring.Proposal, now int64) error {
	m.decide.Lock()
	defer m.decide.Unlock()
	blocks, err := m.activeBlocks(ctx, zone)
	if err != nil {
		return err
	}
	allows, err := m.activeDecisions(ctx, zone, wire.Allow)
	if err != nil {
		return err
	}
	sh, err := m.shields(ctx, zone, true)
	if err != nil {
		return err
	}
	z, err := m.zone(ctx, zone)
	if err != nil {
		return err
	}
	blocked := newPrefixIndex()
	for _, d := range blocks {
		blocked.add(d.Target)
	}
	var allowedP []netip.Prefix
	for _, d := range allows {
		allowedP = append(allowedP, d.Target)
	}
	allowed := netset.New(allowedP...)

	for _, p := range props {
		issued := false
		for _, target := range p.Targets {
			target = netset.Normalize(target)
			if _, err := netset.Check(target, false); err != nil {
				continue
			}
			if blocked.covers(target) || allowed.Overlaps(target) {
				continue
			}
			if reason, ok := firstShield(sh, target); ok {
				audit := m.audit("system", "decision.suppressed_"+reason, zone+"/"+target.String(),
					map[string]any{"score": p.Score})
				if _, err := m.st.AppendAudit(ctx, *audit); err != nil {
					return fmt.Errorf("audit suppression: %w", err)
				}
				continue
			}
			id, err := newID()
			if err != nil {
				return err
			}
			expires := now + int64(p.TTLSecs)*1000
			d := wire.Decision{
				ID: id, Zone: zone, Target: target, Action: wire.Block, Source: wire.Local,
				Shareable: p.Shareable, SingleSource: p.SingleSource, Score: p.Score, Confidence: p.Confidence,
				Scenarios: p.Scenarios, CreatedAtMs: now, ExpiresAtMs: expires, Strike: int(p.Strike),
				Origin: m.cfg.MasterID,
			}
			strike := store.Strike{Target: target, Level: uint8(p.Strike), LastExpiresMs: expires}
			audit := m.audit("system", "decision.create", zone+"/"+target.String(), map[string]any{
				"decision_id": id, "score": p.Score, "strike": p.Strike, "ttl_secs": p.TTLSecs,
				"scenarios": p.Scenarios,
			})
			if _, err := m.st.PutDecision(ctx, zone, d, &strike, audit); err != nil {
				return fmt.Errorf("store decision %s: %w", target, err)
			}
			if err := m.confirmPeerDecisionsFor(ctx, zone, target); err != nil {
				m.log.Error("confirm peer decisions", "error", err, "zone", zone, "target", target.String())
			}
			blocked.add(target)
			m.met.decisionsMade.Inc(zone)
			m.countBlocks(zone, d)
			m.notify(zone)
			issued = true
		}
		if issued {
			z.mu.Lock()
			z.board.CommitDecision(p, now/1000)
			z.mu.Unlock()
		}
	}
	return nil
}

// firstShield returns the reason of the first protection that overlaps p.
func firstShield(sh []shield, p netip.Prefix) (string, bool) {
	for _, s := range sh {
		if s.set.Overlaps(p) {
			return s.reason, true
		}
	}
	return "", false
}

// prefixIndex is a set of prefixes with cheap insert and a covering test: a target is covered if one of its
// supernets is a member, so the test looks up at most one key per prefix length.
type prefixIndex struct {
	members map[netip.Prefix]bool
}

func newPrefixIndex() *prefixIndex {
	return &prefixIndex{members: map[netip.Prefix]bool{}}
}

func (x *prefixIndex) add(p netip.Prefix) {
	x.members[netset.Normalize(p)] = true
}

// covers reports whether a member contains all of p.
func (x *prefixIndex) covers(p netip.Prefix) bool {
	p = netset.Normalize(p)
	for bits := p.Bits(); bits >= 0; bits-- {
		if x.members[netip.PrefixFrom(p.Addr(), bits).Masked()] {
			return true
		}
	}
	return false
}
