package master

import (
	"context"
	"net/netip"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Trust of peers (ADR-0012, ADR-0022). A penalty is applied only for faults the peer is responsible for, at most
// once per peer and PenaltyIntervalMs. A gain follows a confirmation by an own decision, once per decision.
//
// shortcut: the values are the reference defaults, fixed here; the reference makes them configurable.
const (
	trustPenalty = 0.1
	trustGain    = 0.02
	trustCap     = 0.8
	trustFloor   = 0.0
)

// abuseOf returns the fault and penalty counter of a peer, creating it. The caller holds f.mu.
func (f *federation) abuseOf(id string) *peer.Abuse {
	a := f.abuse[id]
	if a == nil {
		a = &peer.Abuse{}
		f.abuse[id] = a
	}
	return a
}

// countFault records a counted fault of a peer. It returns true if the peer is now in cooldown.
func (m *Master) countFault(ctx context.Context, from string) (bool, error) {
	cooling := m.fed.fault(from, m.Now())
	return cooling, m.penalize(ctx, from, "fault")
}

// penalize lowers the trust of a peer by trustPenalty, unless one was applied within the penalty interval. The
// interval starts only after the penalty is stored, so a failed store is repeated by the next attempt.
func (m *Master) penalize(ctx context.Context, peerID, reason string) error {
	now := m.Now()
	f := m.fed
	f.mu.Lock()
	due := f.abuseOf(peerID).PenaltyDue(now)
	f.mu.Unlock()
	if !due {
		return nil
	}
	audit := m.audit("system", "peer.trust", peerID, map[string]any{"reason": reason, "delta": -trustPenalty})
	_, ok, err := m.st.AdjustPeerTrust(ctx, peerID, -trustPenalty, trustFloor, trustCap, *audit)
	if err != nil || !ok {
		return err
	}
	f.mu.Lock()
	f.abuseOf(peerID).MarkPenalty(now)
	f.mu.Unlock()
	return nil
}

// confirmPeerDecision records that an own decision confirms the peer decision id, and raises the trust of the
// master that delivered it and of its origin. A decision is confirmed once.
func (m *Master) confirmPeerDecision(ctx context.Context, zone, id, from, origin string) error {
	peers := []string{from}
	if origin != from {
		peers = append(peers, origin)
	}
	audit := m.audit("system", "peer.trust", zone+"/"+id, map[string]any{"reason": "confirmed", "delta": trustGain})
	_, err := m.st.ConfirmPeerDecision(ctx, zone, id, peers, trustGain, trustCap, m.Now(), *audit)
	return err
}

// confirmPeerDecisionsFor confirms the active peer decisions of zone that overlap an own decision for target.
// The own decision calls it after it is stored. A block cut into parts confirms once, under its origin ID.
func (m *Master) confirmPeerDecisionsFor(ctx context.Context, zone string, target netip.Prefix) error {
	overlapping, err := m.st.OverlappingDecisions(ctx, zone, target, m.Now())
	if err != nil {
		return err
	}
	for _, d := range overlapping {
		if d.Action != wire.Block || d.Source != wire.Peer {
			continue
		}
		c, ok, err := m.st.PeerChain(ctx, zone, d.ID)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := m.confirmPeerDecision(ctx, zone, c.OriginID, c.From, d.Origin); err != nil {
			return err
		}
	}
	return nil
}

// peerDecisionRemoved penalizes the masters that delivered a peer decision an administrator removed. It is called
// under the decide lock once the removal is stored. Removals caused by changes of an own allowlist are not
// penalized: the peer could not know the list.
func (m *Master) peerDecisionRemoved(ctx context.Context, zone string, d wire.Decision) error {
	c, ok, err := m.st.PeerChain(ctx, zone, d.ID)
	if err != nil || !ok || c.From == "" {
		// A chain with an empty peer has no peer to penalize: its relay withdrew it, or it is the original of a cut
		// block (see WithdrawPeerDecision and ReplaceDecision).
		return err
	}
	if err := m.penalize(ctx, c.From, "removed"); err != nil {
		return err
	}
	if d.Origin != c.From {
		return m.penalize(ctx, d.Origin, "removed")
	}
	return nil
}

// shieldPenalized reports whether a refusal under a protection is a fault of the sending peer (ADR-0022): a hit on
// the allowlist, a known service, an admin or peer network, a client address or a manual allow. Built-in and own
// addresses are never the peer's fault.
func shieldPenalized(reason string) bool {
	switch reason {
	case ReasonAllowlist, ReasonKnownService, ReasonAdminNetwork, ReasonPeer, ReasonClient, ReasonManualAllow:
		return true
	}
	return false
}

// covers reports whether the own or peer block b covers the target t, so that t needs no new block.
func covers(b, t netip.Prefix) bool { return b.Bits() <= t.Bits() && b.Overlaps(t) }
