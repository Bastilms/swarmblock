package master

import (
	"context"
	"encoding/json"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// outboxScan is how many outbox entries one batch reads; filtered entries count too.
const outboxScan = 200

// peerBatch answers for the peer p: the messages of the outbox after the cursor, at most wire.MaxPeerMessages, or
// one page of a resync run (see resyncPage). Next is the last entry read, so entries that the peer does not get
// move the cursor as well. Nothing is lost when the batch is not sent: the cursor of the peer moves only after
// the send (see federation_net.go).
//
// req is nil for an ordinary exchange. An empty Run asks for a new run; otherwise req continues the run. An
// ordinary exchange starts a run by itself when the cursor is older than the retained outbox. The entries are
// filtered with the peer row read after them (see peerNow), not with p.
func (m *Master) peerBatch(ctx context.Context, p store.Peer, after int64, req *wire.Resync) (wire.PeerBatch, error) {
	out := wire.PeerBatch{Next: after}
	if !p.SendEnabled {
		return out, nil
	}
	if req == nil {
		gap, err := m.st.OutboxGap(ctx, after)
		if err != nil {
			return out, err
		}
		if gap {
			req = &wire.Resync{}
		}
	}
	if req != nil {
		return m.resyncPage(ctx, p, after, *req)
	}
	entries, err := m.st.Outbox(ctx, after, outboxScan)
	if err != nil {
		return out, err
	}
	p, pol, err := m.peerNow(ctx, p.MasterID)
	if err != nil {
		return out, err
	}
	if !p.SendEnabled || !p.Enabled {
		return out, nil
	}
	for _, e := range entries {
		msg, ok, err := m.outboundMessage(ctx, p, pol, e)
		if err != nil {
			return out, err
		}
		out.Next = e.ID
		if ok {
			out.Messages = append(out.Messages, msg)
		}
		if len(out.Messages) == wire.MaxPeerMessages {
			break
		}
	}
	if len(out.Messages) < wire.MaxPeerMessages {
		agg, err := m.ownAggregates(ctx, p, pol)
		if err != nil {
			return out, err
		}
		if agg != nil {
			out.Messages = append(out.Messages, *agg)
		}
	}
	return out, nil
}

// peerNow reads the row of the peer and its forward policy for a batch. It is read after the outbox entries of the
// batch: UpdatePeer commits a role or canary change together with the entries it targets, so a row read after them
// is at least as new. A row read before them can still have the old role and drop those entries.
func (m *Master) peerNow(ctx context.Context, id string) (store.Peer, peer.ForwardPolicy, error) {
	p, err := m.st.Peer(ctx, id)
	if err != nil {
		return p, peer.ForwardPolicy{}, err
	}
	pol, err := peer.ParseForward(string(p.ForwardPolicy))
	return p, pol, err
}

// outboundMessage builds the message for one outbox entry and the peer, or reports that the peer does not get it.
// Own decisions go with their origin signature. Adopted decisions go on only with the forward policy, with an
// appended hop, and never back into their chain. Removals go with the origin's revocation, for every decision that
// forwardRelay lets pass: score, scenarios and TTL of the policy are not checked for them, because the policy may have
// been narrowed after the decision was sent, and a missing revocation keeps a wrong block at the peer.
func (m *Master) outboundMessage(ctx context.Context, p store.Peer, pol peer.ForwardPolicy,
	e store.OutboxEntry) (wire.PeerMessage, bool, error) {
	switch e.Kind {
	case store.OutboxUpsert:
		var d wire.Decision
		if err := json.Unmarshal(e.Body, &d); err != nil {
			return wire.PeerMessage{}, false, err
		}
		if !pol.Permits(d.Score, d.Scenarios) || (pol.MaxTTLSecs > 0 && d.ExpiresAtMs-d.CreatedAtMs > int64(pol.MaxTTLSecs)*1000) {
			return wire.PeerMessage{}, false, nil
		}
		rd, ok, err := m.forwardRelay(ctx, p, pol, e.Zone, d)
		if err != nil || !ok {
			return wire.PeerMessage{}, false, err
		}
		if rd == nil {
			signed, err := m.signOrigin(d)
			if err != nil {
				return wire.PeerMessage{}, false, err
			}
			return wire.PeerMessage{Decision: &signed}, true, nil
		}
		out, err := peer.SelfRelay(m.keys, m.cfg.MasterID, *rd)
		if err != nil {
			return wire.PeerMessage{}, false, err
		}
		return wire.PeerMessage{Decision: &out}, true, nil

	case store.OutboxCommunity:
		return m.communityEntry(ctx, p, e)

	case store.OutboxDispute:
		if p.Role != RoleUpstreamCommunity || e.Peer != "" && e.Peer != p.MasterID {
			return wire.PeerMessage{}, false, nil
		}
		var sd wire.Signed
		if err := json.Unmarshal(e.Body, &sd); err != nil {
			return wire.PeerMessage{}, false, err
		}
		return wire.PeerMessage{Dispute: &sd}, true, nil

	case store.OutboxRemove:
		d, ok, err := m.st.DecisionAny(ctx, e.Zone, e.DecisionID)
		if err != nil || !ok || d.Origin == p.MasterID {
			return wire.PeerMessage{}, false, err
		}
		if _, sent, err := m.forwardRelay(ctx, p, pol, e.Zone, d); err != nil || !sent {
			return wire.PeerMessage{}, false, err
		}
		var sig wire.Signed
		if d.Origin == m.cfg.MasterID {
			rev := wire.Revocation{DecisionID: e.DecisionID, Origin: m.cfg.MasterID, RevokedAtMs: e.CreatedAtMs,
				Reason: "withdrawn"}
			if sig, err = m.keys.Sign(sign.ContextRevocation, rev); err != nil {
				return wire.PeerMessage{}, false, err
			}
		} else {
			// A part of a cut block is removed under the ID of the block the origin revoked.
			c, chained, err := m.st.PeerChain(ctx, e.Zone, e.DecisionID)
			if err != nil || !chained {
				return wire.PeerMessage{}, false, err
			}
			t, ok, err := m.st.Tombstone(ctx, c.OriginID, d.Origin)
			if err != nil || !ok {
				return wire.PeerMessage{}, false, err
			}
			if err := json.Unmarshal(t.Revocation, &sig); err != nil {
				return wire.PeerMessage{}, false, err
			}
		}
		return wire.PeerMessage{Revocation: &sig}, true, nil
	}
	return wire.PeerMessage{}, false, nil
}

// forwardRelay decides whether decision d of zone may go to the peer p at all: the sharing flags, only_local and the
// loop rule. For an adopted decision it returns the chain to relay (nil for an own decision). A new decision and its
// revocation both pass this check, so the peer never learns of decisions that are not shared.
func (m *Master) forwardRelay(ctx context.Context, p store.Peer, pol peer.ForwardPolicy, zone string,
	d wire.Decision) (*wire.RelayedDecision, bool, error) {
	// Community versions are not relayed as peer decisions: they go back to no one but the community's own rules.
	if d.Action != wire.Block || d.AdminWide || !d.Shareable || d.Source == wire.Community {
		return nil, false, nil
	}
	chain, relayed, err := m.st.PeerChain(ctx, zone, d.ID)
	if err != nil {
		return nil, false, err
	}
	if !relayed {
		return nil, d.Origin == m.cfg.MasterID, nil
	}
	if pol.OnlyLocal {
		return nil, false, nil
	}
	var rd wire.RelayedDecision
	if err := json.Unmarshal(chain.Relay, &rd); err != nil {
		return nil, false, err
	}
	masters, err := chainMasters(rd)
	if err != nil {
		return nil, false, err
	}
	if peer.Chained(masters, p.MasterID) || len(rd.Hops) >= peer.HopLimit {
		return nil, false, nil
	}
	return &rd, true, nil
}

// signOrigin signs a decision of this master in the form peers get: only the fields they need (ADR-0013). Peers take
// an own decision as local, also a manual block, which goes out as a single source (ADR-0016).
func (m *Master) signOrigin(d wire.Decision) (wire.RelayedDecision, error) {
	od := wire.Decision{
		ID: d.ID, Target: d.Target, Action: d.Action, Source: wire.Local, Shareable: d.Shareable,
		SingleSource: d.SingleSource, Score: d.Score, Confidence: d.Confidence, Scenarios: d.Scenarios,
		CreatedAtMs: d.CreatedAtMs, ExpiresAtMs: d.ExpiresAtMs, Origin: d.Origin,
	}
	s, err := m.keys.Sign(sign.ContextDecision, od)
	if err != nil {
		return wire.RelayedDecision{}, err
	}
	return wire.RelayedDecision{Origin: s}, nil
}

// chainMasters returns the masters of a chain, origin first.
func chainMasters(rd wire.RelayedDecision) ([]string, error) {
	var d wire.Decision
	if err := json.Unmarshal(rd.Origin.Payload, &d); err != nil {
		return nil, err
	}
	out := []string{d.Origin}
	for _, h := range rd.Hops {
		var hop wire.Hop
		if err := json.Unmarshal(h.Payload, &hop); err != nil {
			return nil, err
		}
		out = append(out, hop.Master)
	}
	return out, nil
}
