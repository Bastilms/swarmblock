package master

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"git.ar21.de/sebleh/swarmblock/internal/community"
	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
	"golang.org/x/time/rate"
)

// maxDisputeBytes bounds a signed dispute before it is decoded: the reason is at most 256 characters.
const maxDisputeBytes = 4 << 10

// receiveContribution takes a decision of a downstream sub-master on a community master. It is not stored in a zone:
// it is a vote of the community quorum (community.Contribute). The checks run in the order of receiveDecision: the
// body limits, then the chain, then the tombstone; the peer's receive mode and the budgets are checked by the caller.
func (m *Master) receiveContribution(ctx context.Context, p store.Peer, rd wire.RelayedDecision, budget *rate.Limiter) error {
	if len(rd.Origin.Payload) > peer.MaxDecisionBytes {
		return peer.Reject(peer.ReasonTooLarge, "decision %d bytes", len(rd.Origin.Payload))
	}
	var u wire.Decision
	if err := json.Unmarshal(rd.Origin.Payload, &u); err != nil {
		return peer.Reject(peer.ReasonMalformed, "decision: %v", err)
	}
	now := m.Now()
	if err := peer.CheckBody(u, now, clockSkewMs); err != nil {
		return err
	}
	if u.Action != wire.Block {
		return peer.Reject(peer.ReasonAction, "community takes block decisions, not %s", u.Action)
	}
	if !u.Shareable {
		return peer.Reject(peer.ReasonNotShareable, "decision %s is not shareable", u.ID)
	}
	revoked, err := m.revoked(ctx, u.ID, u.Origin, now)
	if err != nil {
		return err
	}
	if revoked {
		return peer.Reject(peer.ReasonTombstone, "decision %s was revoked", u.ID)
	}
	pins, err := m.pins(ctx)
	if err != nil {
		return err
	}
	d, chain, err := peer.VerifyChain(pins, rd, p.MasterID, budget.Allow)
	if err != nil {
		return err
	}
	if slices.Contains(chain, m.cfg.MasterID) {
		return peer.Reject(peer.ReasonLoop, "our master is in the chain")
	}
	origin, err := m.st.PeerByKeyID(ctx, rd.Origin.KeyID)
	if err != nil {
		return err
	}
	id, err := hex.DecodeString(d.ID)
	if err != nil {
		return peer.Reject(peer.ReasonMalformed, "decision id %q", d.ID)
	}
	_, err = m.com.Contribute(ctx, community.Report{
		Sender: p.MasterID, Origin: origin.MasterID, OriginOperator: origin.OperatorID, DecisionID: id,
		Target: d.Target, SingleSource: d.SingleSource, Score: d.Score, Scenarios: d.Scenarios,
		ExpiresAtMs: d.ExpiresAtMs,
	})
	return err
}

// receiveDispute takes a dispute of a downstream sub-master about a community decision. The signature is that of
// the sub-master, which must be the origin of the dispute.
func (m *Master) receiveDispute(ctx context.Context, p store.Peer, sd wire.Signed, budget *rate.Limiter) error {
	if len(sd.Payload) > maxDisputeBytes {
		return peer.Reject(peer.ReasonTooLarge, "dispute %d bytes", len(sd.Payload))
	}
	pins, err := m.pins(ctx)
	if err != nil {
		return err
	}
	pin, ok := pins[sd.KeyID]
	if !ok {
		return peer.Reject(peer.ReasonUnknownOrigin, "dispute key %.16s", sd.KeyID)
	}
	if !budget.Allow() {
		return peer.ErrBudget
	}
	var dp wire.Dispute
	if err := (sign.KeySet{sd.KeyID: pin.Key}).Verify(sign.ContextDispute, sd, maxDisputeBytes, &dp); err != nil {
		return peer.Reject(peer.ReasonBadSignature, "dispute: %v", err)
	}
	if dp.Origin != pin.Master {
		return peer.Reject(peer.ReasonKeyMismatch, "dispute of %s signed by %s", dp.Origin, pin.Master)
	}
	id, err := hex.DecodeString(dp.DecisionID)
	if err != nil {
		return peer.Reject(peer.ReasonMalformed, "decision id %q", dp.DecisionID)
	}
	_, err = m.com.HandleDispute(ctx, community.Dispute{
		Sender: p.MasterID, Origin: dp.Origin, DecisionID: id, Target: dp.Target, Reason: dp.Reason,
		Automatic: dp.Automatic,
	})
	return err
}

// communityRevoke removes the candidate votes of a revoked decision of a downstream sub-master. The revocation was
// verified against the key of its origin, so the origin is the one that revokes.
func (m *Master) communityRevoke(origin string, decisionID string) error {
	id, err := hex.DecodeString(decisionID)
	if err != nil {
		return peer.Reject(peer.ReasonMalformed, "decision id %q", decisionID)
	}
	_, err = m.com.RevokeReport(origin, origin, id)
	return err
}

// deliveryRevoked is the delivery kind of a revocation sent to a sub-master; the versions use community.KindObserve
// and community.KindBlock.
const deliveryRevoked = "revoked"

// communityMessages returns the community messages of an ordinary exchange with p, at most room: the versions of
// active decisions that p has not received yet, then the revocations of withdrawn decisions that p did receive. Nothing
// is recorded here; recordCommunityDeliveries does that after the peer accepted the batch.
func (m *Master) communityMessages(ctx context.Context, p store.Peer, room int) ([]wire.PeerMessage, error) {
	if m.com == nil || p.Role != RoleDownstreamSubmaster || room <= 0 {
		return nil, nil
	}
	active, err := m.st.ActiveCommunityDecisions(ctx, m.Now())
	if err != nil {
		return nil, err
	}
	var out []wire.PeerMessage
	for _, rec := range active {
		if len(out) == room {
			return out, nil
		}
		kind, raw, ok, err := m.com.Dispatch(ctx, rec, p.Canary)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		ds, err := m.st.CommunityDeliveries(ctx, rec.ID)
		if err != nil {
			return nil, err
		}
		if deliveredTo(ds, p.MasterID, kind) {
			continue
		}
		msg, err := communityVersion(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, msg)
	}
	revs, err := m.communityRevocations(ctx, p, room-len(out))
	if err != nil {
		return nil, err
	}
	return append(out, revs...), nil
}

// communityRevocations returns the revocations of withdrawn decisions that p received and not yet got a revocation
// for. The versions of one decision go together, so a decision is either sent whole or waits for the next batch.
func (m *Master) communityRevocations(ctx context.Context, p store.Peer, room int) ([]wire.PeerMessage, error) {
	if room <= 0 {
		return nil, nil
	}
	revs, err := m.com.PendingRevocations(ctx)
	if err != nil {
		return nil, err
	}
	var out []wire.PeerMessage
	done := map[int64]bool{}
	for _, rev := range revs {
		var rv wire.Revocation
		if err := json.Unmarshal(rev.Payload, &rv); err != nil {
			return nil, fmt.Errorf("stored revocation: %w", err)
		}
		rec, ok, err := m.communityDecisionOf(ctx, rv.DecisionID)
		if err != nil {
			return nil, err
		}
		if !ok || done[rec.ID] {
			continue
		}
		done[rec.ID] = true
		ds, err := m.st.CommunityDeliveries(ctx, rec.ID)
		if err != nil {
			return nil, err
		}
		if !deliveredTo(ds, p.MasterID, community.KindObserve) && !deliveredTo(ds, p.MasterID, community.KindBlock) ||
			deliveredTo(ds, p.MasterID, deliveryRevoked) {
			continue
		}
		group := revocationsOf(revs, rec.ObserveID, rec.BlockID)
		if len(out)+len(group) > room {
			return out, nil
		}
		out = append(out, group...)
	}
	return out, nil
}

// revocationsOf returns the messages of the revocations that name one of the two wire IDs of a decision.
func revocationsOf(revs []wire.Signed, ids ...[]byte) []wire.PeerMessage {
	var out []wire.PeerMessage
	for _, rev := range revs {
		var rv wire.Revocation
		if json.Unmarshal(rev.Payload, &rv) != nil {
			continue
		}
		for _, id := range ids {
			if rv.DecisionID == hex.EncodeToString(id) {
				r := rev
				out = append(out, wire.PeerMessage{Revocation: &r})
			}
		}
	}
	return out
}

// communityDecisionOf finds the community decision that has the wire ID. ok is false for IDs of zone decisions.
func (m *Master) communityDecisionOf(ctx context.Context, wireID string) (store.CommunityDecision, bool, error) {
	id, err := hex.DecodeString(wireID)
	if err != nil {
		return store.CommunityDecision{}, false, nil
	}
	rec, err := m.st.CommunityDecisionByWireID(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return rec, false, nil
	}
	return rec, err == nil, err
}

// communityVersion decodes a stored signed version (see community.Dispatch) into a peer message.
func communityVersion(raw json.RawMessage) (wire.PeerMessage, error) {
	var s wire.Signed
	if err := json.Unmarshal(raw, &s); err != nil {
		return wire.PeerMessage{}, fmt.Errorf("stored community version: %w", err)
	}
	return wire.PeerMessage{Decision: &wire.RelayedDecision{Origin: s}}, nil
}

// recordCommunityDeliveries records the community versions and revocations that a peer accepted in a batch. It runs
// after the send, so a failed send records nothing and the next batch sends it again. Zone messages are skipped.
func (m *Master) recordCommunityDeliveries(ctx context.Context, p store.Peer, msgs []wire.PeerMessage) error {
	if m.com == nil {
		return nil
	}
	for _, msg := range msgs {
		switch {
		case msg.Decision != nil:
			var d wire.Decision
			if err := json.Unmarshal(msg.Decision.Origin.Payload, &d); err != nil || d.Source != wire.Community {
				continue
			}
			rec, ok, err := m.communityDecisionOf(ctx, d.ID)
			if err != nil || !ok {
				if err != nil {
					return err
				}
				continue
			}
			kind := community.KindBlock
			if d.ID == hex.EncodeToString(rec.ObserveID) {
				kind = community.KindObserve
			}
			if err := m.com.RecordDelivery(ctx, rec.ID, p.MasterID, kind); err != nil {
				return err
			}
		case msg.Revocation != nil:
			var rv wire.Revocation
			if err := json.Unmarshal(msg.Revocation.Payload, &rv); err != nil {
				continue
			}
			rec, ok, err := m.communityDecisionOf(ctx, rv.DecisionID)
			if err != nil || !ok {
				if err != nil {
					return err
				}
				continue
			}
			if err := m.com.RecordDelivery(ctx, rec.ID, p.MasterID, deliveryRevoked); err != nil {
				return err
			}
		}
	}
	return nil
}

// deliveredTo reports whether a version of the kind reached the peer.
func deliveredTo(ds []store.CommunityDelivery, peer, kind string) bool {
	for _, d := range ds {
		if d.PeerID == peer && d.Kind == kind {
			return true
		}
	}
	return false
}

// communityRunPage returns the next page of the community decisions of a resync run: the versions the peer must hold,
// in decision order after the run's cursor. It ignores the delivery records: a resync makes the peer's state whole
// again. The run is done when a page is not full.
func (m *Master) communityRunPage(ctx context.Context, p store.Peer, run *resyncRun) ([]wire.PeerMessage, error) {
	active, err := m.st.ActiveCommunityDecisions(ctx, m.Now())
	if err != nil {
		return nil, err
	}
	slices.SortFunc(active, func(a, b store.CommunityDecision) int { return cmp.Compare(a.ID, b.ID) })
	var out []wire.PeerMessage
	for _, rec := range active {
		if rec.ID <= run.com {
			continue
		}
		if len(out) == resyncPageSize {
			return out, nil
		}
		run.com = rec.ID
		_, raw, ok, err := m.com.Dispatch(ctx, rec, p.Canary)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		msg, err := communityVersion(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, msg)
	}
	run.comDone = true
	return out, nil
}

// disputeHint maps a local protection that a community decision hit to the reason of its automatic dispute. Only the
// hits of the own allowlists and of the own clients are disputed (the reference, ADR-0016).
func disputeHint(reason string) (string, bool) {
	switch reason {
	case ReasonAllowlist, ReasonManualAllow:
		return "allowlisted", true
	case ReasonClient:
		return "own_client", true
	}
	return "", false
}

// queueAutoDispute queues an automatic dispute of a community decision for the upstream community master. At most one
// is queued per decision (while this process runs). The dispute is an outbox entry, so a restart does not lose it.
func (m *Master) queueAutoDispute(ctx context.Context, zone string, d wire.Decision, reason string) error {
	f := m.fed
	f.mu.Lock()
	if f.disputed[d.ID] {
		f.mu.Unlock()
		return nil
	}
	if len(f.disputed) >= auditedMax {
		clear(f.disputed)
	}
	f.disputed[d.ID] = true
	f.mu.Unlock()
	unmark := func() {
		f.mu.Lock()
		delete(f.disputed, d.ID)
		f.mu.Unlock()
	}
	signed, err := m.keys.Sign(sign.ContextDispute, wire.Dispute{Target: d.Target, DecisionID: d.ID, Reason: reason,
		ObservedMs: m.Now(), Origin: m.cfg.MasterID, Automatic: true})
	if err != nil {
		unmark()
		return err
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		unmark()
		return err
	}
	if err := m.st.AddOutboxDispute(ctx, zone, d.ID, raw, m.Now()); err != nil {
		unmark()
		return err
	}
	return nil
}

// forwardToSmall queues a verified message of the upstream community for the small masters of this access master
// (ADR-0014). A master that is not an access master has no small masters and queues nothing.
func (m *Master) forwardToSmall(ctx context.Context, msg wire.PeerMessage) error {
	a := m.access.Load()
	if a == nil || a.Service == nil {
		return nil
	}
	return a.Service.Forward(ctx, msg)
}
