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

// communityEntry returns the message of a community outbox entry for the sub-master p, or false if p does not get it
// now. A version goes out only in the stage the entry names and as the core dispatches it now (Dispatch): nothing
// while paused, expired or protected, and not to a peer that already recorded the version. A revocation goes to every
// downstream sub-master until the decision expires; it does not depend on what the peer recorded. An entry targeted at
// another sub-master is not sent to p.
func (m *Master) communityEntry(ctx context.Context, p store.Peer, e store.OutboxEntry) (wire.PeerMessage, bool, error) {
	if m.com == nil || p.Role != RoleDownstreamSubmaster || e.Void || e.Peer != "" && e.Peer != p.MasterID {
		return wire.PeerMessage{}, false, nil
	}
	var body struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(e.Body, &body); err != nil {
		return wire.PeerMessage{}, false, err
	}
	rec, err := m.st.CommunityDecision(ctx, e.CommunityID)
	if errors.Is(err, store.ErrNotFound) {
		return wire.PeerMessage{}, false, nil
	}
	if err != nil {
		return wire.PeerMessage{}, false, err
	}
	if body.Version == store.CommunityRevoked {
		return m.communityRevocation(ctx, rec, e.DecisionID)
	}
	kind, raw, ok, err := m.com.Dispatch(ctx, rec, p.Canary)
	if err != nil || !ok || kind != body.Version {
		return wire.PeerMessage{}, false, err
	}
	ds, err := m.st.CommunityDeliveries(ctx, rec.ID)
	if err != nil {
		return wire.PeerMessage{}, false, err
	}
	if deliveredTo(ds, p.MasterID, kind) {
		return wire.PeerMessage{}, false, nil
	}
	return communityMessage(raw)
}

// communityRevocation returns the signed revocation of the wire ID of a withdrawn decision. It is sent until the
// decision expires: after that, the peer drops the decision by its own expiry.
func (m *Master) communityRevocation(ctx context.Context, rec store.CommunityDecision, wireID string) (wire.PeerMessage, bool, error) {
	if rec.ExpiresAtMs <= m.Now() {
		return wire.PeerMessage{}, false, nil
	}
	raw, err := m.st.CommunityRevocations(ctx, rec.ID)
	if err != nil {
		return wire.PeerMessage{}, false, err
	}
	var revs []wire.Signed
	if err := json.Unmarshal(raw, &revs); err != nil {
		return wire.PeerMessage{}, false, fmt.Errorf("stored revocations: %w", err)
	}
	for _, rev := range revs {
		var rv wire.Revocation
		if err := json.Unmarshal(rev.Payload, &rv); err != nil {
			return wire.PeerMessage{}, false, fmt.Errorf("stored revocation: %w", err)
		}
		if rv.DecisionID == wireID {
			r := rev
			return wire.PeerMessage{Revocation: &r}, true, nil
		}
	}
	return wire.PeerMessage{}, false, nil
}

// communityMessage decodes a stored signed version (see community.Dispatch) into a peer message.
func communityMessage(raw json.RawMessage) (wire.PeerMessage, bool, error) {
	var s wire.Signed
	if err := json.Unmarshal(raw, &s); err != nil {
		return wire.PeerMessage{}, false, fmt.Errorf("stored community version: %w", err)
	}
	return wire.PeerMessage{Decision: &wire.RelayedDecision{Origin: s}}, true, nil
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

// communityRunVersion returns the community version that a resync lists for a decision. That is what the core
// dispatches now. A paused decision that the peer already holds stays listed: a resync that dropped it would have the
// end of the run withdraw it at the peer until the pause ends.
func (m *Master) communityRunVersion(ctx context.Context, p store.Peer, rec store.CommunityDecision) (wire.PeerMessage, bool, error) {
	_, raw, ok, err := m.com.Dispatch(ctx, rec, p.Canary)
	if err != nil {
		return wire.PeerMessage{}, false, err
	}
	if ok {
		return communityMessage(raw)
	}
	if m.Now() >= rec.PausedUntilMs {
		return wire.PeerMessage{}, false, nil
	}
	ds, err := m.st.CommunityDeliveries(ctx, rec.ID)
	if err != nil {
		return wire.PeerMessage{}, false, err
	}
	for _, kind := range []string{store.CommunityBlock, store.CommunityObserve} {
		if !deliveredTo(ds, p.MasterID, kind) {
			continue
		}
		raw, err := m.st.CommunitySignedVersion(ctx, rec.ID, kind)
		if err != nil {
			return wire.PeerMessage{}, false, err
		}
		return communityMessage(raw)
	}
	return wire.PeerMessage{}, false, nil
}

// communityRunPage returns the next page of the community decisions of a resync run: the versions the sub-master must
// hold, in decision order after the run's cursor. It ignores the delivery records, except for paused decisions (see
// communityRunVersion). The run is done when a page is not full. Only downstream sub-masters get community versions.
func (m *Master) communityRunPage(ctx context.Context, p store.Peer, run *resyncRun) ([]wire.PeerMessage, error) {
	if m.com == nil || p.Role != RoleDownstreamSubmaster {
		run.comDone = true
		return nil, nil
	}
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
		msg, ok, err := m.communityRunVersion(ctx, p, rec)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, msg)
		}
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

// queueAutoDispute queues an automatic dispute of a community decision for the upstream community master peerID, the
// one that sent the decision. At most one is queued per decision (while this process runs). The dispute is an outbox
// entry, so a restart does not lose it.
func (m *Master) queueAutoDispute(ctx context.Context, zone, peerID string, d wire.Decision, reason string) error {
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
	if err := m.st.AddOutboxDispute(ctx, zone, d.ID, peerID, raw, m.Now()); err != nil {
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
