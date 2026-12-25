package master

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
	"golang.org/x/time/rate"
)

// ReceivePeerBatch processes the messages that the peer from sent. A message refused for its own reason is
// dropped and the batch goes on. A transient failure (a store error, a spent check budget, a cooldown) stops
// the batch: the caller keeps its cursor and the batch comes again, and repeats are harmless. The caller stores
// the cursor only after a nil return.
func (m *Master) ReceivePeerBatch(ctx context.Context, from string, b wire.PeerBatch) error {
	p, err := m.st.Peer(ctx, from)
	if err != nil {
		return err
	}
	now := m.Now()
	if len(b.Messages) > wire.MaxPeerMessages {
		// Our own senders never send more; the rest is dropped and counted against the sender.
		b.Messages = b.Messages[:wire.MaxPeerMessages]
		if _, err := m.countFault(ctx, from); err != nil {
			return err
		}
	}
	if p.Receive == "none" {
		m.fed.messages.Add(float64(len(b.Messages)), "discarded")
		return nil
	}
	if m.fed.cooling(from, now) {
		return peer.ErrRetry
	}
	msgs, budget := m.fed.peerLimiters(from)
	if len(b.Messages) > 0 && !msgs.AllowN(time.Now(), len(b.Messages)) {
		return peer.ErrRetry
	}
	// Counted only once the batch is accepted: a refused batch is sent again and must not count twice.
	m.countPeer("messages", from, float64(len(b.Messages)))
	for _, msg := range b.Messages {
		err := m.receiveMessage(ctx, p, msg, budget)
		var rej *peer.Rejected
		switch {
		case err == nil:
			m.fed.messages.Inc("accepted")
		case errors.As(err, &rej):
			m.fed.messages.Inc(string(rej.Reason))
			m.fed.reject(from, string(rej.Reason))
			cooling := false
			if rej.Reason.Counted() {
				if cooling, err = m.countFault(ctx, from); err != nil {
					return err
				}
			}
			if m.fed.shouldAudit(from+"/"+string(rej.Reason), now) {
				detail := rej.Detail[:min(len(rej.Detail), 200)]
				audit := m.audit("peer:"+from, "peer.reject", from, map[string]any{"reason": rej.Reason, "detail": detail})
				if _, err := m.st.AppendAudit(ctx, *audit); err != nil {
					return err
				}
			}
			if cooling {
				return peer.ErrRetry
			}
		case errors.Is(err, peer.ErrBudget):
			return peer.ErrRetry
		default:
			return err
		}
	}
	return nil
}

// receiveMessage checks one message. On a community master, decisions and disputes of downstream sub-masters go to
// the community core (federation_community.go). Directory messages are accepted and not used yet (seam).
func (m *Master) receiveMessage(ctx context.Context, p store.Peer, msg wire.PeerMessage, budget *rate.Limiter) error {
	n := 0
	for _, set := range []bool{msg.Decision != nil, msg.Revocation != nil, msg.Directory != nil,
		msg.Dispute != nil, len(msg.Aggregates) > 0} {
		if set {
			n++
		}
	}
	if n != 1 {
		return peer.Reject(peer.ReasonMalformed, "%d kinds in one message", n)
	}
	switch {
	case msg.Decision != nil:
		if m.com != nil && p.Role == RoleDownstreamSubmaster {
			return m.receiveContribution(ctx, p, *msg.Decision, budget)
		}
		return m.receiveDecision(ctx, p, *msg.Decision, budget)
	case msg.Revocation != nil:
		return m.receiveRevocation(ctx, p, *msg.Revocation, budget)
	case msg.Dispute != nil:
		if m.com != nil && p.Role == RoleDownstreamSubmaster {
			return m.receiveDispute(ctx, p, *msg.Dispute, budget)
		}
	case len(msg.Aggregates) > 0:
		return m.receiveAggregates(ctx, p, msg.Aggregates)
	}
	return nil
}

// receiveDecision evaluates a relayed decision for the zones of the accept policy. The checks that need no
// signature run first, then the chain is verified, then the decide lock is taken and the peer is checked again
// against the snapshot p: a peer that changed since p was read writes nothing.
func (m *Master) receiveDecision(ctx context.Context, p store.Peer, rd wire.RelayedDecision, budget *rate.Limiter) error {
	if len(rd.Origin.Payload) > peer.MaxDecisionBytes {
		return peer.Reject(peer.ReasonTooLarge, "decision %d bytes", len(rd.Origin.Payload))
	}
	var u wire.Decision
	if err := json.Unmarshal(rd.Origin.Payload, &u); err != nil {
		return peer.Reject(peer.ReasonMalformed, "decision: %v", err)
	}
	// The signed action is adopted, so it is checked here: an upstream community sends block and observe only.
	if p.Role == RoleUpstreamCommunity && u.Action != wire.Block && u.Action != wire.Observe {
		return peer.Reject(peer.ReasonAction, "upstream community sends block or observe, not %s", u.Action)
	}
	now := m.Now()
	// A version of the upstream community carries source community, and an observe version has action observe. Both
	// are checked as a block body of a peer: the other fields are the same. The source is set from the role below.
	body := u
	fromCommunity := p.Role == RoleUpstreamCommunity
	if fromCommunity {
		body.Source, body.Action = wire.Local, wire.Block
	}
	if err := peer.CheckBody(body, now, clockSkewMs); err != nil {
		return err
	}
	ap, err := peer.ParseAccept(string(p.AcceptPolicy))
	if err != nil {
		return err
	}
	switch {
	case len(ap.TargetZones) == 0:
		return peer.Reject(peer.ReasonNoTargetZone, "accept policy names no zone")
	case !ap.AllowsDecision(u.Scenarios):
		return peer.Reject(peer.ReasonScenario, "scenarios %v", u.Scenarios)
	case u.Score < ap.MinScore:
		return peer.Reject(peer.ReasonScore, "score %g", u.Score)
	}
	// Early check with the unverified origin: it only refuses and counts nothing. The check under the lock repeats it.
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
	if fromCommunity {
		// The small masters of an access master verify the community's signature themselves (ADR-0014).
		if err := m.forwardToSmall(ctx, wire.PeerMessage{Decision: &rd}); err != nil {
			return err
		}
	}
	d.Source = wire.Peer
	if fromCommunity {
		d.Source = wire.Community
	}
	relay, err := peer.EncodeRelay(rd)
	if err != nil {
		return err
	}

	m.decide.Lock()
	defer m.decide.Unlock()
	cur, err := m.st.Peer(ctx, p.MasterID)
	if err != nil {
		return err
	}
	origin, err := m.st.PeerByKeyID(ctx, rd.Origin.KeyID)
	if err != nil {
		return err
	}
	if !cur.Enabled || cur.Receive != p.Receive || !origin.Enabled {
		return peer.Reject(peer.ReasonDisabled, "peer %s or its origin changed", p.MasterID)
	}
	// A hop disabled or removed while the message waited for the lock: it would stay in the chain of the adopted block.
	ps, err := m.st.Peers(ctx)
	if err != nil {
		return err
	}
	keys := map[string]bool{}
	for _, q := range ps {
		if q.Enabled {
			keys[q.KeyID] = true
		}
	}
	if !hopsEnabled(relay, keys) {
		return peer.Reject(peer.ReasonDisabled, "a hop of decision %s is disabled or removed", d.ID)
	}
	// A revocation that came in while the message was checked: the lock makes it visible here.
	revoked, err = m.revoked(ctx, d.ID, d.Origin, now)
	if err != nil {
		return err
	}
	if revoked {
		return peer.Reject(peer.ReasonTombstone, "decision %s was revoked", d.ID)
	}
	if !peer.TrustAtLeast(peer.MinTrustLevel(cur.TrustLevel, origin.TrustLevel), ap.MinTrustLevel) {
		return peer.Reject(peer.ReasonTrust, "trust level %s", cur.TrustLevel)
	}
	// Vote weight: the lower trust of sender and origin (reference); single sources are capped.
	base := max(0, min(cur.Trust, origin.Trust))
	voter := voterKey(origin)
	originKey, senderKey := identityKey(origin), identityKey(cur)
	var rejected error
	// A source limit refusal is kept even when another zone handled the decision: it is reported to the sender.
	var sourceRefused error
	handled := false
	for _, zone := range ap.TargetZones {
		zr, err := m.zone(ctx, zone)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		pol := zr.policy.Peer
		// CheckBody bounds both times, so the difference cannot overflow.
		ttl := d.ExpiresAtMs - d.CreatedAtMs
		if ttl > int64(pol.MaxTTLSecs)*1000 || (ap.MaxTTLSecs > 0 && ttl > int64(ap.MaxTTLSecs)*1000) {
			rejected = peer.Reject(peer.ReasonTooLong, "ttl %d ms", ttl)
			continue
		}
		if reason, ok, err := m.shieldReason(ctx, zone, d.Target); err != nil {
			return err
		} else if ok {
			if shieldPenalized(reason) {
				if err := m.penalize(ctx, cur.MasterID, reason); err != nil {
					return err
				}
			}
			if hint, hinted := disputeHint(reason); fromCommunity && hinted {
				if err := m.queueAutoDispute(ctx, zone, cur.MasterID, d, hint); err != nil {
					return err
				}
			}
			rejected = peer.Reject(peer.ReasonProtected, "%s", reason)
			continue
		}
		if known, err := m.st.AdoptedDecision(ctx, zone, d.ID, d.Origin); err != nil {
			return err
		} else if known {
			// Adopted or withdrawn before: a repeat adds nothing, but a running resync must still list it.
			if err := m.stageRun(ctx, cur, d.ID); err != nil {
				return err
			}
			handled = true
			continue
		}
		allows, err := m.activeDecisions(ctx, zone, wire.Allow)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(allows, func(a wire.Decision) bool { return a.Target.Overlaps(d.Target) }) {
			if err := m.penalize(ctx, cur.MasterID, "local_allow"); err != nil {
				return err
			}
			rejected = peer.Reject(peer.ReasonProtected, "local allow")
			continue
		}
		blocks, err := m.activeDecisions(ctx, zone, wire.Block)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(blocks, func(b wire.Decision) bool { return covers(b.Target, d.Target) }) {
			// Covered by a block: nothing to adopt. A peer's decision confirms no trust, as the peer knows our blocks.
			handled = true
			continue
		}
		handled = true
		// Observe versions and receive mode observe are never enforced: they are stored as observe.
		if cur.Receive == "observe" || fromCommunity && d.Action == wire.Observe {
			obs := d
			obs.Action = wire.Observe
			if err := m.adoptLocked(ctx, zone, obs, cur, relay, "observe"); err != nil {
				if !isRejected(err) {
					return err
				}
				rejected = err
				if isSourceLimit(err) {
					sourceRefused = err
				}
			}
			continue
		}
		// A community block counts alone only where the zone says so; otherwise it is one vote of the peer quorum.
		if fromCommunity && countsAsCommunityQuorum(pol, rd, d, cur, origin) {
			if err := m.adoptLocked(ctx, zone, d, cur, relay, "community_counts_as_quorum"); err != nil {
				if !isRejected(err) {
					return err
				}
				rejected = err
				if isSourceLimit(err) {
					sourceRefused = err
				}
			}
			continue
		}
		if err := m.sourceAllows(ctx, cur.MasterID, zone, d, now); err != nil {
			if !isRejected(err) {
				return err
			}
			rejected = err
			if isSourceLimit(err) {
				sourceRefused = err
			}
			continue
		}
		weight := base
		if d.SingleSource {
			weight = min(weight, pol.SingleSourceWeight)
		}
		target := netset.Normalize(d.Target)
		rep := store.Report{Zone: zone, Target: target, Voter: voter, ID: d.ID, Origin: origin.MasterID,
			Sender: cur.MasterID, OriginKey: originKey, SenderKey: senderKey, Weight: weight, Single: d.SingleSource,
			ExpiresMs: d.ExpiresAtMs, SeenMs: now, Relay: relay}
		if err := m.st.AddReport(ctx, rep, now-peerWindow(pol), reportLimits(pol)); err != nil {
			if errors.Is(err, store.ErrReportLimit) {
				rejected = peer.Reject(peer.ReasonSenderLimit, "votes of %s at the zone limit", cur.MasterID)
				continue
			}
			return err
		}
		reports, err := m.st.Reports(ctx, zone, target, now, now-peerWindow(pol))
		if err != nil {
			return err
		}
		if reports, err = m.countedVotes(ctx, reports); err != nil {
			return err
		}
		lead, ok := peerVerdict(reports, pol)
		if !ok {
			continue
		}
		if err := m.adoptVote(ctx, zone, lead); err != nil {
			if !isRejected(err) {
				return err
			}
			rejected = err
			if isSourceLimit(err) {
				sourceRefused = err
			}
		}
	}
	if sourceRefused != nil {
		return sourceRefused
	}
	if !handled && rejected != nil {
		return rejected
	}
	return nil
}

// adoptVote adopts the decision of the lead vote of a quorum with its signed chain, then clears the votes of the
// target: the quorum is spent (reference quorum.rs). The decision keeps the expiry its origin signed. The caller
// holds the decide lock.
func (m *Master) adoptVote(ctx context.Context, zone string, lead store.Report) error {
	var rd wire.RelayedDecision
	if err := json.Unmarshal(lead.Relay, &rd); err != nil {
		return err
	}
	var d wire.Decision
	if err := json.Unmarshal(rd.Origin.Payload, &d); err != nil {
		return err
	}
	from, err := m.st.Peer(ctx, lead.Sender)
	if errors.Is(err, store.ErrNotFound) {
		return peer.Reject(peer.ReasonDisabled, "peer %s of the lead vote is gone", lead.Sender)
	}
	if err != nil {
		return err
	}
	if !from.Enabled || from.Receive != "apply" {
		return peer.Reject(peer.ReasonDisabled, "peer %s no longer applies", from.MasterID)
	}
	// A lead vote of the upstream community is a community decision, as receiveDecision stores it.
	d.Source = wire.Peer
	if from.Role == RoleUpstreamCommunity {
		d.Source = wire.Community
	}
	if err := m.adoptLocked(ctx, zone, d, from, lead.Relay, "peer_quorum"); err != nil {
		return err
	}
	return m.st.ClearReports(ctx, zone, lead.Target)
}

// countsAsCommunityQuorum reports whether a community block counts alone in the zone (reference federation.rs): the
// zone sets community_counts_as_quorum, the sender is the origin and relays without hops, the block is not a single
// source, and the trust of the sender reaches t_peer. The caller has checked the role of the sender.
func countsAsCommunityQuorum(pol scoring.PeerPolicy, rd wire.RelayedDecision, d wire.Decision, sender, origin store.Peer) bool {
	return pol.CommunityCountsAsQuorum && d.Action == wire.Block && len(rd.Hops) == 0 &&
		origin.MasterID == sender.MasterID && !d.SingleSource && sender.Trust >= pol.TPeer
}

// adoptLocked stores a decision adopted from a peer as the next version of the zone, with its chain. The caller
// holds the decide lock and has checked the peer. It refuses the decision if a local allow overlaps it or a
// protection applies now, and it applies the source limits. quorum is the reason of the adoption, for the audit.
func (m *Master) adoptLocked(ctx context.Context, zone string, d wire.Decision, from store.Peer, relay []byte,
	quorum string) error {
	allows, err := m.activeDecisions(ctx, zone, wire.Allow)
	if err != nil {
		return err
	}
	for _, a := range allows {
		if a.Target.Overlaps(d.Target) {
			return peer.Reject(peer.ReasonProtected, "local allow %s", a.Target)
		}
	}
	if reason, ok, err := m.shieldReason(ctx, zone, d.Target); err != nil {
		return err
	} else if ok {
		return peer.Reject(peer.ReasonProtected, "%s", reason)
	}
	if err := m.sourceAllows(ctx, from.MasterID, zone, d, m.Now()); err != nil {
		return err
	}
	audit := m.audit("peer:"+from.MasterID, "decision.adopt", zone+"/"+d.Target.String(), map[string]any{
		"decision_id": d.ID, "origin": d.Origin, "from": from.MasterID, "action": d.Action, "quorum": quorum,
	})
	stored, err := m.st.AdoptPeerDecision(ctx, zone, d, from.MasterID, relay, *audit)
	if err != nil {
		return err
	}
	if err := m.stageRun(ctx, from, d.ID); err != nil {
		return err
	}
	if stored {
		m.fed.countAdopted(from.MasterID, m.Now())
		m.countBlocks(zone, d)
		m.countPeer("decisions_adopted", from.MasterID, 1)
		m.notify(zone)
		m.fed.adopted.Inc(zone)
	}
	return nil
}

// stageRun marks a decision that the peer delivers while its resync run is active, so the end of the run does not
// withdraw it: the run lists the peer's decisions as they were when its listing ran, and a decision created later
// reaches us through the outbox instead.
func (m *Master) stageRun(ctx context.Context, from store.Peer, id string) error {
	if from.RxRun == "" {
		return nil
	}
	return m.st.StageResync(ctx, from.MasterID, []string{id})
}

// receiveRevocation withdraws the decisions of the origin that it revokes. The steps run in this order, each
// repeatable: votes, tombstone, then the withdrawal of each decision, which forwards the revocation in the same
// transaction that removes it (ADR-0023). A failed step returns an error and the batch comes again.
func (m *Master) receiveRevocation(ctx context.Context, p store.Peer, rs wire.Signed, budget *rate.Limiter) error {
	if len(rs.Payload) > peer.MaxRevocationBytes {
		return peer.Reject(peer.ReasonTooLarge, "revocation %d bytes", len(rs.Payload))
	}
	pins, err := m.pins(ctx)
	if err != nil {
		return err
	}
	pin, ok := pins[rs.KeyID]
	if !ok {
		return peer.Reject(peer.ReasonUnknownOrigin, "revocation key %.16s", rs.KeyID)
	}
	if !budget.Allow() {
		return peer.ErrBudget
	}
	var rev wire.Revocation
	if err := (sign.KeySet{rs.KeyID: pin.Key}).Verify(sign.ContextRevocation, rs, peer.MaxRevocationBytes, &rev); err != nil {
		return peer.Reject(peer.ReasonBadSignature, "revocation: %v", err)
	}
	if rev.Origin != pin.Master {
		return peer.Reject(peer.ReasonKeyMismatch, "revocation of %s signed by %s", rev.Origin, pin.Master)
	}
	if m.com != nil && p.Role == RoleDownstreamSubmaster {
		if err := m.communityRevoke(rev.Origin, rev.DecisionID); err != nil {
			return err
		}
	}
	if p.Role == RoleUpstreamCommunity {
		if err := m.forwardToSmall(ctx, wire.PeerMessage{Revocation: &rs}); err != nil {
			return err
		}
	}
	// The decide lock covers the look-up, the tombstone and the withdrawal, so a decision of the origin cannot be
	// adopted in between and survive the revocation.
	m.decide.Lock()
	defer m.decide.Unlock()
	ds, err := m.st.ActiveByID(ctx, rev.DecisionID)
	if errors.Is(err, store.ErrInvalid) {
		return peer.Reject(peer.ReasonMalformed, "decision id %q", rev.DecisionID)
	}
	if err != nil {
		return err
	}
	// The votes go first: they must not count any more, even if the tombstone is refused at its limit.
	if _, err := m.st.DeleteReports(ctx, rev.Origin, rev.DecisionID); err != nil {
		return err
	}
	known, err := m.st.KnownDecision(ctx, rev.Origin, rev.DecisionID)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(rs)
	if err != nil {
		return err
	}
	until, err := m.maxPeerTTLms(ctx)
	if err != nil {
		return err
	}
	now := m.Now()
	// An old revocation of a decision we do not know can only fill the pending tombstones: refuse it, without a fault.
	// The bound is compared, not subtracted from rev.RevokedAtMs, which the peer controls and may make overflow.
	if !known && rev.RevokedAtMs < now-until-clockSkewMs {
		return peer.Reject(peer.ReasonExpired, "revocation of %s from %d is older than the longest TTL", rev.DecisionID, rev.RevokedAtMs)
	}
	tomb := store.Tombstone{Revocation: raw, UntilMs: now + until, Sender: p.MasterID, Pending: !known}
	// Pending tombstones are capped at the votes per sender: that bounds the disk a peer can fill with unseen IDs.
	err = m.st.PutTombstone(ctx, rev.DecisionID, rev.Origin, tomb, now, reportPerSender)
	if errors.Is(err, store.ErrTombstoneLimit) {
		return peer.Reject(peer.ReasonSenderLimit, "pending revocations of %s or %s at the limit", rev.Origin, p.MasterID)
	}
	if err != nil {
		return err
	}
	for _, d := range ds {
		if d.Origin != rev.Origin {
			continue
		}
		if err := m.withdrawLocked(ctx, d.Zone, d.ID, true, false, p.MasterID, "revoked by "+p.MasterID); err != nil {
			return err
		}
	}
	return nil
}

// revoked reports whether the origin revoked the decision ID and the tombstone still holds at nowMs.
func (m *Master) revoked(ctx context.Context, id, origin string, nowMs int64) (bool, error) {
	t, ok, err := m.st.Tombstone(ctx, id, origin)
	return ok && t.UntilMs > nowMs, err
}

// reportLimits are the vote limits of a zone: no sender or voter may hold more than the zone's entries.
func reportLimits(pol scoring.PeerPolicy) store.ReportLimits {
	return store.ReportLimits{PerSender: reportPerSender, PerVoter: reportPerVoter, MaxEntries: pol.MaxEntries}
}

// isRejected reports whether err is a deterministic refusal of a message.
func isRejected(err error) bool {
	var rej *peer.Rejected
	return errors.As(err, &rej)
}

// isSourceLimit reports whether err refuses a decision over the source limits of its sender.
func isSourceLimit(err error) bool {
	var rej *peer.Rejected
	return errors.As(err, &rej) && rej.Reason == peer.ReasonSourceLimit
}

// withdrawLocked removes an active decision of a zone, under the decide lock. With forward, the removal goes to the
// peers. With relayed, the peer that delivered the decision caused the removal (see WithdrawPeerDecision).
func (m *Master) withdrawLocked(ctx context.Context, zone, id string, forward, relayed bool, peer, reason string) error {
	audit := m.audit("system", "decision.withdraw", zone+"/"+id, map[string]any{"decision_id": id, "reason": reason})
	done, err := m.st.WithdrawPeerDecision(ctx, zone, id, forward, relayed, m.Now(), *audit)
	if err != nil {
		return err
	}
	if done {
		m.notify(zone)
		m.fed.withdrawn.Inc(zone)
		m.countPeer("decisions_withdrawn", peer, 1)
	}
	return nil
}

// maxPeerTTLms is the longest lifetime a peer decision may have in any zone; tombstones last that long.
func (m *Master) maxPeerTTLms(ctx context.Context) (int64, error) {
	zs, err := m.st.Zones(ctx)
	if err != nil {
		return 0, err
	}
	longest := uint64(24 * 3600)
	for _, z := range zs {
		pol, err := scoring.ParsePolicy(z.Policy)
		if err != nil {
			return 0, fmt.Errorf("zone %s policy: %w", z.ID, err)
		}
		longest = max(longest, pol.Peer.MaxTTLSecs)
	}
	return int64(longest) * 1000, nil
}

// receiveAggregates keeps the counts of a peer per target for the external score. Aggregates are used only when
// the accept policy allows them and the peer is applied; they are not signed, so they weigh by the peer's trust
// and are capped by the zone policy.
func (m *Master) receiveAggregates(ctx context.Context, p store.Peer, aggs []wire.Aggregate) error {
	// The access master's aggregates are unsigned and an honest one sends none: they are ignored, not refused, so the
	// link is not penalised and its scores do not change (ADR-0014).
	if m.isLink(p.MasterID) {
		return nil
	}
	ap, err := peer.ParseAccept(string(p.AcceptPolicy))
	if err != nil {
		return err
	}
	if !ap.AcceptAggregates || p.Receive != "apply" {
		return nil
	}
	if len(aggs) > aggregateBatchMax {
		return peer.Reject(peer.ReasonTooManyEntries, "%d aggregates", len(aggs))
	}
	for _, a := range aggs {
		if !a.Target.IsValid() || a.Target != a.Target.Masked() || a.Count < 0 || a.Clients < 0 {
			return peer.Reject(peer.ReasonMalformed, "aggregate of %s", a.Target)
		}
	}
	// A disable clears the aggregates of the peer under the decide lock. The row is read under the same lock, so a
	// batch checked against the row from before the disable writes nothing after the disable has returned.
	m.decide.Lock()
	defer m.decide.Unlock()
	cur, err := m.st.Peer(ctx, p.MasterID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !cur.Enabled || cur.Receive != "apply" {
		return nil
	}
	now := m.Now()
	f := m.fed
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.aggregateRoom(p.MasterID, ap.TargetZones, aggs, now) {
		return peer.Reject(peer.ReasonSenderLimit, "aggregates of %s at the memory limit", p.MasterID)
	}
	for _, zone := range ap.TargetZones {
		if f.agg[zone] == nil {
			f.agg[zone] = map[netip.Prefix]map[string]aggEntry{}
		}
		for _, a := range aggs {
			if f.agg[zone][a.Target] == nil {
				f.agg[zone][a.Target] = map[string]aggEntry{}
			}
			f.agg[zone][a.Target][p.MasterID] = aggEntry{count: a.Count, trust: cur.Trust, expires: now + aggregateTTLMs}
		}
	}
	return nil
}
