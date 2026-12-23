package community

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"

	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// HandleDispute evaluates a verified dispute of a sub-master. Automatic disputes are hints: they are stored and
// shown, but pause nothing, count toward no quorum and cost no trust. Manual disputes pause the decision; a
// dispute quorum withdraws it, or marks it for review if it is already confirmed.
func (c *Consensus) HandleDispute(ctx context.Context, d Dispute) (Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if !validTarget(d.Target) || reasonTooLong(d.Reason) {
		return Result{Outcome: OutcomeInvalid}, nil
	}
	sender, err := c.st.Peer(ctx, d.Sender)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !sender.Enabled) {
		return Result{Outcome: OutcomePeerRemoved}, nil
	}
	if err != nil {
		return Result{}, fmt.Errorf("dispute sender: %w", err)
	}
	switch {
	case sender.Receive == "none":
		return Result{Outcome: OutcomeReceiveNone}, nil
	case sender.Role != "downstream_submaster":
		return Result{Outcome: OutcomeNotSubmaster}, nil
	case sender.Receive != "apply":
		return Result{Outcome: OutcomeReceiveObserve}, nil
	case sender.OperatorID == "":
		return Result{Outcome: OutcomeNoOperator}, nil
	case sender.Trust < c.cfg.DisputeMinTrust:
		// Too little trust: the dispute may not pause anything and does not count.
		return Result{Outcome: OutcomeDisputeLowTrust}, nil
	case d.Origin != d.Sender:
		return Result{Outcome: OutcomeWrongSender}, nil
	}
	operator := sender.OperatorID
	if !c.chargeDispute(operator, d.Automatic, now) {
		res := Result{Outcome: OutcomeDisputeRateLimited}
		reason := "dispute_rate_limited"
		if d.Automatic {
			reason += "_automatic"
		}
		if c.auditDue(d.Sender, reason, now) {
			if err := c.audit(ctx, "community.dispute_rate_limited", d.Target.String(), map[string]any{
				"operator": operator, "automatic": d.Automatic,
			}); err != nil {
				return Result{}, err
			}
		}
		return res, nil
	}
	// Every attempt past this point costs budget, except a duplicate (refunded below).
	rec, err := c.st.CommunityDecisionByWireID(ctx, d.DecisionID)
	if errors.Is(err, store.ErrNotFound) {
		return Result{Outcome: OutcomeUnknownDecision}, nil
	}
	if err != nil {
		return Result{}, err
	}
	if rec.State == store.CommunityWithdrawn {
		return Result{Outcome: OutcomeWithdrawn}, nil
	}
	if !(rec.Target.Bits() <= d.Target.Bits() && overlaps(rec.Target, d.Target)) {
		return Result{Outcome: OutcomeTargetMismatch}, nil
	}
	events, err := c.st.CommunityEvents(ctx, rec.ID)
	if err != nil {
		return Result{}, err
	}
	for _, e := range events {
		if e.Kind == store.CommunityDispute && e.OperatorID == operator && e.Automatic == d.Automatic {
			c.refundDispute(operator, d.Automatic)
			return Result{Outcome: OutcomeDuplicate}, nil
		}
	}
	kind := store.CommunityObserve
	if bytes.Equal(d.DecisionID, rec.BlockID) {
		kind = store.CommunityBlock
	}
	deliveries, err := c.st.CommunityDeliveries(ctx, rec.ID)
	if err != nil {
		return Result{}, err
	}
	if !hasDelivery(deliveries, d.Sender, kind) {
		// Only those who have demonstrably received exactly this version may dispute.
		return Result{Outcome: OutcomeNotDelivered}, nil
	}
	weight := math.Min(math.Max(sender.Trust, 0), c.cfg.MaxWeightPerVote)
	reason := sanitize(d.Reason)
	ev := store.CommunityEvent{
		DecisionID: rec.ID, Kind: store.CommunityDispute, OperatorID: operator, PeerID: d.Sender,
		AtMs: now, Reason: reason, Weight: weight, Automatic: d.Automatic,
		Keys: []string{identityKey(operator, d.Sender)},
	}
	disputeAudit, err := c.event("community.dispute", rec.Target.String(), map[string]any{
		"decision_id": hex.EncodeToString(d.DecisionID), "operator": operator, "peer": d.Sender,
		"reason": reason, "automatic": d.Automatic,
	})
	if err != nil {
		return Result{}, err
	}
	if d.Automatic {
		added, _, err := c.st.RecordCommunityDispute(ctx, ev, store.CommunityPause{}, false, 0,
			[]store.AuditEvent{disputeAudit})
		if err != nil {
			return Result{}, err
		}
		if !added {
			c.refundDispute(operator, d.Automatic)
			return Result{Outcome: OutcomeDuplicate}, nil
		}
		return Result{Outcome: OutcomeHint}, nil
	}
	ops, sum := manualDisputes(events)
	ops[operator] = true
	sum += weight
	quorum := len(ops) >= c.cfg.KDispute && sum >= c.cfg.TDispute
	pause := store.CommunityPause{
		UntilMs: now + c.cfg.DisputePause.Milliseconds(), MaxMs: c.cfg.DisputePauseMax.Milliseconds(),
	}
	if quorum && rec.ConfirmedAtMs != 0 {
		// Confirmed decisions are not withdrawn automatically; an admin decides.
		audits := []store.AuditEvent{disputeAudit}
		if !rec.ReviewNeeded {
			review, err := c.event("community.dispute_review", rec.Target.String(), map[string]any{
				"decision_id": hex.EncodeToString(rec.ObserveID), "disputing_operators": len(ops),
			})
			if err != nil {
				return Result{}, err
			}
			audits = append(audits, review)
		}
		added, penalties, err := c.st.RecordCommunityDispute(ctx, ev, pause, !rec.ReviewNeeded, c.cfg.TrustPenalty,
			audits)
		if err != nil {
			return Result{}, err
		}
		if !added {
			c.refundDispute(operator, d.Automatic)
			return Result{Outcome: OutcomeDuplicate}, nil
		}
		return Result{Outcome: OutcomeReviewNeeded, Trust: trustEffects(penalties)}, nil
	}
	if quorum {
		var res Result
		if err := c.withdraw(ctx, rec, ReasonDisputeQuorum, now, &res, c.contributorPenalties(rec, now)); err != nil {
			return Result{}, err
		}
		// The dispute is recorded after the withdrawal: a crash in between loses only the record, never the
		// withdrawal that the quorum requires.
		if _, _, err := c.st.RecordCommunityDispute(ctx, ev, store.CommunityPause{}, false, 0,
			[]store.AuditEvent{disputeAudit}); err != nil {
			return Result{}, err
		}
		res.Outcome = OutcomeWithdrawn
		return res, nil
	}
	added, penalties, err := c.st.RecordCommunityDispute(ctx, ev, pause, false, c.cfg.TrustPenalty,
		[]store.AuditEvent{disputeAudit})
	if err != nil {
		return Result{}, err
	}
	if !added {
		c.refundDispute(operator, d.Automatic)
		return Result{Outcome: OutcomeDuplicate}, nil
	}
	return Result{Outcome: OutcomePaused, Trust: trustEffects(penalties)}, nil
}

// manualDisputes returns the operators and the summed weight of the manual disputes.
func manualDisputes(events []store.CommunityEvent) (map[string]bool, float64) {
	ops := make(map[string]bool)
	sum := 0.0
	for _, e := range events {
		if e.Kind == store.CommunityDispute && !e.Automatic {
			ops[e.OperatorID] = true
			sum += e.Weight
		}
	}
	return ops, sum
}

func hasDelivery(ds []store.CommunityDelivery, peer, kind string) bool {
	for _, d := range ds {
		if d.PeerID == peer && d.Kind == kind {
			return true
		}
	}
	return false
}

// chargeDispute takes one attempt from the hourly budget of the operator; automatic and manual disputes have
// separate budgets. It reports false, without charging, when the budget is used up.
func (c *Consensus) chargeDispute(operator string, automatic bool, now int64) bool {
	k := budgetKey{operator, automatic}
	since := now - hourMs
	kept := make([]int64, 0, len(c.budget[k])+1)
	for _, t := range c.budget[k] {
		if t > since {
			kept = append(kept, t)
		}
	}
	if len(kept) >= c.cfg.DisputeMaxPerHour {
		c.budget[k] = kept
		return false
	}
	c.budget[k] = append(kept, now)
	return true
}

// refundDispute returns the attempt of a duplicate, so that repeating a dispute does not use up the budget.
func (c *Consensus) refundDispute(operator string, automatic bool) {
	k := budgetKey{operator, automatic}
	if n := len(c.budget[k]); n > 0 {
		c.budget[k] = c.budget[k][:n-1]
	}
}

// withdraw withdraws a decision. The state, the signed revocations of its versions and the trust penalties are
// one store transaction with the audit event; the revocations also go to all peers now (res).
func (c *Consensus) withdraw(ctx context.Context, rec store.CommunityDecision, reason string, now int64,
	res *Result, penalties []store.TrustPenalty) error {
	ids := [][]byte{rec.ObserveID}
	if rec.PromotedAtMs != 0 {
		ids = append(ids, rec.BlockID)
	}
	var revs []wire.Signed
	for _, id := range ids {
		signed, err := c.key.Sign(sign.ContextRevocation, wire.Revocation{
			DecisionID: hex.EncodeToString(id), Origin: c.masterID, RevokedAtMs: now, Reason: reason,
		})
		if err != nil {
			return fmt.Errorf("sign revocation: %w", err)
		}
		revs = append(revs, signed)
	}
	raw, err := json.Marshal(revs)
	if err != nil {
		return err
	}
	audit, err := c.event("community.decision_withdrawn", rec.Target.String(), map[string]any{
		"decision_id": hex.EncodeToString(rec.ObserveID), "reason": reason,
	})
	if err != nil {
		return err
	}
	ok, err := c.st.WithdrawCommunityDecision(ctx, rec.ID, now, reason, raw, penalties,
		[]store.AuditEvent{audit})
	if err != nil || !ok {
		return err
	}
	res.Revocations = append(res.Revocations, revs...)
	res.Withdrawn = append(res.Withdrawn, rec.ID)
	res.Trust = append(res.Trust, trustEffects(penalties)...)
	return nil
}

// contributorPenalties lists the trust penalties for the sub-masters that voted for a withdrawn decision
// (throttled per sub-master). A relayed vote penalizes nobody: only the origin of a vote is accountable (ADR-0022).
func (c *Consensus) contributorPenalties(rec store.CommunityDecision, now int64) []store.TrustPenalty {
	if !c.cfg.PenalizeContributorsOnWithdraw {
		return nil
	}
	seen := make(map[string]bool)
	var peers []string
	for _, v := range rec.Votes {
		if v.Sender != v.Origin {
			continue
		}
		if !seen[v.Sender] {
			seen[v.Sender] = true
			peers = append(peers, v.Sender)
		}
	}
	sort.Strings(peers)
	var out []store.TrustPenalty
	for _, p := range peers {
		if c.penaltyDue(p, now) {
			out = append(out, store.TrustPenalty{Peer: p, Amount: c.cfg.TrustPenalty, Reason: "withdrawn_decision"})
		}
	}
	return out
}

// RevokeReport removes the candidate contributions of one of origin's decisions. Only origin itself may revoke
// its reports: by is the authenticated sender of the revocation.
func (c *Consensus) RevokeReport(by, origin string, decisionID []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if by != origin {
		return 0, ErrNotOrigin
	}
	return c.cand.revoke(origin, decisionID), nil
}

// PurgePeer removes the candidate contributions that came via a removed sub-master or originate from it.
func (c *Consensus) PurgePeer(peer string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cand.purgePeer(peer)
}
