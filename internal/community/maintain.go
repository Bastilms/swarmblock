package community

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Maintain runs the periodic steps: it withdraws decisions whose votes no longer reach the quorum or that became
// protected (canary and distributed alike, without trust deduction), promotes canary decisions after their
// observation period (unless paused or without a canary peer), drops expired candidates and prunes the old
// decisions. Callers send the revocations and promoted versions; the trust effects are already applied.
func (c *Consensus) Maintain(ctx context.Context) (Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	var res Result
	// Only the fields that the steps need: the signed versions are not loaded here.
	active, err := c.st.ActiveCommunityDecisions(ctx, now)
	if err != nil {
		return Result{}, err
	}
	for _, rec := range active {
		broken, err := c.votesBroken(ctx, rec)
		if err != nil {
			return Result{}, err
		}
		if broken {
			if err := c.withdraw(ctx, rec, ReasonSubmasterRemoved, now, &res, nil); err != nil {
				return Result{}, err
			}
		}
	}
	for _, rec := range active {
		if res.withdrew(rec.ID) {
			continue
		}
		// ADR-0016: a protection applies to existing blocks too; the block goes without trust deduction.
		if reason := c.protect(rec.Target); reason != "" {
			if err := c.withdraw(ctx, rec, reason, now, &res, nil); err != nil {
				return Result{}, err
			}
			continue
		}
		if rec.State != store.CommunityCanary || now < rec.CanaryUntilMs || now < rec.PausedUntilMs {
			continue
		}
		if rec.ExpiresAtMs <= now+1000 {
			continue
		}
		if c.cfg.CanaryRequired {
			ok, err := c.canaryObserved(ctx, rec, now)
			if err != nil {
				return Result{}, err
			}
			if !ok {
				res.Waiting = append(res.Waiting, rec.ID)
				continue
			}
		}
		if err := c.promote(ctx, rec, now, &res); err != nil {
			return Result{}, err
		}
	}
	c.cand.prune(now, c.cfg.Window.Milliseconds())
	// Withdrawn decisions stay until the cooldown and their revocations are over, and at least the retention.
	retention := max(c.cfg.DecisionRetention, c.cfg.WithdrawCooldown).Milliseconds()
	if _, err := c.st.PruneCommunityDecisions(ctx, now-retention, now); err != nil {
		return Result{}, fmt.Errorf("prune community decisions: %w", err)
	}
	return res, nil
}

// votesBroken reports whether the votes that still stand no longer reach the quorum. A vote stands while its
// sender is enabled, a sub-master with receive_mode = apply, and its origin is not disabled. Votes that share an
// identity key count as one, as when the decision was created.
func (c *Consensus) votesBroken(ctx context.Context, rec store.CommunityDecision) (bool, error) {
	if len(rec.Votes) == 0 {
		return false, nil
	}
	var standing []member
	for _, v := range rec.Votes {
		ok, err := c.voteStands(ctx, v)
		if err != nil {
			return false, err
		}
		if ok {
			standing = append(standing, member{keys: v.Keys, weight: v.Weight, strong: v.Strong})
		}
	}
	strong, sum := tally(independentGroups(standing))
	return strong < c.cfg.K || sum < c.cfg.T, nil
}

func (c *Consensus) voteStands(ctx context.Context, v store.CommunityVote) (bool, error) {
	s, err := c.st.Peer(ctx, v.Sender)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("vote sender: %w", err)
	}
	if !s.Enabled || s.Role != "downstream_submaster" || s.Receive != "apply" {
		return false, nil
	}
	o, err := c.st.Peer(ctx, v.Origin)
	if errors.Is(err, store.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("vote origin: %w", err)
	}
	return o.Enabled, nil
}

// canaryObserved reports whether the observation period has passed: counted from the first delivery of the
// observe version to an enabled canary sub-master.
func (c *Consensus) canaryObserved(ctx context.Context, rec store.CommunityDecision, now int64) (bool, error) {
	ds, err := c.st.CommunityDeliveries(ctx, rec.ID)
	if err != nil {
		return false, err
	}
	var first int64
	for _, d := range ds {
		if d.Kind != store.CommunityObserve {
			continue
		}
		p, err := c.st.Peer(ctx, d.PeerID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("canary peer: %w", err)
		}
		if p.Enabled && p.Canary && p.Role == "downstream_submaster" && (first == 0 || d.AtMs < first) {
			first = d.AtMs
		}
	}
	return first != 0 && now >= first+c.cfg.CanaryPeriod.Milliseconds(), nil
}

// promote moves a canary decision to distributed with its block version, signed by this master. The state and
// the signed block are one transaction with the audit event.
func (c *Consensus) promote(ctx context.Context, rec store.CommunityDecision, now int64, res *Result) error {
	body := wire.Decision{
		ID: hex.EncodeToString(rec.BlockID), Target: rec.Target, Action: blockAction, Source: wire.Community,
		Shareable: true, Score: rec.Score, Confidence: rec.Confidence, Scenarios: rec.Scenarios,
		CreatedAtMs: now, ExpiresAtMs: rec.ExpiresAtMs, Origin: c.masterID,
	}
	signed, err := c.key.Sign(sign.ContextDecision, body)
	if err != nil {
		return fmt.Errorf("sign block: %w", err)
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		return err
	}
	audit, err := c.event("community.decision_promoted", rec.Target.String(), map[string]any{
		"decision_id": hex.EncodeToString(rec.BlockID),
	})
	if err != nil {
		return err
	}
	ok, err := c.st.PromoteCommunityDecision(ctx, rec.ID, now, raw, audit)
	if err != nil || !ok {
		return err
	}
	res.Promoted = append(res.Promoted, rec.ID)
	return nil
}

// Dispatch returns the version of a decision that a sub-master may receive now: the observe version only for
// a canary sub-master during the canary stage, the block version for all after promotion. Nothing is sent
// while paused, expired or protected. The caller sends it and then calls RecordDelivery. Only the version that
// is sent is loaded.
func (c *Consensus) Dispatch(ctx context.Context, rec store.CommunityDecision, canarySubmaster bool) (kind string,
	signed json.RawMessage, ok bool, err error) {
	now := c.now()
	if now < rec.PausedUntilMs || rec.ExpiresAtMs <= now || c.protect(rec.Target) != "" {
		return "", nil, false, nil
	}
	switch {
	case rec.State == store.CommunityCanary && canarySubmaster:
		kind = KindObserve
	case rec.State == store.CommunityDistributed:
		kind = KindBlock
	default:
		return "", nil, false, nil
	}
	signed, err = c.st.CommunitySignedVersion(ctx, rec.ID, kind)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil, false, nil
	}
	if err != nil {
		return "", nil, false, err
	}
	return kind, signed, true, nil
}

// RecordDelivery records that a version of a decision reached a sub-master. Only the first delivery counts.
func (c *Consensus) RecordDelivery(ctx context.Context, decisionID int64, peer, kind string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st.RecordCommunityDelivery(ctx, decisionID, peer, kind, c.now())
}

// PendingRevocations returns the signed revocations that are still relevant: those of withdrawn decisions until
// their original expiry. The sender delivers them, also after a restart.
func (c *Consensus) PendingRevocations(ctx context.Context) ([]wire.Signed, error) {
	raws, err := c.st.PendingCommunityRevocations(ctx, c.now())
	if err != nil {
		return nil, err
	}
	var out []wire.Signed
	for _, raw := range raws {
		var revs []wire.Signed
		if err := json.Unmarshal(raw, &revs); err != nil {
			return nil, fmt.Errorf("stored revocations: %w", err)
		}
		out = append(out, revs...)
	}
	return out, nil
}

// WithdrawByAdmin withdraws an active decision without trust deduction for its contributors. false if no active
// decision has the ID.
func (c *Consensus) WithdrawByAdmin(ctx context.Context, id int64) (Result, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	rec, err := c.st.CommunityDecision(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return Result{}, false, nil
	}
	if err != nil {
		return Result{}, false, err
	}
	if rec.State == store.CommunityWithdrawn || rec.ExpiresAtMs <= now {
		return Result{}, false, nil
	}
	var res Result
	if err := c.withdraw(ctx, rec, ReasonAdminWithdraw, now, &res, nil); err != nil {
		return Result{}, false, err
	}
	return res, res.withdrew(rec.ID), nil
}
