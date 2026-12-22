package master

import (
	"context"
	"encoding/hex"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// CommunityView is GET /api/v1/community: the open candidates and the active community decisions. Withdrawn
// decisions are not listed: the store keeps them for the revocations, but has no query for the history yet.
type CommunityView struct {
	Enabled    bool                     `json:"enabled"`
	Candidates []CommunityCandidateView `json:"candidates"`
	Decisions  []CommunityDecisionView  `json:"decisions"`
}

// CommunityCandidateView is an open target: its independent votes and their summed weight.
type CommunityCandidateView struct {
	Target string  `json:"target"`
	Voters int     `json:"voters"`
	Weight float64 `json:"weight"`
}

// CommunityDecisionView is one community decision. Times are Unix milliseconds; 0 means not set.
type CommunityDecisionView struct {
	ObserveID     string                 `json:"observe_id"`
	BlockID       string                 `json:"block_id"`
	Target        string                 `json:"target"`
	State         string                 `json:"state"`
	Score         float64                `json:"score"`
	Confidence    float64                `json:"confidence"`
	Scenarios     []string               `json:"scenarios"`
	Contributors  []string               `json:"contributors"`
	CreatedAtMs   int64                  `json:"created_at_ms"`
	CanaryUntilMs int64                  `json:"canary_until_ms"`
	PromotedAtMs  int64                  `json:"promoted_at_ms"`
	ExpiresAtMs   int64                  `json:"expires_at_ms"`
	DisputedAtMs  int64                  `json:"disputed_at_ms"`
	PausedUntilMs int64                  `json:"paused_until_ms"`
	ConfirmedAtMs int64                  `json:"confirmed_at_ms"`
	Confirmations int                    `json:"confirmations"`
	ReviewNeeded  bool                   `json:"review_needed"`
	Disputes      []CommunityDisputeView `json:"disputes"`
}

// CommunityDisputeView is a dispute of a decision; automatic disputes are hints and count toward no quorum.
type CommunityDisputeView struct {
	OperatorID string  `json:"operator_id"`
	PeerID     string  `json:"peer_id"`
	AtMs       int64   `json:"at_ms"`
	Reason     string  `json:"reason"`
	Weight     float64 `json:"weight"`
	Penalized  bool    `json:"penalized"`
	Automatic  bool    `json:"automatic"`
}

// CommunityStatus returns the community view for a viewer. A master that is not a community master has no
// candidates and no decisions.
func (m *Master) CommunityStatus(ctx context.Context, actor Actor) (CommunityView, error) {
	if err := actor.require(store.RoleViewer); err != nil {
		return CommunityView{}, err
	}
	v := CommunityView{Candidates: []CommunityCandidateView{}, Decisions: []CommunityDecisionView{}}
	if m.com == nil {
		return v, nil
	}
	v.Enabled = true
	for _, c := range m.com.Candidates() {
		v.Candidates = append(v.Candidates, CommunityCandidateView{Target: c.Target.String(), Voters: c.Voters,
			Weight: c.Weight})
	}
	active, err := m.st.ActiveCommunityDecisions(ctx, m.Now())
	if err != nil {
		return CommunityView{}, err
	}
	for _, rec := range active {
		events, err := m.st.CommunityEvents(ctx, rec.ID)
		if err != nil {
			return CommunityView{}, err
		}
		d := CommunityDecisionView{
			ObserveID: hex.EncodeToString(rec.ObserveID), BlockID: hex.EncodeToString(rec.BlockID),
			Target: rec.Target.String(), State: string(rec.State), Score: rec.Score, Confidence: rec.Confidence,
			Scenarios: rec.Scenarios, Contributors: contributorsOf(rec), CreatedAtMs: rec.CreatedAtMs,
			CanaryUntilMs: rec.CanaryUntilMs, PromotedAtMs: rec.PromotedAtMs, ExpiresAtMs: rec.ExpiresAtMs,
			DisputedAtMs: rec.DisputedAtMs, PausedUntilMs: rec.PausedUntilMs, ConfirmedAtMs: rec.ConfirmedAtMs,
			ReviewNeeded: rec.ReviewNeeded, Disputes: []CommunityDisputeView{},
		}
		for _, e := range events {
			switch e.Kind {
			case store.CommunityDispute:
				d.Disputes = append(d.Disputes, CommunityDisputeView{OperatorID: e.OperatorID, PeerID: e.PeerID,
					AtMs: e.AtMs, Reason: e.Reason, Weight: e.Weight, Penalized: e.Penalized, Automatic: e.Automatic})
			case store.CommunityConfirm:
				d.Confirmations++
			}
		}
		v.Decisions = append(v.Decisions, d)
	}
	return v, nil
}

// contributorsOf lists the sub-masters that voted for a decision, once each.
func contributorsOf(rec store.CommunityDecision) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range rec.Votes {
		if !seen[v.Sender] {
			seen[v.Sender] = true
			out = append(out, v.Sender)
		}
	}
	return out
}

// WithdrawCommunity withdraws an active community decision by an administrator, without trust deduction for its
// contributors (ADR-0016). wireID is the ID of its canary or block version. The administrator's request is audited
// before the withdrawal, as the reference does; the withdrawal and its revocations are one store transaction.
func (m *Master) WithdrawCommunity(ctx context.Context, actor Actor, wireID []byte, reason string) error {
	if err := actor.require(store.RoleAdmin); err != nil {
		return err
	}
	if m.com == nil {
		return ErrNotFound
	}
	rec, err := m.st.CommunityDecisionByWireID(ctx, wireID)
	if err != nil {
		return mapStoreErr(err)
	}
	now := m.Now()
	if rec.ExpiresAtMs <= now {
		return ErrNotFound
	}
	if rec.State == store.CommunityWithdrawn {
		return ErrConflict
	}
	audit := m.auditBy(actor, "community.withdraw_requested", rec.Target.String(), map[string]any{
		"result": "intended", "decision_id": hex.EncodeToString(rec.ObserveID), "reason": reason,
	})
	if _, err := m.st.AppendAudit(ctx, *audit); err != nil {
		return err
	}
	_, ok, err := m.com.WithdrawByAdmin(ctx, rec.ID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrConflict
	}
	return nil
}
