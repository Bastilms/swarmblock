package community

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sync"
	"unicode"
	"unicode/utf8"

	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Outcome is the label of a contribution or dispute. The guard reasons (see New) are used as outcomes too.
type Outcome string

const (
	OutcomeApplied              Outcome = "applied"
	OutcomePending              Outcome = "pending"
	OutcomeCovered              Outcome = "covered"
	OutcomeInvalid              Outcome = "invalid"
	OutcomePeerRemoved          Outcome = "peer_removed"
	OutcomeReceiveNone          Outcome = "receive_mode_none"
	OutcomeReceiveObserve       Outcome = "receive_mode_observe"
	OutcomeNotSubmaster         Outcome = "not_submaster"
	OutcomeUnknownOrigin        Outcome = "unknown_origin"
	OutcomeNoOperator           Outcome = "no_operator"
	OutcomeCooldown             Outcome = "cooldown"
	OutcomeCommunityFull        Outcome = "community_full"
	OutcomeCommunityLimit       Outcome = "community_limit"
	OutcomeExpired              Outcome = "expired"
	OutcomeQuorumSenderLimit    Outcome = "quorum_sender_limit"
	OutcomeQuorumFull           Outcome = "quorum_full"
	OutcomeScenarioDisagreement Outcome = "scenario_disagreement"
	OutcomeWrongSender          Outcome = "wrong_sender"
	OutcomeDisputeLowTrust      Outcome = "dispute_low_trust"
	OutcomeDisputeRateLimited   Outcome = "dispute_rate_limited"
	OutcomeUnknownDecision      Outcome = "unknown_decision"
	OutcomeWithdrawn            Outcome = "withdrawn"
	OutcomeTargetMismatch       Outcome = "target_mismatch"
	OutcomeDuplicate            Outcome = "duplicate"
	OutcomeNotDelivered         Outcome = "not_delivered"
	OutcomeHint                 Outcome = "hint"
	OutcomePaused               Outcome = "paused"
	OutcomeReviewNeeded         Outcome = "review_needed"
)

// Decision actions and sources of community decisions (wire values).
const (
	observeAction = wire.Observe
	blockAction   = wire.Block
)

// Dispatch kinds: the version of a decision that goes to a sub-master.
const (
	KindObserve = store.CommunityObserve
	KindBlock   = store.CommunityBlock
)

// Reasons of withdrawals and of guard hits that cost trust.
const (
	ReasonDisputeQuorum    = "dispute_quorum"
	ReasonSubmasterRemoved = "submaster_removed"
	ReasonAdminWithdraw    = "admin_withdraw"
)

const (
	hourMs        = 3_600_000
	maxReasonRune = 256
	// auditIntervalMs is the time in which a refusal of one reason from one peer is audited once; auditedMax bounds
	// the throttle memory (it is cleared when full, as in internal/master).
	auditIntervalMs = 10 * 60 * 1000
	auditedMax      = 1024
)

// ErrNotOrigin is returned when a revocation comes from a master other than the origin of the report.
var ErrNotOrigin = errors.New("revocation not from the origin")

// Report is a contribution of a sub-master. The caller has verified the origin's signature and resolved the
// operator of the origin from the key directory. Sender and Origin are the master IDs; the rest comes from the
// signed decision.
type Report struct {
	Sender         string
	Origin         string
	OriginOperator string
	DecisionID     []byte
	Target         netip.Prefix
	SingleSource   bool
	Score          float64
	Scenarios      []string
	ExpiresAtMs    int64
}

// Dispute is a dispute of a community decision by a sub-master. The caller has verified the signature.
type Dispute struct {
	Sender     string
	Origin     string
	DecisionID []byte
	Target     netip.Prefix
	Reason     string
	Automatic  bool
}

// TrustEffect is a trust deduction of a sub-master that the operation has already applied: it is stored in the
// transaction of the change that caused it. The caller must not apply it again; it is for logging.
type TrustEffect struct {
	Peer   string
	Delta  float64
	Reason string
}

// Result of one operation. Revocations are signed by this master, stored with the withdrawal, and go to all
// peers through the outbox. Waiting names canary decisions that wait for a canary peer to receive the observe
// version.
type Result struct {
	Outcome     Outcome
	DecisionID  int64
	Trust       []TrustEffect
	Withdrawn   []int64
	Promoted    []int64
	Waiting     []int64
	Revocations []wire.Signed
}

// withdrew reports whether the result withdrew the decision with the ID.
func (r Result) withdrew(id int64) bool {
	for _, x := range r.Withdrawn {
		if x == id {
			return true
		}
	}
	return false
}

// Consensus is the community logic. All operations run under one lock (the community lock); the caller passes
// verified input and applies the results.
type Consensus struct {
	mu        sync.Mutex
	cfg       Config
	masterID  string
	key       *sign.KeyPair
	st        store.Store
	now       func() int64
	protect   func(netip.Prefix) string
	cand      candidates
	budget    map[budgetKey][]int64
	penaltyAt map[string]int64
	audited   map[auditKey]int64
}

type budgetKey struct {
	operator  string
	automatic bool
}

type auditKey struct {
	peer   string
	reason string
}

// New creates the community logic of masterID. now returns Unix milliseconds. protect returns why a target
// must never become a community decision (the community or global allowlist, own clients and addresses,
// configured peers), or "" if it may; it is checked on intake, at creation, at promotion and when sending.
func New(masterID string, key *sign.KeyPair, st store.Store, cfg Config, now func() int64,
	protect func(netip.Prefix) string) (*Consensus, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("community config: %w", err)
	}
	if key == nil || st == nil || now == nil || protect == nil || masterID == "" {
		return nil, errors.New("community: master ID, key, store, clock and protection are required")
	}
	return &Consensus{
		cfg: cfg, masterID: masterID, key: key, st: st, now: now, protect: protect,
		budget: make(map[budgetKey][]int64), penaltyAt: make(map[string]int64), audited: make(map[auditKey]int64),
	}, nil
}

// Candidates lists the open targets (status display).
func (c *Consensus) Candidates() []Candidate {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cand.snapshot(c.now(), c.cfg.Window.Milliseconds())
}

// Contribute takes a verified contribution of a sub-master. A quorum creates a canary decision (Outcome applied).
func (c *Consensus) Contribute(ctx context.Context, r Report) (Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if !validTarget(r.Target) {
		return Result{Outcome: OutcomeInvalid}, nil
	}
	sender, err := c.st.Peer(ctx, r.Sender)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !sender.Enabled) {
		return Result{Outcome: OutcomePeerRemoved}, nil
	}
	if err != nil {
		return Result{}, fmt.Errorf("sender: %w", err)
	}
	switch {
	case sender.Receive == "none":
		return Result{Outcome: OutcomeReceiveNone}, nil
	case sender.Role != "downstream_submaster":
		return Result{Outcome: OutcomeNotSubmaster}, nil
	case sender.Receive != "apply":
		// Only sub-masters with receive_mode = apply count toward the quorum.
		return Result{Outcome: OutcomeReceiveObserve}, nil
	}
	base := sender.Trust
	if r.Origin != r.Sender {
		origin, err := c.st.Peer(ctx, r.Origin)
		switch {
		case err == nil && !origin.Enabled:
			return Result{Outcome: OutcomeUnknownOrigin}, nil
		case err == nil:
			base = math.Min(base, origin.Trust)
		case !errors.Is(err, store.ErrNotFound):
			return Result{}, fmt.Errorf("origin: %w", err)
		}
	}
	base = math.Max(base, 0)
	if r.OriginOperator == "" {
		return Result{Outcome: OutcomeNoOperator}, nil
	}
	if reason := c.protect(r.Target); reason != "" {
		res := Result{Outcome: Outcome(reason)}
		// A relayed vote is not the sender's fault: only the origin of the vote is penalized (ADR-0022).
		if (reason == "allowlisted" || reason == "own_client") && r.Sender == r.Origin && c.penaltyDue(r.Sender, now) {
			ok, err := c.penalizeSender(ctx, r.Sender, "allowlisted")
			if err != nil {
				return Result{}, err
			}
			if ok {
				res.Trust = append(res.Trust, TrustEffect{Peer: r.Sender, Delta: -c.cfg.TrustPenalty, Reason: "allowlisted"})
			}
		}
		if c.auditDue(r.Sender, reason, now) {
			if err := c.audit(ctx, "community.contribution_rejected", r.Target.String(), map[string]any{
				"reason": reason, "by": r.Sender, "origin": r.Origin,
			}); err != nil {
				return Result{}, err
			}
		}
		return res, nil
	}
	overlapping, err := c.st.OverlappingCommunityDecisions(ctx, r.Target, now)
	if err != nil {
		return Result{}, err
	}
	if len(overlapping) > 0 {
		// Only a decision that covers the report confirms it; a wider report overlaps without confirming and
		// creates no second decision.
		for _, rec := range overlapping {
			if rec.Target.Bits() <= r.Target.Bits() {
				return c.confirm(ctx, rec, r, sender, base, now)
			}
		}
		return Result{Outcome: OutcomeTargetMismatch}, nil
	}
	cooling, err := c.st.CoolingCommunityTarget(ctx, r.Target, now-c.cfg.WithdrawCooldown.Milliseconds())
	if err != nil {
		return Result{}, err
	}
	if cooling {
		return Result{Outcome: OutcomeCooldown}, nil
	}
	active, err := c.st.CountActiveCommunityDecisions(ctx, now)
	if err != nil {
		return Result{}, err
	}
	if active >= int64(c.cfg.MaxDecisions) {
		return Result{Outcome: OutcomeCommunityFull}, nil
	}
	if limit, _, err := c.checkLimits(ctx, []string{r.OriginOperator}, r.Target, now); err != nil {
		return Result{}, err
	} else if limit != "" {
		return Result{Outcome: OutcomeCommunityLimit}, nil
	}
	weight := math.Min(base, c.cfg.MaxWeightPerVote)
	if r.SingleSource {
		weight = math.Min(weight, c.cfg.SingleSourceWeight)
	}
	if math.IsNaN(weight) || math.IsInf(weight, 0) || weight < 0 {
		weight = 0
	}
	expires := min(r.ExpiresAtMs, now+c.cfg.MaxTTL.Milliseconds())
	// Without the remaining life of more than one canary period, the block could never be enforced.
	if expires <= now+c.cfg.minLifeMs() {
		return Result{Outcome: OutcomeExpired}, nil
	}
	origin := identityKey(r.OriginOperator, r.Origin)
	senderKey := identityKey(sender.OperatorID, sender.MasterID)
	contrib := &contribution{
		voter:      r.OriginOperator,
		sender:     r.Sender,
		origin:     r.Origin,
		decisionID: r.DecisionID,
		keys:       []string{origin, senderKey},
		at:         now,
		expires:    expires,
		weight:     weight,
		single:     r.SingleSource,
		score:      r.Score,
		scenarios:  r.Scenarios,
	}
	if _, err := c.cand.add(r.Target, contrib, now, c.cfg); err != nil {
		outcome := OutcomeQuorumFull
		if errors.Is(err, errSenderLimit) {
			outcome = OutcomeQuorumSenderLimit
		}
		return Result{Outcome: outcome}, nil
	}
	// A per-operator limit removes the candidate of that operator and takes the verdict again with the others.
	for {
		v, ok, quorum := c.cand.take(r.Target, now, c.cfg)
		if !ok {
			if quorum {
				return Result{Outcome: OutcomeScenarioDisagreement}, nil
			}
			return Result{Outcome: OutcomePending}, nil
		}
		res, over, err := c.create(ctx, v, r.Target, now)
		if err != nil || over == "" {
			return res, err
		}
		c.cand.remove(r.Target, over)
	}
}

// create makes the canary decision for a verdict. Its contributors are dropped from the candidates only if the
// decision is created or the target is protected; a store error keeps them. A global limit refuses the decision and
// keeps the candidates; a per-operator limit returns the operator, whose candidate the caller removes.
func (c *Consensus) create(ctx context.Context, v verdict, target netip.Prefix, now int64) (Result, string, error) {
	limit, operator, err := c.checkLimits(ctx, v.voters, target, now)
	if err != nil {
		return Result{}, "", err
	}
	if limit != "" {
		return Result{Outcome: OutcomeCommunityLimit}, operator, nil
	}
	// Protection may have arisen since the contributions: discard without trust deduction.
	if reason := c.protect(target); reason != "" {
		if err := c.audit(ctx, "community.contribution_dropped", target.String(), map[string]any{
			"reason": reason, "voters": v.voters,
		}); err != nil {
			return Result{}, "", err
		}
		c.cand.drop(target, v.voters)
		return Result{Outcome: Outcome(reason)}, "", nil
	}
	observeID, err := newWireID()
	if err != nil {
		return Result{}, "", err
	}
	blockID, err := newWireID()
	if err != nil {
		return Result{}, "", err
	}
	expires := min(v.expires, now+c.cfg.MaxTTL.Milliseconds())
	confidence := math.Min(math.Max(v.weightSum/(2*c.cfg.T), 0), 1)
	body := wire.Decision{
		ID: hex.EncodeToString(observeID), Target: target, Action: observeAction, Source: wire.Community,
		Shareable: true, Score: v.score, Confidence: confidence, Scenarios: v.scenarios,
		CreatedAtMs: now, ExpiresAtMs: expires, Origin: c.masterID,
	}
	signed, err := c.key.Sign(sign.ContextDecision, body)
	if err != nil {
		return Result{}, "", fmt.Errorf("sign observe: %w", err)
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		return Result{}, "", err
	}
	audit, err := c.event("community.decision_created", target.String(), map[string]any{
		"decision_id": hex.EncodeToString(observeID), "voters": v.voters, "confidence": confidence,
		"canary_until_ms": now + c.cfg.CanaryPeriod.Milliseconds(), "expires_at_ms": expires,
	})
	if err != nil {
		return Result{}, "", err
	}
	id, err := c.st.AddCommunityDecision(ctx, store.CommunityDecision{
		ObserveID: observeID, BlockID: blockID, Target: target, State: store.CommunityCanary,
		CreatedAtMs: now, CanaryUntilMs: now + c.cfg.CanaryPeriod.Milliseconds(), ExpiresAtMs: expires,
		Score: v.score, Confidence: confidence, Scenarios: v.scenarios, Voters: v.voters, Votes: v.votes,
		Covered: units(target), SignedObserve: raw,
	}, audit)
	if err != nil {
		return Result{}, "", fmt.Errorf("store decision: %w", err)
	}
	c.cand.drop(target, v.voters)
	return Result{Outcome: OutcomeApplied, DecisionID: id}, "", nil
}

// confirm handles a report for a target that a community decision already covers. Only reports after a dispute
// matter: they can confirm the decision and make the dispute false. Confirmers are independent by identity like
// contributions, and no identity that contributed to the decision or disputed it can confirm it.
func (c *Consensus) confirm(ctx context.Context, rec store.CommunityDecision, r Report, sender store.Peer,
	base float64, now int64) (Result, error) {
	w := math.Min(base, c.cfg.MaxWeightPerVote)
	// Confirmers without trust (weight 0) do not count; single_source never confirms.
	if rec.DisputedAtMs == 0 || rec.State == store.CommunityWithdrawn || r.SingleSource ||
		math.IsNaN(w) || w <= 0 {
		return Result{Outcome: OutcomeCovered}, nil
	}
	keys := []string{identityKey(r.OriginOperator, r.Origin), identityKey(sender.OperatorID, sender.MasterID)}
	events, err := c.st.CommunityEvents(ctx, rec.ID)
	if err != nil {
		return Result{}, err
	}
	taken := make(map[string]bool)
	for _, v := range rec.Votes {
		for _, k := range v.Keys {
			taken[k] = true
		}
	}
	var confirms []member
	for _, e := range events {
		switch e.Kind {
		case store.CommunityDispute:
			for _, k := range e.Keys {
				taken[k] = true
			}
		case store.CommunityConfirm:
			confirms = append(confirms, member{keys: e.Keys, weight: e.Weight, strong: true})
		}
	}
	for _, k := range keys {
		if taken[k] {
			return Result{Outcome: OutcomeCovered}, nil
		}
	}
	confirms = append(confirms, member{keys: keys, weight: w, strong: true})
	groups := independentGroups(confirms)
	var weight float64
	for _, g := range groups {
		weight += g.weight
	}
	quorum := rec.ConfirmedAtMs == 0 && len(groups) >= c.cfg.KDispute && weight >= c.cfg.TDispute
	ev := store.CommunityEvent{
		DecisionID: rec.ID, Kind: store.CommunityConfirm, OperatorID: r.OriginOperator, PeerID: r.Sender,
		AtMs: now, Weight: w, Keys: keys,
	}
	audit, err := c.event("community.confirmation", rec.Target.String(), map[string]any{
		"decision_id": hex.EncodeToString(rec.ObserveID), "operator": r.OriginOperator, "peer": r.Sender,
	})
	if err != nil {
		return Result{}, err
	}
	audits := []store.AuditEvent{audit}
	if quorum {
		done, err := c.event("community.decision_confirmed", rec.Target.String(), map[string]any{
			"decision_id": hex.EncodeToString(rec.ObserveID), "confirmations": len(groups),
		})
		if err != nil {
			return Result{}, err
		}
		audits = append(audits, done)
	}
	added, penalties, err := c.st.ConfirmCommunityDecision(ctx, ev, quorum, c.cfg.TrustPenalty, audits)
	if err != nil {
		return Result{}, err
	}
	res := Result{Outcome: OutcomeCovered}
	if !added {
		return res, nil
	}
	res.Trust = trustEffects(penalties)
	return res, nil
}

// checkLimits names the community limit that a new decision for target with these voters would exceed, or "" if none:
// new decisions per hour, covered addresses of the active decisions, and per operator. operator is the operator that
// reached its per-operator limit. A repeated refusal of one limit and operator is audited once per interval.
func (c *Consensus) checkLimits(ctx context.Context, voters []string, target netip.Prefix, now int64) (
	limit, operator string, err error) {
	since := now - hourMs
	usage, err := c.st.CommunityUsage(ctx, since, now)
	if err != nil {
		return "", "", err
	}
	switch {
	case usage.NewSince >= int64(c.cfg.MaxNewPerHour):
		limit = "new_per_hour"
	case usage.ActiveCovered+units(target) > c.cfg.MaxCoveredAddresses:
		limit = "covered_addresses"
	}
	for _, op := range voters {
		if limit != "" {
			break
		}
		n, err := c.st.CommunityOperatorCreatedSince(ctx, op, since)
		if err != nil {
			return "", "", err
		}
		if n >= int64(c.cfg.MaxNewPerOperatorPerHour) {
			limit, operator = "new_per_operator", op
		}
	}
	if limit == "" {
		return "", "", nil
	}
	if c.auditDue(operator, limit, now) {
		if err := c.audit(ctx, "community.limit_exceeded", target.String(), map[string]any{
			"limit": limit, "operator": operator, "new_last_hour": usage.NewSince, "active_units": usage.ActiveCovered,
		}); err != nil {
			return "", "", err
		}
	}
	return limit, operator, nil
}

// penaltyDue reports whether peer may be penalized now, and records the penalty if so: at most one per
// TrustPenaltyInterval and peer.
func (c *Consensus) penaltyDue(peer string, now int64) bool {
	if last, ok := c.penaltyAt[peer]; ok && now-last < c.cfg.TrustPenaltyInterval.Milliseconds() {
		return false
	}
	c.penaltyAt[peer] = now
	return true
}

// auditDue reports whether a refusal of reason from peer is audited now: once per auditIntervalMs.
func (c *Consensus) auditDue(peer, reason string, now int64) bool {
	k := auditKey{peer: peer, reason: reason}
	if last, ok := c.audited[k]; ok && now-last < auditIntervalMs {
		return false
	}
	if len(c.audited) >= auditedMax {
		clear(c.audited)
	}
	c.audited[k] = now
	return true
}

// penalizeSender deducts the trust penalty from a sub-master that has no change of state to ride on; the audit
// event is written in the same transaction. ok is false if the peer is unknown.
func (c *Consensus) penalizeSender(ctx context.Context, peer, reason string) (bool, error) {
	audit, err := c.event("community.trust_penalty", peer, map[string]any{
		"reason": reason, "amount": c.cfg.TrustPenalty,
	})
	if err != nil {
		return false, err
	}
	_, ok, err := c.st.AdjustPeerTrust(ctx, peer, -c.cfg.TrustPenalty, 0, 1, audit)
	return ok, err
}

// trustEffects converts the penalties that a store transaction applied.
func trustEffects(ps []store.TrustPenalty) []TrustEffect {
	out := make([]TrustEffect, 0, len(ps))
	for _, p := range ps {
		out = append(out, TrustEffect{Peer: p.Peer, Delta: -p.Amount, Reason: p.Reason})
	}
	return out
}

// event builds the audit event of a change. The store writes it in the transaction of the change.
func (c *Consensus) event(action, target string, details map[string]any) (store.AuditEvent, error) {
	b, err := json.Marshal(details)
	if err != nil {
		return store.AuditEvent{}, fmt.Errorf("audit %s: %w", action, err)
	}
	return store.AuditEvent{AtMs: c.now(), Actor: "system", Action: action, Target: target, Details: b}, nil
}

// audit records an event that changes no decision, event or trust value (rejections, limits, rate limits). A
// change of state writes its audit event in its own store transaction (see event).
func (c *Consensus) audit(ctx context.Context, action, target string, details map[string]any) error {
	ev, err := c.event(action, target, details)
	if err != nil {
		return err
	}
	if _, err := c.st.AppendAudit(ctx, ev); err != nil {
		return fmt.Errorf("audit %s: %w", action, err)
	}
	return nil
}

func validTarget(p netip.Prefix) bool {
	return p.IsValid() && p == p.Masked()
}

func overlaps(a, b netip.Prefix) bool {
	return a.Contains(b.Addr()) || b.Contains(a.Addr())
}

// units counts the address units of a target: 1 for a host, at most 256 (the /24 of IPv4).
func units(p netip.Prefix) int64 {
	width := 32
	if p.Addr().Is6() {
		width = 128
	}
	return int64(1) << min(width-p.Bits(), 8)
}

func newWireID() ([]byte, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("random id: %w", err)
	}
	return id, nil
}

// sanitize drops control characters from a dispute reason; the length is checked before by the caller.
func sanitize(reason string) string {
	var b bytes.Buffer
	for _, r := range reason {
		if !unicode.IsControl(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func reasonTooLong(reason string) bool {
	return utf8.RuneCountInString(reason) > maxReasonRune
}
