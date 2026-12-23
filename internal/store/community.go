package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// CommunityStore is the part of Store the community master uses (internal/community). Every method that changes
// a decision, an event or a trust value runs in one transaction with its audit events, and with the signed
// revocations and outbox entries it stores: a crash leaves either all of it or none. Deliveries are a dispatch log and are not
// audited. Lists return decisions without their signed versions; CommunitySignedVersion loads one.
// Times are Unix milliseconds; 0 means not set.
type CommunityStore interface {
	AddCommunityDecision(ctx context.Context, d CommunityDecision, audit AuditEvent) (int64, error)
	CommunityDecision(ctx context.Context, id int64) (CommunityDecision, error)
	// CommunityDecisionByWireID finds the decision whose canary or promoted version has the ID.
	CommunityDecisionByWireID(ctx context.Context, wireID []byte) (CommunityDecision, error)
	// CommunitySignedVersion returns the signed observe or block version (CommunityObserve or CommunityBlock).
	CommunitySignedVersion(ctx context.Context, id int64, kind string) (json.RawMessage, error)
	// ActiveCommunityDecisions returns the decisions that are not withdrawn and not expired at nowMs.
	ActiveCommunityDecisions(ctx context.Context, nowMs int64) ([]CommunityDecision, error)
	// OverlappingCommunityDecisions returns the active decisions whose target overlaps target.
	OverlappingCommunityDecisions(ctx context.Context, target netip.Prefix, nowMs int64) ([]CommunityDecision, error)
	CountActiveCommunityDecisions(ctx context.Context, nowMs int64) (int64, error)
	// CoolingCommunityTarget reports whether a target overlapping target was withdrawn by a dispute quorum since
	// sinceMs.
	CoolingCommunityTarget(ctx context.Context, target netip.Prefix, sinceMs int64) (bool, error)
	// CommunityUsage counts the decisions created since sinceMs and the covered units of the active ones.
	CommunityUsage(ctx context.Context, sinceMs, nowMs int64) (CommunityUsage, error)
	// CommunityOperatorCreatedSince counts the decisions created since sinceMs in which operator voted.
	CommunityOperatorCreatedSince(ctx context.Context, operator string, sinceMs int64) (int64, error)
	// RecordCommunityDispute stores a dispute event (false if the operator already has one of that kind) and, for
	// a manual dispute, pauses the decision, marks it for review if asked, and penalizes the manual disputes that
	// are false because the decision is confirmed. Nothing is written if the event is not stored.
	RecordCommunityDispute(ctx context.Context, e CommunityEvent, pause CommunityPause, review bool, penalty float64,
		audits []AuditEvent) (bool, []TrustPenalty, error)
	// ConfirmCommunityDecision stores a confirmation event (false if the operator already has one). If quorum is
	// set, it confirms the decision and penalizes its manual disputes, which are then false.
	ConfirmCommunityDecision(ctx context.Context, e CommunityEvent, quorum bool, penalty float64,
		audits []AuditEvent) (bool, []TrustPenalty, error)
	CommunityEvents(ctx context.Context, decisionID int64) ([]CommunityEvent, error)
	// RecordCommunityAck records the versions of the community outbox entries up to after that the peer was
	// entitled to and has not recorded yet (the first delivery counts). Called when the peer polls with after, or
	// accepted a push up to after. Nothing is recorded for an after beyond the head of the outbox.
	RecordCommunityAck(ctx context.Context, peerID string, after, nowMs int64) error
	CommunityDeliveries(ctx context.Context, decisionID int64) ([]CommunityDelivery, error)
	// ResumeCommunityPauses queues the due version of each decision whose pause ended (once per pause).
	ResumeCommunityPauses(ctx context.Context, nowMs int64) (int64, error)
	// PromoteCommunityDecision moves a canary decision to distributed and stores its signed block version.
	PromoteCommunityDecision(ctx context.Context, id, nowMs int64, signedBlock json.RawMessage, audit AuditEvent) (bool, error)
	// WithdrawCommunityDecision stores the withdrawal, its signed revocations and the trust penalties. false if the
	// decision was already withdrawn.
	WithdrawCommunityDecision(ctx context.Context, id, nowMs int64, reason string, revocations json.RawMessage,
		penalties []TrustPenalty, audits []AuditEvent) (bool, error)
	// CommunityRevocations returns the signed revocations (JSON array) of a withdrawn decision.
	CommunityRevocations(ctx context.Context, id int64) (json.RawMessage, error)
	// PruneCommunityDecisions deletes the decisions that expired before beforeMs, and the withdrawn ones that
	// withdrew before beforeMs and whose revocations are no longer relevant at nowMs.
	PruneCommunityDecisions(ctx context.Context, beforeMs, nowMs int64) (int64, error)
}

// CommunityState is the stage of a community decision.
type CommunityState string

const (
	CommunityCanary      CommunityState = "canary"
	CommunityDistributed CommunityState = "distributed"
	CommunityWithdrawn   CommunityState = "withdrawn"
)

// Kinds of community events and of delivered versions. CommunityRevoked is the version of an outbox entry that
// revokes a decision.
const (
	CommunityDispute = "dispute"
	CommunityConfirm = "confirm"
	CommunityObserve = "observe"
	CommunityBlock   = "block"
	CommunityRevoked = "revoked"
)

// CommunityVote is one counting contribution of a decision. Strong is false for single_source contributions.
// Keys are the identity keys of the contribution: contributions that share one count as one vote.
type CommunityVote struct {
	Operator string   `json:"operator"`
	Sender   string   `json:"sender"`
	Origin   string   `json:"origin"`
	Weight   float64  `json:"weight"`
	Strong   bool     `json:"strong"`
	Keys     []string `json:"keys"`
}

// CommunityDecision is a decision of the community master. ObserveID is the wire ID of the canary version,
// BlockID that of the promoted one. SignedObserve is written on creation only; the queries never fill the signed
// fields (see CommunitySignedVersion and CommunityRevocations).
type CommunityDecision struct {
	ID              int64
	ObserveID       []byte
	BlockID         []byte
	Target          netip.Prefix
	State           CommunityState
	CreatedAtMs     int64
	CanaryUntilMs   int64
	PromotedAtMs    int64
	ExpiresAtMs     int64
	Score           float64
	Confidence      float64
	Scenarios       []string
	Voters          []string
	Votes           []CommunityVote
	Covered         int64
	DisputedAtMs    int64
	PausedUntilMs   int64
	ConfirmedAtMs   int64
	ReviewNeeded    bool
	WithdrawnAtMs   int64
	WithdrawnReason string
	SignedObserve   json.RawMessage
}

// CommunityEvent is a dispute or a late confirmation of a community decision. Automatic disputes are hints.
// Keys are the identity keys of the event (origin and sender).
type CommunityEvent struct {
	ID         int64
	DecisionID int64
	Kind       string
	OperatorID string
	PeerID     string
	AtMs       int64
	Reason     string
	Weight     float64
	Penalized  bool
	Automatic  bool
	Keys       []string
}

// CommunityPause is the pause of a manual dispute: the decision is paused until UntilMs, but never beyond the
// first dispute plus MaxMs. A zero UntilMs means no pause.
type CommunityPause struct {
	UntilMs int64
	MaxMs   int64
}

// TrustPenalty is a trust deduction of a peer. It is applied in the transaction of the change that caused it, with
// an audit event, and never takes the trust below zero.
type TrustPenalty struct {
	Peer   string
	Amount float64
	Reason string
}

// CommunityDelivery records that a version of a decision reached a peer.
type CommunityDelivery struct {
	DecisionID int64
	PeerID     string
	Kind       string
	AtMs       int64
}

// CommunityUsage is the load of the community master: decisions created since a time and covered units of the
// active decisions.
type CommunityUsage struct {
	NewSince      int64
	ActiveCovered int64
}

const communityColumns = `id, observe_id, block_id, target, state, created_at_ms, canary_until_ms, promoted_at_ms,
	expires_at_ms, score, confidence, scenarios, voters, votes, covered, disputed_at_ms, paused_until_ms,
	confirmed_at_ms, review_needed, withdrawn_at_ms, withdrawn_reason`

func scanCommunityDecision(sc rowScan) (CommunityDecision, error) {
	var d CommunityDecision
	var target, state, scenarios, voters, votes string
	var review int
	var observe, block []byte
	err := sc.Scan(&d.ID, &observe, &block, &target, &state, &d.CreatedAtMs, &d.CanaryUntilMs, &d.PromotedAtMs,
		&d.ExpiresAtMs, &d.Score, &d.Confidence, &scenarios, &voters, &votes, &d.Covered, &d.DisputedAtMs,
		&d.PausedUntilMs, &d.ConfirmedAtMs, &review, &d.WithdrawnAtMs, &d.WithdrawnReason)
	if err != nil {
		return d, notFound(err)
	}
	d.ObserveID, d.BlockID = observe, block
	d.State = CommunityState(state)
	d.ReviewNeeded = review != 0
	if d.Target, err = netip.ParsePrefix(target); err != nil {
		return d, fmt.Errorf("community target: %w", err)
	}
	if err := json.Unmarshal([]byte(scenarios), &d.Scenarios); err != nil {
		return d, fmt.Errorf("community scenarios: %w", err)
	}
	if err := json.Unmarshal([]byte(voters), &d.Voters); err != nil {
		return d, fmt.Errorf("community voters: %w", err)
	}
	if err := json.Unmarshal([]byte(votes), &d.Votes); err != nil {
		return d, fmt.Errorf("community votes: %w", err)
	}
	return d, nil
}

// jsonList encodes a slice so that nil becomes an empty JSON array.
func jsonList[T any](v []T) (string, error) {
	if v == nil {
		v = []T{}
	}
	b, err := json.Marshal(v)
	return string(b), err
}

// overlapFilter is the SQL condition for the community decisions that may overlap target: those that start inside
// target (the range of net_start, as in OverlappingDecisions) and those that start at the masked address of target
// at one of the lengths up to its own. The second set can hold decisions of another length, so callers check
// the overlap exactly. It returns the condition and its arguments in order.
func overlapFilter(target netip.Prefix) (string, []any) {
	target = target.Masked()
	lo, hi := prefixRange(target)
	args := []any{lo, hi}
	marks := make([]string, 0, target.Bits()+1)
	for l := 0; l <= target.Bits(); l++ {
		start := netip.PrefixFrom(target.Addr(), l).Masked().Addr().As16()
		args = append(args, start[:])
		marks = append(marks, "?")
	}
	return "(net_start BETWEEN ? AND ? OR net_start IN (" + strings.Join(marks, ",") + "))", args
}

// addOutboxCommunity writes the outbox entry of version of community decision id in the transaction of the change.
// A revocation names the observe ID or the block ID, so addOutboxRevocations writes one entry per ID.
func addOutboxCommunity(ctx context.Context, tx *sql.Tx, id int64, version string, atMs int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms, community_id)
		SELECT 'community', NULL, lower(hex(CASE WHEN ? = 'block' THEN block_id ELSE observe_id END)),
			json_object('version', ?), ?, id FROM community_decisions WHERE id = ?`, version, version, atMs, id)
	return err
}

// addOutboxTargeted queues, for the sub-master peerID, the versions of the live community decisions that it needs and
// has not recorded: the observe version of each canary if the peer is a canary, and the block version of each
// distributed decision. Paused decisions are left to ResumeCommunityPauses, which queues them at the end of the pause.
// With roleChanged (the peer was not a downstream sub-master before), it also queues the revocations, targeted, of the
// withdrawn decisions that have not expired: it may have missed them, as they went to downstream sub-masters only.
func addOutboxTargeted(ctx context.Context, tx *sql.Tx, peerID string, canary, roleChanged bool, nowMs int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms, peer_id, community_id)
		SELECT 'community', NULL, lower(hex(CASE WHEN d.state = 'distributed' THEN d.block_id ELSE d.observe_id END)),
			json_object('version', CASE WHEN d.state = 'distributed' THEN 'block' ELSE 'observe' END), ?, ?, d.id
		FROM community_decisions d
		WHERE d.state IN ('canary', 'distributed') AND (d.state = 'distributed' OR ?)
			AND d.expires_at_ms > ? AND d.paused_until_ms <= ?
			AND NOT EXISTS (SELECT 1 FROM community_deliveries cd WHERE cd.decision_id = d.id AND cd.peer_id = ?
				AND cd.kind = CASE WHEN d.state = 'distributed' THEN 'block' ELSE 'observe' END)`,
		nowMs, peerID, b2i(canary), nowMs, nowMs, peerID)
	if err != nil || !roleChanged {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms, peer_id, community_id)
		SELECT 'community', NULL, lower(hex(observe_id)), json_object('version', 'revoked'), ?, ?, id
		FROM community_decisions WHERE state = 'withdrawn' AND expires_at_ms > ?`, nowMs, peerID, nowMs); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms, peer_id, community_id)
		SELECT 'community', NULL, lower(hex(block_id)), json_object('version', 'revoked'), ?, ?, id
		FROM community_decisions WHERE state = 'withdrawn' AND expires_at_ms > ?`, nowMs, peerID, nowMs)
	return err
}

// addOutboxRevocations writes the revocation entries of a withdrawn decision: one for each of its two IDs.
func addOutboxRevocations(ctx context.Context, tx *sql.Tx, id int64, atMs int64) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms, community_id)
		SELECT 'community', NULL, lower(hex(observe_id)), json_object('version', 'revoked'), ?, id
		FROM community_decisions WHERE id = ?`, atMs, id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms, community_id)
		SELECT 'community', NULL, lower(hex(block_id)), json_object('version', 'revoked'), ?, id
		FROM community_decisions WHERE id = ?`, atMs, id)
	return err
}

func (s *sqliteStore) AddCommunityDecision(ctx context.Context, d CommunityDecision, audit AuditEvent) (int64, error) {
	scenarios, err := jsonList(d.Scenarios)
	if err != nil {
		return 0, err
	}
	voters, err := jsonList(d.Voters)
	if err != nil {
		return 0, err
	}
	votes, err := jsonList(d.Votes)
	if err != nil {
		return 0, err
	}
	lo, _ := prefixRange(d.Target)
	var id int64
	err = s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO community_decisions (observe_id, block_id, target, net_start,
			state, created_at_ms, canary_until_ms, expires_at_ms, score, confidence, scenarios, voters, votes, covered,
			signed_observe) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			d.ObserveID, d.BlockID, d.Target.String(), lo, string(d.State), d.CreatedAtMs, d.CanaryUntilMs,
			d.ExpiresAtMs, d.Score, d.Confidence, scenarios, voters, votes, d.Covered, string(d.SignedObserve))
		if err != nil {
			return err
		}
		if id, err = res.LastInsertId(); err != nil {
			return err
		}
		if err := addOutboxCommunity(ctx, tx, id, CommunityObserve, d.CreatedAtMs); err != nil {
			return err
		}
		_, err = appendAudit(ctx, tx, audit)
		return err
	})
	return id, err
}

func (s *sqliteStore) CommunityDecision(ctx context.Context, id int64) (CommunityDecision, error) {
	return scanCommunityDecision(s.r.QueryRowContext(ctx,
		`SELECT `+communityColumns+` FROM community_decisions WHERE id = ?`, id))
}

func (s *sqliteStore) CommunityDecisionByWireID(ctx context.Context, wireID []byte) (CommunityDecision, error) {
	return scanCommunityDecision(s.r.QueryRowContext(ctx,
		`SELECT `+communityColumns+` FROM community_decisions WHERE observe_id = ? OR block_id = ?`, wireID, wireID))
}

func (s *sqliteStore) CommunitySignedVersion(ctx context.Context, id int64, kind string) (json.RawMessage, error) {
	var column string
	switch kind {
	case CommunityObserve:
		column = "signed_observe"
	case CommunityBlock:
		column = "signed_block"
	default:
		return nil, fmt.Errorf("version kind %q: %w", kind, ErrInvalid)
	}
	var raw string
	err := s.r.QueryRowContext(ctx, `SELECT `+column+` FROM community_decisions WHERE id = ?`, id).Scan(&raw)
	if err != nil {
		return nil, notFound(err)
	}
	if raw == "" {
		return nil, ErrNotFound
	}
	return json.RawMessage(raw), nil
}

func (s *sqliteStore) ActiveCommunityDecisions(ctx context.Context, nowMs int64) ([]CommunityDecision, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+communityColumns+` FROM community_decisions
		WHERE state != 'withdrawn' AND expires_at_ms > ? ORDER BY id`, nowMs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CommunityDecision
	for rows.Next() {
		d, err := scanCommunityDecision(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *sqliteStore) OverlappingCommunityDecisions(ctx context.Context, target netip.Prefix,
	nowMs int64) ([]CommunityDecision, error) {
	target = target.Masked()
	cond, args := overlapFilter(target)
	rows, err := s.r.QueryContext(ctx, `SELECT `+communityColumns+` FROM community_decisions
		WHERE state != 'withdrawn' AND expires_at_ms > ? AND `+cond+` ORDER BY id`, append([]any{nowMs}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CommunityDecision
	for rows.Next() {
		d, err := scanCommunityDecision(rows)
		if err != nil {
			return nil, err
		}
		if d.Target.Overlaps(target) {
			out = append(out, d)
		}
	}
	return out, rows.Err()
}

func (s *sqliteStore) CountActiveCommunityDecisions(ctx context.Context, nowMs int64) (int64, error) {
	var n int64
	err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM community_decisions
		WHERE state != 'withdrawn' AND expires_at_ms > ?`, nowMs).Scan(&n)
	return n, err
}

func (s *sqliteStore) CoolingCommunityTarget(ctx context.Context, target netip.Prefix, sinceMs int64) (bool, error) {
	target = target.Masked()
	cond, args := overlapFilter(target)
	rows, err := s.r.QueryContext(ctx, `SELECT target FROM community_decisions
		WHERE state = 'withdrawn' AND withdrawn_reason = 'dispute_quorum' AND withdrawn_at_ms >= ? AND `+cond,
		append([]any{sinceMs}, args...)...)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return false, err
		}
		p, err := netip.ParsePrefix(t)
		if err != nil {
			return false, fmt.Errorf("community target: %w", err)
		}
		if p.Overlaps(target) {
			return true, nil
		}
	}
	return false, rows.Err()
}

func (s *sqliteStore) CommunityUsage(ctx context.Context, sinceMs, nowMs int64) (CommunityUsage, error) {
	var u CommunityUsage
	err := s.r.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM community_decisions WHERE created_at_ms >= ?),
		COALESCE((SELECT SUM(covered) FROM community_decisions WHERE state != 'withdrawn' AND expires_at_ms > ?), 0)`,
		sinceMs, nowMs).Scan(&u.NewSince, &u.ActiveCovered)
	return u, err
}

func (s *sqliteStore) CommunityOperatorCreatedSince(ctx context.Context, operator string, sinceMs int64) (int64, error) {
	var n int64
	err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM community_decisions d
		WHERE d.created_at_ms >= ? AND EXISTS (SELECT 1 FROM json_each(d.voters) WHERE value = ?)`,
		sinceMs, operator).Scan(&n)
	return n, err
}

// insertEvent stores an event; false if the operator already has one of that kind.
func insertEvent(ctx context.Context, tx *sql.Tx, e CommunityEvent) (bool, error) {
	keys, err := jsonList(e.Keys)
	if err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO community_events (decision_id, kind, operator_id, peer_id,
		at_ms, reason, weight, automatic, keys) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (decision_id, kind, operator_id, automatic) DO NOTHING`,
		e.DecisionID, e.Kind, e.OperatorID, e.PeerID, e.AtMs, e.Reason, e.Weight, b2i(e.Automatic), keys)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// deductTrust lowers the trust of a peer by the penalty, with its audit event. It reports false, and changes
// nothing, if the peer is unknown.
func deductTrust(ctx context.Context, tx *sql.Tx, p TrustPenalty, decisionID, atMs int64) (bool, error) {
	var trust float64
	err := tx.QueryRowContext(ctx, `SELECT trust FROM peers WHERE master_id = ?`, p.Peer).Scan(&trust)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("trust of %s: %w", p.Peer, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE peers SET trust = ? WHERE master_id = ?`,
		moveTrust(trust, -p.Amount, 0, 1), p.Peer); err != nil {
		return false, err
	}
	details, err := json.Marshal(map[string]any{"decision_id": decisionID, "reason": p.Reason, "amount": p.Amount})
	if err != nil {
		return false, err
	}
	if _, err := appendAudit(ctx, tx, AuditEvent{AtMs: atMs, Actor: "system", Action: "community.trust_penalty",
		Target: p.Peer, Details: details}); err != nil {
		return false, err
	}
	return true, nil
}

// penalizeFalseDisputes marks the unpenalized manual disputes of a decision as penalized and deducts the penalty
// from each disputer. Marks and deductions are one transaction: a mark never exists without its deduction.
func penalizeFalseDisputes(ctx context.Context, tx *sql.Tx, decisionID int64, penalty float64,
	atMs int64) ([]TrustPenalty, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, peer_id FROM community_events
		WHERE decision_id = ? AND kind = 'dispute' AND automatic = 0 AND penalized = 0 ORDER BY id`, decisionID)
	if err != nil {
		return nil, err
	}
	type mark struct {
		id   int64
		peer string
	}
	var marks []mark
	for rows.Next() {
		var m mark
		if err := rows.Scan(&m.id, &m.peer); err != nil {
			rows.Close()
			return nil, err
		}
		marks = append(marks, m)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	var out []TrustPenalty
	for _, m := range marks {
		if _, err := tx.ExecContext(ctx, `UPDATE community_events SET penalized = 1 WHERE id = ?`, m.id); err != nil {
			return nil, err
		}
		p := TrustPenalty{Peer: m.peer, Amount: penalty, Reason: "false_dispute"}
		ok, err := deductTrust(ctx, tx, p, decisionID, atMs)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, p)
		}
	}
	return out, nil
}

// writeAudits appends the audit events of one change, inside its transaction.
func writeAudits(ctx context.Context, tx *sql.Tx, audits []AuditEvent) error {
	for _, a := range audits {
		if _, err := appendAudit(ctx, tx, a); err != nil {
			return err
		}
	}
	return nil
}

func (s *sqliteStore) RecordCommunityDispute(ctx context.Context, e CommunityEvent, pause CommunityPause,
	review bool, penalty float64, audits []AuditEvent) (bool, []TrustPenalty, error) {
	added := false
	var penalties []TrustPenalty
	err := s.write(ctx, func(tx *sql.Tx) error {
		ok, err := insertEvent(ctx, tx, e)
		if err != nil || !ok {
			return err
		}
		added = true
		var state string
		var disputed, paused, confirmed int64
		err = tx.QueryRowContext(ctx, `SELECT state, disputed_at_ms, paused_until_ms, confirmed_at_ms
			FROM community_decisions WHERE id = ?`, e.DecisionID).Scan(&state, &disputed, &paused, &confirmed)
		if err != nil {
			return notFound(err)
		}
		if state != string(CommunityWithdrawn) {
			if pause.UntilMs != 0 {
				if disputed == 0 {
					disputed = e.AtMs
				}
				until := min(pause.UntilMs, disputed+pause.MaxMs)
				if _, err := tx.ExecContext(ctx, `UPDATE community_decisions SET disputed_at_ms = ?,
					paused_until_ms = ?, resume_queued = 0 WHERE id = ?`, disputed, max(paused, until), e.DecisionID); err != nil {
					return err
				}
				// Entries of the decision that are still in the outbox must not count as delivered later.
				if _, err := tx.ExecContext(ctx, `UPDATE outbox SET void = 1
					WHERE kind = 'community' AND community_id = ?`, e.DecisionID); err != nil {
					return err
				}
			}
			if review {
				if _, err := tx.ExecContext(ctx, `UPDATE community_decisions SET review_needed = 1
					WHERE id = ? AND review_needed = 0`, e.DecisionID); err != nil {
					return err
				}
			}
		}
		// A manual dispute of a confirmed decision is false.
		if !e.Automatic && confirmed != 0 && state != string(CommunityWithdrawn) {
			if penalties, err = penalizeFalseDisputes(ctx, tx, e.DecisionID, penalty, e.AtMs); err != nil {
				return err
			}
		}
		return writeAudits(ctx, tx, audits)
	})
	return added, penalties, err
}

func (s *sqliteStore) ConfirmCommunityDecision(ctx context.Context, e CommunityEvent, quorum bool, penalty float64,
	audits []AuditEvent) (bool, []TrustPenalty, error) {
	added := false
	var penalties []TrustPenalty
	err := s.write(ctx, func(tx *sql.Tx) error {
		ok, err := insertEvent(ctx, tx, e)
		if err != nil || !ok {
			return err
		}
		added = true
		if quorum {
			n, err := execCount(ctx, tx, `UPDATE community_decisions SET confirmed_at_ms = ?
				WHERE id = ? AND confirmed_at_ms = 0 AND state != 'withdrawn'`, e.AtMs, e.DecisionID)
			if err != nil {
				return err
			}
			if n > 0 {
				if penalties, err = penalizeFalseDisputes(ctx, tx, e.DecisionID, penalty, e.AtMs); err != nil {
					return err
				}
			}
		}
		return writeAudits(ctx, tx, audits)
	})
	return added, penalties, err
}

func (s *sqliteStore) CommunityEvents(ctx context.Context, decisionID int64) ([]CommunityEvent, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, decision_id, kind, operator_id, peer_id, at_ms, reason, weight,
		penalized, automatic, keys FROM community_events WHERE decision_id = ? ORDER BY id`, decisionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CommunityEvent
	for rows.Next() {
		var e CommunityEvent
		var penalized, automatic int
		var keys string
		if err := rows.Scan(&e.ID, &e.DecisionID, &e.Kind, &e.OperatorID, &e.PeerID, &e.AtMs, &e.Reason, &e.Weight,
			&penalized, &automatic, &keys); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(keys), &e.Keys); err != nil {
			return nil, fmt.Errorf("community event keys: %w", err)
		}
		e.Penalized, e.Automatic = penalized != 0, automatic != 0
		out = append(out, e)
	}
	return out, rows.Err()
}

// RecordCommunityAck records the versions that the peer received up to the outbox ID after. An entry counts when the
// peer is a downstream sub-master entitled to it now, and the entry is not targeted at another peer: an observe version while the decision is a canary and the peer
// a canary, a block version once it is distributed; neither while paused or expired. The statement reads only the
// community entries after the peer's acknowledged position (outbox_community), so an exchange without new entries
// costs one read of the peer row.
func (s *sqliteStore) RecordCommunityAck(ctx context.Context, peerID string, after, nowMs int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		var ack int64
		err := tx.QueryRowContext(ctx, `SELECT community_ack FROM peers WHERE master_id = ?`, peerID).Scan(&ack)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if after <= ack {
			return nil
		}
		var head sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT seq FROM sqlite_sequence WHERE name = 'outbox'`).Scan(&head); err != nil &&
			!errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if after > head.Int64 {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO community_deliveries (decision_id, peer_id, kind, at_ms)
			SELECT o.community_id, p.master_id, json_extract(o.body, '$.version'), ?
			FROM outbox o
			JOIN community_decisions d ON d.id = o.community_id
			JOIN peers p ON p.master_id = ?
			WHERE o.kind = 'community' AND o.void = 0 AND o.id > ? AND o.id <= ? AND o.peer_id IN ('', p.master_id)
				AND p.role = 'downstream_submaster' AND d.expires_at_ms > ? AND d.paused_until_ms <= ?
				AND ((json_extract(o.body, '$.version') = 'observe' AND d.state = 'canary' AND p.canary = 1)
					OR (json_extract(o.body, '$.version') = 'block' AND d.state = 'distributed'))
			ON CONFLICT (decision_id, peer_id, kind) DO NOTHING`,
			nowMs, peerID, ack, after, nowMs, nowMs); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE peers SET community_ack = ? WHERE master_id = ?`, after, peerID)
		return err
	})
}

// ResumeCommunityPauses queues, once per pause, the version that is due for each decision whose pause has ended: the
// observe version of a canary, the block version of a distributed decision.
func (s *sqliteStore) ResumeCommunityPauses(ctx context.Context, nowMs int64) (int64, error) {
	var n int64
	err := s.write(ctx, func(tx *sql.Tx) error {
		const due = `state IN ('canary', 'distributed') AND paused_until_ms != 0 AND paused_until_ms <= ?
			AND resume_queued = 0`
		res, err := tx.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms, community_id)
			SELECT 'community', NULL, lower(hex(CASE WHEN state = 'distributed' THEN block_id ELSE observe_id END)),
				json_object('version', CASE WHEN state = 'distributed' THEN 'block' ELSE 'observe' END), ?, id
			FROM community_decisions WHERE `+due+` AND expires_at_ms > ?`, nowMs, nowMs, nowMs)
		if err != nil {
			return err
		}
		if n, err = res.RowsAffected(); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE community_decisions SET resume_queued = 1 WHERE `+due, nowMs)
		return err
	})
	return n, err
}

func (s *sqliteStore) CommunityDeliveries(ctx context.Context, decisionID int64) ([]CommunityDelivery, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT decision_id, peer_id, kind, at_ms FROM community_deliveries
		WHERE decision_id = ? ORDER BY at_ms, peer_id, kind`, decisionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CommunityDelivery
	for rows.Next() {
		var d CommunityDelivery
		if err := rows.Scan(&d.DecisionID, &d.PeerID, &d.Kind, &d.AtMs); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *sqliteStore) PromoteCommunityDecision(ctx context.Context, id, nowMs int64, signedBlock json.RawMessage,
	audit AuditEvent) (bool, error) {
	ok := false
	err := s.write(ctx, func(tx *sql.Tx) error {
		n, err := execCount(ctx, tx, `UPDATE community_decisions SET state = 'distributed', promoted_at_ms = ?,
			signed_block = ? WHERE id = ? AND state = 'canary'`, nowMs, string(signedBlock), id)
		if err != nil || n == 0 {
			return err
		}
		ok = true
		if err := addOutboxCommunity(ctx, tx, id, CommunityBlock, nowMs); err != nil {
			return err
		}
		_, err = appendAudit(ctx, tx, audit)
		return err
	})
	return ok, err
}

func (s *sqliteStore) WithdrawCommunityDecision(ctx context.Context, id, nowMs int64, reason string,
	revocations json.RawMessage, penalties []TrustPenalty, audits []AuditEvent) (bool, error) {
	if len(revocations) == 0 {
		revocations = json.RawMessage("[]")
	}
	ok := false
	err := s.write(ctx, func(tx *sql.Tx) error {
		n, err := execCount(ctx, tx, `UPDATE community_decisions SET state = 'withdrawn', withdrawn_at_ms = ?,
			withdrawn_reason = ?, signed_revocations = ? WHERE id = ? AND state != 'withdrawn'`,
			nowMs, reason, string(revocations), id)
		if err != nil || n == 0 {
			return err
		}
		ok = true
		if err := addOutboxRevocations(ctx, tx, id, nowMs); err != nil {
			return err
		}
		for _, p := range penalties {
			if _, err := deductTrust(ctx, tx, p, id, nowMs); err != nil {
				return err
			}
		}
		return writeAudits(ctx, tx, audits)
	})
	return ok, err
}

func (s *sqliteStore) CommunityRevocations(ctx context.Context, id int64) (json.RawMessage, error) {
	var raw string
	err := s.r.QueryRowContext(ctx, `SELECT signed_revocations FROM community_decisions WHERE id = ?`, id).Scan(&raw)
	if err != nil {
		return nil, notFound(err)
	}
	return json.RawMessage(raw), nil
}

func (s *sqliteStore) PruneCommunityDecisions(ctx context.Context, beforeMs, nowMs int64) (int64, error) {
	return execCount(ctx, s.w, `DELETE FROM community_decisions WHERE expires_at_ms < ?
		OR (state = 'withdrawn' AND withdrawn_at_ms < ? AND expires_at_ms <= ?)`, beforeMs, beforeMs, nowMs)
}
