package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
)

// Outbox kinds: a shareable decision was stored (upsert) or removed (remove); a dispute goes to one upstream
// community master (dispute); a version or revocation of a community decision goes to the downstream sub-masters
// (community, see community.go).
const (
	OutboxUpsert    = "upsert"
	OutboxRemove    = "remove"
	OutboxDispute   = "dispute"
	OutboxCommunity = "community"
)

// AddOutboxDispute queues a dispute for one upstream community master, peerID. The body is the signed dispute; the
// entry belongs to the zone that refused the decision.
func (s *sqliteStore) AddOutboxDispute(ctx context.Context, zone, decisionID, peerID string, signed json.RawMessage,
	atMs int64) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms, peer_id)
		VALUES (?, ?, ?, ?, ?, ?)`, OutboxDispute, zone, decisionID, string(signed), atMs, peerID)
	return err
}

// OutboxEntry is one outgoing change for federation. Body is the decision for an upsert, the signed dispute for a
// dispute, "{}" for a removal and {"version": ...} for a community entry. Peer is the target of a dispute or of a
// community entry queued for one sub-master (see addOutboxTargeted), empty for all peers of the kind. CommunityID names the community decision of a community entry. Void entries are neither
// sent nor recorded.
type OutboxEntry struct {
	ID          int64
	Kind        string
	Zone        string
	DecisionID  string
	Body        json.RawMessage
	CreatedAtMs int64
	Peer        string
	CommunityID int64
	Void        bool
}

// addOutboxUpsert writes the entry of a stored shareable decision in the transaction of the change.
func addOutboxUpsert(ctx context.Context, tx *sql.Tx, zone, decisionID string, body []byte, atMs int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms)
		VALUES (?, ?, ?, ?, ?)`, OutboxUpsert, zone, decisionID, string(body), atMs)
	return err
}

// addOutboxRemove writes the removal of a decision, if the decision is shareable. The row is read from the
// decisions table, so the removal is recorded only for shareable decisions.
func addOutboxRemove(ctx context.Context, tx *sql.Tx, zone string, id []byte, atMs int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms)
		SELECT ?, zone, lower(hex(id)), '{}', ? FROM decisions
		WHERE zone = ? AND id = ? AND json_extract(body, '$.shareable') = 1`,
		OutboxRemove, atMs, zone, id)
	return err
}

// Outbox returns up to limit entries with an ID after after, oldest first.
func (s *sqliteStore) Outbox(ctx context.Context, after int64, limit int) ([]OutboxEntry, error) {
	if limit < 1 || limit > maxDecisionPage {
		return nil, fmt.Errorf("limit must be 1 to %d: %w", maxDecisionPage, ErrInvalid)
	}
	rows, err := s.r.QueryContext(ctx, `SELECT id, kind, COALESCE(zone, ''), decision_id, body, created_at_ms,
		peer_id, community_id, void FROM outbox WHERE id > ? ORDER BY id LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboxEntry
	for rows.Next() {
		var e OutboxEntry
		var body string
		var void int
		if err := rows.Scan(&e.ID, &e.Kind, &e.Zone, &e.DecisionID, &body, &e.CreatedAtMs, &e.Peer,
			&e.CommunityID, &void); err != nil {
			return nil, err
		}
		e.Body = json.RawMessage(body)
		e.Void = void != 0
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneOutbox deletes the entries created before beforeMs and returns their number.
func (s *sqliteStore) PruneOutbox(ctx context.Context, beforeMs int64) (int64, error) {
	return execCount(ctx, s.w, `DELETE FROM outbox WHERE created_at_ms < ?`, beforeMs)
}
