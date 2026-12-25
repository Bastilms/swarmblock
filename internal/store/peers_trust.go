package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// moveTrust returns trust moved by delta. A penalty stops at floor and a gain at ceil; a value that is already
// above ceil is never lowered by a gain.
func moveTrust(trust, delta, floor, ceil float64) float64 {
	if delta < 0 {
		return max(trust+delta, min(trust, floor))
	}
	return min(trust+delta, max(trust, ceil))
}

// AdjustPeerTrust moves the trust of a peer by delta, with its audit event in the same transaction. ok is false,
// and nothing changes, if the peer is unknown.
func (s *sqliteStore) AdjustPeerTrust(ctx context.Context, masterID string, delta, floor, ceil float64,
	audit AuditEvent) (float64, bool, error) {
	var out float64
	ok := false
	err := s.write(ctx, func(tx *sql.Tx) error {
		var trust float64
		err := tx.QueryRowContext(ctx, `SELECT trust FROM peers WHERE master_id = ?`, masterID).Scan(&trust)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out = moveTrust(trust, delta, floor, ceil)
		if _, err := tx.ExecContext(ctx, `UPDATE peers SET trust = ? WHERE master_id = ?`, out, masterID); err != nil {
			return err
		}
		ok = true
		_, err = appendAudit(ctx, tx, audit)
		return err
	})
	return out, ok, err
}

// ConfirmPeerDecision records that a local decision confirmed a peer decision. The first confirmation raises the
// trust of each named peer by gain (up to ceil) and writes the audit event; later ones change nothing and return
// false. All of it is one transaction.
func (s *sqliteStore) ConfirmPeerDecision(ctx context.Context, zone, id string, peers []string, gain, ceil float64,
	nowMs int64, audit AuditEvent) (bool, error) {
	raw, err := decodeDecisionID(id)
	if err != nil {
		return false, err
	}
	done := false
	err = s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO peer_confirmations (zone, decision_id, confirmed_at_ms)
			VALUES (?, ?, ?) ON CONFLICT (zone, decision_id) DO NOTHING`, zone, raw, nowMs)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		for _, p := range peers {
			var trust float64
			err := tx.QueryRowContext(ctx, `SELECT trust FROM peers WHERE master_id = ?`, p).Scan(&trust)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return fmt.Errorf("peer %s trust: %w", p, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE peers SET trust = ? WHERE master_id = ?`,
				moveTrust(trust, gain, 0, ceil), p); err != nil {
				return err
			}
		}
		done = true
		_, err = appendAudit(ctx, tx, audit)
		return err
	})
	return done, err
}

// PruneConfirmations deletes the confirmations of adopted decisions that have no active part at nowMs, and returns
// their number. A block cut into parts keeps its confirmation while a part is active, so the parts cannot confirm
// it again. A decision withdrawn by its relay can be adopted again; its confirmation is pruned with it, so the new
// adoption may confirm once more.
func (s *sqliteStore) PruneConfirmations(ctx context.Context, nowMs int64) (int64, error) {
	// Two EXISTS conditions, each an index lookup: the decision itself (primary key), or a part whose chain names the
	// confirmed decision as its origin (peer_chains_origin), with the part looked up by its primary key.
	return execCount(ctx, s.w, `DELETE FROM peer_confirmations WHERE NOT EXISTS (
		SELECT 1 FROM decisions d WHERE d.zone = peer_confirmations.zone AND d.id = peer_confirmations.decision_id
		AND d.removed_at_ms = 0 AND d.expires_at_ms > ?1)
		AND NOT EXISTS (
		SELECT 1 FROM peer_chains c WHERE c.zone = peer_confirmations.zone AND c.origin_id = peer_confirmations.decision_id
		AND EXISTS (SELECT 1 FROM decisions d WHERE d.zone = c.zone AND d.id = c.decision_id
		AND d.removed_at_ms = 0 AND d.expires_at_ms > ?1))`, nowMs)
}
