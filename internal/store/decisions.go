package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// prepared is a decision that passed the checks and has its range computed.
type prepared struct {
	d      wire.Decision
	id     []byte
	lo, hi []byte
}

// maxDecisionPage bounds ListDecisions pages.
const maxDecisionPage = 1000

func familyOf(p netip.Prefix) int {
	if p.Addr().Is4() {
		return 4
	}
	return 6
}

func prepare(zone string, d wire.Decision) (prepared, error) {
	if err := checkID(zone); err != nil {
		return prepared{}, err
	}
	id, err := decodeDecisionID(d.ID)
	if err != nil {
		return prepared{}, err
	}
	if !d.Target.IsValid() || d.Target != d.Target.Masked() {
		return prepared{}, fmt.Errorf("decision target must be a masked prefix: %w", ErrInvalid)
	}
	switch d.Action {
	case wire.Block, wire.Allow, wire.Observe:
	default:
		return prepared{}, fmt.Errorf("decision action %q: %w", d.Action, ErrInvalid)
	}
	switch d.Source {
	case wire.Local, wire.Peer, wire.Community, wire.Manual:
	default:
		return prepared{}, fmt.Errorf("decision source %q: %w", d.Source, ErrInvalid)
	}
	if d.ExpiresAtMs <= 0 {
		return prepared{}, fmt.Errorf("decision expiry: %w", ErrInvalid)
	}
	// A NUL is stored as \u0000 in the body, which PostgreSQL's jsonb casts reject.
	if strings.ContainsRune(d.Origin, 0) {
		return prepared{}, fmt.Errorf("decision origin holds a NUL: %w", ErrInvalid)
	}
	for _, sc := range d.Scenarios {
		if strings.ContainsRune(sc, 0) {
			return prepared{}, fmt.Errorf("decision scenario holds a NUL: %w", ErrInvalid)
		}
	}
	lo, hi := prefixRange(d.Target)
	return prepared{d: d, id: id, lo: lo, hi: hi}, nil
}

func decodeDecisionID(id string) ([]byte, error) {
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 16 {
		return nil, fmt.Errorf("decision id must be 16 bytes of hex: %w", ErrInvalid)
	}
	return raw, nil
}

// prefixRange returns the first and last address of p as 16-byte values. IPv4 is mapped into
// ::ffff:0:0/96, so the BLOBs compare like the addresses and ranges are index ranges.
func prefixRange(p netip.Prefix) (lo, hi []byte) {
	p = p.Masked()
	a := p.Addr().As16()
	b := a
	bits := p.Bits()
	if p.Addr().Is4() {
		bits += 96
	}
	for i := bits; i < 128; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	return a[:], b[:]
}

// nextVersion takes the next version of the zone; ErrNotFound if the zone does not exist.
func nextVersion(ctx context.Context, q querier, zone string) (uint64, error) {
	var v int64
	err := q.QueryRowContext(ctx, `UPDATE zones SET version = version + 1 WHERE zone = ? RETURNING version`,
		zone).Scan(&v)
	if err != nil {
		return 0, notFound(err)
	}
	return uint64(v), nil
}

func logChange(ctx context.Context, q querier, zone string, version uint64, op string, id []byte) error {
	_, err := q.ExecContext(ctx, `INSERT INTO decision_log (zone, version, op, id) VALUES (?, ?, ?, ?)`,
		zone, int64(version), op, id)
	return err
}

// storeTx writes a decision as the next version of the zone, with its log entry. With share, a shareable decision
// gets an outbox entry; the parts of a peer block do not, as the peers have the block it was cut from.
func storeTx(ctx context.Context, tx *sql.Tx, zone string, p prepared, share bool) (wire.Decision, error) {
	v, err := nextVersion(ctx, tx, zone)
	if err != nil {
		return wire.Decision{}, err
	}
	d := p.d
	d.Zone = zone
	d.Version = v
	body, err := json.Marshal(d)
	if err != nil {
		return wire.Decision{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO decisions (zone, id, version, action, source, family, target,
		net_start, net_end, expires_at_ms, removed_at_ms, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
		ON CONFLICT (zone, id) DO UPDATE SET version = excluded.version, action = excluded.action,
		source = excluded.source, family = excluded.family, target = excluded.target,
		net_start = excluded.net_start, net_end = excluded.net_end,
		expires_at_ms = excluded.expires_at_ms, removed_at_ms = 0, body = excluded.body`,
		zone, p.id, int64(v), string(d.Action), string(d.Source), familyOf(d.Target), d.Target.String(),
		p.lo, p.hi, d.ExpiresAtMs, string(body))
	if err != nil {
		return wire.Decision{}, err
	}
	if err := logChange(ctx, tx, zone, v, "upsert", p.id); err != nil {
		return wire.Decision{}, err
	}
	if d.Shareable && share {
		if err := addOutboxUpsert(ctx, tx, zone, hex.EncodeToString(p.id), body, d.CreatedAtMs); err != nil {
			return wire.Decision{}, err
		}
	}
	return d, nil
}

// retire removes an active decision as the next version of the zone. With unexpiredOnly, a decision
// whose expiry is not after nowMs counts as inactive. With share, a shareable decision gets an outbox entry;
// expiry does not share, every peer expires its own copy. ErrNotFound if nothing was active.
func retire(ctx context.Context, tx *sql.Tx, zone string, id []byte, nowMs int64, unexpiredOnly, share bool) (uint64, error) {
	if nowMs <= 0 {
		return 0, fmt.Errorf("time must be positive: %w", ErrInvalid)
	}
	err := updateOne(ctx, tx, `UPDATE decisions SET removed_at_ms = ?3
		WHERE zone = ?1 AND id = ?2 AND removed_at_ms = 0 AND (?4 = 0 OR expires_at_ms > ?3)`,
		zone, id, nowMs, b2i(unexpiredOnly))
	if err != nil {
		return 0, err
	}
	v, err := nextVersion(ctx, tx, zone)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE decisions SET version = ? WHERE zone = ? AND id = ?`,
		int64(v), zone, id); err != nil {
		return 0, err
	}
	if err := logChange(ctx, tx, zone, v, "remove", id); err != nil {
		return 0, err
	}
	if share {
		if err := addOutboxRemove(ctx, tx, zone, id, nowMs); err != nil {
			return 0, err
		}
	}
	return v, nil
}

func (s *sqlStore) PutDecision(ctx context.Context, zone string, d wire.Decision, strike *Strike,
	audit *AuditEvent) (wire.Decision, error) {
	p, err := prepare(zone, d)
	if err != nil {
		return wire.Decision{}, err
	}
	var out wire.Decision
	err = s.write(ctx, func(tx *sql.Tx) error {
		out, err = storeTx(ctx, tx, zone, p, true)
		if err != nil {
			return err
		}
		if strike != nil {
			if err := setStrike(ctx, tx, *strike); err != nil {
				return err
			}
		}
		if audit != nil {
			_, err = appendAudit(ctx, tx, *audit)
		}
		return err
	})
	return out, err
}

func (s *sqlStore) RemoveDecision(ctx context.Context, zone, id string, nowMs int64, audit *AuditEvent) (uint64, error) {
	if err := checkID(zone); err != nil {
		return 0, err
	}
	raw, err := decodeDecisionID(id)
	if err != nil {
		return 0, err
	}
	var v uint64
	err = s.write(ctx, func(tx *sql.Tx) error {
		v, err = retire(ctx, tx, zone, raw, nowMs, false, true)
		if err != nil {
			return err
		}
		if audit != nil {
			_, err = appendAudit(ctx, tx, *audit)
		}
		return err
	})
	return v, err
}

func (s *sqlStore) ReplaceDecision(ctx context.Context, zone, id string, parts []wire.Decision, nowMs int64,
	audit *AuditEvent) (Replacement, error) {
	if err := checkID(zone); err != nil {
		return Replacement{}, err
	}
	raw, err := decodeDecisionID(id)
	if err != nil {
		return Replacement{}, err
	}
	prepped := make([]prepared, 0, len(parts))
	for _, part := range parts {
		p, err := prepare(zone, part)
		if err != nil {
			return Replacement{}, err
		}
		prepped = append(prepped, p)
	}
	var out Replacement
	err = s.write(ctx, func(tx *sql.Tx) error {
		var chained int
		if err := tx.QueryRowContext(ctx, `SELECT CAST(EXISTS (SELECT 1 FROM peer_chains WHERE zone = ? AND decision_id = ?) AS INTEGER)`,
			zone, raw).Scan(&chained); err != nil {
			return err
		}
		out.RemovedVersion, err = retire(ctx, tx, zone, raw, nowMs, true, true)
		if err != nil {
			return err
		}
		out.Stored = make([]wire.Decision, 0, len(prepped))
		for _, p := range prepped {
			d, err := storeTx(ctx, tx, zone, p, chained == 0)
			if err != nil {
				return err
			}
			if chained == 1 {
				// A part of a peer block keeps its chain, so the origin's revocation and the peer's removal reach it.
				if _, err := tx.ExecContext(ctx, `INSERT INTO peer_chains (zone, decision_id, origin_id, from_peer, relay)
					SELECT zone, ?, origin_id, from_peer, relay FROM peer_chains WHERE zone = ? AND decision_id = ?`,
					p.id, zone, raw); err != nil {
					return err
				}
			}
			out.Stored = append(out.Stored, d)
		}
		if chained == 1 && len(prepped) > 0 {
			// The parts hold the chain now. The retired original would keep the block adopted after the relay
			// withdrew every part, so its chain is cleared too (see adopted).
			if _, err := tx.ExecContext(ctx, `UPDATE peer_chains SET from_peer = '' WHERE zone = ? AND decision_id = ?`,
				zone, raw); err != nil {
				return err
			}
		}
		if audit != nil {
			_, err = appendAudit(ctx, tx, *audit)
		}
		return err
	})
	return out, err
}

func (s *sqlStore) BumpVersionWithState(ctx context.Context, zone, key, value string) (uint64, error) {
	var v uint64
	err := s.write(ctx, func(tx *sql.Tx) error {
		var err error
		if v, err = nextVersion(ctx, tx, zone); err != nil {
			return err
		}
		return setState(ctx, tx, key, value)
	})
	return v, err
}

// ListDecisions returns the active decisions after afterVersion, oldest first; the caller pages with
// the last version it got. Target matches by interval overlap (as the stored ranges are exact).
func (s *sqlStore) ListDecisions(ctx context.Context, zone string, f DecisionFilter, nowMs int64,
	afterVersion uint64, limit int) ([]wire.Decision, error) {
	if err := checkID(zone); err != nil {
		return nil, err
	}
	if limit < 1 || limit > maxDecisionPage || afterVersion > math.MaxInt64 {
		return nil, fmt.Errorf("limit must be 1..%d: %w", maxDecisionPage, ErrInvalid)
	}
	q := `SELECT body FROM decisions WHERE zone = ? AND removed_at_ms = 0 AND expires_at_ms > ? AND version > ?`
	args := []any{zone, nowMs, int64(afterVersion)}
	if f.Action != "" {
		q += " AND action = ?"
		args = append(args, string(f.Action))
	}
	if f.Source != "" {
		q += " AND source = ?"
		args = append(args, string(f.Source))
	}
	if f.Target.IsValid() {
		lo, hi := prefixRange(f.Target)
		q += " AND family = ? AND net_start <= ? AND net_end >= ?"
		args = append(args, familyOf(f.Target), hi, lo)
	}
	q += " ORDER BY version LIMIT ?"
	args = append(args, limit)
	rows, err := s.r.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []wire.Decision
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		var d wire.Decision
		if err := json.Unmarshal([]byte(body), &d); err != nil {
			return nil, fmt.Errorf("stored decision: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// OverlappingDecisions uses the range columns: the decisions inside net, and the supernets of net, whose
// start is the masked network address at one of the lengths up to net's own. Candidates are then checked
// exactly. Active allow decisions are returned whether or not they overlap, as in the Rust master.
// The indexes are fixed: for ORDER BY version SQLite would otherwise walk all active decisions of the zone.
func (s *sqlStore) OverlappingDecisions(ctx context.Context, zone string, net netip.Prefix,
	nowMs int64) ([]wire.Decision, error) {
	if err := checkID(zone); err != nil {
		return nil, err
	}
	if !net.IsValid() {
		return nil, fmt.Errorf("prefix: %w", ErrInvalid)
	}
	net = net.Masked()
	lo, hi := prefixRange(net)
	args := []any{zone, nowMs, lo, hi}
	var marks []string
	for l := 0; l <= net.Bits(); l++ {
		start := netip.PrefixFrom(net.Addr(), l).Masked().Addr().As16()
		args = append(args, start[:])
		marks = append(marks, fmt.Sprintf("?%d", len(args)))
	}
	query := `SELECT version, body FROM decisions INDEXED BY decisions_allow WHERE zone = ?1 AND removed_at_ms = 0 AND expires_at_ms > ?2
		AND action = 'allow'
		UNION
		SELECT version, body FROM decisions INDEXED BY decisions_net WHERE zone = ?1 AND removed_at_ms = 0 AND expires_at_ms > ?2
		AND net_start BETWEEN ?3 AND ?4
		UNION
		SELECT version, body FROM decisions INDEXED BY decisions_net WHERE zone = ?1 AND removed_at_ms = 0 AND expires_at_ms > ?2
		AND net_start IN (` + strings.Join(marks, ",") + `)
		ORDER BY version`
	if s.pg {
		// PostgreSQL plans the query itself; the index hints name SQLite indexes.
		query = strings.NewReplacer(" INDEXED BY decisions_allow", "", " INDEXED BY decisions_net", "").Replace(query)
	}
	rows, err := s.r.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []wire.Decision
	for rows.Next() {
		var version int64
		var body string
		if err := rows.Scan(&version, &body); err != nil {
			return nil, err
		}
		var d wire.Decision
		if err := json.Unmarshal([]byte(body), &d); err != nil {
			return nil, fmt.Errorf("stored decision: %w", err)
		}
		if d.Action == wire.Allow || d.Target.Overlaps(net) {
			out = append(out, d)
		}
	}
	return out, rows.Err()
}

func (s *sqlStore) Snapshot(ctx context.Context, zone string, nowMs int64) (Snapshot, error) {
	var snap Snapshot
	err := s.read(ctx, func(tx *sql.Tx) error {
		var v int64
		if err := tx.QueryRowContext(ctx, `SELECT version FROM zones WHERE zone = ?`, zone).Scan(&v); err != nil {
			return notFound(err)
		}
		decisions, err := activeDecisions(ctx, tx, zone, nowMs)
		snap = Snapshot{Version: uint64(v), Decisions: decisions}
		return err
	})
	return snap, err
}

func activeDecisions(ctx context.Context, q querier, zone string, nowMs int64) ([]wire.Decision, error) {
	rows, err := q.QueryContext(ctx, `SELECT body FROM decisions WHERE zone = ? AND removed_at_ms = 0
		AND expires_at_ms > ? ORDER BY version`, zone, nowMs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []wire.Decision
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		var d wire.Decision
		if err := json.Unmarshal([]byte(body), &d); err != nil {
			return nil, fmt.Errorf("stored decision: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *sqlStore) ChangesSince(ctx context.Context, zone string, from uint64) (Delta, error) {
	if from > math.MaxInt64 {
		return Delta{}, ErrNeedSnapshot
	}
	var delta Delta
	err := s.read(ctx, func(tx *sql.Tx) error {
		var cur, compacted int64
		if err := tx.QueryRowContext(ctx, `SELECT version, compacted_through FROM zones WHERE zone = ?`,
			zone).Scan(&cur, &compacted); err != nil {
			return notFound(err)
		}
		if int64(from) < compacted || int64(from) > cur {
			return ErrNeedSnapshot
		}
		rows, err := tx.QueryContext(ctx, `SELECT l.version, l.op, l.id, d.body
			FROM decision_log l LEFT JOIN decisions d ON d.zone = l.zone AND d.id = l.id
			WHERE l.zone = ? AND l.version > ?
			AND l.version = (SELECT max(m.version) FROM decision_log m WHERE m.zone = l.zone AND m.id = l.id)
			ORDER BY l.version`, zone, int64(from))
		if err != nil {
			return err
		}
		defer rows.Close()
		delta = Delta{Version: uint64(cur)}
		for rows.Next() {
			var v int64
			var op string
			var id []byte
			var body sql.NullString
			if err := rows.Scan(&v, &op, &id, &body); err != nil {
				return err
			}
			c := Change{Version: uint64(v), ID: hex.EncodeToString(id)}
			switch op {
			case "remove":
			case "upsert":
				if !body.Valid {
					return fmt.Errorf("log entry %d has no decision: corrupt store", v)
				}
				var d wire.Decision
				if err := json.Unmarshal([]byte(body.String), &d); err != nil {
					return fmt.Errorf("stored decision: %w", err)
				}
				c.Decision = &d
			default:
				return fmt.Errorf("log op %q: corrupt store", op)
			}
			delta.Changes = append(delta.Changes, c)
		}
		return rows.Err()
	})
	return delta, err
}

func (s *sqlStore) Expire(ctx context.Context, nowMs int64) ([]Expired, error) {
	var out []Expired
	err := s.write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT zone, id FROM decisions
			WHERE removed_at_ms = 0 AND expires_at_ms <= ?`, nowMs)
		if err != nil {
			return err
		}
		type item struct {
			zone string
			id   []byte
		}
		var items []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.zone, &it.id); err != nil {
				_ = rows.Close()
				return err
			}
			items = append(items, it)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		// Sorted here, not in SQL: ORDER BY would make the planner scan the table.
		sort.Slice(items, func(i, j int) bool {
			if items[i].zone != items[j].zone {
				return items[i].zone < items[j].zone
			}
			return bytes.Compare(items[i].id, items[j].id) < 0
		})
		for _, it := range items {
			v, err := retire(ctx, tx, it.zone, it.id, nowMs, false, false)
			if err != nil {
				return err
			}
			out = append(out, Expired{Zone: it.zone, ID: hex.EncodeToString(it.id), Version: v})
		}
		return nil
	})
	return out, err
}

// CompactLog deletes the log entries that are older than the newest keep versions of each zone.
func (s *sqlStore) CompactLog(ctx context.Context, keep uint64) (int64, error) {
	if keep > math.MaxInt64 {
		return 0, fmt.Errorf("keep: %w", ErrInvalid)
	}
	var deleted int64
	err := s.write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `UPDATE zones SET compacted_through = max(compacted_through, version - ?1)
			WHERE version - ?1 > compacted_through RETURNING zone, compacted_through`, int64(keep))
		if err != nil {
			return err
		}
		type zoneCut struct {
			zone    string
			through int64
		}
		var cuts []zoneCut
		for rows.Next() {
			var c zoneCut
			if err := rows.Scan(&c.zone, &c.through); err != nil {
				_ = rows.Close()
				return err
			}
			cuts = append(cuts, c)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, c := range cuts {
			n, err := execCount(ctx, tx, `DELETE FROM decision_log WHERE zone = ? AND version <= ?`,
				c.zone, c.through)
			if err != nil {
				return err
			}
			deleted += n
		}
		return nil
	})
	return deleted, err
}

// pruneBatch is how many decisions PruneDecisions deletes in one transaction.
const pruneBatch = 1000

// pruneDecisionsSQL selects the next batch of decisions PruneDecisions may delete, after the rowid cursor.
// decisions is a rowid table, so the cursor reads the table once per run; the log check uses decision_log_id.
const pruneDecisionsSQL = `SELECT rowid, zone, id FROM decisions
	WHERE rowid > ?1 AND removed_at_ms > 0 AND removed_at_ms < ?2 AND expires_at_ms < ?2
	AND NOT EXISTS (SELECT 1 FROM decision_log l WHERE l.zone = decisions.zone AND l.id = decisions.id)
	ORDER BY rowid LIMIT ?3`

// pgPruneDecisionsSQL is the PostgreSQL form: without rowid, the cursor walks the primary key (zone, id).
const pgPruneDecisionsSQL = `SELECT zone, id FROM decisions
	WHERE (zone, id) > (?, ?) AND removed_at_ms > 0 AND removed_at_ms < ? AND expires_at_ms < ?
	AND NOT EXISTS (SELECT 1 FROM decision_log l WHERE l.zone = decisions.zone AND l.id = decisions.id)
	ORDER BY zone, id LIMIT ?`

// PruneDecisions deletes the decisions that were removed and expired before beforeMs, with their peer chains. A
// decision that a change log entry still names stays, as ChangesSince reads it. Each batch is one transaction, so
// the writer is not held long after a big backlog. It returns the number of decisions deleted.
func (s *sqlStore) PruneDecisions(ctx context.Context, beforeMs int64) (int64, error) {
	type victim struct {
		rowid int64
		zone  string
		id    []byte
	}
	var deleted, afterRowID int64
	afterZone, afterID := "", []byte{}
	for {
		if err := ctx.Err(); err != nil {
			return deleted, err
		}
		var batch []victim
		err := s.write(ctx, func(tx *sql.Tx) error {
			batch = batch[:0]
			var rows *sql.Rows
			var err error
			if s.pg {
				rows, err = tx.QueryContext(ctx, pgPruneDecisionsSQL, afterZone, afterID, beforeMs, beforeMs, pruneBatch)
			} else {
				rows, err = tx.QueryContext(ctx, pruneDecisionsSQL, afterRowID, beforeMs, pruneBatch)
			}
			if err != nil {
				return err
			}
			for rows.Next() {
				var v victim
				var scanErr error
				if s.pg {
					scanErr = rows.Scan(&v.zone, &v.id)
				} else {
					scanErr = rows.Scan(&v.rowid, &v.zone, &v.id)
				}
				if scanErr != nil {
					_ = rows.Close()
					return scanErr
				}
				batch = append(batch, v)
			}
			if err := rows.Close(); err != nil {
				return err
			}
			if err := rows.Err(); err != nil {
				return err
			}
			for _, v := range batch {
				if _, err := tx.ExecContext(ctx, `DELETE FROM peer_chains WHERE zone = ? AND decision_id = ?`,
					v.zone, v.id); err != nil {
					return err
				}
				if s.pg {
					if _, err := tx.ExecContext(ctx, `DELETE FROM decisions WHERE zone = ? AND id = ?`, v.zone, v.id); err != nil {
						return err
					}
				} else if _, err := tx.ExecContext(ctx, `DELETE FROM decisions WHERE rowid = ?`, v.rowid); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return deleted, err
		}
		if len(batch) == 0 {
			return deleted, nil
		}
		deleted += int64(len(batch))
		last := batch[len(batch)-1]
		afterRowID, afterZone, afterID = last.rowid, last.zone, last.id
	}
}
