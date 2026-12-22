package client

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"

	_ "modernc.org/sqlite"

	"git.ar21.de/sebleh/swarmblock/internal/client/source"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// schema is version 1 of the client state. Applied databases are never changed in place.
const schema = `
CREATE TABLE offsets (
	source_key TEXT PRIMARY KEY NOT NULL,
	inode      INTEGER NOT NULL DEFAULT 0,
	offset     INTEGER NOT NULL DEFAULT 0,
	cursor     TEXT,
	updated_at INTEGER NOT NULL
) STRICT;
CREATE TABLE outbox (
	seq        INTEGER PRIMARY KEY AUTOINCREMENT,
	signal_id  TEXT NOT NULL UNIQUE,
	signal     TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	attempts   INTEGER NOT NULL DEFAULT 0,
	batch_id   TEXT
) STRICT;
CREATE TABLE pinned (
	name  TEXT PRIMARY KEY NOT NULL,
	value BLOB NOT NULL
) STRICT;
CREATE TABLE local_blocks (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	aggregate     TEXT NOT NULL,
	scenario      TEXT NOT NULL,
	created_at_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX local_blocks_by_time ON local_blocks (created_at_ms);
`

// Names of the pinned values.
const (
	pinMasterKey       = "master_key"
	pinCA              = "ca"
	pinZone            = "zone"
	pinClientID        = "client_id"
	pinCursor          = "blocklist_cursor"
	pinScenarioVersion = "scenario_version"
)

// Store is the SQLite state of the daemon: outbox, offsets, pinned values and local blocks.
type Store struct {
	db *sql.DB
}

// OpenStore opens (and creates, mode 0600) the database and applies the schema if it is new.
func OpenStore(ctx context.Context, path string) (*Store, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	// An existing database may have wider permissions; the mode is set on every open.
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // one writer; keeps transactions simple
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		_ = db.Close()
		return nil, err
	}
	if version == 0 {
		if _, err := db.ExecContext(ctx, schema+"PRAGMA user_version = 1;"); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("create schema: %w", err)
		}
	}
	return &Store{db: db}, nil
}

// Close closes the database.
func (s *Store) Close() error {
	return s.db.Close()
}

// Enqueue puts a signal into the outbox. Beyond max entries the oldest are evicted; the count is returned.
func (s *Store) Enqueue(ctx context.Context, sig wire.Signal, nowMs int64, max int) (int64, error) {
	b, err := json.Marshal(sig)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO outbox (signal_id, signal, created_at) VALUES (?, ?, ?)`,
		sig.ID, string(b), nowMs); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM outbox WHERE seq <= (SELECT seq FROM outbox ORDER BY seq DESC LIMIT 1 OFFSET ?)`, max)
	if err != nil {
		return 0, err
	}
	evicted, _ := res.RowsAffected()
	return evicted, tx.Commit()
}

// OutboxLen is the number of queued signals.
func (s *Store) OutboxLen(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox`).Scan(&n)
	return n, err
}

// Row is one queued signal of a batch.
type Row struct {
	Seq    int64
	Signal wire.Signal
}

// NextBatch returns the next section to send. Rows that already carry a batch ID (an earlier attempt without
// acknowledgement) are sent again under that ID; otherwise the oldest limit rows get newID. A replay is then
// recognised by the master.
func (s *Store) NextBatch(ctx context.Context, limit int, newID []byte) (string, []Row, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, err
	}
	defer tx.Rollback()
	var first sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT batch_id FROM outbox ORDER BY seq ASC LIMIT 1`).Scan(&first)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	id := hex.EncodeToString(newID)
	var query string
	var args []any
	if first.Valid {
		id = first.String
		query, args = `SELECT seq, signal FROM outbox WHERE batch_id = ? ORDER BY seq ASC`, []any{id}
	} else {
		query, args = `SELECT seq, signal FROM outbox WHERE batch_id IS NULL ORDER BY seq ASC LIMIT ?`, []any{limit}
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return "", nil, err
	}
	var out []Row
	for rows.Next() {
		var r Row
		var raw string
		if err := rows.Scan(&r.Seq, &raw); err != nil {
			rows.Close()
			return "", nil, err
		}
		if err := json.Unmarshal([]byte(raw), &r.Signal); err != nil {
			rows.Close()
			return "", nil, fmt.Errorf("outbox row %d: %w", r.Seq, err)
		}
		out = append(out, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", nil, err
	}
	if !first.Valid {
		for _, r := range out {
			if _, err := tx.ExecContext(ctx, `UPDATE outbox SET batch_id = ? WHERE seq = ?`, id, r.Seq); err != nil {
				return "", nil, err
			}
		}
	}
	return id, out, tx.Commit()
}

// Ack removes acknowledged rows.
func (s *Store) Ack(ctx context.Context, seqs []int64) error {
	return s.exec(ctx, `DELETE FROM outbox WHERE seq = ?`, seqs)
}

// MarkAttempt counts a failed send of rows.
func (s *Store) MarkAttempt(ctx context.Context, seqs []int64) error {
	return s.exec(ctx, `UPDATE outbox SET attempts = attempts + 1 WHERE seq = ?`, seqs)
}

func (s *Store) exec(ctx context.Context, q string, seqs []int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, seq := range seqs {
		if _, err := tx.ExecContext(ctx, q, seq); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Pinned returns a pinned value; ok is false if it is not set.
func (s *Store) Pinned(ctx context.Context, name string) ([]byte, bool, error) {
	var v []byte
	err := s.db.QueryRowContext(ctx, `SELECT value FROM pinned WHERE name = ?`, name).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	return v, err == nil, err
}

// SetPinned stores a pinned value.
func (s *Store) SetPinned(ctx context.Context, name string, value []byte) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO pinned (name, value) VALUES (?, ?)`, name, value)
	return err
}

// pinnedU64 reads an 8-byte big-endian counter; 0 if unset.
func (s *Store) pinnedU64(ctx context.Context, name string) (uint64, error) {
	v, ok, err := s.Pinned(ctx, name)
	if err != nil || !ok {
		return 0, err
	}
	if len(v) != 8 {
		return 0, fmt.Errorf("pinned %s: bad length %d", name, len(v))
	}
	return binary.BigEndian.Uint64(v), nil
}

func (s *Store) setPinnedU64(ctx context.Context, name string, v uint64) error {
	return s.SetPinned(ctx, name, binary.BigEndian.AppendUint64(nil, v))
}

// RecordLocalBlock notes an immediate block for the rate limit after a restart.
func (s *Store) RecordLocalBlock(ctx context.Context, agg netip.Prefix, scenario string, nowMs int64) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO local_blocks (aggregate, scenario, created_at_ms) VALUES (?, ?, ?)`,
		agg.String(), scenario, nowMs)
	return err
}

// LocalBlocksSince returns the local immediate blocks since sinceMs.
func (s *Store) LocalBlocksSince(ctx context.Context, sinceMs int64) (map[netip.Prefix][]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT aggregate, created_at_ms FROM local_blocks WHERE created_at_ms >= ?`, sinceMs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[netip.Prefix][]int64{}
	for rows.Next() {
		var agg string
		var at int64
		if err := rows.Scan(&agg, &at); err != nil {
			return nil, err
		}
		p, err := netip.ParsePrefix(agg)
		if err != nil {
			return nil, err
		}
		out[p] = append(out[p], at)
	}
	return out, rows.Err()
}

// The offset store of the file and journald sources (source.OffsetStore).

// LoadOffset implements source.OffsetStore.
func (s *Store) LoadOffset(ctx context.Context, key string) (source.Offset, bool, error) {
	var o source.Offset
	var inode, off int64
	var cursor sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT inode, offset, cursor FROM offsets WHERE source_key = ?`, key).Scan(&inode, &off, &cursor)
	if errors.Is(err, sql.ErrNoRows) {
		return source.Offset{}, false, nil
	}
	if err != nil {
		return source.Offset{}, false, err
	}
	o.Inode, o.Offset, o.Cursor = uint64(inode), off, cursor.String
	return o, true, nil
}

// SaveOffset implements source.OffsetStore.
func (s *Store) SaveOffset(ctx context.Context, key string, o source.Offset) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO offsets (source_key, inode, offset, cursor, updated_at) VALUES (?, ?, ?, ?, ?)`,
		key, int64(o.Inode), o.Offset, o.Cursor, time.Now().Unix())
	return err
}

// ListOffsets implements source.OffsetStore.
func (s *Store) ListOffsets(ctx context.Context, prefix string) (map[string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT source_key, updated_at FROM offsets WHERE substr(source_key, 1, ?) = ?`, len(prefix), prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var k string
		var at int64
		if err := rows.Scan(&k, &at); err != nil {
			return nil, err
		}
		out[k] = time.Unix(at, 0)
	}
	return out, rows.Err()
}

// DeleteOffset implements source.OffsetStore.
func (s *Store) DeleteOffset(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM offsets WHERE source_key = ?`, key)
	return err
}

// newBatchID returns 16 random bytes for an outbox section.
func newBatchID() ([]byte, error) {
	b := make([]byte, 16)
	_, err := rand.Read(b)
	return b, err
}
