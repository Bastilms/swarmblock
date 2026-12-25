package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
	"modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrations embed.FS

// ErrMigrationChanged means an applied migration file differs from the one in this binary (ADR-0020).
var ErrMigrationChanged = errors.New("applied migration changed")

// SQLite constraint codes: UNIQUE and PRIMARY KEY violations.
const (
	sqliteUnique     = 2067
	sqlitePrimaryKey = 1555
	maxAuditPage     = 500
)

// sqlStore uses one writer and a small reader pool. Write transactions are serialized on the
// single writer connection and begin IMMEDIATE, so SQLITE_BUSY cannot occur inside this process.
// shortcut: one process per database file; a second master on the same file is not supported,
// upgrade to the PostgreSQL implementation of Store for that.
type sqlStore struct {
	w *sql.DB
	r *sql.DB
	// pg selects the PostgreSQL behaviour of write, read and the few statements that differ.
	pg bool
	// epoch is the leader epoch of this instance (PostgreSQL only); 0 means no check (offline commands).
	epoch int64
	// lead holds the leader lock; Close releases it.
	lead *Leadership
}

// querier is implemented by *sql.DB (autocommit) and *sql.Tx.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// execer runs one write statement; see wq.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

const pragmas = "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=synchronous(FULL)&_txlock=immediate"

// Open opens the database at path (created with mode 0600 in a private directory) and applies the
// migrations. ":memory:" opens a private in-memory database for tests.
func Open(ctx context.Context, path string) (Store, error) {
	if path == ":memory:" {
		w, err := sql.Open("sqlite", "file::memory:?"+pragmas)
		if err != nil {
			return nil, err
		}
		// One connection: each connection of an in-memory database would be a database of its own.
		w.SetMaxOpenConns(1)
		s := &sqlStore{w: w, r: w}
		if err := migrate(ctx, w); err != nil {
			_ = w.Close()
			return nil, err
		}
		return s, nil
	}
	if err := preparePath(path); err != nil {
		return nil, err
	}
	dsn := "file:" + path + "?" + pragmas + "&_pragma=journal_mode(WAL)"
	w, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	r, err := sql.Open("sqlite", dsn)
	if err != nil {
		_ = w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(4)
	s := &sqlStore{w: w, r: r}
	if err := migrate(ctx, w); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func preparePath(path string) error {
	if err := fsutil.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	info, err := f.Stat()
	_ = f.Close()
	if err != nil {
		return err
	}
	if info.Mode().Perm()&fsutil.ForbidSecret != 0 {
		return fmt.Errorf("database %s has mode %o, must be 0600", path, info.Mode().Perm())
	}
	return nil
}

func (s *sqlStore) Close() error {
	err := s.w.Close()
	if s.r != s.w {
		if err2 := s.r.Close(); err == nil {
			err = err2
		}
	}
	if s.lead != nil {
		_ = s.lead.Close()
	}
	return err
}

// migrationFile is one embedded migration file.
type migrationFile struct {
	version int
	name    string
	digest  string
	script  string
}

// loadMigrations reads the migration files of files in order.
func loadMigrations(files embed.FS, dir string) ([]migrationFile, error) {
	entries, err := fs.ReadDir(files, dir)
	if err != nil {
		return nil, err
	}
	var out []migrationFile
	for _, e := range entries {
		v, err := strconv.Atoi(strings.SplitN(e.Name(), "_", 2)[0])
		if err != nil {
			return nil, fmt.Errorf("migration %s: name must start with its number", e.Name())
		}
		data, err := files.ReadFile(dir + "/" + e.Name())
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(data)
		out = append(out, migrationFile{version: v, name: e.Name(), digest: hex.EncodeToString(sum[:]), script: string(data)})
	}
	return out, nil
}

// readApplied returns the checksums of the applied migrations by version.
func readApplied(ctx context.Context, q querier) (map[int]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT version, sha256 FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	applied := map[int]string{}
	for rows.Next() {
		var v int
		var sum string
		if err := rows.Scan(&v, &sum); err != nil {
			return nil, err
		}
		applied[v] = sum
	}
	return applied, rows.Err()
}

// pendingMigrations returns the files not applied yet. It refuses an applied migration whose file changed
// (ADR-0020) and a database with a migration this binary does not know.
func pendingMigrations(applied map[int]string, files []migrationFile) ([]migrationFile, error) {
	known := map[int]bool{}
	var pending []migrationFile
	for _, m := range files {
		known[m.version] = true
		if prev, ok := applied[m.version]; ok {
			if prev != m.digest {
				return nil, fmt.Errorf("migration %s: %w", m.name, ErrMigrationChanged)
			}
			continue
		}
		pending = append(pending, m)
	}
	for v := range applied {
		if !known[v] {
			return nil, fmt.Errorf("database has migration %d, unknown to this binary", v)
		}
	}
	return pending, nil
}

// migrate applies the embedded SQLite migrations in order, each in its own transaction.
func migrate(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY, name TEXT NOT NULL, sha256 TEXT NOT NULL) STRICT`); err != nil {
		return fmt.Errorf("create migration table: %w", err)
	}
	applied, err := readApplied(ctx, db)
	if err != nil {
		return err
	}
	files, err := loadMigrations(migrations, "migrations")
	if err != nil {
		return err
	}
	pending, err := pendingMigrations(applied, files)
	if err != nil {
		return err
	}
	for _, m := range pending {
		if err := applyMigration(ctx, db, m); err != nil {
			return fmt.Errorf("apply migration %s: %w", m.name, err)
		}
	}
	return nil
}

func applyMigration(ctx context.Context, db *sql.DB, m migrationFile) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, m.script); err != nil {
		_ = tx.Rollback()
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_migrations (version, name, sha256) VALUES (?, ?, ?)`, m.version, m.name, m.digest); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// write runs fn in one transaction; an error from fn rolls all of its changes back. PostgreSQL takes the write
// lock first, so the transaction is serial with the writes of every other instance.
func (s *sqlStore) write(ctx context.Context, fn func(tx *sql.Tx) error) error {
	var opts *sql.TxOptions
	if s.pg {
		// The lock is taken first, so each statement after it must see the commits before it. The database
		// default (repeatable read, serializable) would take the snapshot before the lock.
		opts = &sql.TxOptions{Isolation: sql.LevelReadCommitted}
	}
	tx, err := s.w.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	if s.pg {
		if err := pgWriteLock(ctx, tx); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := s.checkEpoch(ctx, tx); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// wq is the querier for statements that touch several rows or must commit in order. On PostgreSQL each statement
// runs in a write transaction, so it takes the write lock; SQLite is serial on its writer connection anyway.
func (s *sqlStore) wq() execer {
	if s.pg {
		return lockedExec{s}
	}
	return s.w
}

// rq is the connection for reads that must see the latest commit. PostgreSQL reads on the reader pool, so writers
// waiting for the lock cannot block them. SQLite reads on the writer connection, which sees its own writes.
func (s *sqlStore) rq() querier {
	if s.pg {
		return s.r
	}
	return s.w
}

// lockedExec runs each statement in a write transaction (see write).
type lockedExec struct{ s *sqlStore }

func (l lockedExec) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return l.s.exec(ctx, query, args...)
}

// read runs fn in one read transaction, so that several queries see the same state.
func (s *sqlStore) read(ctx context.Context, fn func(tx *sql.Tx) error) error {
	opts := (*sql.TxOptions)(nil)
	if s.pg {
		opts = &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	}
	tx, err := s.r.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return fn(tx)
}

// ---------------------------------------------------------------- helpers

type rowScanner interface {
	Scan(dest ...any) error
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// unique reports a UNIQUE or PRIMARY KEY violation.
func unique(err error) bool {
	var se *sqlite.Error
	if errors.As(err, &se) {
		return se.Code() == sqliteUnique || se.Code() == sqlitePrimaryKey
	}
	return isUniqueViolation(err)
}

// updateOne runs an update that must match exactly one row.
func updateOne(ctx context.Context, q execer, query string, args ...any) error {
	res, err := q.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// checkID accepts [a-z0-9-]{1,64}, the form of zone, client and token IDs.
func checkID(id string) error {
	if len(id) < 1 || len(id) > 64 {
		return fmt.Errorf("id length: %w", ErrInvalid)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return fmt.Errorf("id %q must match [a-z0-9-]: %w", id, ErrInvalid)
		}
	}
	return nil
}

func checkKind(k ClientKind) error {
	if k != KindClient && k != KindBouncer {
		return fmt.Errorf("kind %q: %w", k, ErrInvalid)
	}
	return nil
}

func checkRole(r Role) error {
	if r != RoleViewer && r != RoleOperator && r != RoleAdmin {
		return fmt.Errorf("role %q: %w", r, ErrInvalid)
	}
	return nil
}

func checkRevocation(r Revocation) error {
	switch r.Kind {
	case RevokeCertSerial, RevokeKeyID, RevokeTokenHash:
	default:
		return fmt.Errorf("revocation kind %q: %w", r.Kind, ErrInvalid)
	}
	if len(r.Value) < 1 || len(r.Value) > 64 || len(r.Reason) > 256 {
		return fmt.Errorf("revocation value or reason: %w", ErrInvalid)
	}
	return nil
}

// jsonObject returns the audit details as stored text; empty means an empty object.
func jsonObject(raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return "{}", nil
	}
	if !json.Valid(raw) {
		return "", fmt.Errorf("details are not JSON: %w", ErrInvalid)
	}
	return string(raw), nil
}

// ---------------------------------------------------------------- zones

const zoneCols = `zone, policy, dry_run, dry_run_until_ms, created_at_ms, version`

func scanZone(sc rowScanner) (Zone, error) {
	var z Zone
	var policy string
	var dry int
	err := sc.Scan(&z.ID, &policy, &dry, &z.DryRun.UntilMs, &z.CreatedAtMs, &z.Version)
	z.Policy = json.RawMessage(policy)
	z.DryRun.Enabled = dry == 1
	return z, err
}

func (s *sqlStore) CreateZone(ctx context.Context, zone string, policy json.RawMessage, nowMs int64) error {
	if err := checkID(zone); err != nil {
		return err
	}
	if !json.Valid(policy) {
		return fmt.Errorf("policy is not JSON: %w", ErrInvalid)
	}
	_, err := s.exec(ctx, `INSERT INTO zones (zone, policy, created_at_ms) VALUES (?, ?, ?)`,
		zone, string(policy), nowMs)
	if unique(err) {
		return ErrExists
	}
	return err
}

func (s *sqlStore) Zone(ctx context.Context, zone string) (Zone, error) {
	z, err := scanZone(s.r.QueryRowContext(ctx, `SELECT `+zoneCols+` FROM zones WHERE zone = ?`, zone))
	return z, notFound(err)
}

func (s *sqlStore) Zones(ctx context.Context) ([]Zone, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+zoneCols+` FROM zones ORDER BY zone`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Zone
	for rows.Next() {
		z, err := scanZone(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, z)
	}
	return out, rows.Err()
}

// SetZoneDryRun sets the dry run of a zone and takes its next version, so a replayed frame of the old state is
// refused by the enforcer. The audit event is written in the same transaction.
func (s *sqlStore) SetZoneDryRun(ctx context.Context, zone string, dry wire.DryRun, audit AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := updateOne(ctx, tx,
			`UPDATE zones SET dry_run = ?, dry_run_until_ms = ? WHERE zone = ?`,
			b2i(dry.Enabled), dry.UntilMs, zone); err != nil {
			return err
		}
		if _, err := nextVersion(ctx, tx, zone); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, audit)
		return err
	})
}

func (s *sqlStore) SetZonePolicy(ctx context.Context, zone string, policy json.RawMessage) error {
	if !json.Valid(policy) {
		return fmt.Errorf("policy is not JSON: %w", ErrInvalid)
	}
	return updateOne(ctx, s.wq(), `UPDATE zones SET policy = ? WHERE zone = ?`, string(policy), zone)
}

// ---------------------------------------------------------------- clients and enrollment

const clientCols = `zone, id, kind, public_key, key_id, cert_serial, prev_cert_serial, cert_renewed_at_ms,
	status, trust, dry_run, dry_run_until_ms, enrolled_at_ms, last_seen_ms, last_addr, confirmed_addr, version`

func scanClient(sc rowScanner) (Client, error) {
	var c Client
	var kind, status string
	var keyID []byte
	var dry int
	err := sc.Scan(&c.Zone, &c.ID, &kind, &c.PublicKey, &keyID, &c.CertSerial, &c.PrevCertSerial,
		&c.CertRenewedMs, &status, &c.Trust, &dry, &c.DryRun.UntilMs, &c.EnrolledAtMs, &c.LastSeenMs, &c.LastAddr,
		&c.ConfirmedAddr, &c.Version)
	c.Kind = ClientKind(kind)
	c.Status = ClientStatus(status)
	c.KeyID = hex.EncodeToString(keyID)
	c.DryRun.Enabled = dry == 1
	return c, err
}

// EnrollWithToken redeems the token and creates the client in one transaction, with the audit event
// returned by build. build runs inside the transaction and must not call the store. A failing
// build or insert rolls back the redemption, so the token stays usable.
func (s *sqlStore) EnrollWithToken(ctx context.Context, tokenHash [32]byte, nowMs int64,
	build func(RedeemedToken) (NewClient, AuditEvent, error)) (Client, error) {
	var out Client
	err := s.write(ctx, func(tx *sql.Tx) error {
		var tok RedeemedToken
		var kind string
		err := tx.QueryRowContext(ctx, `UPDATE enrollment_tokens SET used_at_ms = ?
			WHERE token_hash = ? AND used_at_ms = 0 AND expires_at_ms > ? RETURNING zone, kind`,
			nowMs, tokenHash[:], nowMs).Scan(&tok.Zone, &kind)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTokenInvalid
		}
		if err != nil {
			return err
		}
		tok.Kind = ClientKind(kind)
		nc, audit, err := build(tok)
		if err != nil {
			return err
		}
		if err := checkID(nc.ID); err != nil {
			return err
		}
		if len(nc.PublicKey) == 0 || len(nc.CertSerial) == 0 {
			return fmt.Errorf("public key and certificate serial are required: %w", ErrInvalid)
		}
		keyID := sha256.Sum256(nc.PublicKey)
		_, err = tx.ExecContext(ctx, `INSERT INTO clients (zone, id, kind, public_key, key_id, cert_serial,
			status, enrolled_at_ms, last_addr) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
			tok.Zone, nc.ID, string(tok.Kind), nc.PublicKey, keyID[:], nc.CertSerial, nowMs, nc.LastAddr)
		if unique(err) {
			return ErrExists
		}
		if err != nil {
			return err
		}
		if _, err := appendAudit(ctx, tx, audit); err != nil {
			return err
		}
		out = Client{Zone: tok.Zone, ID: nc.ID, Kind: tok.Kind, PublicKey: nc.PublicKey,
			KeyID: hex.EncodeToString(keyID[:]), CertSerial: nc.CertSerial, Status: StatusPending, EnrolledAtMs: nowMs,
			LastAddr: nc.LastAddr}
		return nil
	})
	return out, err
}

func (s *sqlStore) CreateEnrollmentToken(ctx context.Context, tokenHash [32]byte, zone string,
	kind ClientKind, expiresMs int64, createdBy string) error {
	if err := checkID(zone); err != nil {
		return err
	}
	if err := checkKind(kind); err != nil {
		return err
	}
	_, err := s.exec(ctx, `INSERT INTO enrollment_tokens (token_hash, zone, kind, expires_at_ms, created_by)
		VALUES (?, ?, ?, ?, ?)`, tokenHash[:], zone, string(kind), expiresMs, createdBy)
	if unique(err) {
		return ErrExists
	}
	return err
}

func (s *sqlStore) Client(ctx context.Context, zone, id string) (Client, error) {
	c, err := scanClient(s.r.QueryRowContext(ctx, `SELECT `+clientCols+` FROM clients WHERE zone = ? AND id = ?`,
		zone, id))
	return c, notFound(err)
}

func (s *sqlStore) ClientByKeyID(ctx context.Context, keyID string) (Client, error) {
	raw, err := hex.DecodeString(keyID)
	if err != nil || len(raw) != 32 {
		return Client{}, fmt.Errorf("key id: %w", ErrInvalid)
	}
	c, err := scanClient(s.r.QueryRowContext(ctx, `SELECT `+clientCols+` FROM clients WHERE key_id = ?`, raw))
	return c, notFound(err)
}

func (s *sqlStore) Clients(ctx context.Context, zone string) ([]Client, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+clientCols+` FROM clients WHERE zone = ? ORDER BY id`, zone)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdateClient applies ch and appends audit in one transaction. The client is updated by its primary key, so a
// missing client leaves no audit event behind.
func (s *sqlStore) UpdateClient(ctx context.Context, zone, id string, ch ClientChange, audit AuditEvent) error {
	var status *string
	if ch.Status != nil {
		switch *ch.Status {
		case StatusPending, StatusActive, StatusSuspended:
		default:
			return fmt.Errorf("status %q: %w", *ch.Status, ErrInvalid)
		}
		v := string(*ch.Status)
		status = &v
	}
	if ch.Trust != nil && (math.IsNaN(*ch.Trust) || math.IsInf(*ch.Trust, 0) || *ch.Trust < 0) {
		return fmt.Errorf("trust must be finite and >= 0: %w", ErrInvalid)
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := updateOne(ctx, tx, `UPDATE clients SET
			status = COALESCE(?1, status),
			trust = COALESCE(?2, trust),
			confirmed_addr = CASE WHEN ?3 = 1 THEN '' ELSE COALESCE(?4, confirmed_addr) END,
			last_addr = CASE WHEN ?3 = 1 THEN '' ELSE last_addr END
			WHERE zone = ?5 AND id = ?6`,
			status, ch.Trust, b2i(ch.ForgetAddrs), ch.ConfirmedAddr, zone, id); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, audit)
		return err
	})
}

// SetClientDryRun sets the dry run of a client and takes the next version of its zone, in one transaction with
// the audit event.
func (s *sqlStore) SetClientDryRun(ctx context.Context, zone, id string, dry wire.DryRun, audit AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := updateOne(ctx, tx, `UPDATE clients SET dry_run = ?, dry_run_until_ms = ? WHERE zone = ? AND id = ?`,
			b2i(dry.Enabled), dry.UntilMs, zone, id); err != nil {
			return err
		}
		if _, err := nextVersion(ctx, tx, zone); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, audit)
		return err
	})
}

func (s *sqlStore) SetClientTrust(ctx context.Context, zone, id string, trust float64) error {
	if math.IsNaN(trust) || math.IsInf(trust, 0) || trust < 0 {
		return fmt.Errorf("trust must be finite and >= 0: %w", ErrInvalid)
	}
	return updateOne(ctx, s.wq(), `UPDATE clients SET trust = ? WHERE zone = ? AND id = ?`, trust, zone, id)
}

func (s *sqlStore) SetClientLastAddr(ctx context.Context, zone, id, addr string) error {
	return updateOne(ctx, s.wq(), `UPDATE clients SET last_addr = ? WHERE zone = ? AND id = ?`, addr, zone, id)
}

func (s *sqlStore) TouchClient(ctx context.Context, zone, id string, nowMs int64) error {
	return updateOne(ctx, s.w, `UPDATE clients SET last_seen_ms = ? WHERE zone = ? AND id = ?`, nowMs, zone, id)
}

// RenewClientCert swaps the serial atomically: the client must be active with serial expected, and
// the last renewal must lie at least minIntervalMs back. The old serial stays valid as prev_cert_serial.
func (s *sqlStore) RenewClientCert(ctx context.Context, zone, id string, expected, next []byte,
	nowMs, minIntervalMs int64) (CertRenewal, error) {
	if len(next) == 0 {
		return 0, fmt.Errorf("new serial: %w", ErrInvalid)
	}
	var out CertRenewal
	err := s.write(ctx, func(tx *sql.Tx) error {
		c, err := scanClient(tx.QueryRowContext(ctx, `SELECT `+clientCols+` FROM clients WHERE zone = ? AND id = ?`,
			zone, id))
		if err != nil {
			return notFound(err)
		}
		switch {
		case c.Status != StatusActive || !bytes.Equal(c.CertSerial, expected):
			out = Conflict
		case nowMs-c.CertRenewedMs < minIntervalMs:
			out = RateLimited
		default:
			out = Renewed
			return updateOne(ctx, tx, `UPDATE clients SET prev_cert_serial = cert_serial, cert_serial = ?,
				cert_renewed_at_ms = ? WHERE zone = ? AND id = ?`, next, nowMs, zone, id)
		}
		return nil
	})
	return out, err
}

// ClearPrevCertSerial drops the previous serial once the client connects with current.
func (s *sqlStore) ClearPrevCertSerial(ctx context.Context, zone, id string, current []byte) (bool, error) {
	empty := []byte{}
	res, err := s.exec(ctx, `UPDATE clients SET prev_cert_serial = ?
		WHERE zone = ? AND id = ? AND cert_serial = ? AND prev_cert_serial <> ?`, empty, zone, id, current, empty)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RemoveClient revokes first and removes second, as ADR-0023 requires, and logs the audit event.
func (s *sqlStore) RemoveClient(ctx context.Context, zone, id string, revoke []Revocation, audit AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		for _, r := range revoke {
			if err := insertRevocation(ctx, tx, r); err != nil {
				return err
			}
		}
		if err := updateOne(ctx, tx, `DELETE FROM clients WHERE zone = ? AND id = ?`, zone, id); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, audit)
		return err
	})
}

// ---------------------------------------------------------------- tokens and revocations

func (s *sqlStore) Revoke(ctx context.Context, r Revocation) error {
	return insertRevocation(ctx, s.wq(), r)
}

func insertRevocation(ctx context.Context, q execer, r Revocation) error {
	if err := checkRevocation(r); err != nil {
		return err
	}
	_, err := q.ExecContext(ctx, `INSERT INTO revocations (kind, value, reason, revoked_at_ms) VALUES (?, ?, ?, ?)
		ON CONFLICT (kind, value) DO NOTHING`, string(r.Kind), r.Value, r.Reason, r.RevokedAtMs)
	return err
}

func (s *sqlStore) IsRevoked(ctx context.Context, kind RevocationKind, value []byte) (bool, error) {
	var one int
	err := s.r.QueryRowContext(ctx, `SELECT 1 FROM revocations WHERE kind = ? AND value = ?`,
		string(kind), value).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *sqlStore) Revocations(ctx context.Context) ([]Revocation, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT kind, value, reason, revoked_at_ms FROM revocations ORDER BY revoked_at_ms, kind, value`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Revocation
	for rows.Next() {
		var r Revocation
		var kind string
		if err := rows.Scan(&kind, &r.Value, &r.Reason, &r.RevokedAtMs); err != nil {
			return nil, err
		}
		r.Kind = RevocationKind(kind)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- strikes and replay protection

func (s *sqlStore) GetStrike(ctx context.Context, target netip.Prefix) (Strike, error) {
	var level, expires int64
	err := s.r.QueryRowContext(ctx, `SELECT strike, last_expires_at_ms FROM strikes WHERE target = ?`,
		target.String()).Scan(&level, &expires)
	return Strike{Target: target, Level: uint8(level), LastExpiresMs: expires}, notFound(err)
}

func (s *sqlStore) SetStrike(ctx context.Context, st Strike) error {
	return setStrike(ctx, s.wq(), st)
}

func setStrike(ctx context.Context, q execer, st Strike) error {
	if !st.Target.IsValid() {
		return fmt.Errorf("strike target: %w", ErrInvalid)
	}
	_, err := q.ExecContext(ctx, `INSERT INTO strikes (target, strike, last_expires_at_ms) VALUES (?, ?, ?)
		ON CONFLICT (target) DO UPDATE SET strike = excluded.strike,
		last_expires_at_ms = excluded.last_expires_at_ms`,
		st.Target.String(), int64(st.Level), st.LastExpiresMs)
	return err
}

func (s *sqlStore) PruneStrikes(ctx context.Context, beforeMs int64) (int64, error) {
	return execCount(ctx, s.wq(), `DELETE FROM strikes WHERE last_expires_at_ms < ?`, beforeMs)
}

func (s *sqlStore) HasSeenBatch(ctx context.Context, client string, batch []byte) (bool, error) {
	var one int
	err := s.r.QueryRowContext(ctx, `SELECT 1 FROM seen_batches WHERE client = ? AND batch = ?`,
		client, batch).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *sqlStore) RecordBatch(ctx context.Context, client string, batch []byte, nowMs int64) (bool, error) {
	n, err := execCount(ctx, s.wq(), `INSERT INTO seen_batches (client, batch, seen_at_ms) VALUES (?, ?, ?)
		ON CONFLICT (client, batch) DO NOTHING`, client, batch, nowMs)
	return n == 1, err
}

func (s *sqlStore) ForgetBatch(ctx context.Context, client string, batch []byte) (bool, error) {
	n, err := execCount(ctx, s.wq(), `DELETE FROM seen_batches WHERE client = ? AND batch = ?`, client, batch)
	return n == 1, err
}

func (s *sqlStore) PruneSeenBatches(ctx context.Context, beforeMs int64) (int64, error) {
	return execCount(ctx, s.wq(), `DELETE FROM seen_batches WHERE seen_at_ms < ?`, beforeMs)
}

// execCount runs a statement and returns the number of affected rows.
func execCount(ctx context.Context, q execer, query string, args ...any) (int64, error) {
	res, err := q.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---------------------------------------------------------------- audit log and state

func (s *sqlStore) AppendAudit(ctx context.Context, ev AuditEvent) (int64, error) {
	var id int64
	err := s.write(ctx, func(tx *sql.Tx) error {
		var err error
		id, err = appendAudit(ctx, tx, ev)
		return err
	})
	return id, err
}

func appendAudit(ctx context.Context, q querier, ev AuditEvent) (int64, error) {
	details, err := jsonObject(ev.Details)
	if err != nil {
		return 0, err
	}
	if ev.Actor == "" || ev.Action == "" {
		return 0, fmt.Errorf("audit actor and action: %w", ErrInvalid)
	}
	rows, err := q.QueryContext(ctx, `INSERT INTO audit_events (at_ms, actor, action, target, details)
		VALUES (?, ?, ?, ?, ?) RETURNING id`, ev.AtMs, ev.Actor, ev.Action, ev.Target, details)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	if !rows.Next() {
		return 0, rows.Err()
	}
	var id int64
	err = rows.Scan(&id)
	return id, err
}

func (s *sqlStore) AuditEvents(ctx context.Context, f AuditFilter, limit int, beforeID int64) ([]AuditEvent, error) {
	if limit < 1 || limit > maxAuditPage {
		return nil, fmt.Errorf("limit must be 1..%d: %w", maxAuditPage, ErrInvalid)
	}
	var where []string
	var args []any
	if f.Action != "" {
		where = append(where, "action = ?")
		args = append(args, f.Action)
	}
	if f.Actor != "" {
		where = append(where, "actor = ?")
		args = append(args, f.Actor)
	}
	if f.Zone != "" {
		// The zone itself or anything below "<zone>/": a range, so the target index is used.
		where = append(where, "(target = ? OR (target >= ? AND target < ?))")
		args = append(args, f.Zone, f.Zone+"/", f.Zone+"0")
	}
	if f.SinceMs > 0 {
		where = append(where, "at_ms >= ?")
		args = append(args, f.SinceMs)
	}
	if f.UntilMs > 0 {
		where = append(where, "at_ms <= ?")
		args = append(args, f.UntilMs)
	}
	if beforeID > 0 {
		where = append(where, "id < ?")
		args = append(args, beforeID)
	}
	q := `SELECT id, at_ms, actor, action, target, details FROM audit_events`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.r.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEvent
	for rows.Next() {
		var ev AuditEvent
		var details string
		if err := rows.Scan(&ev.ID, &ev.AtMs, &ev.Actor, &ev.Action, &ev.Target, &details); err != nil {
			return nil, err
		}
		ev.Details = json.RawMessage(details)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *sqlStore) PruneAudit(ctx context.Context, beforeMs int64) (int64, error) {
	return execCount(ctx, s.wq(), `DELETE FROM audit_events WHERE at_ms < ?`, beforeMs)
}

func (s *sqlStore) State(ctx context.Context, key string) (string, error) {
	var v string
	err := s.r.QueryRowContext(ctx, `SELECT value FROM master_state WHERE key = ?`, key).Scan(&v)
	return v, notFound(err)
}

func (s *sqlStore) SetState(ctx context.Context, key, value string) error {
	return setState(ctx, s.wq(), key, value)
}

func setState(ctx context.Context, q execer, key, value string) error {
	_, err := q.ExecContext(ctx, `INSERT INTO master_state (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *sqlStore) DeleteState(ctx context.Context, key string) error {
	_, err := s.exec(ctx, `DELETE FROM master_state WHERE key = ?`, key)
	return err
}

// ---------------------------------------------------------------- API tokens

const apiTokenCols = `id, name, scope, hash, role, expires_at_ms, created_at_ms, last_used_at_ms, revoked_at_ms`

func scanAPIToken(sc rowScanner) (APIToken, error) {
	var t APIToken
	var role string
	var hash []byte
	err := sc.Scan(&t.ID, &t.Name, &t.Scope, &hash, &role, &t.ExpiresMs, &t.CreatedMs, &t.LastUsedMs, &t.RevokedMs)
	copy(t.Hash[:], hash)
	t.Role = Role(role)
	return t, err
}

func (s *sqlStore) CreateAPIToken(ctx context.Context, t APIToken) error {
	if err := checkID(t.ID); err != nil {
		return err
	}
	if err := checkRole(t.Role); err != nil {
		return err
	}
	_, err := s.exec(ctx, `INSERT INTO api_tokens (id, name, scope, hash, role, expires_at_ms, created_at_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, t.ID, t.Name, t.Scope, t.Hash[:], string(t.Role), t.ExpiresMs, t.CreatedMs)
	if unique(err) {
		return ErrExists
	}
	return err
}

func (s *sqlStore) APIToken(ctx context.Context, id string) (APIToken, error) {
	t, err := scanAPIToken(s.r.QueryRowContext(ctx, `SELECT `+apiTokenCols+` FROM api_tokens WHERE id = ?`, id))
	return t, notFound(err)
}

func (s *sqlStore) APITokens(ctx context.Context) ([]APIToken, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+apiTokenCols+` FROM api_tokens ORDER BY created_at_ms, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		t, err := scanAPIToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeAPIToken reports whether an active token was revoked.
func (s *sqlStore) RevokeAPIToken(ctx context.Context, id string, nowMs int64) (bool, error) {
	n, err := execCount(ctx, s.wq(), `UPDATE api_tokens SET revoked_at_ms = ? WHERE id = ? AND revoked_at_ms = 0`,
		nowMs, id)
	return n == 1, err
}

func (s *sqlStore) TouchAPIToken(ctx context.Context, id string, nowMs int64) error {
	return updateOne(ctx, s.w, `UPDATE api_tokens SET last_used_at_ms = ? WHERE id = ?`, nowMs, id)
}

// ---------------------------------------------------------------- users and sessions

const userCols = `name, password_hash, role, scope, totp_secret, totp_last_step, disabled, created_at_ms, last_login_ms`

func scanUser(sc rowScanner) (User, error) {
	var u User
	var role string
	var disabled int
	err := sc.Scan(&u.Name, &u.PasswordHash, &role, &u.Scope, &u.TOTPSecret, &u.TOTPLastStep, &disabled,
		&u.CreatedMs, &u.LastLoginMs)
	u.Role = Role(role)
	u.Disabled = disabled == 1
	return u, err
}

func (s *sqlStore) CreateUser(ctx context.Context, u User) error {
	if err := checkRole(u.Role); err != nil {
		return err
	}
	_, err := s.exec(ctx, `INSERT INTO users (name, password_hash, role, scope, totp_secret, created_at_ms)
		VALUES (?, ?, ?, ?, ?, ?)`, u.Name, u.PasswordHash, string(u.Role), u.Scope, u.TOTPSecret, u.CreatedMs)
	if unique(err) {
		return ErrExists
	}
	return err
}

func (s *sqlStore) User(ctx context.Context, name string) (User, error) {
	u, err := scanUser(s.r.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE name = ?`, name))
	return u, notFound(err)
}

func (s *sqlStore) Users(ctx context.Context) ([]User, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// removesLastAdmin reports whether removing or disabling name would leave no active master admin.
func removesLastAdmin(ctx context.Context, q querier, name string) (bool, error) {
	var count int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE role = 'admin' AND scope = 'master'
		AND disabled = 0 AND name <> ?`, name).Scan(&count)
	if err != nil {
		return false, err
	}
	if count > 0 {
		return false, nil
	}
	var is int
	err = q.QueryRowContext(ctx, `SELECT 1 FROM users WHERE name = ? AND role = 'admin' AND scope = 'master'
		AND disabled = 0`, name).Scan(&is)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *sqlStore) DeleteUser(ctx context.Context, name string, keepAdmin bool) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if keepAdmin {
			last, err := removesLastAdmin(ctx, tx, name)
			if err != nil {
				return err
			}
			if last {
				return ErrLastAdmin
			}
		}
		return updateOne(ctx, tx, `DELETE FROM users WHERE name = ?`, name)
	})
}

func (s *sqlStore) SetUserDisabled(ctx context.Context, name string, disabled, keepAdmin bool) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if disabled && keepAdmin {
			last, err := removesLastAdmin(ctx, tx, name)
			if err != nil {
				return err
			}
			if last {
				return ErrLastAdmin
			}
		}
		if err := updateOne(ctx, tx, `UPDATE users SET disabled = ? WHERE name = ?`, b2i(disabled), name); err != nil {
			return err
		}
		if disabled {
			_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_name = ?`, name)
			return err
		}
		return nil
	})
}

func (s *sqlStore) ReplaceUserTOTP(ctx context.Context, name string, secret []byte) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := updateOne(ctx, tx, `UPDATE users SET totp_secret = ?, totp_last_step = 0 WHERE name = ?`,
			secret, name); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_name = ?`, name)
		return err
	})
}

func (s *sqlStore) ConsumeTOTPStep(ctx context.Context, name string, step int64) (bool, error) {
	n, err := execCount(ctx, s.wq(), `UPDATE users SET totp_last_step = ? WHERE name = ? AND totp_last_step < ?`,
		step, name, step)
	return n == 1, err
}

func (s *sqlStore) RecordLogin(ctx context.Context, name string, nowMs int64) error {
	return updateOne(ctx, s.w, `UPDATE users SET last_login_ms = ? WHERE name = ?`, nowMs, name)
}

func (s *sqlStore) CreateSession(ctx context.Context, se Session) error {
	_, err := s.exec(ctx, `INSERT INTO sessions (session_hash, user_name, csrf_token, created_at_ms,
		last_seen_ms, expires_at_ms, ip, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		se.Hash[:], se.UserName, se.CSRFToken, se.CreatedMs, se.LastSeenMs, se.ExpiresMs, se.IP, se.UserAgent)
	if unique(err) {
		return ErrExists
	}
	return err
}

// SessionUser returns a session with its user in one read.
func (s *sqlStore) SessionUser(ctx context.Context, hash [32]byte) (Session, User, error) {
	var se Session
	var u User
	var role string
	var disabled int
	err := s.r.QueryRowContext(ctx, `SELECT s.user_name, s.csrf_token, s.created_at_ms,
		s.last_seen_ms, s.expires_at_ms, s.ip, s.user_agent,
		u.name, u.password_hash, u.role, u.scope, u.totp_secret, u.totp_last_step, u.disabled,
		u.created_at_ms, u.last_login_ms
		FROM sessions s JOIN users u ON u.name = s.user_name WHERE s.session_hash = ?`, hash[:]).Scan(
		&se.UserName, &se.CSRFToken, &se.CreatedMs, &se.LastSeenMs, &se.ExpiresMs, &se.IP, &se.UserAgent,
		&u.Name, &u.PasswordHash, &role, &u.Scope, &u.TOTPSecret, &u.TOTPLastStep, &disabled, &u.CreatedMs, &u.LastLoginMs)
	if err != nil {
		return Session{}, User{}, notFound(err)
	}
	se.Hash = hash
	u.Role = Role(role)
	u.Disabled = disabled == 1
	return se, u, nil
}

func (s *sqlStore) TouchSession(ctx context.Context, hash [32]byte, nowMs int64) error {
	return updateOne(ctx, s.w, `UPDATE sessions SET last_seen_ms = ? WHERE session_hash = ?`, nowMs, hash[:])
}

func (s *sqlStore) DeleteSession(ctx context.Context, hash [32]byte) (bool, error) {
	n, err := execCount(ctx, s.wq(), `DELETE FROM sessions WHERE session_hash = ?`, hash[:])
	return n == 1, err
}

func (s *sqlStore) PruneSessions(ctx context.Context, nowMs, idleBeforeMs int64) (int64, error) {
	return execCount(ctx, s.wq(), `DELETE FROM sessions WHERE expires_at_ms <= ? OR last_seen_ms < ?`,
		nowMs, idleBeforeMs)
}

// ---------------------------------------------------------------- allowlists

func (s *sqlStore) Allowlist(ctx context.Context, scope string) ([]string, error) {
	var raw string
	err := s.r.QueryRowContext(ctx, `SELECT entries FROM allowlists WHERE scope = ?`, scope).Scan(&raw)
	if err != nil {
		return nil, notFound(err)
	}
	var entries []string
	return entries, json.Unmarshal([]byte(raw), &entries)
}

func (s *sqlStore) SetAllowlist(ctx context.Context, scope string, entries []string, nowMs int64, updatedBy string,
	zones []string, audit AuditEvent) error {
	raw, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO allowlists (scope, entries, updated_at_ms, updated_by) VALUES (?, ?, ?, ?)
			ON CONFLICT (scope) DO UPDATE SET entries = excluded.entries, updated_at_ms = excluded.updated_at_ms,
			updated_by = excluded.updated_by`, scope, string(raw), nowMs, updatedBy); err != nil {
			return err
		}
		if err := bumpZones(ctx, tx, zones); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, audit)
		return err
	})
}

// SetStatesAndBump sets the state keys, takes the next version of each zone and appends the audit event, all in
// one transaction.
func (s *sqlStore) SetStatesAndBump(ctx context.Context, states map[string]string, zones []string,
	audit *AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		for k, v := range states {
			if err := setState(ctx, tx, k, v); err != nil {
				return err
			}
		}
		if err := bumpZones(ctx, tx, zones); err != nil {
			return err
		}
		if audit != nil {
			_, err := appendAudit(ctx, tx, *audit)
			return err
		}
		return nil
	})
}

// bumpZones takes the next version of each zone without a log entry: the streams then send the new state.
func bumpZones(ctx context.Context, tx *sql.Tx, zones []string) error {
	for _, z := range zones {
		if _, err := nextVersion(ctx, tx, z); err != nil {
			return err
		}
	}
	return nil
}

func (s *sqlStore) Allowlists(ctx context.Context) (map[string][]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT scope, entries FROM allowlists`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var scope, raw string
		if err := rows.Scan(&scope, &raw); err != nil {
			return nil, err
		}
		var entries []string
		if err := json.Unmarshal([]byte(raw), &entries); err != nil {
			return nil, err
		}
		out[scope] = entries
	}
	return out, rows.Err()
}

// outboxHeadQuery returns the statement for the last outbox ID ever assigned. Pruning keeps it: SQLite keeps it in
// sqlite_sequence, PostgreSQL in the outbox_head counter (0 before the first entry).
func (s *sqlStore) outboxHeadQuery() string {
	if s.pg {
		return `SELECT seq FROM outbox_head`
	}
	return `SELECT seq FROM sqlite_sequence WHERE name = 'outbox'`
}

// exec runs one write statement in its own write transaction, so that it takes the write lock like every write.
func (s *sqlStore) exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	var res sql.Result
	err := s.write(ctx, func(tx *sql.Tx) error {
		var err error
		res, err = tx.ExecContext(ctx, query, args...)
		return err
	})
	return res, err
}
