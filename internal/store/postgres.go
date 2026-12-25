package store

import (
	"context"
	"crypto/tls"
	"database/sql"
	"database/sql/driver"
	"embed"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

//go:embed migrations_pg/*.sql
var migrationsPG embed.FS

// Advisory lock keys of one database. The transactions of write() take the write key first, so they are serial
// across all master instances: outbox IDs commit in order and read-then-write code needs no row locks. Single-row
// updates run outside the lock and rely on the row lock of the database.
// shortcut: one lock for all writes of the database; throughput is that of one writer, as with SQLite.
const (
	pgWriteLockKey   = 0x5357_4231
	pgMigrateLockKey = 0x5357_4232
)

// Writers wait for the write lock while holding their connection, so they get their own small pool: readers
// must not queue behind them. Writes are serial anyway, so two connections are enough.
const (
	pgWriteConns     = 2
	pgMaxConns       = 8
	pgConnectTimeout = 10 * time.Second
	pgStatementLimit = "30000"
	// A frozen instance must not keep the write lock or a snapshot.
	pgIdleTxLimit    = "30000"
	pgUniqueViolated = "23505"
)

// OpenPostgres opens the PostgreSQL database and applies its migrations. Init and the tests use it; the master
// runs with OpenPostgresLeader. The DSN may name a Unix socket or a loopback host without TLS; any other host
// needs tlsConf, and the connection is then only accepted with the hybrid key exchange X25519MLKEM768 over TLS 1.3
// (ADR-0028). Errors never contain the password; connection errors may name the host, user and database.
func OpenPostgres(ctx context.Context, dsn string, tlsConf *tls.Config) (Store, error) {
	w, r, err := connectPair(dsn, tlsConf)
	if err != nil {
		return nil, err
	}
	if err := migratePG(ctx, w); err != nil {
		closePair(w, r)
		return nil, err
	}
	return &sqlStore{w: w, r: r, pg: true}, nil
}

// OpenPostgresOffline opens the database for the offline commands, which run next to a leader. It never migrates:
// a database with pending migrations is refused.
func OpenPostgresOffline(ctx context.Context, dsn string, tlsConf *tls.Config) (Store, error) {
	w, r, err := connectPair(dsn, tlsConf)
	if err != nil {
		return nil, err
	}
	if err := checkMigratedPG(ctx, w); err != nil {
		closePair(w, r)
		return nil, err
	}
	return &sqlStore{w: w, r: r, pg: true}, nil
}

// OpenPostgresLeader opens the database for the leader and migrates it. lead must be held: the store takes
// ownership and releases it on error and in Close. Taking the leadership raises the epoch; every later write of
// this store checks that the epoch is still its own (see checkEpoch). verify gets the value of master_state key
// bindingKey before anything is migrated or written, so a database of another master is not changed.
func OpenPostgresLeader(ctx context.Context, dsn string, tlsConf *tls.Config, lead *Leadership,
	instance, bindingKey string, verify func(value string, found bool) error) (Store, error) {
	w, r, err := connectPair(dsn, tlsConf)
	if err != nil {
		_ = lead.Close()
		return nil, err
	}
	s := &sqlStore{w: w, r: r, pg: true, lead: lead}
	value, found, err := readStatePG(ctx, w, bindingKey)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := verify(value, found); err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := migratePG(ctx, w); err != nil {
		_ = s.Close()
		return nil, err
	}
	if s.epoch, err = lead.raiseEpoch(ctx, instance); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// OpenPostgresInit opens the database for Init and migrates it. verify gets the value of master_state key bindingKey
// before anything is migrated, so a database that is already bound is not changed. Init then binds the database
// with InsertState.
func OpenPostgresInit(ctx context.Context, dsn string, tlsConf *tls.Config, bindingKey string,
	verify func(value string, found bool) error) (Store, error) {
	w, r, err := connectPair(dsn, tlsConf)
	if err != nil {
		return nil, err
	}
	value, found, err := readStatePG(ctx, w, bindingKey)
	if err != nil {
		closePair(w, r)
		return nil, err
	}
	if err := verify(value, found); err != nil {
		closePair(w, r)
		return nil, err
	}
	if err := migratePG(ctx, w); err != nil {
		closePair(w, r)
		return nil, err
	}
	return &sqlStore{w: w, r: r, pg: true}, nil
}

// connectPair returns the write pool (two connections) and the read pool of one database.
func connectPair(dsn string, tlsConf *tls.Config) (w, r *sql.DB, err error) {
	w, err = connectPostgres(dsn, tlsConf)
	if err != nil {
		return nil, nil, err
	}
	w.SetMaxOpenConns(pgWriteConns)
	w.SetMaxIdleConns(pgWriteConns)
	r, err = connectPostgres(dsn, tlsConf)
	if err != nil {
		_ = w.Close()
		return nil, nil, err
	}
	return w, r, nil
}

func closePair(w, r *sql.DB) {
	_ = w.Close()
	_ = r.Close()
}

// checkMigratedPG refuses a database whose migrations are not all applied.
func checkMigratedPG(ctx context.Context, db *sql.DB) error {
	files, err := loadMigrations(migrationsPG, "migrations_pg")
	if err != nil {
		return err
	}
	applied, err := readApplied(ctx, db)
	if err != nil {
		return fmt.Errorf("PostgreSQL database is not migrated: start the master once: %w", err)
	}
	pending, err := pendingMigrations(applied, files)
	if err != nil {
		return err
	}
	if len(pending) > 0 {
		return errors.New("PostgreSQL database has pending migrations: start the master once")
	}
	return nil
}

// readStatePG reads one master_state value before the migrations run. A database without the table has no state
// (found is false); nothing is created.
func readStatePG(ctx context.Context, db *sql.DB, key string) (value string, found bool, err error) {
	var exists bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('master_state') IS NOT NULL`).Scan(&exists); err != nil {
		return "", false, err
	}
	if !exists {
		return "", false, nil
	}
	err = db.QueryRowContext(ctx, `SELECT value FROM master_state WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

// KeyEntries holds the sealed secret entries of the key store that are not files (PostgreSQL only; SQLite never
// uses them). The store only keeps bytes; sealing is the caller's job.
type KeyEntries interface {
	// KeyEntry returns the sealed entry, or ErrNotFound.
	KeyEntry(ctx context.Context, name string) ([]byte, error)
	// PutKeyEntry stores an entry, replacing an existing one with the same name.
	PutKeyEntry(ctx context.Context, name string, sealed []byte) error
	// DeleteKeyEntry removes an entry; a missing one is not an error.
	DeleteKeyEntry(ctx context.Context, name string) error
}

func (s *sqlStore) KeyEntry(ctx context.Context, name string) ([]byte, error) {
	var sealed []byte
	err := s.rq().QueryRowContext(ctx, `SELECT sealed FROM key_entries WHERE name = ?`, name).Scan(&sealed)
	return sealed, notFound(err)
}

func (s *sqlStore) PutKeyEntry(ctx context.Context, name string, sealed []byte) error {
	// Overwrites like the file key store: a join that died after this write leaves an entry that the retry replaces.
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO key_entries (name, sealed) VALUES (?, ?)
			ON CONFLICT (name) DO UPDATE SET sealed = excluded.sealed`, name, sealed)
		return err
	})
}

// StateInserter binds a PostgreSQL database to its master during Init (see InsertState).
type StateInserter interface {
	// InsertState inserts a master_state value; ErrExists if the key is already set.
	InsertState(ctx context.Context, key, value string) error
}

// InsertState inserts a master_state value and never overwrites one. Two Inits that race on one database cannot both
// bind it: the primary key makes the second insert fail.
func (s *sqlStore) InsertState(ctx context.Context, key, value string) error {
	_, err := s.exec(ctx, `INSERT INTO master_state (key, value) VALUES (?, ?)`, key, value)
	if isUniqueViolation(err) {
		return ErrExists
	}
	return err
}

func (s *sqlStore) DeleteKeyEntry(ctx context.Context, name string) error {
	_, err := s.exec(ctx, `DELETE FROM key_entries WHERE name = ?`, name)
	return err
}

// takeEpoch raises the leader epoch in a write transaction and returns the new value. The write lock serialises
// it with the writes of a previous leader, so each of their checks sees either the old or the new epoch.
func takeEpoch(ctx context.Context, conn *sql.Conn, instance string) (int64, error) {
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, err
	}
	if err := pgWriteLock(ctx, tx); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE leader SET epoch = epoch + 1, instance = ?, since_ms = ? WHERE id = 1`,
		instance, time.Now().UnixMilli()); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	var epoch int64
	if err := tx.QueryRowContext(ctx, `SELECT epoch FROM leader WHERE id = 1`).Scan(&epoch); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	return epoch, tx.Commit()
}

// checkEpoch runs inside a write transaction after the write lock: the write goes ahead only while this instance
// is still the leader. Stores without an epoch (offline commands) are not checked.
func (s *sqlStore) checkEpoch(ctx context.Context, tx *sql.Tx) error {
	if s.epoch == 0 {
		return nil
	}
	var epoch int64
	if err := tx.QueryRowContext(ctx, `SELECT epoch FROM leader WHERE id = 1`).Scan(&epoch); err != nil {
		return err
	}
	if epoch != s.epoch {
		return ErrNotLeader
	}
	return nil
}

// connectPostgres returns a pool for the database with the TLS rules of OpenPostgres. It connects on first use.
func connectPostgres(dsn string, tlsConf *tls.Config) (*sql.DB, error) {
	cfg, err := parsePostgresConfig(dsn, tlsConf)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(rebindConnector{stdlib.GetConnector(*cfg)})
	db.SetMaxOpenConns(pgMaxConns)
	db.SetMaxIdleConns(pgMaxConns)
	return db, nil
}

// parsePostgresConfig turns the DSN into the connection configuration with the TLS rules of OpenPostgres.
func parsePostgresConfig(dsn string, tlsConf *tls.Config) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		// The parser's error can echo the DSN, which holds the password.
		return nil, errors.New("invalid PostgreSQL connection string")
	}
	for _, f := range cfg.Fallbacks {
		if f.Host != cfg.Host || f.Port != cfg.Port {
			return nil, errors.New("PostgreSQL: one host only")
		}
	}
	// pgx gives sslmode require and verify-* a TLS configuration without a plain fallback, and prefer (the default)
	// TLS with a plain fallback. The explicit sslmode is not exposed, so this shape tells them apart.
	explicitTLS := cfg.TLSConfig != nil && len(cfg.Fallbacks) == 0
	cfg.Fallbacks = nil
	cfg.ConnectTimeout = pgConnectTimeout
	if cfg.RuntimeParams == nil {
		cfg.RuntimeParams = map[string]string{}
	}
	cfg.RuntimeParams["statement_timeout"] = pgStatementLimit
	cfg.RuntimeParams["idle_in_transaction_session_timeout"] = pgIdleTxLimit
	// The server ends the session of a dead client host, so its locks go with it. Every session needs this: a
	// write transaction of a dead host would otherwise hold the write lock until the idle limit (R5).
	cfg.RuntimeParams["tcp_keepalives_idle"] = pgKeepaliveIdle
	cfg.RuntimeParams["tcp_keepalives_interval"] = pgKeepaliveIntvl
	cfg.RuntimeParams["tcp_keepalives_count"] = pgKeepaliveCount
	// A statement of a dead client host ends with its session, not at statement_timeout.
	cfg.RuntimeParams["client_connection_check_interval"] = pgClientCheck
	// A commit is durable when it returns, whatever the server or the DSN says (SQLite runs with synchronous=FULL).
	cfg.RuntimeParams["synchronous_commit"] = "on"

	switch {
	case tlsConf != nil:
		if tlsConf.InsecureSkipVerify {
			return nil, errors.New("PostgreSQL TLS must verify the server certificate")
		}
		c := tlsConf.Clone()
		if c.ServerName == "" {
			c.ServerName = cfg.Host
		}
		c.MinVersion = tls.VersionTLS13
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		cfg.TLSConfig = c
		prev := cfg.ValidateConnect
		cfg.ValidateConnect = func(ctx context.Context, pc *pgconn.PgConn) error {
			if err := requireMLKEM(ctx, pc); err != nil {
				return err
			}
			if prev != nil {
				return prev(ctx, pc)
			}
			return nil
		}
	case isLocalHost(cfg.Host):
		// Plain connections stay on this host, so they cannot be sniffed on the network.
		if explicitTLS {
			return nil, errors.New("PostgreSQL asks for TLS but no TLS configuration is given")
		}
		cfg.TLSConfig = nil
		// Checked before the startup message, which carries the password: "localhost" may resolve elsewhere.
		cfg.DialFunc = dialLoopback
		// Another local user may hold the port: the password must not go to it in clear text. A Unix socket keeps
		// peer authentication.
		if !isSocketHost(cfg.Host) {
			cfg.RequireAuth = "scram-sha-256"
		}
	default:
		return nil, errors.New("PostgreSQL on a remote host needs TLS: set ca_file in [postgres] (CA of the server certificate)")
	}
	return cfg, nil
}

// requireMLKEM refuses a connection whose TLS key exchange is not X25519MLKEM768. The check runs after the handshake
// of every new connection, before the session is used.
func requireMLKEM(_ context.Context, pc *pgconn.PgConn) error {
	tc, ok := pc.Conn().(*tls.Conn)
	if !ok || tc.ConnectionState().CurveID != tls.X25519MLKEM768 {
		return errors.New("PostgreSQL connection is not protected by X25519MLKEM768")
	}
	return nil
}

// dialLoopback dials like net.Dialer and refuses a TCP connection that does not reach a loopback address.
func dialLoopback(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok && !tcp.IP.IsLoopback() {
		_ = conn.Close()
		return nil, errors.New("PostgreSQL without TLS only on a loopback address")
	}
	return conn, nil
}

// isLocalHost reports whether host is a Unix socket directory or a loopback address.
func isLocalHost(host string) bool {
	if isSocketHost(host) || host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// isSocketHost reports whether host names a Unix socket directory (or none, which pgx resolves to one).
func isSocketHost(host string) bool {
	return host == "" || host[0] == '/'
}

// rebindConnector wraps the pgx connector so that every statement is rebound from SQLite placeholders to
// PostgreSQL ones. The store code is written once, with ?.
type rebindConnector struct {
	driver.Connector
}

func (c rebindConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return rebindConn{conn}, nil
}

// rebindConn forwards to the pgx connection; statements pass through rebind first.
type rebindConn struct {
	driver.Conn
}

func (c rebindConn) Prepare(query string) (driver.Stmt, error) {
	return c.Conn.Prepare(rebind(query))
}

func (c rebindConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	p, ok := c.Conn.(driver.ConnPrepareContext)
	if !ok {
		return c.Conn.Prepare(rebind(query))
	}
	return p.PrepareContext(ctx, rebind(query))
}

func (c rebindConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	e, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	return e.ExecContext(ctx, rebind(query), args)
}

func (c rebindConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	q, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	return q.QueryContext(ctx, rebind(query), args)
}

func (c rebindConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	b, ok := c.Conn.(driver.ConnBeginTx)
	if !ok {
		return c.Conn.Begin()
	}
	return b.BeginTx(ctx, opts)
}

func (c rebindConn) Ping(ctx context.Context) error {
	p, ok := c.Conn.(driver.Pinger)
	if !ok {
		return nil
	}
	return p.Ping(ctx)
}

func (c rebindConn) IsValid() bool {
	v, ok := c.Conn.(driver.Validator)
	return !ok || v.IsValid()
}

func (c rebindConn) ResetSession(ctx context.Context) error {
	r, ok := c.Conn.(driver.SessionResetter)
	if !ok {
		return nil
	}
	return r.ResetSession(ctx)
}

// rebind turns SQLite placeholders into PostgreSQL ones: ? takes the next number, ?N takes N, as SQLite does.
// Text in quotes is left alone.
func rebind(q string) string {
	out := make([]byte, 0, len(q)+8)
	last := 0
	var quote byte
	for i := 0; i < len(q); i++ {
		ch := q[i]
		switch {
		case quote != 0:
			if ch == quote {
				quote = 0
			}
			out = append(out, ch)
		case ch == '\'' || ch == '"':
			quote = ch
			out = append(out, ch)
		case ch == '?':
			j := i + 1
			n := 0
			for j < len(q) && q[j] >= '0' && q[j] <= '9' {
				n = n*10 + int(q[j]-'0')
				j++
			}
			if j == i+1 {
				last++
				n = last
			} else if n > last {
				last = n
			}
			out = fmt.Appendf(out, "$%d", n)
			i = j - 1
		default:
			out = append(out, ch)
		}
	}
	return string(out)
}

// pgWriteLock takes the write lock of the database for the rest of the transaction.
func pgWriteLock(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(?)`, int64(pgWriteLockKey))
	return err
}

// migratePG applies the PostgreSQL migrations in one transaction under a lock, so that two instances that start
// together do not both migrate.
func migratePG(ctx context.Context, db *sql.DB) (err error) {
	files, err := loadMigrations(migrationsPG, "migrations_pg")
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(?)`, int64(pgMigrateLockKey)); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version BIGINT PRIMARY KEY, name TEXT NOT NULL, sha256 TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("create migration table: %w", err)
	}
	applied, err := readApplied(ctx, tx)
	if err != nil {
		return err
	}
	pending, err := pendingMigrations(applied, files)
	if err != nil {
		return err
	}
	for _, m := range pending {
		if _, err = tx.ExecContext(ctx, m.script); err != nil {
			return fmt.Errorf("apply migration %s: %w", m.name, err)
		}
		if _, err = tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, name, sha256) VALUES (?, ?, ?)`,
			m.version, m.name, m.digest); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// isUniqueViolation reports a unique or primary key violation from PostgreSQL.
func isUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == pgUniqueViolated
}
