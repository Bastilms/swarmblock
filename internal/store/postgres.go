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

// OpenPostgres opens the PostgreSQL database of a large-mode master and applies its migrations. The DSN may name a
// Unix socket or a loopback host without TLS; any other host needs tlsConf, and the connection is then only accepted
// with the hybrid key exchange X25519MLKEM768 over TLS 1.3 (ADR-0028). Errors never contain the password; connection
// errors may name the host, user and database.
func OpenPostgres(ctx context.Context, dsn string, tlsConf *tls.Config) (Store, error) {
	w, err := connectPostgres(dsn, tlsConf)
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(pgWriteConns)
	w.SetMaxIdleConns(pgWriteConns)
	r, err := connectPostgres(dsn, tlsConf)
	if err != nil {
		_ = w.Close()
		return nil, err
	}
	if err := migratePG(ctx, w); err != nil {
		_ = w.Close()
		_ = r.Close()
		return nil, err
	}
	return &sqlStore{w: w, r: r, pg: true}, nil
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
	default:
		return nil, errors.New("PostgreSQL on a remote host needs TLS: no TLS configuration given")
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
	if host == "" || host[0] == '/' || host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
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
