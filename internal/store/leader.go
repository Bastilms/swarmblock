package store

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
)

// pgLeaderLockKey is the session advisory lock of the leader. Its key is separate from the write and migrate
// locks, which are transaction locks.
const pgLeaderLockKey = 0x5357_4233

// Timing of the leader lock. A dead host releases its lock after about 9 s (keepalive on the server side, see
// pgKeepaliveIdle); the instance checks its session every 2 s and gives up after 5 s without an answer.
const (
	pgLeaderPoll     = 2 * time.Second
	pgLeaderCheck    = 5 * time.Second
	pgKeepaliveIdle  = "5"
	pgKeepaliveIntvl = "2"
	pgKeepaliveCount = "2"
	// The server checks a running statement's client every 2 s, so a statement of a dead host ends in about 2 s
	// instead of the statement timeout (needs POLLRDHUP, see docs/en/SETUP.md 13.1).
	pgClientCheck     = "2s"
	pgLeaderLockCheck = `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()
		AND granted AND classid::bigint = ? AND objid::bigint = ? AND objsubid = 1),
		(SELECT epoch FROM leader WHERE id = 1)`
)

// Leadership is the session that holds the leader lock. Its connection is dedicated: the pools of the store
// never use it, so the lock lives exactly as long as this session. Lost is closed when the lock is gone.
// busy is a one-slot semaphore for conn: the epoch raise and the periodic check share it.
type Leadership struct {
	db    *sql.DB
	conn  *sql.Conn
	key   int64
	busy  chan struct{}
	epoch atomic.Int64 // 0 until raiseEpoch has run
	lost  chan struct{}
	stop  chan struct{}
	once  sync.Once
}

// AcquireLeadership waits until this instance holds the leader lock of the database. Each poll tries once; while
// another instance holds the lock, standby is called once. It returns ctx.Err() if ctx ends first.
func AcquireLeadership(ctx context.Context, dsn string, tlsConf *tls.Config, standby func()) (*Leadership, error) {
	cfg, err := parsePostgresConfig(dsn, tlsConf)
	if err != nil {
		return nil, err
	}
	// The idle timeout of the database must not end the session that holds the lock. Keepalives come from
	// parsePostgresConfig, as for every session.
	cfg.RuntimeParams["idle_session_timeout"] = "0"
	db := sql.OpenDB(rebindConnector{stdlib.GetConnector(*cfg)})
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	key := int64(pgLeaderLockKey)
	notified := false
	for {
		var got bool
		if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock(?)`, key).Scan(&got); err != nil {
			_ = conn.Close()
			_ = db.Close()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("leader lock: %w", err)
		}
		if got {
			break
		}
		if !notified && standby != nil {
			standby()
			notified = true
		}
		select {
		case <-ctx.Done():
			_ = conn.Close()
			_ = db.Close()
			return nil, ctx.Err()
		case <-time.After(pgLeaderPoll):
		}
	}
	l := &Leadership{db: db, conn: conn, key: key, busy: make(chan struct{}, 1),
		lost: make(chan struct{}), stop: make(chan struct{})}
	go l.watch()
	return l, nil
}

// Lost returns a channel that is closed when the leader lock is lost. A nil Leadership returns nil, which never
// closes: SQLite has no leader.
func (l *Leadership) Lost() <-chan struct{} {
	if l == nil {
		return nil
	}
	return l.lost
}

// Close releases the lock by ending the session. It is safe to call more than once.
func (l *Leadership) Close() error {
	if l == nil {
		return nil
	}
	l.once.Do(func() {
		close(l.stop)
		_ = l.conn.Close()
		_ = l.db.Close()
	})
	return nil
}

// watch checks the lock every pgLeaderPoll. A failed check closes Lost; the caller stops and exits, and a standby
// takes over. There is no re-take in this process.
func (l *Leadership) watch() {
	t := time.NewTicker(pgLeaderPoll)
	defer t.Stop()
	for {
		select {
		case <-l.stop:
			return
		case <-t.C:
			if err := l.check(); err != nil {
				select {
				case <-l.stop:
				default:
					close(l.lost)
				}
				return
			}
		}
	}
}

// raiseEpoch takes the epoch on the lock session, in one transaction with the write lock. A session that has
// lost the lock cannot raise the epoch: its transaction fails before any other leader can have taken it.
func (l *Leadership) raiseEpoch(ctx context.Context, instance string) (int64, error) {
	select {
	case l.busy <- struct{}{}:
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	defer func() { <-l.busy }()
	epoch, err := takeEpoch(ctx, l.conn, instance)
	if err != nil {
		return 0, err
	}
	// Set before busy is released: the check then sees either no epoch yet or this one.
	l.epoch.Store(epoch)
	return epoch, nil
}

// check confirms that the session still holds the lock and that the epoch is still the one this session took.
// The lock key is one bigint: pg_locks shows its high 32 bits as classid and its low 32 bits as objid. While
// raiseEpoch runs, the check is skipped: that transaction fails if the session is gone.
func (l *Leadership) check() error {
	select {
	case l.busy <- struct{}{}:
	default:
		return nil
	}
	defer func() { <-l.busy }()
	ctx, cancel := context.WithTimeout(context.Background(), pgLeaderCheck)
	defer cancel()
	var held bool
	var epoch int64
	err := l.conn.QueryRowContext(ctx, pgLeaderLockCheck, l.key>>32, l.key&0xffff_ffff).Scan(&held, &epoch)
	if err != nil {
		return fmt.Errorf("leader lock check: %w", err)
	}
	if !held {
		return errors.New("leader lock lost")
	}
	if own := l.epoch.Load(); own != 0 && epoch != own {
		return errors.New("leader epoch changed by another session")
	}
	return nil
}
