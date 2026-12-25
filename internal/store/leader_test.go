package store

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

// leaderTimeout bounds the waits of the leader tests: a poll is 2 s, a dead session is seen within one check.
const leaderTimeout = 15 * time.Second

// leaderKeyObjID is the low 32 bits of the leader lock key, as pg_locks shows them.
const leaderKeyObjID = pgLeaderLockKey & 0xffff_ffff

// terminateLeader ends the session that holds the leader lock, as a crashed host would lose it.
func terminateLeader(t *testing.T, dsn string) {
	t.Helper()
	admin, err := connectPostgres(dsn, pgTestTLS(t))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	var n int
	// The lock key is the same in every database of the server, so only this database's holders are ended.
	err = admin.QueryRowContext(context.Background(), `SELECT count(pg_terminate_backend(pid))
		FROM pg_locks WHERE locktype = 'advisory' AND granted AND classid::bigint = 0 AND objid::bigint = ? AND objsubid = 1
		AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`,
		leaderKeyObjID).Scan(&n)
	// A session of the previous test may still be closing on the server, so every holder is ended.
	if err != nil || n < 1 {
		t.Fatalf("terminate leader session: n=%d err=%v", n, err)
	}
}

// acquireAsync runs AcquireLeadership in the background and reports the result on the returned channel.
func acquireAsync(dsn string, tlsConf *tls.Config, standby func()) <-chan leaderResult {
	ch := make(chan leaderResult, 1)
	go func() {
		l, err := AcquireLeadership(context.Background(), dsn, tlsConf, standby)
		ch <- leaderResult{l, err}
	}()
	return ch
}

type leaderResult struct {
	lead *Leadership
	err  error
}

func waitLeader(t *testing.T, ch <-chan leaderResult, what string) *Leadership {
	t.Helper()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("%s: %v", what, r.err)
		}
		t.Cleanup(func() { _ = r.lead.Close() })
		return r.lead
	case <-time.After(leaderTimeout):
		t.Fatalf("%s: timed out", what)
	}
	return nil
}

func TestLeadershipStandbyWaitsForRelease(t *testing.T) {
	dsn, tlsConf := requirePostgres(t), pgTestTLS(t)
	a := waitLeader(t, acquireAsync(dsn, tlsConf, nil), "first instance")
	standby := make(chan struct{}, 2)
	ch := acquireAsync(dsn, tlsConf, func() { standby <- struct{}{} })
	select {
	case <-standby:
	case <-time.After(leaderTimeout):
		t.Fatal("standby was not reported")
	}
	select {
	case r := <-ch:
		t.Fatalf("second instance got the lock while the first holds it (err %v)", r.err)
	case <-time.After(3 * time.Second):
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	waitLeader(t, ch, "second instance after release")
	if len(standby) != 0 {
		t.Fatalf("standby reported more than once")
	}
}

func TestLeadershipLostWhenSessionEnds(t *testing.T) {
	dsn, tlsConf := requirePostgres(t), pgTestTLS(t)
	a := waitLeader(t, acquireAsync(dsn, tlsConf, nil), "first instance")
	terminateLeader(t, dsn)
	select {
	case <-a.Lost():
	case <-time.After(leaderTimeout):
		t.Fatal("first instance did not report the lost lock")
	}
	waitLeader(t, acquireAsync(dsn, tlsConf, nil), "takeover after the loss")
}

// acceptAny is the binding check of tests that do not look at the binding.
func acceptAny(string, bool) error { return nil }

func TestOldLeaderWriteRefusedAfterTakeOver(t *testing.T) {
	base := requirePostgres(t)
	dsn := testSchemaDSN(t, base)
	tlsConf := pgTestTLS(t)
	la := waitLeader(t, acquireAsync(dsn, tlsConf, nil), "first instance")
	sa, err := OpenPostgresLeader(context.Background(), dsn, tlsConf, la, "a", "k", acceptAny)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sa.Close() })
	if err := sa.SetState(context.Background(), "k", "from-a"); err != nil {
		t.Fatalf("leader write: %v", err)
	}

	terminateLeader(t, base)
	select {
	case <-la.Lost():
	case <-time.After(leaderTimeout):
		t.Fatal("first instance did not report the lost lock")
	}
	// The schema of the test is shared by both instances: the second one takes the lock and the epoch.
	lb := waitLeader(t, acquireAsync(dsn, tlsConf, nil), "takeover")
	sb, err := OpenPostgresLeader(context.Background(), dsn, tlsConf, lb, "b", "k", acceptAny)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sb.Close() })
	if err := sb.SetState(context.Background(), "k", "from-b"); err != nil {
		t.Fatalf("new leader write: %v", err)
	}

	err = sa.SetState(context.Background(), "k", "from-a-late")
	if !errors.Is(err, ErrNotLeader) {
		t.Fatalf("old leader write: got %v, want ErrNotLeader", err)
	}
	if got, err := sb.State(context.Background(), "k"); err != nil || got != "from-b" {
		t.Fatalf("state after refused write: %q, %v; want from-b", got, err)
	}
}

func TestStandbyDoesNotMigrate(t *testing.T) {
	base := requirePostgres(t)
	dsn := testSchemaDSN(t, base)
	waitLeader(t, acquireAsync(dsn, pgTestTLS(t), nil), "instance")
	db, err := connectPostgres(dsn, pgTestTLS(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var reg sql.NullString
	if err := db.QueryRowContext(context.Background(), `SELECT to_regclass('schema_migrations')::text`).Scan(&reg); err != nil {
		t.Fatal(err)
	}
	if reg.Valid {
		t.Fatal("taking the lock migrated the database; the lock must come first and the store opens after it")
	}
}

func TestOfflineStoreRefusesUnmigratedDatabase(t *testing.T) {
	dsn := testSchemaDSN(t, requirePostgres(t))
	tlsConf := pgTestTLS(t)
	if _, err := OpenPostgresOffline(context.Background(), dsn, tlsConf); err == nil {
		t.Fatal("offline open of an unmigrated database succeeded")
	}
	s, err := OpenPostgres(context.Background(), dsn, tlsConf)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	o, err := OpenPostgresOffline(context.Background(), dsn, tlsConf)
	if err != nil {
		t.Fatalf("offline open of a migrated database: %v", err)
	}
	_ = o.Close()
}

// The DSN holds the password; no error of the connection code may show it.
func TestPostgresErrorsHideDSNPassword(t *testing.T) {
	const secret = "hunter2-secret"
	for name, dsn := range map[string]string{
		"refused":     "postgres://swb:" + secret + "@127.0.0.1:1/swb?sslmode=disable",
		"bad port":    "postgres://swb:" + secret + "@127.0.0.1:notaport/swb",
		"remote":      "postgres://swb:" + secret + "@db.example.invalid/swb",
		"bad options": "postgres://swb:" + secret + "@127.0.0.1/swb?no_such_option=" + secret,
	} {
		_, err := OpenPostgres(context.Background(), dsn, nil)
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("%s: error shows the password: %v", name, err)
		}
	}
}
