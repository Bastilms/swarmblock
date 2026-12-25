package store

import (
	"context"
	"testing"
	"time"
)

// readEpochOf returns the leader epoch of the database, read on its own session.
func readEpochOf(t *testing.T, dsn string) int64 {
	t.Helper()
	db, err := connectPostgres(dsn, pgTestTLS(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var epoch int64
	if err := db.QueryRowContext(context.Background(), `SELECT epoch FROM leader WHERE id = 1`).Scan(&epoch); err != nil {
		t.Fatal(err)
	}
	return epoch
}

// The lock session ends between AcquireLeadership and the epoch raise: the open fails and the epoch is unchanged,
// so the instance that lost its lock cannot raise the epoch over the next leader.
func TestOpenLeaderFailsWhenLockSessionEndsBeforeEpoch(t *testing.T) {
	ctx := context.Background()
	dsn, tlsConf := testSchemaDSN(t, requirePostgres(t)), pgTestTLS(t)
	migrated, err := OpenPostgres(ctx, dsn, tlsConf)
	if err != nil {
		t.Fatal(err)
	}
	_ = migrated.Close()
	before := readEpochOf(t, dsn)

	lead := waitLeader(t, acquireAsync(dsn, tlsConf, nil), "instance")
	var pid int
	if err := lead.conn.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	// verify runs after the lock and before the epoch: the lock session ends here, as a crashed host's would.
	verify := func(string, bool) error {
		admin, err := connectPostgres(dsn, tlsConf)
		if err != nil {
			return err
		}
		defer admin.Close()
		_, err = admin.ExecContext(ctx, `SELECT pg_terminate_backend(?)`, pid)
		return err
	}
	st, err := OpenPostgresLeader(ctx, dsn, tlsConf, lead, "a", "k", verify)
	if err == nil {
		_ = st.Close()
		t.Fatal("OpenPostgresLeader succeeded without its lock session")
	}
	if after := readEpochOf(t, dsn); after != before {
		t.Fatalf("epoch changed from %d to %d by a session without the lock", before, after)
	}
}

// Another session raises the epoch while this one holds the lock: the lock is treated as lost within a few checks.
func TestLeaderLostWhenAnotherSessionRaisesEpoch(t *testing.T) {
	ctx := context.Background()
	dsn, tlsConf := testSchemaDSN(t, requirePostgres(t)), pgTestTLS(t)
	lead := waitLeader(t, acquireAsync(dsn, tlsConf, nil), "instance")
	st, err := OpenPostgresLeader(ctx, dsn, tlsConf, lead, "a", "k", acceptAny)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	other, err := connectPostgres(dsn, tlsConf)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.ExecContext(ctx, `UPDATE leader SET epoch = epoch + 1 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	select {
	case <-lead.Lost():
	case <-time.After(leaderTimeout):
		t.Fatal("leader did not report the changed epoch")
	}
}
