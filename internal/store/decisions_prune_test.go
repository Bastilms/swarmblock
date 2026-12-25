package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// insertDecisionRows inserts count decision rows with IDs first..first+count-1, each with its peer chain and, if
// logged, a removal entry in the change log. The rows are removed at removedAt (0: active) and expire at expiresAt.
func insertDecisionRows(t *testing.T, st Store, first, count int, removedAt, expiresAt int64, logged bool) {
	t.Helper()
	ctx := context.Background()
	tx, err := st.(*sqlStore).w.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	zero := make([]byte, 16)
	decStmt, err := tx.PrepareContext(ctx, `INSERT INTO decisions (zone, id, version, action, source, family, target,
		net_start, net_end, expires_at_ms, removed_at_ms, body) VALUES ('zone1', ?, ?, 'block', 'peer', 4, '10.0.0.1/32',
		?, ?, ?, ?, '{}')`)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := tx.PrepareContext(ctx, `INSERT INTO peer_chains (zone, decision_id, origin_id, from_peer, relay)
		VALUES ('zone1', ?, ?, 'm2', '{}')`)
	if err != nil {
		t.Fatal(err)
	}
	logRow, err := tx.PrepareContext(ctx, `INSERT INTO decision_log (zone, version, op, id) VALUES ('zone1', ?, 'remove', ?)`)
	if err != nil {
		t.Fatal(err)
	}
	for n := first; n < first+count; n++ {
		if _, err := decStmt.ExecContext(ctx, id16(uint64(n)), n, zero, zero, expiresAt, removedAt); err != nil {
			t.Fatal(err)
		}
		if _, err := chain.ExecContext(ctx, id16(uint64(n)), id16(uint64(n))); err != nil {
			t.Fatal(err)
		}
		if logged {
			if _, err := logRow.ExecContext(ctx, n, id16(uint64(n))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// countRows returns the rows of decisions and peer_chains.
func countRows(t *testing.T, st Store) (decisions, chains int) {
	t.Helper()
	w := st.(*sqlStore).w
	for _, q := range []struct {
		sql string
		dst *int
	}{{`SELECT count(*) FROM decisions`, &decisions}, {`SELECT count(*) FROM peer_chains`, &chains}} {
		if err := w.QueryRowContext(context.Background(), q.sql).Scan(q.dst); err != nil {
			t.Fatal(err)
		}
	}
	return decisions, chains
}

// PruneDecisions deletes a decision only when it was removed and expired before the cutoff, and no log entry names it.
func TestPruneDecisionsDeletesOnlyDeletableRows(t *testing.T) {
	const cutoff = 500_000
	cases := []struct {
		name                 string
		removedAt, expiresAt int64
		logged, deleted      bool
	}{
		{"active and expired", 0, 100, false, false},
		{"removed, not yet expired", 100, 900_000, false, false},
		{"removed and expired, but after the cutoff", 600_000, 600_000, false, false},
		{"expired long ago, removed after the cutoff", 600_000, 100, false, false},
		{"removed and expired long ago, named by a log entry", 100, 100, true, false},
		{"removed and expired long ago", 100, 100, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := openPeerStore(t)
			insertDecisionRows(t, st, 1, 1, c.removedAt, c.expiresAt, c.logged)
			n, err := st.PruneDecisions(context.Background(), cutoff)
			if err != nil {
				t.Fatal(err)
			}
			decisions, chains := countRows(t, st)
			wantLeft, wantN := 1, int64(0)
			if c.deleted {
				wantLeft, wantN = 0, 1
			}
			if n != wantN || decisions != wantLeft || chains != wantLeft {
				t.Errorf("deleted %d, decisions %d, chains %d; want deleted %d, decisions and chains %d",
					n, decisions, chains, wantN, wantLeft)
			}
		})
	}
}

// A batch is one transaction of pruneBatch rows: a backlog of several batches is deleted in one call, and the
// active rows and the chains of kept rows stay.
func TestPruneDecisionsDeletesMoreRowsThanOneBatch(t *testing.T) {
	st := openPeerStore(t)
	insertDecisionRows(t, st, 1, 2*pruneBatch+5, 100, 100, false)
	insertDecisionRows(t, st, 10_000_000, 1, 0, 100, false)
	n, err := st.PruneDecisions(context.Background(), 500_000)
	if err != nil {
		t.Fatal(err)
	}
	decisions, chains := countRows(t, st)
	if n != 2*pruneBatch+5 || decisions != 1 || chains != 1 {
		t.Errorf("deleted %d, decisions %d, chains %d; want %d, 1, 1", n, decisions, chains, 2*pruneBatch+5)
	}
}

// The batch query reads the table once in rowid order: each batch starts after the last row of the one before.
func TestPruneDecisionsBatchQueryUsesTheRowidCursor(t *testing.T) {
	skipOnPostgres(t, "checks the SQLite query plan of the rowid cursor")
	st := openPeerStore(t)
	rows, err := st.(*sqlStore).w.QueryContext(context.Background(), "EXPLAIN QUERY PLAN "+pruneDecisionsSQL,
		int64(0), int64(1), pruneBatch)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	seek := false
	for _, d := range plan {
		if strings.HasPrefix(d, "SCAN decisions") {
			t.Errorf("plan scans decisions: %q (plan %q)", d, plan)
		}
		if strings.Contains(d, "decisions") && strings.Contains(d, "rowid>?") {
			seek = true
		}
	}
	if !seek {
		t.Errorf("plan does not start at the rowid cursor: %q", plan)
	}
}

// A removal and the outbox entry of a removal stay while they are inside the retention: the delta still reads the
// removal and the removal is still in the outbox.
func TestPruneDecisionsKeepsDeltaAndOutboxRemovalInsideRetention(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	newZone(t, st, "z")
	d := dec(1, "10.0.0.1/32", wire.Block, now+3_600_000)
	d.Shareable = true
	v := put(t, st, "z", d).Version
	if _, err := st.RemoveDecision(ctx, "z", did(1), now+1000, nil); err != nil {
		t.Fatal(err)
	}
	// The cutoff is before the removal: nothing may go.
	if n, err := st.PruneDecisions(ctx, now); err != nil || n != 0 {
		t.Fatalf("PruneDecisions = %d, %v; want 0, nil", n, err)
	}
	delta, err := st.ChangesSince(ctx, "z", v)
	if err != nil {
		t.Fatalf("ChangesSince: %v", err)
	}
	if len(delta.Changes) != 1 || delta.Changes[0].Decision != nil || delta.Changes[0].ID != did(1) {
		t.Errorf("delta = %+v, want the removal of %s", delta.Changes, did(1))
	}
	if _, ok, err := st.DecisionAny(ctx, "z", did(1)); err != nil || !ok {
		t.Errorf("DecisionAny = %v, %v; want the removed row", ok, err)
	}
	entries, err := st.Outbox(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var removals int
	for _, e := range entries {
		if e.Kind == OutboxRemove && e.DecisionID == did(1) {
			removals++
		}
	}
	if removals != 1 {
		t.Errorf("outbox removals of %s = %d, want 1", did(1), removals)
	}
}

// A backlog of 30,000 removed decisions with their chains is deleted well within the limit.
func TestPruneDecisionsDeletes30000RowsInTime(t *testing.T) {
	const (
		rows  = 30_000
		limit = 10 * time.Second
	)
	st := openPeerStore(t)
	insertDecisionRows(t, st, 1, rows, 100, 100, false)
	start := time.Now()
	n, err := st.PruneDecisions(context.Background(), 500_000)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if n != rows {
		t.Errorf("deleted %d, want %d", n, rows)
	}
	if elapsed > limit {
		t.Errorf("PruneDecisions took %v for %d rows, limit %v", elapsed, rows, limit)
	}
	if decisions, chains := countRows(t, st); decisions != 0 || chains != 0 {
		t.Errorf("left %d decisions and %d chains", decisions, chains)
	}
}
