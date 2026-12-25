package store

import (
	"context"
	"encoding/binary"
	"testing"
	"time"
)

// id16 is the 16-byte form of a test ID n, as the decisions and confirmations tables store it.
func id16(n uint64) []byte {
	b := make([]byte, 16)
	binary.BigEndian.PutUint64(b[8:], n)
	return b
}

// The prune runs on the single writer connection once per period. With many active decisions in a zone, each
// confirmation of a decision that is gone must not scan all of them: 20,000 active decisions and 2,000 confirmations
// of gone decisions are pruned well within the limit, which the old query (a scan of the zone per confirmation)
// missed by a wide margin.
func TestPruneConfirmationsDoesNotScanDecisionsPerConfirmation(t *testing.T) {
	const (
		active        = 20_000
		confirmations = 2_000
		limit         = 2 * time.Second
	)
	ctx := context.Background()
	st := openPeerStore(t)
	w := st.(*sqlStore).w
	tx, err := w.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	zero := make([]byte, 16)
	ins, err := tx.PrepareContext(ctx, `INSERT INTO decisions (zone, id, version, action, source, family, target,
		net_start, net_end, expires_at_ms, removed_at_ms, body) VALUES ('zone1', ?, ?, 'block', 'local', 4, '10.0.0.1/32',
		?, ?, 1000000, 0, '{}')`)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= active; i++ {
		if _, err := ins.ExecContext(ctx, id16(uint64(i)), i, zero, zero); err != nil {
			t.Fatal(err)
		}
	}
	conf, err := tx.PrepareContext(ctx, `INSERT INTO peer_confirmations (zone, decision_id, confirmed_at_ms)
		VALUES ('zone1', ?, 1)`)
	if err != nil {
		t.Fatal(err)
	}
	// Confirmations of decisions that do not exist any more: none of them matches a decision, so each one is pruned.
	for i := 1; i <= confirmations; i++ {
		if _, err := conf.ExecContext(ctx, id16(uint64(1_000_000+i))); err != nil {
			t.Fatal(err)
		}
	}
	// One confirmation of an active decision stays.
	if _, err := conf.ExecContext(ctx, id16(1)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	n, err := st.PruneConfirmations(ctx, 5)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if n != confirmations {
		t.Fatalf("pruned %d confirmations, want %d", n, confirmations)
	}
	if elapsed > limit {
		t.Fatalf("pruning %d confirmations against %d decisions took %v, limit %v", confirmations, active, elapsed, limit)
	}
}
