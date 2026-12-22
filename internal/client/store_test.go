package client

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/client/source"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	st, err := OpenStore(context.Background(), filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func sig(n byte) wire.Signal {
	return wire.Signal{ID: fmt.Sprintf("%032x", n), Scenario: "ssh"}
}

func TestOutboxKeepsBatchIDUntilAcked(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	for i := byte(1); i <= 3; i++ {
		if _, err := st.Enqueue(ctx, sig(i), 1, 100); err != nil {
			t.Fatal(err)
		}
	}
	id1, rows, err := st.NextBatch(ctx, 2, []byte("0123456789abcdef"))
	if err != nil || len(rows) != 2 {
		t.Fatalf("first batch: %d rows, %v", len(rows), err)
	}
	// Without an acknowledgement the same rows go out again under the same ID (replay detection at the master).
	id2, again, err := st.NextBatch(ctx, 2, []byte("fedcba9876543210"))
	if err != nil || id2 != id1 || len(again) != 2 || again[0].Seq != rows[0].Seq {
		t.Fatalf("retry: id %q vs %q, rows %v, %v", id2, id1, again, err)
	}
	if err := st.Ack(ctx, []int64{rows[0].Seq, rows[1].Seq}); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.OutboxLen(ctx); n != 1 {
		t.Fatalf("outbox after ack: %d", n)
	}
	if _, rest, _ := st.NextBatch(ctx, 2, []byte("0123456789abcdef")); len(rest) != 1 || rest[0].Signal.ID != sig(3).ID {
		t.Fatalf("remaining row: %+v", rest)
	}
}

func TestOutboxEvictsOldestBeyondTheCap(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	var evicted int64
	for i := byte(1); i <= 3; i++ {
		n, err := st.Enqueue(ctx, sig(i), 1, 2)
		if err != nil {
			t.Fatal(err)
		}
		evicted += n
	}
	if evicted != 1 {
		t.Fatalf("evicted %d, want 1", evicted)
	}
	_, rows, _ := st.NextBatch(ctx, 10, []byte("0123456789abcdef"))
	if len(rows) != 2 || rows[0].Signal.ID != sig(2).ID {
		t.Fatalf("kept rows: %+v", rows)
	}
}

func TestPinnedAndOffsetsRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	if err := st.setPinnedU64(ctx, pinCursor, 42); err != nil {
		t.Fatal(err)
	}
	if v, err := st.pinnedU64(ctx, pinCursor); err != nil || v != 42 {
		t.Fatalf("cursor = %d, %v", v, err)
	}
	if err := st.SaveOffset(ctx, "file:/x", source.Offset{Inode: 7, Offset: 100}); err != nil {
		t.Fatal(err)
	}
	if o, ok, err := st.LoadOffset(ctx, "file:/x"); err != nil || !ok || o.Inode != 7 || o.Offset != 100 {
		t.Fatalf("offset = %+v %v %v", o, ok, err)
	}
}
