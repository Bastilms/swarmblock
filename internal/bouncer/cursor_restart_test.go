package bouncer

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// After a restart the stored cursor must not be used: the restored blocks are not a list, and the master sends
// nothing newer than the cursor, so the blocks of the last write would stay out. The stream asks for a snapshot.
func TestCursorAsksForASnapshotAfterRestart(t *testing.T) {
	m := newTestMaster(t)
	now := time.Now()
	state := filepath.Join(t.TempDir(), "state.json")
	pins := filepath.Join(t.TempDir(), "pins")
	if err := os.Mkdir(pins, 0o700); err != nil {
		t.Fatal(err)
	}
	first := newTestEngine(t, m.kp, state)
	if _, err := first.Handle(m.snapshot(t, 4, now, m.decision(t, 1, "1.1.1.1/32", now)), now, now); err != nil {
		t.Fatal(err)
	}
	b := &Bouncer{eng: first, pins: FilePins{Dir: pins}}
	if err := b.pins.SetPinned(context.Background(), pinCursor, []byte("4")); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		eng  *Engine
		want uint64
	}{
		"list accepted in this run": {first, 4},
		"restarted":                 {newTestEngine(t, m.kp, state), 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			b := &Bouncer{eng: tc.eng, pins: FilePins{Dir: pins}}
			got, err := b.cursor(context.Background())
			if err != nil || got != tc.want {
				t.Fatalf("cursor = %d, %v; want %d", got, err, tc.want)
			}
		})
	}
}
