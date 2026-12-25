package agent

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// After a restart the apply process holds only the restored blocks. Its version must be 0, so that the fetch
// process asks the bouncer for a snapshot instead of a delta that brings nothing.
func TestVersionAfterRestartAsksForASnapshot(t *testing.T) {
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(t.TempDir(), "state.json")
	newEngine := func() *bouncer.Engine {
		eng, err := bouncer.NewEngine(bouncer.EngineConfig{Zone: "z1", BouncerID: "a1", Master: kp.Public(),
			MaxParts: 100, MaxWide: 4, StateFile: state, MaxEntries: 1000})
		if err != nil {
			t.Fatal(err)
		}
		return eng
	}
	now := time.Now()
	signed, err := kp.Sign(sign.ContextList, wire.List{Zone: "z1", Version: 4,
		ValidUntilMs: now.Add(time.Hour).UnixMilli(), MasterTimeMs: now.UnixMilli()})
	if err != nil {
		t.Fatal(err)
	}
	first := newEngine()
	if _, err := first.Handle(wire.SyncMessage{Snapshot: &signed}, now, now); err != nil {
		t.Fatal(err)
	}
	if rep, err := (&applier{eng: first, kick: make(chan struct{}, 1)}).send(context.Background(), request{Op: opVersion}); err != nil || rep.Version != 4 {
		t.Fatalf("running: %+v, %v; want version 4", rep, err)
	}
	restarted := newEngine()
	if rep, err := (&applier{eng: restarted, kick: make(chan struct{}, 1)}).send(context.Background(), request{Op: opVersion}); err != nil || rep.Version != 0 {
		t.Fatalf("restarted: %+v, %v; want version 0", rep, err)
	}
}

// An expired list still holds its entries and takes deltas, so the apply process reports its version; only a
// restart (no list accepted in this run) reports 0.
func TestVersionOfAnExpiredListIsKept(t *testing.T) {
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := bouncer.NewEngine(bouncer.EngineConfig{Zone: "z1", BouncerID: "a1", Master: kp.Public(),
		MaxParts: 100, MaxWide: 4, MaxEntries: 1000})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	signed, err := kp.Sign(sign.ContextList, wire.List{Zone: "z1", Version: 4,
		ValidUntilMs: now.Add(300 * time.Millisecond).UnixMilli(), MasterTimeMs: now.UnixMilli()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Handle(wire.SyncMessage{Snapshot: &signed}, now, now); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	if rep, err := (&applier{eng: eng, kick: make(chan struct{}, 1)}).send(context.Background(), request{Op: opVersion}); err != nil || rep.Version != 4 {
		t.Fatalf("expired: %+v, %v; want version 4", rep, err)
	}
}
