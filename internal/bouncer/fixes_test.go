package bouncer

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// signedList is a list of the test master for the test zone.
func signedList(t *testing.T, m testMaster, from, version uint64, masterMs, validMs int64,
	ups ...wire.Decision) wire.SyncMessage {
	t.Helper()
	s, err := m.kp.Sign(sign.ContextList, wire.List{Zone: testZone, From: from, Version: version,
		ValidUntilMs: validMs, MasterTimeMs: masterMs, Upserts: ups})
	if err != nil {
		t.Fatal(err)
	}
	if from == 0 {
		return wire.SyncMessage{Snapshot: &s}
	}
	return wire.SyncMessage{Delta: &s}
}

// The bouncer serves the last control frame it accepted, byte for byte, while it is valid.
func TestControlFrameIsServedUnchangedWhileValid(t *testing.T) {
	m := newTestMaster(t)
	eng := newTestEngine(t, m.kp, "")
	now := time.Now()
	if eng.Control(now) != nil {
		t.Fatal("control frame served before any was accepted")
	}
	sm := m.control(t, 1, now, false)
	if _, err := eng.Handle(sm, now, now); err != nil {
		t.Fatal(err)
	}
	got := eng.Control(now)
	if got == nil || !bytes.Equal(got.Payload, sm.Control.Payload) {
		t.Fatal("accepted frame not served unchanged")
	}
	if eng.Control(now.Add(2*time.Hour)) != nil {
		t.Fatal("expired frame served")
	}
}

// A replayed frame does not replace the one served.
func TestReplayedControlFrameKeepsTheServedOne(t *testing.T) {
	m := newTestMaster(t)
	eng := newTestEngine(t, m.kp, "")
	now := time.Now()
	first := m.control(t, 2, now, false)
	if _, err := eng.Handle(first, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Handle(m.control(t, 1, now, true), now, now); err == nil {
		t.Fatal("older frame accepted")
	}
	if got := eng.Control(now); got == nil || !bytes.Equal(got.Payload, first.Control.Payload) {
		t.Fatal("served frame changed by a refused frame")
	}
}

// A snapshot that has used three quarters of its validity is stale; a fresh one is not.
func TestSnapshotNearItsEndIsStale(t *testing.T) {
	m := newTestMaster(t)
	now := time.Now()
	eng := newTestEngine(t, m.kp, "")
	old := signedList(t, m, 0, 1, now.Add(-50*time.Minute).UnixMilli(), now.Add(10*time.Minute).UnixMilli())
	if _, err := eng.Handle(old, now, now); err != nil {
		t.Fatal(err)
	}
	if !eng.SnapshotStale(now) {
		t.Fatal("snapshot near its end not stale")
	}
	fresh := newTestEngine(t, m.kp, "")
	ok := signedList(t, m, 0, 1, now.UnixMilli(), now.Add(time.Hour).UnixMilli())
	if _, err := fresh.Handle(ok, now, now); err != nil {
		t.Fatal(err)
	}
	if fresh.SnapshotStale(now) {
		t.Fatal("fresh snapshot stale")
	}
}

// A delta on a stale snapshot makes the stream restart from version 0, so that a new snapshot comes; a fresh
// snapshot does not.
func TestDeltaOnAStaleSnapshotRestartsTheStream(t *testing.T) {
	m := newTestMaster(t)
	now := time.Now()
	delta := signedList(t, m, 1, 2, now.UnixMilli(), now.Add(time.Hour).UnixMilli())
	for _, c := range []struct {
		name              string
		masterMs, validMs int64
		want              bool
	}{
		{"stale snapshot", now.Add(-50 * time.Minute).UnixMilli(), now.Add(10 * time.Minute).UnixMilli(), true},
		{"fresh snapshot", now.UnixMilli(), now.Add(time.Hour).UnixMilli(), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			eng := newTestEngine(t, m.kp, "")
			if _, err := eng.Handle(signedList(t, m, 0, 1, c.masterMs, c.validMs), now, now); err != nil {
				t.Fatal(err)
			}
			pins := filepath.Join(t.TempDir(), "pins")
			if err := os.Mkdir(pins, 0o700); err != nil {
				t.Fatal(err)
			}
			b := &Bouncer{eng: eng, pins: FilePins{Dir: pins}, kick: make(chan struct{}, 1)}
			needSnap, err := b.handle(context.Background(), delta)
			if err != nil {
				t.Fatal(err)
			}
			if needSnap != c.want {
				t.Fatalf("needSnapshot = %v, want %v", needSnap, c.want)
			}
		})
	}
}

// One deltas answer stays within the budget, and the rest follows on the next request.
func TestDeltasAnswerStaysWithinItsBudget(t *testing.T) {
	m := newTestMaster(t)
	eng := newTestEngine(t, m.kp, "")
	now := time.Now()
	if _, err := eng.Handle(m.snapshot(t, 1, now), now, now); err != nil {
		t.Fatal(err)
	}
	for v := uint64(2); v <= 5; v++ {
		d := m.decision(t, byte(v), "10.0.0.1/32", now)
		if _, err := eng.Handle(signedList(t, m, v-1, v, now.UnixMilli(), now.Add(time.Hour).UnixMilli(), d), now, now); err != nil {
			t.Fatal(err)
		}
	}
	eng.deltaBudget = eng.deltas[0].size*2 + 1
	out, ok := eng.DeltasFrom(1)
	if !ok || len(out) != 2 {
		t.Fatalf("budget for two deltas: %d answered, ok %v", len(out), ok)
	}
	out, ok = eng.DeltasFrom(3)
	if !ok || len(out) != 2 {
		t.Fatalf("rest from 3: %d answered, ok %v", len(out), ok)
	}
	eng.deltaBudget = 1
	if out, _ := eng.DeltasFrom(1); len(out) != 1 {
		t.Fatalf("a budget below one delta still answers one: got %d", len(out))
	}
}

// The bouncer as a whole accepts at most maxConnsTotal connections, whatever their sources.
func TestConnLimiterCapsTheTotalOverAllSources(t *testing.T) {
	c := newConnLimiter(nil, 1000, nil)
	keys := make([]netip.Prefix, 0, maxConnsTotal)
	for i := 0; i < maxConnsTotal; i++ {
		k := limitKey(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}))
		if !c.take(k) {
			t.Fatalf("connection %d refused", i)
		}
		keys = append(keys, k)
	}
	if c.take(limitKey(netip.MustParseAddr("192.0.2.1"))) {
		t.Fatal("connection beyond the total accepted")
	}
	c.give(keys[0])
	if !c.take(limitKey(netip.MustParseAddr("192.0.2.1"))) {
		t.Fatal("slot not freed by a closed connection")
	}
}

// OPNsense applies the removals before the additions, and failing additions do not stop the removals.
func TestOPNsenseRemovalsRunBeforeAdditions(t *testing.T) {
	var mu sync.Mutex
	var order []string
	srv := (&fakeAPI{}).serve(t, func(r recorded) (int, any) {
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(r.path, "/delete/") {
			order = append(order, "delete")
			return 200, map[string]any{"status": "done"}
		}
		order = append(order, "add")
		return 200, map[string]any{"status": "failed"}
	})
	creds := writeFile(t, "opn", "key=K\nsecret=S\n")
	o := &OPNsense{name: "fw", base: srv.URL, alias: "swb", credsFile: creds, max: 100, api: mustAPI(t)}
	adds := prefixes(t, "1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5", "1.1.1.6", "1.1.1.7", "1.1.1.8",
		"1.1.1.9", "1.1.1.10", "1.1.1.11", "1.1.1.12", "1.1.1.13")
	removes := prefixes(t, "2.2.2.1", "2.2.2.2", "2.2.2.3")
	done, _ := o.Apply(context.Background(), adds, removes)
	if done.Removed != len(removes) {
		t.Fatalf("removed %d of %d", done.Removed, len(removes))
	}
	mu.Lock()
	defer mu.Unlock()
	for i := range removes {
		if order[i] != "delete" {
			t.Fatalf("call %d is %q, want the removals first: %v", i, order[i], order)
		}
	}
}
