package bouncer

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/liststore"
	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

const testZone = "z1"

// testMaster signs lists and control frames like a master with its hybrid key.
type testMaster struct {
	kp *sign.KeyPair
}

func newTestMaster(t *testing.T) testMaster {
	t.Helper()
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return testMaster{kp: kp}
}

func (m testMaster) decision(t *testing.T, idByte byte, target string, now time.Time) wire.Decision {
	t.Helper()
	return wire.Decision{ID: hexID(idByte), Zone: testZone, Target: netip.MustParsePrefix(target),
		Action: wire.Block, Source: wire.Local, Score: 1, Confidence: 0.5,
		CreatedAtMs: now.UnixMilli(), ExpiresAtMs: now.Add(time.Hour).UnixMilli(), Origin: "master-1"}
}

// hexID is a 16-byte decision ID whose first byte is b.
func hexID(b byte) string { return fmt.Sprintf("%02x%030x", b, 0) }

// snapshot is a signed list message with the given version and upserts.
func (m testMaster) snapshot(t *testing.T, version uint64, now time.Time, ups ...wire.Decision) wire.SyncMessage {
	t.Helper()
	s, err := m.kp.Sign(sign.ContextList, wire.List{Zone: testZone, Version: version,
		ValidUntilMs: now.Add(time.Hour).UnixMilli(), MasterTimeMs: now.UnixMilli(), Upserts: ups})
	if err != nil {
		t.Fatal(err)
	}
	return wire.SyncMessage{Snapshot: &s}
}

func (m testMaster) control(t *testing.T, version uint64, now time.Time, masterDry bool) wire.SyncMessage {
	t.Helper()
	s, err := m.kp.Sign(sign.ContextControl, wire.Control{Zone: testZone, Target: "b1", Version: version,
		ValidUntilMs: now.Add(time.Hour).UnixMilli(), MasterTimeMs: now.UnixMilli(),
		Master: wire.DryRun{Enabled: masterDry}})
	if err != nil {
		t.Fatal(err)
	}
	return wire.SyncMessage{Control: &s}
}

func newTestEngine(t *testing.T, master *sign.KeyPair, stateFile string) *Engine {
	t.Helper()
	e, err := NewEngine(EngineConfig{Zone: testZone, BouncerID: "b1", Master: master.Public(), MaxParts: 100,
		MaxWide: 4, StateFile: stateFile, Base: netset.Builtin().Prefixes(), MaxEntries: 1000})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func blocksOf(d Desired) []string {
	var out []string
	for _, b := range d.Blocks {
		out = append(out, b.Net.String())
	}
	slices.Sort(out)
	return out
}

func TestSnapshotAppliesAndKeepsProtectedAddressesOut(t *testing.T) {
	m := newTestMaster(t)
	now := time.Now()
	e := newTestEngine(t, m.kp, filepath.Join(t.TempDir(), "state.json"))
	if _, err := e.Handle(m.snapshot(t, 1, now, m.decision(t, 1, "1.1.1.1/32", now), m.decision(t, 2, "10.0.0.1/32", now)), now, now); err != nil {
		t.Fatal(err)
	}
	got := blocksOf(e.DesiredBlocks(now))
	if !slices.Equal(got, []string{"1.1.1.1/32"}) {
		t.Fatalf("blocks = %v, want only the public address", got)
	}
}

func TestForeignKeyTamperingAndRollbackAreRejected(t *testing.T) {
	m := newTestMaster(t)
	other := newTestMaster(t)
	now := time.Now()
	e := newTestEngine(t, m.kp, filepath.Join(t.TempDir(), "state.json"))

	foreign := other.snapshot(t, 1, now, m.decision(t, 1, "1.1.1.1/32", now))
	if _, err := e.Handle(foreign, now, now); err == nil {
		t.Fatal("list signed by another key accepted")
	}

	tampered := m.snapshot(t, 1, now, m.decision(t, 1, "1.1.1.1/32", now))
	tampered.Snapshot.Payload = []byte(`{"zone":"z1","version":1,"valid_until_ms":1,"upserts":[]}`)
	if _, err := e.Handle(tampered, now, now); err == nil {
		t.Fatal("tampered payload accepted")
	}

	if _, err := e.Handle(m.snapshot(t, 5, now, m.decision(t, 1, "1.1.1.1/32", now)), now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Handle(m.snapshot(t, 3, now, m.decision(t, 2, "2.2.2.2/32", now)), now, now); err == nil {
		t.Fatal("older list accepted (rollback)")
	}
}

func TestRestoredBlocksCountUntilTheirOwnExpiry(t *testing.T) {
	m := newTestMaster(t)
	now := time.Now()
	state := filepath.Join(t.TempDir(), "state.json")
	first := newTestEngine(t, m.kp, state)
	short := m.decision(t, 1, "1.1.1.1/32", now)
	short.ExpiresAtMs = now.Add(time.Minute).UnixMilli()
	long := m.decision(t, 2, "3.3.3.3/32", now)
	if _, err := first.Handle(m.snapshot(t, 1, now, short, long), now, now); err != nil {
		t.Fatal(err)
	}

	// A restart: the state file alone, no list yet. The clock is 2 minutes later: only the long block is left.
	restarted := newTestEngine(t, m.kp, state)
	later := now.Add(2 * time.Minute)
	d := restarted.DesiredBlocks(later)
	if !d.Known || !slices.Equal(blocksOf(d), []string{"3.3.3.3/32"}) {
		t.Fatalf("after restart: known=%v blocks=%v", d.Known, blocksOf(d))
	}
}

func TestWithoutControlFrameTheFailSafeDryRunApplies(t *testing.T) {
	m := newTestMaster(t)
	now := time.Now()
	e := newTestEngine(t, m.kp, filepath.Join(t.TempDir(), "state.json"))
	if !e.DryStatus(now, true).Active {
		t.Fatal("no control frame yet: dry run must be active")
	}
	if _, err := e.Handle(m.control(t, 1, now, false), now, now); err != nil {
		t.Fatal(err)
	}
	if e.DryStatus(now, true).Active {
		t.Fatal("control frame with every switch off: dry run must end")
	}
}

func TestStateFileWriteFailureIsReported(t *testing.T) {
	m := newTestMaster(t)
	now := time.Now()
	e := newTestEngine(t, m.kp, filepath.Join(t.TempDir(), "missing", "state.json"))
	_, err := e.Handle(m.snapshot(t, 1, now, m.decision(t, 1, "1.1.1.1/32", now)), now, now)
	if !errors.Is(err, ErrPersist) {
		t.Fatalf("err = %v, want ErrPersist", err)
	}
}

func TestDeltasNeedTheirBase(t *testing.T) {
	m := newTestMaster(t)
	now := time.Now()
	e := newTestEngine(t, m.kp, filepath.Join(t.TempDir(), "state.json"))
	if _, err := e.Handle(m.snapshot(t, 1, now, m.decision(t, 1, "1.1.1.1/32", now)), now, now); err != nil {
		t.Fatal(err)
	}
	d, err := m.kp.Sign(sign.ContextList, wire.List{Zone: testZone, From: 1, Version: 2,
		ValidUntilMs: now.Add(time.Hour).UnixMilli(), MasterTimeMs: now.UnixMilli()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Handle(wire.SyncMessage{Delta: &d}, now, now); err != nil {
		t.Fatal(err)
	}
	if got, ok := e.DeltasFrom(1); !ok || len(got) != 1 {
		t.Fatalf("deltas from 1 = %d, ok %v", len(got), ok)
	}
	if _, ok := e.DeltasFrom(7); ok {
		t.Fatal("unknown base answered")
	}
}

// zoneDryControl is a control frame with only the zone switch on until the given time.
func (m testMaster) zoneDryControl(t *testing.T, version uint64, now, until time.Time) wire.SyncMessage {
	t.Helper()
	s, err := m.kp.Sign(sign.ContextControl, wire.Control{Zone: testZone, Target: "b1", Version: version,
		ValidUntilMs: now.Add(time.Hour).UnixMilli(), MasterTimeMs: now.UnixMilli(),
		ZoneDry: wire.DryRun{Enabled: true, UntilMs: until.UnixMilli()}})
	if err != nil {
		t.Fatal(err)
	}
	return wire.SyncMessage{Control: &s}
}

// A zone's dry run counts as the master's: after a restart without a control frame, restored blocks are not set
// live (ADR-0025).
func TestZoneDryRunIsKeptAcrossARestart(t *testing.T) {
	m := newTestMaster(t)
	now := time.Now()
	state := filepath.Join(t.TempDir(), "state.json")
	first := newTestEngine(t, m.kp, state)
	if _, err := first.Handle(m.zoneDryControl(t, 1, now, now.Add(time.Hour)), now, now); err != nil {
		t.Fatal(err)
	}
	restarted := newTestEngine(t, m.kp, state)
	if !restarted.DryStatus(now, true).Active {
		t.Fatal("zone dry run on before the restart: restored blocks would be set live")
	}
}

// A zone's dry run that ends because its limit passed is written, so the next start knows the master is live.
func TestDryRunEndingAtALimitIsWritten(t *testing.T) {
	m := newTestMaster(t)
	now := time.Now()
	state := filepath.Join(t.TempDir(), "state.json")
	first := newTestEngine(t, m.kp, state)
	if _, err := first.Handle(m.zoneDryControl(t, 1, now, now.Add(time.Minute)), now, now); err != nil {
		t.Fatal(err)
	}
	later := now.Add(2 * time.Minute)
	if first.DryStatus(later, true).Active {
		t.Fatal("zone dry run past its limit still active")
	}
	if err := first.Persist(later); err != nil {
		t.Fatal(err)
	}
	restarted := newTestEngine(t, m.kp, state)
	if restarted.DryStatus(later, true).Active {
		t.Fatal("dry run ended at its limit but the restart holds it")
	}
}

// A clock behind the last write keeps the restored entries instead of dropping the ones that expired by the
// stored time (ADR-0025; core.go holds the entries the same way).
func TestClockBehindKeepsRestoredEntries(t *testing.T) {
	base := time.Now()
	state := filepath.Join(t.TempDir(), "state.json")
	store := liststore.New(state, maxListEntries)
	if err := store.SaveEntries(base.Add(10*time.Minute), testZone, nil); err != nil {
		t.Fatal(err)
	}
	entry := liststore.Entry{Net: netip.MustParsePrefix("3.3.3.3/32"), ExpiresMs: base.Add(9*time.Minute + 12*time.Second).UnixMilli(), Score: 1}
	if err := store.SaveEntries(base.Add(9*time.Minute), testZone, []liststore.Entry{entry}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveFloor(liststore.Floor{Zone: testZone, Version: 1, ValidUntilMs: base.Add(time.Hour).UnixMilli(), MasterDryRun: boolPtr(false)}); err != nil {
		t.Fatal(err)
	}
	restarted := newTestEngine(t, newTestMaster(t).kp, state)
	d := restarted.DesiredBlocks(base.Add(9*time.Minute + 6*time.Second))
	if !slices.Equal(blocksOf(d), []string{"3.3.3.3/32"}) {
		t.Fatalf("clock behind the stored time: blocks = %v, want the restored entry", blocksOf(d))
	}
}

func boolPtr(b bool) *bool { return &b }

// Every accepted list writes the floor at once; the entries follow at most once per minute.
func TestEntriesAreWrittenOncePerMinute(t *testing.T) {
	m := newTestMaster(t)
	now := time.Now()
	state := filepath.Join(t.TempDir(), "state.json")
	e := newTestEngine(t, m.kp, state)
	if _, err := e.Handle(m.snapshot(t, 1, now, m.decision(t, 1, "1.1.1.1/32", now)), now, now); err != nil {
		t.Fatal(err)
	}
	later := now.Add(10 * time.Second)
	if _, err := e.Handle(m.snapshot(t, 2, later, m.decision(t, 1, "1.1.1.1/32", later), m.decision(t, 2, "2.2.2.2/32", later)), later, later); err != nil {
		t.Fatal(err)
	}
	r, err := liststore.New(state, maxListEntries).Load(testZone)
	if err != nil {
		t.Fatal(err)
	}
	if r.Floor.Version != 2 {
		t.Fatalf("floor version = %d, want 2 at once", r.Floor.Version)
	}
	if len(r.Entries) != 1 {
		t.Fatalf("entries rewritten within a minute: %d", len(r.Entries))
	}
	if err := e.Persist(now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	r, err = liststore.New(state, maxListEntries).Load(testZone)
	if err != nil || len(r.Entries) != 2 {
		t.Fatalf("pending entries not written after the interval: %d, err %v", len(r.Entries), err)
	}
}
