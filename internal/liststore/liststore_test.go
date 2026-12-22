package liststore

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func entry(s string, score float64) Entry {
	return Entry{Net: netip.MustParsePrefix(s), ExpiresMs: 10, Score: score}
}

// TestEntriesKeepHighestScores: at most maxEntries entries are written, highest score first.
func TestEntriesKeepHighestScores(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := New(path, 1)
	now := time.Now()
	if err := s.SaveFloor(Floor{Zone: "z1", Version: 3}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveEntries(now, "z1", []Entry{entry("1.1.1.1/32", 1), entry("2.2.2.2/32", 5)}); err != nil {
		t.Fatal(err)
	}
	got, err := New(path, 1).Load("z1")
	if err != nil || !got.HaveFloor || got.Floor.Version != 3 {
		t.Fatalf("load: %+v %v", got, err)
	}
	if len(got.Entries) != 1 || got.Entries[0].Net.String() != "2.2.2.2/32" {
		t.Fatalf("entries = %+v", got.Entries)
	}
}

// TestCorruptFloorStopsTheStart: the rollback floor would be lost, so the start is refused.
func TestCorruptFloorStopsTheStart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(path, 10).Load("z1"); err == nil {
		t.Fatal("corrupt floor accepted")
	}
}

// TestCorruptEntriesStartEmpty: the floor still holds; only the blocks are dropped.
func TestCorruptEntriesStartEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := New(path, 10)
	if err := s.SaveFloor(Floor{Zone: "z1", Version: 4}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".entries", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := New(path, 10).Load("z1")
	if err != nil || !got.HaveFloor || got.Floor.Version != 4 || len(got.Entries) != 0 {
		t.Fatalf("got %+v, err %v", got, err)
	}
}

// TestEntriesAtMostOncePerInterval: the floor is written at any time; the entries only when due.
func TestEntriesAtMostOncePerInterval(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "state.json"), 10)
	t0 := time.Now()
	if !s.EntriesDue(t0) {
		t.Fatal("first write must be due at once")
	}
	if err := s.SaveEntries(t0, "z1", nil); err != nil {
		t.Fatal(err)
	}
	if s.EntriesDue(t0.Add(EntriesInterval - time.Second)) {
		t.Fatal("entries due before the interval passed")
	}
	if !s.EntriesDue(t0.Add(EntriesInterval)) {
		t.Fatal("entries not due after the interval")
	}
}

// TestFloorNewerThanEntries: a crash after the floor and before the entries leaves a floor newer than the
// entries, never the other way round.
func TestFloorNewerThanEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := New(path, 10)
	if err := s.SaveEntries(time.Now(), "z1", []Entry{entry("1.1.1.1/32", 1)}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveFloor(Floor{Zone: "z1", Version: 7}); err != nil {
		t.Fatal(err)
	}
	got, err := New(path, 10).Load("z1")
	if err != nil || got.Floor.Version != 7 || len(got.Entries) != 1 {
		t.Fatalf("got %+v, err %v", got, err)
	}
}

// TestStoredTimeNeverMovesBack: a clock behind the last write keeps the stored time of that write.
func TestStoredTimeNeverMovesBack(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "state.json"), 10)
	ahead := time.Now().Add(time.Hour)
	if err := s.SaveEntries(ahead, "z1", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveEntries(ahead.Add(-time.Minute), "z1", nil); err != nil {
		t.Fatal(err)
	}
	if got := s.StoredAtMs(); got != ahead.UnixMilli() {
		t.Fatalf("stored = %d, want %d", got, ahead.UnixMilli())
	}
}

// TestOtherZoneIsIgnored: a state file of another zone restores nothing.
func TestOtherZoneIsIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := New(path, 10).SaveFloor(Floor{Zone: "z2", Version: 9}); err != nil {
		t.Fatal(err)
	}
	got, err := New(path, 10).Load("z1")
	if err != nil || got.HaveFloor {
		t.Fatalf("got %+v, err %v", got, err)
	}
}
