package enforce

import (
	"net/netip"
	"path/filepath"
	"testing"
)

// A damaged state file must not widen the blocks: 0.0.0.0/0 is refused like in a list, the normal entry stays.
func TestRestoreDropsEntriesThatFailTheSizeChecks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	now := testBase.UnixMilli()
	writeStored(t, path, storedState{Zone: "z", StoredAtMs: now, MasterDryRun: boolPtr(false),
		Entries: []storedEntry{entry("0.0.0.0/0", now+600_000), entry("93.184.216.10/32", now+600_000)}})
	f := newFixture(t, nil)
	g := f.restart(dir, nil)
	g.tick()
	want := netip.MustParsePrefix("93.184.216.10/32")
	if len(g.be.entries) != 1 || g.be.entries[want] == 0 {
		t.Fatalf("restored blocks = %v, want only %v", g.be.entries, want)
	}
}
