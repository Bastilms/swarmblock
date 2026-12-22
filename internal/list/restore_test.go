package list

import (
	"slices"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// After a restart the restored floor still refuses a replay of the same version and master time, accepts a newer
// refresh, and keeps the fail-safe dry run until a frame is accepted.
func TestRestoredControlFloorRefusesReplays(t *testing.T) {
	c := NewControl("z1", "c1")
	c.RestoreFloor(5, 1000)
	replay := wire.Control{Zone: "z1", Target: "c1", Version: 5, MasterTimeMs: 1000, ValidUntilMs: 1 << 40}
	if !c.Stale(replay) {
		t.Fatal("replay after the restart is not stale")
	}
	refresh := replay
	refresh.MasterTimeMs = 1001
	if c.Stale(refresh) {
		t.Fatal("newer refresh of the same version is stale")
	}
	if d := c.Effective(LocalDryRun{}, time.Now(), true); !slices.Contains(d.Sources, wire.DryAwaitingControl) {
		t.Fatalf("restored floor dropped the fail-safe: %+v", d)
	}
}
