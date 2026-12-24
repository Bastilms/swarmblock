package master

import (
	"net/netip"
	"testing"
	"time"
)

// The prune job deletes a decision that was removed and expired more than decisionRetention ago.
func TestPruneJobDeletesDecisionsRemovedLongAgo(t *testing.T) {
	e := newEnv(t)
	target := netip.MustParsePrefix("93.184.216.0/24")
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", target, "r", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	snap, err := e.m.st.Snapshot(e.ctx, "z1", e.m.Now())
	if err != nil || len(snap.Decisions) != 1 {
		t.Fatalf("snapshot = %d decisions, %v; want 1", len(snap.Decisions), err)
	}
	id := snap.Decisions[0].ID
	e.clock.Add(2 * time.Hour)
	if err := e.m.expireJob(e.ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := e.m.st.DecisionAny(e.ctx, "z1", id); err != nil || !ok {
		t.Fatalf("right after expiry: DecisionAny = %v, %v; want the removed row", ok, err)
	}
	// The change log names the decision until CompactLog drops its entries; the prune waits for that.
	if _, err := e.m.st.CompactLog(e.ctx, 0); err != nil {
		t.Fatal(err)
	}
	e.clock.Add(decisionRetention + time.Hour)
	if err := e.m.pruneJob(e.ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := e.m.st.DecisionAny(e.ctx, "z1", id); err != nil || ok {
		t.Errorf("after the retention: DecisionAny = %v, %v; want the row deleted", ok, err)
	}
}
