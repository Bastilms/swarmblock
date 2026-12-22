package master

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Signals about the address of an own active client never lead to a block. Loopback addresses cannot show it (they
// are built-in protected), so the reporters are callers from different /24 networks and the address is public.
func TestSignalsAboutOwnActiveClientNeverBlock(t *testing.T) {
	e := newEnv(t)
	own := e.enroll("z1", store.KindClient)
	ownAddr := "93.184.216.9"
	if err := e.m.st.SetClientLastAddr(e.ctx, "z1", own.id, ownAddr); err != nil {
		t.Fatal(err)
	}
	reporter := func(id, addr string) caller {
		return caller{zone: "z1", id: id, kind: store.KindClient, client: store.Client{Trust: 0.9},
			addr: netip.MustParseAddr(addr)}
	}
	reporters := []caller{reporter("rep-a", "198.51.100.1"), reporter("rep-b", "203.0.113.1")}
	seq := 0
	batch := func() wire.SignalBatch {
		var sigs []wire.Signal
		for i := 0; i < 2; i++ {
			seq++
			sigs = append(sigs, wire.Signal{ID: fmt.Sprintf("%032x", seq), IP: netip.MustParseAddr(ownAddr),
				Scenario: "ssh", ObservedAtMs: e.m.Now()})
		}
		return wire.SignalBatch{ID: fmt.Sprintf("%032x", seq+1000000), SentAtMs: e.m.Now(), Signals: sigs}
	}
	// Two rounds six minutes apart: the reports span more than the minimum span and reach the threshold.
	for round := 0; round < 2; round++ {
		for _, r := range reporters {
			if _, err := e.m.processBatch(e.ctx, r, batch()); err != nil {
				t.Fatal(err)
			}
		}
		e.clock.Add(6 * time.Minute)
	}
	// The reports must have produced a proposal, suppressed or issued; otherwise the test proves nothing.
	if n := e.auditCount(t, "decision.suppressed_client_address") + e.auditCount(t, "decision.create"); n == 0 {
		t.Fatal("the reports never produced a proposal for the own address; the test proves nothing")
	}
	blocks, err := e.m.activeBlocks(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range blocks {
		if d.Target.Contains(netip.MustParseAddr(ownAddr)) {
			t.Fatalf("own active client %s is blocked by %v", ownAddr, d.Target)
		}
	}
	if n := e.auditCount(t, "alarm.signal_own_client"); n != 1 {
		t.Fatalf("alarms = %d, want 1 warning about signals on the own client", n)
	}
}
