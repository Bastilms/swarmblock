package list

import (
	"errors"
	"slices"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

const masterTime = int64(5_000_000)

func control(version uint64) wire.Control {
	return wire.Control{Zone: zone, Target: "client-1", Version: version,
		ValidUntilMs: masterTime + 60_000, MasterTimeMs: masterTime}
}

func on(until int64) wire.DryRun { return wire.DryRun{Enabled: true, UntilMs: until} }

func TestControlFailSafeUntilFirstFrame(t *testing.T) {
	c := NewControl(zone, "client-1")
	t0 := time.Now()
	s := c.Effective(LocalDryRun{}, t0, true)
	if !s.Active || !slices.Equal(s.Sources, []wire.DrySource{wire.DryAwaitingControl}) {
		t.Fatalf("before any frame: %+v", s)
	}
	if err := c.ApplyControl(control(1), masterTime, t0); err != nil {
		t.Fatal(err)
	}
	if c.Effective(LocalDryRun{}, t0, true).Active {
		t.Error("frame without switches must leave enforcement live")
	}
}

func TestControlOrCombination(t *testing.T) {
	c := NewControl(zone, "client-1")
	t0 := time.Now()
	f := control(1)
	f.ZoneDry = on(0)
	f.TargetDry = on(0)
	if err := c.ApplyControl(f, masterTime, t0); err != nil {
		t.Fatal(err)
	}
	s := c.Effective(LocalDryRun{}, t0, true)
	if !slices.Equal(s.Sources, []wire.DrySource{wire.DryZone, wire.DryTarget}) || s.ControlExpired {
		t.Errorf("zone and target: %+v", s)
	}
	local := LocalDryRun{Enabled: true}
	if n := len(c.Effective(local, t0, true).Sources); n != 3 {
		t.Errorf("local added: %d sources, want 3", n)
	}
}

func TestControlForeignTargetIgnored(t *testing.T) {
	c := NewControl(zone, "client-1")
	t0 := time.Now()
	f := control(1)
	f.Target = "client-2"
	f.TargetDry = on(0)
	if err := c.ApplyControl(f, masterTime, t0); err != nil {
		t.Fatal(err)
	}
	if c.Effective(LocalDryRun{}, t0, true).Active {
		t.Error("another target's switch must not apply")
	}
	// A master switch of the same frame still applies.
	f.Master, f.Version = on(0), 2
	if err := c.ApplyControl(f, masterTime, t0); err != nil {
		t.Fatal(err)
	}
	if s := c.Effective(LocalDryRun{}, t0, true); !slices.Equal(s.Sources, []wire.DrySource{wire.DryMaster}) {
		t.Errorf("master switch of foreign-target frame: %+v", s)
	}
}

func TestControlDeadlineOnMonotonicClock(t *testing.T) {
	c := NewControl(zone, "client-1")
	t0 := time.Now()
	f := control(1)
	f.Master = on(masterTime + 10_000)
	// The switch deadline runs on the monotonic clock, not on the wall clock at receipt.
	if err := c.ApplyControl(f, masterTime, t0); err != nil {
		t.Fatal(err)
	}
	if !c.Effective(LocalDryRun{}, t0.Add(5*time.Second), true).Active {
		t.Error("switch must be on before its deadline")
	}
	if c.Effective(LocalDryRun{}, t0.Add(11*time.Second), true).Active {
		t.Error("switch must be off after its deadline")
	}
}

func TestControlExpiredWithUnreachableMasterAlarms(t *testing.T) {
	c := NewControl(zone, "client-1")
	t0 := time.Now()
	f := control(1)
	f.Master = on(0)
	if err := c.ApplyControl(f, masterTime, t0); err != nil {
		t.Fatal(err)
	}
	later := t0.Add(120 * time.Second)
	s := c.Effective(LocalDryRun{}, later, false)
	if !s.Active || !s.ControlExpired {
		t.Errorf("expired, master unreachable: %+v", s)
	}
	if s := c.Effective(LocalDryRun{}, later, true); !s.Active || s.ControlExpired {
		t.Errorf("expired, master reachable: %+v", s)
	}
}

func TestControlRejectsForgedRollbackAndForeignZone(t *testing.T) {
	c := NewControl(zone, "client-1")
	t0 := time.Now()
	f := control(2)
	f.Master = on(0)
	if err := c.ApplyControl(f, masterTime, t0); err != nil {
		t.Fatal(err)
	}
	if err := c.ApplyControl(control(1), masterTime, t0); !errors.Is(err, ErrRollback) {
		t.Errorf("rollback: %v", err)
	}
	foreign := control(3)
	foreign.Zone = "zone-b"
	if err := c.ApplyControl(foreign, masterTime, t0); !errors.Is(err, ErrZone) {
		t.Errorf("foreign zone: %v", err)
	}
	if s := c.Effective(LocalDryRun{}, t0, true); !slices.Equal(s.Sources, []wire.DrySource{wire.DryMaster}) {
		t.Errorf("rejected frames changed the state: %+v", s)
	}
}

func TestControlLocalDeadline(t *testing.T) {
	c := NewControl(zone, "client-1")
	t0 := time.Now()
	if err := c.ApplyControl(control(1), masterTime, t0); err != nil {
		t.Fatal(err)
	}
	local := LocalDryRun{Enabled: true, Until: t0.Add(5 * time.Second)}
	if !c.Effective(local, t0, true).Active {
		t.Error("local switch must be on before its deadline")
	}
	if c.Effective(local, t0.Add(5*time.Second), true).Active {
		t.Error("local switch must be off at its deadline")
	}
}

// A replayed frame (same version, same master time) has no effect: the master switch's deadline keeps running
// from the first receipt. A refresh of the same version with a newer master time is accepted.
func TestControlReplayHasNoEffect(t *testing.T) {
	c := NewControl(zone, "client-1")
	t0 := time.Now()
	first := control(3)
	first.Master = on(masterTime + 10_000)
	if err := c.ApplyControl(first, masterTime, t0); err != nil {
		t.Fatal(err)
	}
	later := t0.Add(8 * time.Second)
	replay := first
	replay.Master = on(masterTime + 30_000)
	if err := c.ApplyControl(replay, masterTime, later); err != nil {
		t.Fatalf("replay: %v", err)
	}
	// The replay carries a later deadline, but it is not newer: the first deadline (10 s after receipt) holds.
	if s := c.Effective(LocalDryRun{}, t0.Add(11*time.Second), true); s.Active {
		t.Fatalf("replay restarted the master deadline: %+v", s)
	}
	refresh := control(3)
	refresh.MasterTimeMs = masterTime + 1_000
	refresh.Master = on(masterTime + 40_000)
	if err := c.ApplyControl(refresh, masterTime+1_000, t0.Add(12*time.Second)); err != nil {
		t.Fatal(err)
	}
	if s := c.Effective(LocalDryRun{}, t0.Add(13*time.Second), true); !s.Active {
		t.Fatalf("refresh with a newer master time was not applied: %+v", s)
	}
}
