package bouncer

import (
	"path/filepath"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A control frame made for another bouncer is refused and does not raise the rollback floor of control frames.
func TestControlFrameForAnotherBouncerIsRefused(t *testing.T) {
	m := newTestMaster(t)
	now := time.Now()
	e := newTestEngine(t, m.kp, filepath.Join(t.TempDir(), "state.json"))
	control := func(target string, version uint64) wire.SyncMessage {
		s, err := m.kp.Sign(sign.ContextControl, wire.Control{Zone: testZone, Target: target, Version: version,
			ValidUntilMs: now.Add(time.Hour).UnixMilli(), MasterTimeMs: now.UnixMilli()})
		if err != nil {
			t.Fatal(err)
		}
		return wire.SyncMessage{Control: &s}
	}
	if _, err := e.Handle(control("b2", 5), now, now); err == nil {
		t.Fatal("control frame of another bouncer accepted")
	}
	if _, err := e.Handle(control("b1", 1), now, now); err != nil {
		t.Fatalf("own control frame refused after the foreign one: %v", err)
	}
}
