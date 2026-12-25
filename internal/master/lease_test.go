package master

import "testing"

// After the leader lock is lost, Close writes no pending statistics: another instance owns the database now (R4).
func TestCloseAfterLostLeaseWritesNothing(t *testing.T) {
	e := newEnv(t)
	e.m.countStat(e.m.Now(), "zone", "z1", "c1", "signals_accepted", "ssh", 1)
	lost := make(chan struct{})
	close(lost)
	e.m.lost = lost
	_ = e.m.Close()
	e.m.stats.mu.Lock()
	pending := len(e.m.stats.pending)
	e.m.stats.mu.Unlock()
	if pending == 0 {
		t.Fatal("pending statistics were taken and written after the leader lock was lost")
	}
}
