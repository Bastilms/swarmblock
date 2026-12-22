package master

import (
	"sync"
	"testing"
)

// Concurrent uploads must never sign the same version: clients ignore a package without a higher one.
func TestConcurrentScenarioUploadsGetDistinctVersions(t *testing.T) {
	e := newEnv(t)
	src := readRepoFile(t, "../../scenarios/default.toml")
	version := func() uint64 {
		t.Helper()
		p, err := e.m.CurrentScenarios()
		if err != nil {
			t.Fatal(err)
		}
		return p.Version
	}
	// The first upload takes the time as version; the others in the same second count on from it.
	if err := e.m.SetScenarios(e.ctx, admin(), src); err != nil {
		t.Fatal(err)
	}
	before := version()
	const n = 8
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			if err := e.m.SetScenarios(e.ctx, admin(), src); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := version(); got != before+n {
		t.Fatalf("version %d after %d uploads from %d", got, n, before)
	}
}
