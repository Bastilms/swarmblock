package client

import (
	"context"
	"encoding/json"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/scenario"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
)

// TestScenarioReloadRules: the reload loop skips an unchanged package, reloads when the file changes (polled) and
// reloads at once on SIGHUP. The poll interval is scenarioPollSecs, so a change is seen within about two seconds.
func TestScenarioReloadRules(t *testing.T) {
	master, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "local.pkg")
	write := func(version uint64) {
		t.Helper()
		data, err := json.Marshal(signedPackage(t, master, version))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Keeps SIGHUP from ending the test process before the loop registers its own handler.
	guard := make(chan os.Signal, 1)
	signal.Notify(guard, syscall.SIGHUP)
	defer signal.Stop(guard)

	// start loads the package as the daemon does at start, then runs the reload loop.
	start := func(t *testing.T) (*daemon, <-chan []scenario.Scenario) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		d := &daemon{cfg: defaultConfig(), st: openTest(t), masterPub: master.Public(), root: ctx,
			scen: make(chan []scenario.Scenario, 4)}
		d.cfg.ScenarioPackage = path
		if _, err := d.initialScenarios(ctx); err != nil {
			t.Fatal(err)
		}
		go func() { _ = d.reloadLoop(ctx) }()
		return d, d.scen
	}
	received := func(ch <-chan []scenario.Scenario, within time.Duration) bool {
		select {
		case <-ch:
			return true
		case <-time.After(within):
			return false
		}
	}

	t.Run("unchanged package is skipped", func(t *testing.T) {
		write(1)
		_, scen := start(t)
		if received(scen, 2500*time.Millisecond) {
			t.Fatal("unchanged package was reloaded")
		}
	})

	t.Run("file change triggers a reload", func(t *testing.T) {
		write(1)
		d, scen := start(t)
		write(2)
		if !received(scen, 4*time.Second) {
			t.Fatal("changed package not reloaded within the poll interval")
		}
		if v, err := d.st.pinnedU64(context.Background(), pinScenarioVersion); err != nil || v != 2 {
			t.Fatalf("pinned version after reload: %d %v", v, err)
		}
	})

	t.Run("SIGHUP reloads at once", func(t *testing.T) {
		write(1)
		_, scen := start(t)
		write(2)
		// The first poll comes about two seconds after the start, so a reload before that is the signal. It is sent
		// again until then, because the loop may not listen yet.
		for range 20 {
			if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
				t.Fatal(err)
			}
			if received(scen, 50*time.Millisecond) {
				return
			}
		}
		t.Fatal("SIGHUP did not reload the package")
	})
}
