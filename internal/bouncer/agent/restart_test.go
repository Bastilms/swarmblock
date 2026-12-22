//go:build unix

package agent

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"strconv"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// persistBlock applies a snapshot with one block and the master's allowlist, so that the state file holds them.
func persistBlock(h *harness, until time.Time) {
	h.t.Helper()
	h.live()
	allow := []netip.Prefix{netip.MustParsePrefix("45.33.41.0/24")}
	snap := h.signedZone(testZone, 0, 1, until, allow, block(1, "45.33.32.1/32", until))
	if _, err := h.deliver(wire.SyncMessage{Snapshot: &snap}); err != nil {
		h.t.Fatal(err)
	}
	h.sync()
}

// startAfterRestart starts the apply process as RunApply does (local protection, first reconcile, loops) and
// returns the target's entries. The loops end with the test.
func startAfterRestart(t *testing.T, h *harness) []string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h.a.start(ctx)
	return h.target.addrs()
}

// A state file that was changed by hand is vetted again at start, like a list: nothing protected, nothing outside
// the admin floor, and nothing outside the master's allowlist reaches the target.
func TestTamperedEntriesAreVettedAtStart(t *testing.T) {
	cfg := Config{NeverBlock: []string{"45.33.40.5"}}
	h := newHarness(t, cfg)
	until := time.Now().Add(time.Hour)
	persistBlock(h, until)

	forbidden := []string{"1.0.0.1", "11.0.0.1", "127.0.0.1", "45.33.40.5", "45.33.41.7"}
	entry := func(net string) map[string]any {
		return map[string]any{"net": net, "expires_ms": until.UnixMilli(), "score": 1}
	}
	tampered := map[string]any{"zone": testZone, "stored_at_ms": time.Now().UnixMilli(), "entries": []any{
		entry("45.33.32.1/32"), entry("0.0.0.0/0"), entry("10.0.0.0/7"), entry("127.0.0.1/32"),
		entry("45.33.40.5/32"), entry("45.33.41.7/32"), entry("45.33.40.0/24"),
	}}
	b, err := json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.stateEntriesPath(), b, 0o600); err != nil {
		t.Fatal(err)
	}

	h.target = &fakeTarget{set: map[netip.Prefix]bool{}}
	h.restart()
	got := startAfterRestart(t, h)
	if !containsAddr(got, netip.MustParseAddr("45.33.32.1")) {
		t.Fatalf("valid persisted block not set at start: %v", got)
	}
	for _, a := range forbidden {
		if containsAddr(got, netip.MustParseAddr(a)) {
			t.Errorf("%s is set at start: %v", a, got)
		}
	}
	// A restored block that overlaps a protected address is cut, not dropped.
	if !containsAddr(got, netip.MustParseAddr("45.33.40.6")) {
		t.Errorf("rest of the restored block 45.33.40.0/24 not set: %v", got)
	}
}

// Other damage to the state files: the start is refused where the rollback protection would be lost, and a
// damaged entries file starts without blocks. Nothing from the damaged files reaches the target.
func TestDamagedStateFilesStopOrEmptyTheStart(t *testing.T) {
	until := time.Now().Add(time.Hour)
	cases := []struct {
		name    string
		damage  func(t *testing.T, h *harness)
		refused bool // the start fails
	}{
		{name: "floor file is corrupt JSON", refused: true, damage: func(t *testing.T, h *harness) {
			writeFile(t, h.state, "{not json", 0o600)
		}},
		{name: "floor file readable by others", refused: true, damage: func(t *testing.T, h *harness) {
			chmodFile(t, h.state, 0o644)
		}},
		{name: "floor file of another owner", refused: true, damage: func(t *testing.T, h *harness) {
			if os.Geteuid() != 0 {
				t.Skip("changing the owner needs root")
			}
			if err := os.Chown(h.state, 65534, -1); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "entries file is corrupt JSON", damage: func(t *testing.T, h *harness) {
			writeFile(t, h.stateEntriesPath(), "{", 0o600)
		}},
		{name: "entries file readable by others", damage: func(t *testing.T, h *harness) {
			chmodFile(t, h.stateEntriesPath(), 0o644)
		}},
		{name: "entries file of another zone", damage: func(t *testing.T, h *harness) {
			writeFile(t, h.stateEntriesPath(), `{"zone":"z2","stored_at_ms":1,"entries":[{"net":"45.33.32.1/32","expires_ms":`+
				strconv.FormatInt(until.UnixMilli(), 10)+`,"score":1}]}`, 0o600)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, Config{NeverBlock: []string{"45.33.40.5"}})
			persistBlock(h, until)
			c.damage(t, h)
			h.target = &fakeTarget{set: map[netip.Prefix]bool{}}
			err := h.restartErr()
			if c.refused {
				if err == nil {
					t.Fatal("start accepted a damaged state file")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := startAfterRestart(t, h); len(got) != 0 {
				t.Fatalf("damaged entries reached the target: %v", got)
			}
		})
	}
}

// Entries of ours in the target that the list does not have are removed at start; the persisted blocks stay.
func TestOrphansAreRemovedAtStart(t *testing.T) {
	until := time.Now().Add(time.Hour)
	h := newHarness(t, Config{})
	persistBlock(h, until)
	h.target = &fakeTarget{set: map[netip.Prefix]bool{netip.MustParsePrefix("198.18.0.7/32"): true}}
	h.restart()
	if got := startAfterRestart(t, h); len(got) != 1 || got[0] != "45.33.32.1/32" {
		t.Fatalf("after start: %v; want the persisted block only", got)
	}
}

// Without any state and without a list, the target holds nothing: its entries are orphans.
func TestOrphansAreRemovedAtStartWithoutState(t *testing.T) {
	h := newHarness(t, Config{})
	h.target = &fakeTarget{set: map[netip.Prefix]bool{netip.MustParsePrefix("198.18.0.7/32"): true}}
	h.restart()
	if got := startAfterRestart(t, h); len(got) != 0 {
		t.Fatalf("orphans left at start: %v", got)
	}
}

// A dry run of the master, of a zone, of a target or of this bouncer never sets a block, also after a restart
// without the bouncer. Entries that the target holds are still removed in a dry run.
func TestDryRunNeverSetsBlocksAndSurvivesARestart(t *testing.T) {
	until := time.Now().Add(time.Hour)
	cases := []struct {
		name   string
		dryCfg bool
		ctl    func(*wire.Control)
	}{
		{name: "local dry run", dryCfg: true},
		{name: "master dry run", ctl: func(c *wire.Control) { c.Master = wire.DryRun{Enabled: true} }},
		{name: "zone dry run", ctl: func(c *wire.Control) { c.ZoneDry = wire.DryRun{Enabled: true} }},
		{name: "target dry run", ctl: func(c *wire.Control) { c.TargetDry = wire.DryRun{Enabled: true} }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, Config{DryRun: c.dryCfg})
			if c.ctl != nil {
				if _, err := h.deliver(wire.SyncMessage{Control: ptr(h.control(1, c.ctl))}); err != nil {
					t.Fatal(err)
				}
			}
			snap := h.signed(0, 1, until, block(1, "45.33.32.1/32", until))
			if _, err := h.deliver(wire.SyncMessage{Snapshot: &snap}); err != nil {
				t.Fatal(err)
			}
			h.target.set[netip.MustParsePrefix("198.18.0.7/32")] = true
			if got := h.sync(); len(got) != 0 {
				t.Fatalf("dry run set or kept entries: %v", got)
			}

			// After a restart with no master and no control frame, the restored block is still not set.
			h.target = &fakeTarget{set: map[netip.Prefix]bool{}}
			h.restart()
			if got := startAfterRestart(t, h); len(got) != 0 {
				t.Fatalf("after a restart: %v", got)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

func writeFile(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}

func chmodFile(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}
