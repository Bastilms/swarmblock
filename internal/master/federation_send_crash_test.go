package master

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Environment of the helper process of TestKilledProcessBetweenCommitAndSendLosesNothing.
const (
	crashDirEnv  = "SWB_FED_CRASH_DIR"
	crashMarkEnv = "SWB_FED_CRASH_MARK"
)

// TestFedCrashChild is the child process: it commits shareable decisions to the data directory of alpha, writes
// their IDs to a marker file and waits to be killed. It never starts the peer dialers, so nothing is sent.
func TestFedCrashChild(t *testing.T) {
	dir := os.Getenv(crashDirEnv)
	if dir == "" {
		t.Skip("helper process of TestKilledProcessBetweenCommitAndSendLosesNothing")
	}
	cfg := DefaultConfig()
	cfg.MasterID = "alpha"
	cfg.OperatorID = "op-alpha"
	cfg.DataDir = dir
	m, err := Open(context.Background(), cfg, []byte(fedPass), nil)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i := 0; i < 3; i++ {
		id, err := newID()
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UnixMilli()
		d := wire.Decision{ID: id, Target: netip.MustParsePrefix(prefixFor(i)), Action: wire.Block, Source: wire.Local,
			Shareable: true, Score: 5, Confidence: 1, Scenarios: []string{"ssh-bruteforce"}, CreatedAtMs: now,
			ExpiresAtMs: now + time.Hour.Milliseconds(), Origin: "alpha"}
		if _, err := m.st.PutDecision(context.Background(), "zone1", d, nil, nil); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	raw, err := json.Marshal(ids)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv(crashMarkEnv), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Minute) // killed by the parent
}

// TestKilledProcessBetweenCommitAndSendLosesNothing kills the process that committed decisions before it sent
// them. A restarted master sends everything that was committed, from its stored cursor.
func TestKilledProcessBetweenCommitAndSendLosesNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a child process")
	}
	a := newFedNode(t, "alpha", true)
	b := newFedNode(t, "beta", true)
	a.peer(b, "apply", "{}")
	b.peer(a, "apply", "{}")
	b.start(listenAgain(t, b.addr))
	if err := a.m.Close(); err != nil {
		t.Fatal(err)
	}

	mark := filepath.Join(t.TempDir(), "ids.json")
	cmd := exec.Command(os.Args[0], "-test.run=^TestFedCrashChild$")
	cmd.Env = append(os.Environ(), crashDirEnv+"="+a.cfg.DataDir, crashMarkEnv+"="+mark)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	fedWait(t, "the child to commit", func() bool { _, err := os.Stat(mark); return err == nil })
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()

	raw, err := os.ReadFile(mark)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	if err := json.Unmarshal(raw, &ids); err != nil {
		t.Fatal(err)
	}
	if b.active(ids[0]) {
		t.Fatal("beta holds a decision before alpha was started")
	}

	a.open()
	a.start(listenAgain(t, a.addr))
	fedWait(t, "beta to hold every committed decision", func() bool { return activeCount(b, ids) == len(ids) })
}
