package client

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/enforce"
	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// blockOf is a decision of zone z1 that blocks prefix, with ID id repeated.
func blockOf(id byte, prefix string, now time.Time) wire.Decision {
	return wire.Decision{ID: hex.EncodeToString(bytes.Repeat([]byte{id}, 16)), Zone: "z1",
		Target: netip.MustParsePrefix(prefix), Action: wire.Block, Source: wire.Peer, Score: 1, Confidence: 1,
		CreatedAtMs: now.UnixMilli(), ExpiresAtMs: now.Add(time.Hour).UnixMilli(), Origin: "m1"}
}

// startStatefulEnforcer runs the enforcer core with its state file at stateFile behind socket, restored from it.
func startStatefulEnforcer(t *testing.T, ctx context.Context, key *sign.PublicKey, be *fakeBackend, socket, stateFile string) {
	t.Helper()
	core := enforce.NewCore(enforce.Config{
		Zone: "z1", ClientID: "c1", DryRunAlarmEvery: time.Hour, MasterSilence: time.Hour,
		MaxSetEntries: 1000, MaxParts: 1000, MaxWideBlocks: 16,
		ImmediateMaxTTL: time.Hour, ImmediateRate: 3, ImmediatePeriod: time.Minute, ImmediateMaxActive: 100,
		StateFile: stateFile,
	}, be, key, nil)
	if err := core.LoadState(); err != nil {
		t.Fatal(err)
	}
	srv, err := ipc.Listen(socket, uint32(os.Getuid()), maxFrame)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	go func() {
		_ = srv.Serve(ctx, func(ctx context.Context, req ipc.Request) ipc.Response {
			mu.Lock()
			defer mu.Unlock()
			return core.Handle(ctx, req)
		})
	}()
}

// TestBlocksOfTheLastMinuteComeBackAfterRestart: block B is applied after the state file was written, so only A is
// on disk. After the enforcer and the daemon restart, the master's snapshot brings B back with no change in the zone.
func TestBlocksOfTheLastMinuteComeBackAfterRestart(t *testing.T) {
	dir := t.TempDir()
	m := newMaster(t, filepath.Join(dir, "auth.log"))
	now := time.Now()
	valid := now.Add(time.Hour).UnixMilli()
	a, b := blockOf(7, "8.8.8.0/24", now), blockOf(9, "9.9.9.0/24", now)
	v1 := m.sign(t, sign.ContextList, wire.List{Zone: "z1", Version: 1, ValidUntilMs: valid,
		MasterTimeMs: now.UnixMilli(), Upserts: []wire.Decision{a}})
	v2 := m.sign(t, sign.ContextList, wire.List{Zone: "z1", From: 1, Version: 2, ValidUntilMs: valid,
		MasterTimeMs: now.UnixMilli(), Upserts: []wire.Decision{b}})
	snap2 := m.sign(t, sign.ContextList, wire.List{Zone: "z1", Version: 2, ValidUntilMs: valid,
		MasterTimeMs: now.UnixMilli(), Upserts: []wire.Decision{a, b}})
	stateFile := filepath.Join(dir, "state", "enforcer.json")
	if err := os.Mkdir(filepath.Dir(stateFile), 0o700); err != nil {
		t.Fatal(err)
	}

	// The enforcer before the restart: A is persisted at once (first write), B only within the minute.
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	socket1 := filepath.Join(dir, "run1", "enforcer.sock")
	startStatefulEnforcer(t, ctx1, m.kp.Public(), &fakeBackend{entries: map[netip.Prefix]bool{}}, socket1, stateFile)
	for _, msg := range []struct {
		kind string
		s    wire.Signed
	}{{ipc.MsgControl, m.ctl}, {ipc.MsgSnapshot, v1}, {ipc.MsgDelta, v2}} {
		resp, err := ipc.Call(ctx1, socket1, ipc.Request{Kind: ipc.KindForward, Message: msg.kind, Signed: &msg.s}, maxFrame)
		if err != nil || resp.Outcome != ipc.Applied {
			t.Fatalf("%s before restart: %+v, %v", msg.kind, resp, err)
		}
	}
	cancel1()

	// After the restart the enforcer has no valid list; the daemon's stored cursor is 2.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	be2 := &fakeBackend{entries: map[netip.Prefix]bool{}}
	socket2 := filepath.Join(dir, "run2", "enforcer.sock")
	startStatefulEnforcer(t, ctx2, m.kp.Public(), be2, socket2, stateFile)

	var mu sync.Mutex
	var froms []string
	// The master sends a control frame at the version the stream has reached, after any snapshot.
	ctl2 := m.sign(t, sign.ContextControl, wire.Control{Zone: "z1", Target: "c1", Version: 2,
		ValidUntilMs: valid, MasterTimeMs: now.UnixMilli()})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		from := r.URL.Query().Get("from")
		mu.Lock()
		froms = append(froms, from)
		mu.Unlock()
		// Like the master: a snapshot for version 0, nothing newer for the stored cursor.
		var lines []wire.SyncMessage
		if from == "0" {
			lines = append(lines, wire.SyncMessage{Snapshot: &snap2})
		}
		lines = append(lines, wire.SyncMessage{Control: &ctl2})
		for _, l := range lines {
			line, _ := json.Marshal(l)
			_, _ = w.Write(append(line, '\n'))
		}
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)

	d := &daemon{cfg: defaultConfig(), st: openTest(t), root: ctx2}
	d.cfg.EnforcerSocket = socket2
	d.cfg.Master.URL = srv.URL
	if err := d.st.setPinnedU64(ctx2, pinCursor, 2); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- d.streamSync(ctx2, http.DefaultClient) }()

	waitFor(t, 15*time.Second, func() bool {
		return be2.has(netip.MustParsePrefix("9.9.9.0/24"))
	})
	cancel2()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if !be2.has(netip.MustParsePrefix("9.9.9.0/24")) {
		t.Fatalf("block B missing after the restart; the stream opened from %v", froms)
	}
	if !be2.has(netip.MustParsePrefix("8.8.8.0/24")) {
		t.Fatal("block A missing after the restart")
	}
	if fmt.Sprint(froms) != "[0]" {
		t.Fatalf("stream opened from %v, want [0]", froms)
	}
}
