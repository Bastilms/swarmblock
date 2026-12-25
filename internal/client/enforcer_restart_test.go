package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// recordedStream is a master whose stream requests are recorded. respond answers request n (counted from 1).
func recordedStream(t *testing.T, respond func(w http.ResponseWriter, r *http.Request, n int)) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var froms []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		froms = append(froms, r.URL.Query().Get("from"))
		n := len(froms)
		mu.Unlock()
		respond(w, r, n)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), froms...)
	}
}

// writeSync sends the messages as stream lines and keeps the stream open until the request ends.
func writeSync(w http.ResponseWriter, r *http.Request, msgs ...wire.SyncMessage) {
	for _, m := range msgs {
		line, _ := json.Marshal(m)
		_, _ = w.Write(append(line, '\n'))
	}
	w.(http.Flusher).Flush()
	<-r.Context().Done()
}

// listEnforcer stands in for the enforcer: it reports the list state "empty" until a snapshot or delta is applied,
// then afterApply. It returns how many lists it applied.
func listEnforcer(t *testing.T, socket, afterApply string) *atomic.Int64 {
	t.Helper()
	srv, err := ipc.Listen(socket, uint32(os.Getuid()), maxFrame)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var mu sync.Mutex
	state := "empty"
	var applied atomic.Int64
	go func() {
		_ = srv.Serve(ctx, func(_ context.Context, req ipc.Request) ipc.Response {
			mu.Lock()
			defer mu.Unlock()
			if req.Kind == ipc.KindStatus {
				return ipc.Response{Outcome: ipc.Applied, Status: &ipc.Status{ListState: state}}
			}
			if req.Message == ipc.MsgSnapshot || req.Message == ipc.MsgDelta {
				state = afterApply
				applied.Add(1)
			}
			return ipc.Response{Outcome: ipc.Applied}
		})
	}()
	return &applied
}

// newHeartbeatDaemon returns a daemon that polls the enforcer every second, with an empty cursor.
func newHeartbeatDaemon(t *testing.T, socket, masterURL string) *daemon {
	t.Helper()
	d := &daemon{cfg: defaultConfig(), st: openTest(t)}
	d.cfg.EnforcerSocket = socket
	d.cfg.Master.URL = masterURL
	d.cfg.Master.HeartbeatSecs = 1
	return d
}

// waitSocketGone waits until nothing answers on socket, so that a restarted enforcer can bind it.
func waitSocketGone(t *testing.T, socket string) {
	t.Helper()
	waitFor(t, 5*time.Second, func() bool {
		cctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, err := ipc.Call(cctx, socket, ipc.Request{Kind: ipc.KindStatus}, maxFrame)
		return err != nil
	})
}

// TestEnforcerRestartWhileStreamOpenResnapshots: the enforcer restarts alone while the stream stays open and the
// zone is unchanged. The enforcer has lost its list, so the stream is opened again from 0 and block B comes back.
func TestEnforcerRestartWhileStreamOpenResnapshots(t *testing.T) {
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
	socket := filepath.Join(dir, "run", "enforcer.sock")
	nb, na := netip.MustParsePrefix("9.9.9.0/24"), netip.MustParsePrefix("8.8.8.0/24")

	// The enforcer before the restart: A is persisted at once, B only within the minute (as in the test above).
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	be1 := &fakeBackend{entries: map[netip.Prefix]bool{}}
	startStatefulEnforcer(t, ctx1, m.kp.Public(), be1, socket, stateFile)

	// The control frame of the second stream is newer than the restored one, as the master sends it.
	ctl2 := m.sign(t, sign.ContextControl, wire.Control{Zone: "z1", Target: "c1", Version: 2,
		ValidUntilMs: valid, MasterTimeMs: now.UnixMilli()})
	srv, froms := recordedStream(t, func(w http.ResponseWriter, r *http.Request, n int) {
		if n == 1 {
			writeSync(w, r, wire.SyncMessage{Control: &m.ctl}, wire.SyncMessage{Snapshot: &v1}, wire.SyncMessage{Delta: &v2})
			return
		}
		writeSync(w, r, wire.SyncMessage{Snapshot: &snap2}, wire.SyncMessage{Control: &ctl2})
	})
	d := newHeartbeatDaemon(t, socket, srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		// A stream that ends reconnects, as the session does; the next stream resumes from resumeCursor.
		for ctx.Err() == nil {
			_ = d.streamSync(ctx, http.DefaultClient)
		}
	}()

	waitFor(t, 10*time.Second, func() bool { return be1.has(nb) })
	if !be1.has(nb) {
		t.Fatal("block B not applied before the restart")
	}

	cancel1()
	waitSocketGone(t, socket)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	be2 := &fakeBackend{entries: map[netip.Prefix]bool{}}
	startStatefulEnforcer(t, ctx2, m.kp.Public(), be2, socket, stateFile)

	waitFor(t, 10*time.Second, func() bool { return be2.has(nb) })
	cancel()
	<-done
	if !be2.has(nb) {
		t.Fatalf("block B missing after the enforcer restart; the stream opened from %v", froms())
	}
	if !be2.has(na) {
		t.Fatal("block A missing after the enforcer restart")
	}
	if got := froms(); fmt.Sprint(got) != "[0 0]" {
		t.Fatalf("stream opened from %v, want [0 0]", got)
	}
}

// TestNoReopenWhileTheFirstSnapshotIsOnItsWay: an empty enforcer at start is legitimate while the first snapshot
// is still on its way. The stream is not opened again for it.
func TestNoReopenWhileTheFirstSnapshotIsOnItsWay(t *testing.T) {
	m := newMaster(t, filepath.Join(t.TempDir(), "auth.log"))
	socket := filepath.Join(t.TempDir(), "run", "enforcer.sock")
	applied := listEnforcer(t, socket, "valid")
	srv, froms := recordedStream(t, func(w http.ResponseWriter, r *http.Request, n int) {
		w.(http.Flusher).Flush()
		// The snapshot comes after several heartbeats; the enforcer is empty until then.
		select {
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
			return
		}
		writeSync(w, r, wire.SyncMessage{Snapshot: &m.snap})
	})
	d := newHeartbeatDaemon(t, socket, srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = d.streamSync(ctx, http.DefaultClient) }()

	waitFor(t, 10*time.Second, func() bool { return applied.Load() > 0 })
	time.Sleep(2500 * time.Millisecond)
	cancel()
	if applied.Load() == 0 {
		t.Fatal("the first snapshot was not applied")
	}
	if got := froms(); fmt.Sprint(got) != "[0]" {
		t.Fatalf("stream opened from %v, want [0]", got)
	}
}

// TestNoReopenWhenTheListExpires: a list that expires during a long master outage is no restart, so the stream
// is not opened again.
func TestNoReopenWhenTheListExpires(t *testing.T) {
	m := newMaster(t, filepath.Join(t.TempDir(), "auth.log"))
	socket := filepath.Join(t.TempDir(), "run", "enforcer.sock")
	applied := listEnforcer(t, socket, "expired")
	srv, froms := recordedStream(t, func(w http.ResponseWriter, r *http.Request, n int) {
		writeSync(w, r, wire.SyncMessage{Snapshot: &m.snap})
	})
	d := newHeartbeatDaemon(t, socket, srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.streamSync(ctx, http.DefaultClient) }()

	waitFor(t, 5*time.Second, func() bool { return applied.Load() > 0 })
	time.Sleep(3500 * time.Millisecond) // several heartbeats after the list was applied
	cancel()
	<-done
	if got := froms(); fmt.Sprint(got) != "[0]" {
		t.Fatalf("stream opened from %v, want [0]", got)
	}
}

// TestEnforcerCrashLoopReopensOncePerHeartbeat: an enforcer that loses its list after every snapshot causes one
// stream per heartbeat at most, not a tight loop.
func TestEnforcerCrashLoopReopensOncePerHeartbeat(t *testing.T) {
	m := newMaster(t, filepath.Join(t.TempDir(), "auth.log"))
	socket := filepath.Join(t.TempDir(), "run", "enforcer.sock")
	listEnforcer(t, socket, "empty")
	srv, froms := recordedStream(t, func(w http.ResponseWriter, r *http.Request, n int) {
		writeSync(w, r, wire.SyncMessage{Snapshot: &m.snap})
	})
	d := newHeartbeatDaemon(t, socket, srv.URL)
	const run = 4500 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), run)
	defer cancel()
	for ctx.Err() == nil {
		// Each call is one session's stream; the session would reconnect here without a wait.
		_ = d.streamSync(ctx, http.DefaultClient)
	}
	got := froms()
	if len(got) < 2 {
		t.Fatalf("stream opened %d time(s), want a reopening after each crash", len(got))
	}
	if max := int(run/time.Second) + 2; len(got) > max {
		t.Fatalf("stream opened %d times in %v, want at most %d (one per heartbeat)", len(got), run, max)
	}
	for _, f := range got {
		if f != "0" {
			t.Fatalf("stream opened from %v, want only 0", got)
		}
	}
}

// stateEnforcer stands in for the enforcer with the list state the test sets; a snapshot or delta makes it valid.
// It returns the function that sets the state.
func stateEnforcer(t *testing.T, socket, state string) func(string) {
	t.Helper()
	srv, err := ipc.Listen(socket, uint32(os.Getuid()), maxFrame)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var mu sync.Mutex
	go func() {
		_ = srv.Serve(ctx, func(_ context.Context, req ipc.Request) ipc.Response {
			mu.Lock()
			defer mu.Unlock()
			if req.Kind == ipc.KindStatus {
				return ipc.Response{Outcome: ipc.Applied, Status: &ipc.Status{ListState: state}}
			}
			if req.Message == ipc.MsgSnapshot || req.Message == ipc.MsgDelta {
				state = "valid"
			}
			return ipc.Response{Outcome: ipc.Applied}
		})
	}()
	return func(s string) {
		mu.Lock()
		defer mu.Unlock()
		state = s
	}
}

// TestControlOnlyStreamEnforcerRestartResnapshots: the stream resumes from cursor 7 and the zone is unchanged, so the
// master sends only a control frame and nothing is applied on the stream. The enforcer held the list of cursor 7 and
// then restarts empty. The stream must be opened again from 0.
func TestControlOnlyStreamEnforcerRestartResnapshots(t *testing.T) {
	m := newMaster(t, filepath.Join(t.TempDir(), "auth.log"))
	socket := filepath.Join(t.TempDir(), "run", "enforcer.sock")
	setState := stateEnforcer(t, socket, "valid")
	srv, froms := recordedStream(t, func(w http.ResponseWriter, r *http.Request, n int) {
		if n == 1 {
			writeSync(w, r, wire.SyncMessage{Control: &m.ctl})
			return
		}
		writeSync(w, r, wire.SyncMessage{Snapshot: &m.snap})
	})
	d := newHeartbeatDaemon(t, socket, srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := d.st.setPinnedU64(ctx, pinCursor, 7); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			_ = d.streamSync(ctx, http.DefaultClient)
		}
	}()

	waitFor(t, 5*time.Second, func() bool { return len(froms()) == 1 })
	setState("empty")
	waitFor(t, 10*time.Second, func() bool { return len(froms()) == 2 })
	cancel()
	<-done
	if got := froms(); fmt.Sprint(got) != "[7 0]" {
		t.Fatalf("stream opened from %v, want [7 0]", got)
	}
}
