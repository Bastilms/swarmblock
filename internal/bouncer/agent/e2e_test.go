//go:build unix

package agent

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// fakeTarget is a firewall that keeps its entries in memory.
type fakeTarget struct {
	mu  sync.Mutex
	set map[netip.Prefix]bool
}

func (f *fakeTarget) Name() string              { return "fake" }
func (f *fakeTarget) Kind() string              { return "fake" }
func (f *fakeTarget) Max() int                  { return 1000 }
func (f *fakeTarget) Accepts(netip.Prefix) bool { return true }
func (f *fakeTarget) Foreign() int              { return 0 }

func (f *fakeTarget) List(context.Context) ([]netip.Prefix, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []netip.Prefix
	for p := range f.set {
		out = append(out, p)
	}
	return out, nil
}

func (f *fakeTarget) Apply(_ context.Context, add, remove []netip.Prefix) (bouncer.Applied, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range remove {
		delete(f.set, p)
	}
	for _, p := range add {
		f.set[p] = true
	}
	return bouncer.Applied{Added: len(add), Removed: len(remove)}, nil
}

func (f *fakeTarget) addrs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for p := range f.set {
		out = append(out, p.String())
	}
	slices.Sort(out)
	return out
}

// Fetch and apply run as separate goroutines over the real socket: the fetch side hands signed messages of a
// simulated master to the apply side, which verifies them and sets the target through its reconcile loop.
func TestFetchAndApplyOverTheSocket(t *testing.T) {
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	const zone = "z1"
	eng, err := bouncer.NewEngine(bouncer.EngineConfig{Zone: zone, BouncerID: "a1", Master: kp.Public(), MaxParts: 100, MaxWide: 4})
	if err != nil {
		t.Fatal(err)
	}
	target := &fakeTarget{set: map[netip.Prefix]bool{}}
	uid := uint32(os.Geteuid())
	a := &applier{cfg: Config{Zone: zone, IntervalSecs: 1, BouncerURL: "https://127.0.0.1:8443"}, eng: eng,
		backend: target, kick: make(chan struct{}, 1),
		readGW: func(context.Context) ([]netip.Addr, error) { return nil, nil }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := filepath.Join(t.TempDir(), "sock")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "apply.sock")
	ln, err := listenLocal(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go a.serve(ctx, conn, uid)
		}
	}()
	a.start(ctx)

	now := time.Now()
	signed := func(version uint64, upserts ...wire.Decision) wire.Signed {
		s, err := kp.Sign(sign.ContextList, wire.List{Zone: zone, Version: version,
			ValidUntilMs: now.Add(time.Hour).UnixMilli(), MasterTimeMs: now.UnixMilli(), Upserts: upserts})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	block := func(id byte, target string) wire.Decision {
		return wire.Decision{ID: fmtID(id), Zone: zone, Target: netip.MustParsePrefix(target),
			Action: wire.Block, Source: wire.Local, Score: 1, Confidence: 0.5,
			CreatedAtMs: now.UnixMilli(), ExpiresAtMs: now.Add(time.Hour).UnixMilli(), Origin: "master-1"}
	}

	// No control frame has been passed on, so the fail-safe dry run applies: the list is accepted, but no block
	// is set. The live case is covered by TestAgentFollowsItsBouncerEndToEnd.
	snap := signed(1, block(1, "1.1.1.1/32"))
	rep, err := call(ctx, socket, request{Op: opMessage, Message: &wire.SyncMessage{Snapshot: &snap}})
	if err != nil || rep.Version != 1 {
		t.Fatalf("snapshot: rep %+v, err %v", rep, err)
	}
	a.reconcile(ctx)
	if got := target.addrs(); len(got) != 0 {
		t.Fatalf("dry run without a control frame set blocks: %v", got)
	}

	// A tampered message is refused over the socket and never changes the state.
	forged := signed(2, block(2, "8.8.8.8/32"))
	forged.Payload = []byte(`{"zone":"z1","version":2,"valid_until_ms":1,"upserts":[]}`)
	if _, err := call(ctx, socket, request{Op: opMessage, Message: &wire.SyncMessage{Snapshot: &forged}}); err == nil {
		t.Fatal("tampered message accepted")
	}
	if rep, err := call(ctx, socket, request{Op: opVersion}); err != nil || rep.Version != 1 {
		t.Fatalf("version after a refused message: %+v, %v", rep, err)
	}
}

// fmtID is a decision ID of 16 bytes (32 hex digits) whose first byte is b.
func fmtID(b byte) string { return fmt.Sprintf("%02x%030x", b, 0) }

// waitFor polls cond for up to five seconds.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not reached")
}

// The apply side refuses connections of another user (privilege separation): the request gets no answer.
func TestApplyRefusesOtherPeerUIDs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sock")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "apply.sock")
	ln, err := listenLocal(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &applier{eng: newTestEngine(t), kick: make(chan struct{}, 1)}
	other := uint32(os.Geteuid()) + 1
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go a.serve(ctx, conn, other)
		}
	}()
	if rep, err := call(ctx, socket, request{Op: opVersion}); err == nil {
		t.Fatalf("connection of uid %d answered: %+v", os.Geteuid(), rep)
	}
}
