//go:build unix

package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// serveSocket runs the apply side of the local socket for this harness, as RunApply does.
func (h *harness) serveSocket(ctx context.Context) string {
	h.t.Helper()
	dir := filepath.Join(h.t.TempDir(), "sock")
	if err := os.Mkdir(dir, 0o750); err != nil {
		h.t.Fatal(err)
	}
	socket := filepath.Join(dir, "apply.sock")
	ln, err := listenLocal(socket)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = ln.Close() })
	uid := uint32(os.Geteuid())
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go h.a.serve(ctx, conn, uid)
		}
	}()
	return socket
}

// Over the real socket: a snapshot and deltas in order are applied; each bad message is refused by the apply
// process, and the active blocks stay as they were.
func TestSocketRefusesBadMessagesAndKeepsTheActiveBlocks(t *testing.T) {
	h := newHarness(t, Config{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socket := h.serveSocket(ctx)
	h.live()
	until := time.Now().Add(time.Hour)
	active := []string{"1.1.1.1/32", "2.2.2.2/32", "3.3.3.3/32"}

	send := func(m wire.Signed, snapshot bool) (reply, error) {
		msg := wire.SyncMessage{Delta: &m}
		if snapshot {
			msg = wire.SyncMessage{Snapshot: &m}
		}
		return call(ctx, socket, request{Op: opMessage, Message: &msg})
	}
	mustApply := func(m wire.Signed, snapshot bool, want uint64) {
		t.Helper()
		if rep, err := send(m, snapshot); err != nil || rep.Version != want {
			t.Fatalf("message to version %d: rep %+v, err %v", want, rep, err)
		}
	}

	mustApply(h.signed(0, 1, until, block(1, "1.1.1.1/32", until)), true, 1)
	mustApply(h.signed(1, 2, until, block(2, "2.2.2.2/32", until)), false, 2)
	mustApply(h.signed(2, 3, until, block(3, "3.3.3.3/32", until)), false, 3)
	if got := h.sync(); !slices.Equal(got, active) {
		t.Fatalf("after a snapshot and two deltas: %v", got)
	}

	// A valid, unexpired delta whose hybrid signature does not verify: only the signature check refuses it.
	broken := h.signed(3, 4, until, block(4, "4.4.4.4/32", until))
	broken.MLDSA65 = append([]byte(nil), broken.MLDSA65...)
	broken.MLDSA65[len(broken.MLDSA65)/2] ^= 0x01
	cases := []struct {
		name string
		msg  wire.Signed
		snap bool
		// needSnapshot: the delta does not apply to version 3; the apply process asks for a snapshot, no error
		needSnapshot bool
	}{
		{name: "wrong base version", msg: h.signed(5, 6, until, block(6, "6.6.6.6/32", until)), needSnapshot: true},
		{name: "wrong zone", msg: h.signedZone("z2", 3, 4, until, nil, block(4, "4.4.4.4/32", until))},
		{name: "lower version", msg: h.signed(0, 2, until, block(9, "9.9.9.9/32", until)), snap: true},
		{name: "expired validity", msg: h.signed(3, 4, time.Now().Add(-time.Minute), block(4, "4.4.4.4/32", until))},
		{name: "broken signature", msg: broken},
	}
	for _, c := range cases {
		rep, err := send(c.msg, c.snap)
		if c.needSnapshot {
			if err != nil || !rep.NeedSnapshot {
				t.Fatalf("%s: rep %+v, err %v; want a request for a snapshot", c.name, rep, err)
			}
		} else if err == nil {
			t.Fatalf("%s: accepted, rep %+v", c.name, rep)
		}
		if rep, err := call(ctx, socket, request{Op: opVersion}); err != nil || rep.Version != 3 {
			t.Fatalf("%s: version after the refusal %+v, %v; want 3", c.name, rep, err)
		}
		if got := h.sync(); !slices.Equal(got, active) {
			t.Fatalf("%s: active blocks changed to %v", c.name, got)
		}
	}

	// The valid next delta is still applied after the refusals.
	mustApply(h.signed(3, 4, until, block(4, "4.4.4.4/32", until)), false, 4)
	if got := h.sync(); !slices.Equal(got, append(slices.Clone(active), "4.4.4.4/32")) {
		t.Fatalf("after the valid delta: %v", got)
	}
}
