package client

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// TestForwardSyncWaitsBeforeRetry: a refusing enforcer must not be polled in a tight loop. A snapshot request and
// an enforcer error both wait before they return.
func TestForwardSyncWaitsBeforeRetry(t *testing.T) {
	cases := map[string]struct {
		outcome string
		wantErr bool
	}{
		"need snapshot":  {ipc.NeedSnapshot, false},
		"enforcer error": {ipc.Error, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "run")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			socket := filepath.Join(dir, "enforcer.sock")
			srv, err := ipc.Listen(socket, uint32(os.Getuid()), maxFrame)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() {
				_ = srv.Serve(ctx, func(context.Context, ipc.Request) ipc.Response {
					return ipc.Response{Outcome: tc.outcome, Detail: "test"}
				})
			}()
			d := &daemon{cfg: Config{EnforcerSocket: socket}}
			start := time.Now()
			needSnap, err := d.forwardSync(ctx, wire.SyncMessage{Control: &wire.Signed{}}, new(atomic.Bool))
			if waited := time.Since(start); waited < retryWait {
				t.Fatalf("returned after %v, want a wait of %v", waited, retryWait)
			}
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			if tc.outcome == ipc.NeedSnapshot && !needSnap {
				t.Fatal("need_snapshot not reported")
			}
		})
	}
}
