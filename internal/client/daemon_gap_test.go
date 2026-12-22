package client

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// TestProtectDelay: 10 s until the enforcer accepts the master addresses, then 10 min.
func TestProtectDelay(t *testing.T) {
	if got := protectDelay(false); got != 10*time.Second {
		t.Fatalf("delay before acceptance = %v", got)
	}
	if got := protectDelay(true); got != 10*time.Minute {
		t.Fatalf("delay after acceptance = %v", got)
	}
}

// TestHeartbeatWithAndWithoutEnforcerReport: a running enforcer's status is attached; without one the heartbeat
// says so and carries no report.
func TestHeartbeatWithAndWithoutEnforcerReport(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sock := filepath.Join(t.TempDir(), "run", "enforcer.sock")
	d := &daemon{cfg: Config{EnforcerSocket: sock}, st: openTest(t)}

	if hb := d.heartbeat(ctx); hb.Report != nil || !hb.EnforcerUnreachable {
		t.Fatalf("no enforcer: %+v", hb)
	}

	srv, err := ipc.Listen(sock, uint32(os.Getuid()), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = srv.Serve(ctx, func(context.Context, ipc.Request) ipc.Response {
			return ipc.Response{Outcome: ipc.Applied, Detail: "status", Status: &ipc.Status{
				EnforcerReport: wire.EnforcerReport{Backend: "nftables", DryRun: true},
			}}
		})
	}()
	hb := d.heartbeat(ctx)
	if hb.EnforcerUnreachable || hb.Report == nil || hb.Report.Backend != "nftables" || !hb.Report.DryRun {
		t.Fatalf("with enforcer: %+v", hb)
	}
}

// TestInvalidBatchesAreCounted: only batches the master refuses as invalid (400) add to the dropped count.
func TestInvalidBatchesAreCounted(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		status int
		want   int64
	}{
		{http.StatusOK, 0},
		{http.StatusConflict, 0},
		{http.StatusBadRequest, 2},
	} {
		d, _ := pushDaemon(t, tc.status)
		for i := byte(1); i <= 2; i++ {
			if _, err := d.st.Enqueue(ctx, sig(i), 1, 100); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := d.pushOnce(ctx, http.DefaultClient); err != nil {
			t.Fatalf("status %d: %v", tc.status, err)
		}
		if got := d.droppedInvalid.Load(); got != tc.want {
			t.Fatalf("status %d: dropped %d, want %d", tc.status, got, tc.want)
		}
	}
}
