package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
)

// serveStatus serves status requests on socket with the given list state.
func serveStatus(t *testing.T, socket, state string) {
	t.Helper()
	srv, err := ipc.Listen(socket, uint32(os.Getuid()), maxFrame)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = srv.Serve(ctx, func(context.Context, ipc.Request) ipc.Response {
			return ipc.Response{Outcome: ipc.Applied, Status: &ipc.Status{ListState: state}}
		})
	}()
}

// statusEnforcer serves status requests with the given list state and returns its socket.
func statusEnforcer(t *testing.T, state string) string {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "run", "enforcer.sock") // created private by PrepareSocket
	serveStatus(t, socket, state)
	return socket
}

// streamMaster is a master whose stream requests are recorded: it returns an empty stream and the list of the
// from values asked for.
func streamMaster(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var froms []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		froms = append(froms, r.URL.Query().Get("from"))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), froms...)
	}
}

// newStreamDaemon returns a daemon with its stored cursor at 7 and the given enforcer socket and master.
func newStreamDaemon(t *testing.T, socket, masterURL string) *daemon {
	t.Helper()
	d := &daemon{cfg: defaultConfig(), st: openTest(t)}
	d.cfg.EnforcerSocket = socket
	d.cfg.Master.URL = masterURL
	if err := d.st.setPinnedU64(context.Background(), pinCursor, 7); err != nil {
		t.Fatal(err)
	}
	return d
}

// TestStreamResumesFromTheCursorOnlyWithAValidList: after a restart the enforcer holds no valid list, so the stream
// asks for a snapshot (cursor 0); only with a valid list the stored cursor is used. The stored cursor itself is
// never changed.
func TestStreamResumesFromTheCursorOnlyWithAValidList(t *testing.T) {
	cases := map[string]struct {
		socket string
		want   string
	}{
		"empty list": {statusEnforcer(t, "empty"), "0"},
		"expired":    {statusEnforcer(t, "expired"), "0"},
		"valid list": {statusEnforcer(t, "valid"), "7"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv, froms := streamMaster(t)
			d := newStreamDaemon(t, tc.socket, srv.URL)
			ctx := context.Background()
			// The empty answer ends the stream, which StreamLoop reports as an error: that is expected here.
			_ = d.streamSync(ctx, http.DefaultClient)
			got := froms()
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("stream opened from %q, want [%q]", got, tc.want)
			}
			if v, err := d.st.pinnedU64(ctx, pinCursor); err != nil || v != 7 {
				t.Fatalf("stored cursor %d %v, want 7", v, err)
			}
		})
	}
}

// TestStreamWaitsForTheEnforcer: an enforcer that does not answer may be starting after a restart. The master gets
// no stream request while it is missing; when it answers, the stream resumes as its list state says.
func TestStreamWaitsForTheEnforcer(t *testing.T) {
	cases := map[string]struct {
		state, want string
	}{
		"valid list": {"valid", "7"},
		"empty list": {"empty", "0"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "run", "enforcer.sock")
			srv, froms := streamMaster(t)
			d := newStreamDaemon(t, socket, srv.URL)
			ctx := context.Background()
			done := make(chan error, 1)
			go func() { done <- d.streamSync(ctx, http.DefaultClient) }()

			// Longer than retryWait: several status attempts fail and none reaches the master.
			time.Sleep(2 * retryWait)
			if got := froms(); len(got) != 0 {
				t.Fatalf("stream requested while the enforcer is missing: %q", got)
			}
			serveStatus(t, socket, tc.state)
			deadline := time.After(10 * time.Second)
			for len(froms()) == 0 {
				select {
				case <-deadline:
					t.Fatal("stream not opened after the enforcer started")
				case <-time.After(50 * time.Millisecond):
				}
			}
			<-done // the empty answer ends the stream with an error, which is expected
			if got := froms(); len(got) != 1 || got[0] != tc.want {
				t.Fatalf("stream opened from %q, want [%q]", got, tc.want)
			}
			if v, err := d.st.pinnedU64(ctx, pinCursor); err != nil || v != 7 {
				t.Fatalf("stored cursor %d %v, want 7", v, err)
			}
		})
	}
}

// TestStreamWaitEndsWithTheContext: while the enforcer is missing the wait ends with the context, and no stream is
// requested.
func TestStreamWaitEndsWithTheContext(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "run", "enforcer.sock")
	srv, froms := streamMaster(t)
	d := newStreamDaemon(t, socket, srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if err := d.streamSync(ctx, http.DefaultClient); err != context.DeadlineExceeded {
		t.Fatalf("streamSync returned %v, want %v", err, context.DeadlineExceeded)
	}
	if got := froms(); len(got) != 0 {
		t.Fatalf("stream requested without an enforcer: %q", got)
	}
	if v, err := d.st.pinnedU64(context.Background(), pinCursor); err != nil || v != 7 {
		t.Fatalf("stored cursor %d %v, want 7", v, err)
	}
}
