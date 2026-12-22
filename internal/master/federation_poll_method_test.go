package master

import (
	"context"
	"net/http"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// The GET route also serves HEAD, so HEAD polls are limited like GET: a second HEAD of a peer gets 429 while the
// first poll of that peer runs, whichever method the first one used.
func TestHeadPollIsLimitedWhileAnotherPollRuns(t *testing.T) {
	ctx := context.Background()
	r := newFedNode(t, "recv", true)
	alpha := newFedNode(t, "alpha", false)
	r.peer(alpha, "none", "{}")
	alpha.peer(r, "none", "{}")
	ln := listenLoopback(t)
	r.start(ln)
	row, err := alpha.m.st.Peer(ctx, "recv")
	if err != nil {
		t.Fatal(err)
	}
	client, err := alpha.m.peerClient(row)
	if err != nil {
		t.Fatal(err)
	}
	url := "https://" + ln.Addr().String() + wire.PathPeer + "?after=0"
	polling := func() bool {
		f := r.m.fed
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.polling["alpha"]
	}
	for _, first := range []string{http.MethodGet, http.MethodHead} {
		t.Run(first, func(t *testing.T) {
			hold, stop := context.WithCancel(ctx)
			defer stop()
			req, err := http.NewRequestWithContext(hold, first, url, nil)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				if resp, err := client.Do(req); err == nil {
					_ = resp.Body.Close()
				}
			}()
			fedWait(t, "the first poll runs", polling)
			resp, err := client.Head(url)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusTooManyRequests {
				t.Fatalf("second HEAD while a %s runs: status %d, want 429", first, resp.StatusCode)
			}
			stop()
			<-done
			fedWait(t, "the poll slot is free again", func() bool { return !polling() })
		})
	}
}
