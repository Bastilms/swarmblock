package master

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// batchPair starts a receiving master with a peer listener and a sending master that knows it as a peer. The sender
// is not started, so only the calls of the test reach the receiver.
func batchPair(t *testing.T) (alpha *fedNode, client *http.Client, url string) {
	t.Helper()
	ctx := context.Background()
	r := newFedNode(t, "recv", true)
	alpha = newFedNode(t, "alpha", false)
	r.peer(alpha, "none", "{}")
	alpha.peer(r, "none", "{}")
	ln := listenLoopback(t)
	r.start(ln)
	endpoint := ln.Addr().String()
	if _, err := alpha.m.UpdatePeer(ctx, admin(), "recv", PeerChange{Endpoint: &endpoint}); err != nil {
		t.Fatal(err)
	}
	row, err := alpha.m.st.Peer(ctx, "recv")
	if err != nil {
		t.Fatal(err)
	}
	client, err = alpha.m.peerClient(row)
	if err != nil {
		t.Fatal(err)
	}
	return alpha, client, "https://" + ln.Addr().String() + wire.PathPeer
}

// postBatch sends body as a batch and returns the status of the answer.
func postBatch(t *testing.T, client *http.Client, url, body string) int {
	t.Helper()
	resp, err := client.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// holdBatch starts a batch whose body is not complete, so the batch runs at the peer until release is called. It
// returns release, which completes the body and returns the status of the held batch.
func holdBatch(t *testing.T, client *http.Client, url string) (release func() int) {
	t.Helper()
	pr, pw := io.Pipe()
	done := make(chan int, 1)
	go func() {
		req, err := http.NewRequest(http.MethodPost, url, pr)
		if err != nil {
			done <- -1
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			done <- -1
			return
		}
		_ = resp.Body.Close()
		done <- resp.StatusCode
	}()
	if _, err := pw.Write([]byte(`{"messages":[`)); err != nil {
		t.Fatal(err)
	}
	// The handler is now in the decoder: it reads the body up to the end. The pause lets it reach that point.
	time.Sleep(300 * time.Millisecond)
	return func() int {
		_, _ = pw.Write([]byte(`]}`))
		_ = pw.Close()
		return <-done
	}
}

// A peer has one batch running at a time: a second batch gets 429 while the first runs, and the slot is free again
// after the first one ends.
func TestSecondBatchOfAPeerWhileOneRunsGets429(t *testing.T) {
	_, client, url := batchPair(t)
	release := holdBatch(t, client, url)
	if status := postBatch(t, client, url, `{"messages":[]}`); status != http.StatusTooManyRequests {
		t.Fatalf("second batch while one runs: status %d, want 429", status)
	}
	if status := release(); status != http.StatusNoContent {
		t.Fatalf("held batch: status %d, want 204", status)
	}
	if status := postBatch(t, client, url, `{"messages":[]}`); status != http.StatusNoContent {
		t.Fatalf("batch after the held one ended: status %d, want 204 (slot not freed)", status)
	}
}

// setMsgLimiter replaces the message limiter that the receiver keeps for a peer.
func setMsgLimiter(n *fedNode, id string, lim *rate.Limiter) {
	n.m.fed.mu.Lock()
	defer n.m.fed.mu.Unlock()
	n.m.fed.msgs[id] = lim
}

// holdAll makes recv hold the decisions of alpha as adopted from alpha, written to the store directly. Ordinary
// exchanges would not do it: a peer may add 100 new decisions an hour (sourceMaxNewPerHour).
func holdAll(t *testing.T, alpha, recv *fedNode, ids []string) {
	t.Helper()
	ctx := context.Background()
	for _, id := range ids {
		ds, err := alpha.m.st.ActiveByID(ctx, id)
		if err != nil || len(ds) != 1 {
			t.Fatalf("setup: decision %s of alpha: %v", id, err)
		}
		audit := store.AuditEvent{AtMs: time.Now().UnixMilli(), Actor: "test", Action: "peer.adopt", Target: id,
			Details: json.RawMessage(`{}`)}
		if _, err := recv.m.st.AdoptPeerDecision(ctx, "zone1", ds[0], "alpha", []byte("[]"), audit); err != nil {
			t.Fatalf("setup: adopt %s: %v", id, err)
		}
	}
}

// A refused page in the middle of a resync run is not skipped: the run starts again from its first page. The receiver
// refuses the middle page with 429 (another batch of the sender runs) or with 503 (its message budget is spent). The
// run covers three pages. At its end the receiver still holds every decision as active, and the sender's cursor
// stands at the outbox head with no resync due.
func TestResyncRunSurvivesRefusedMiddlePage(t *testing.T) {
	cases := []struct {
		name   string
		refuse func(t *testing.T, recv *fedNode) (restore func())
	}{
		{"429", func(t *testing.T, recv *fedNode) func() {
			if !recv.m.fed.admitPost("alpha") {
				t.Fatal("setup: POST slot of alpha is taken")
			}
			return func() { recv.m.fed.releasePost("alpha") }
		}},
		{"503", func(t *testing.T, recv *fedNode) func() {
			setMsgLimiter(recv, "alpha", rate.NewLimiter(0, 0))
			return func() { setMsgLimiter(recv, "alpha", rate.NewLimiter(rate.Inf, 0)) }
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			alpha := newFedNode(t, "alpha", false)
			recv := newFedNode(t, "recv", true)
			alpha.peer(recv, "none", "{}")
			recv.peer(alpha, "apply", "{}")
			// The limits are not what the test is about: the pages are larger than the default burst.
			high := `{"messages_per_minute":100000,"message_burst":100000}`
			if _, err := recv.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{RateLimits: &high}); err != nil {
				t.Fatal(err)
			}
			ln := listenLoopback(t)
			recv.start(ln)
			endpoint := ln.Addr().String()
			if _, err := alpha.m.UpdatePeer(ctx, admin(), "recv", PeerChange{Endpoint: &endpoint}); err != nil {
				t.Fatal(err)
			}

			// Pages hold wire.MaxPeerMessages decisions, so these decisions take three pages.
			var ids []string
			for i := 0; i < 2*wire.MaxPeerMessages+30; i++ {
				ids = append(ids, putDecision(t, alpha, prefixFor(i), true, false))
			}
			holdAll(t, alpha, recv, ids)
			if got := activeCount(recv, ids); got != len(ids) {
				t.Fatalf("setup: receiver holds %d of %d decisions", got, len(ids))
			}

			// A resync is due: the first page goes through, the middle one is refused, the rest completes the run.
			if err := alpha.m.st.SetPeerOutResync(ctx, "recv", nil, true); err != nil {
				t.Fatal(err)
			}
			if err := alpha.m.sendOnce(ctx, "recv"); err != nil {
				t.Fatalf("first page: %v", err)
			}
			restore := c.refuse(t, recv)
			err := alpha.m.sendOnce(ctx, "recv")
			restore()
			if err == nil {
				t.Fatal("middle page: no error, the receiver refused it")
			}
			for i := 0; i < 10; i++ {
				row, err := alpha.m.st.Peer(ctx, "recv")
				if err != nil {
					t.Fatal(err)
				}
				if row.OutResync == nil && !row.OutDue {
					break
				}
				if err := alpha.m.sendOnce(ctx, "recv"); err != nil {
					t.Fatalf("run after the refused page: %v", err)
				}
			}

			if got := activeCount(recv, ids); got != len(ids) {
				t.Fatalf("receiver holds %d of %d decisions after the run", got, len(ids))
			}
			row, err := alpha.m.st.Peer(ctx, "recv")
			if err != nil {
				t.Fatal(err)
			}
			head, err := alpha.m.st.OutboxHead(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if row.OutResync != nil || row.OutDue || row.OutCursor != head {
				t.Fatalf("run not finished: resync %q, due %v, cursor %d, outbox head %d",
					row.OutResync, row.OutDue, row.OutCursor, head)
			}
		})
	}
}
