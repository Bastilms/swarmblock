package master

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// pruneOutbox deletes every outbox entry, as the retention does for entries older than seven days.
func pruneOutbox(t *testing.T, n *fedNode) {
	t.Helper()
	if _, err := n.m.st.PruneOutbox(context.Background(), time.Now().Add(time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
}

// activeCount counts the active decisions of the node that the given IDs name.
func activeCount(n *fedNode, ids []string) int {
	var k int
	for _, id := range ids {
		if n.active(id) {
			k++
		}
	}
	return k
}

// A new peer gets every active shareable decision, although the outbox no longer has them: the first run is a
// resync.
func TestNewPeerGetsAllActiveDecisionsByResync(t *testing.T) {
	a := newFedNode(t, "alpha", true)
	b := newFedNode(t, "beta", true)
	var ids []string
	for i := 0; i < 20; i++ {
		ids = append(ids, putDecision(t, a, prefixFor(i), true, false))
	}
	pruneOutbox(t, a)
	a.peer(b, "apply", "{}")
	b.peer(a, "apply", "{}")
	a.start(listenAgain(t, a.addr))
	b.start(listenAgain(t, b.addr))
	fedWait(t, "beta holds all decisions", func() bool { return activeCount(b, ids) == len(ids) })
}

// After a gap, the resync gives the peer what is active now and withdraws what the sender no longer holds.
func TestResyncAfterGapWithdrawsWhatSenderNoLongerHolds(t *testing.T) {
	a, b := pair(t)
	gone := a.share("91.198.174.7/32")
	kept := a.share("91.198.174.8/32")
	fedWait(t, "beta holds both", func() bool { return b.active(gone) && b.active(kept) })

	a.stop()
	if err := a.m.RemoveDecision(context.Background(), admin(), "zone1", gone); err != nil {
		t.Fatal(err)
	}
	added := a.share("91.198.174.9/32")
	pruneOutbox(t, a)
	a.start(listenAgain(t, a.addr))

	fedWait(t, "beta holds the new decision", func() bool { return b.active(added) })
	fedWait(t, "beta withdraws the decision the sender removed", func() bool { return !b.active(gone) })
	if !b.active(kept) {
		t.Fatal("decision that the sender still holds was withdrawn")
	}
}

// An aborted run removes nothing: the withdrawals come only with the end of a complete run, and a new run starts
// from the beginning.
func TestAbortedResyncRemovesNothingAndStartsAgain(t *testing.T) {
	ctx := context.Background()
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	a.peer(b, "none", "{}")
	b.peer(a, "apply", "{}")
	// Pages of this test are larger than the default burst; the limits here are not what it tests.
	high := `{"messages_per_minute":100000,"message_burst":100000}`
	if _, err := b.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{RateLimits: &high}); err != nil {
		t.Fatal(err)
	}
	pb, err := a.m.st.Peer(ctx, "beta")
	if err != nil {
		t.Fatal(err)
	}

	// beta adopts the stale decision in an ordinary exchange; alpha then removes it without beta hearing of it.
	stale := putDecision(t, a, prefixFor(0), true, false)
	ordinary, err := a.m.peerBatch(ctx, pb, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.m.receiveBatch(ctx, "alpha", ordinary); err != nil {
		t.Fatal(err)
	}
	if !b.active(stale) {
		t.Fatal("setup: beta does not hold the stale decision")
	}
	if err := a.m.RemoveDecision(ctx, admin(), "zone1", stale); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < wire.MaxPeerMessages+10; i++ {
		putDecision(t, a, prefixFor(1+i), true, false)
	}

	// First page of a run, then the connection drops before the second page: nothing may be withdrawn.
	page, err := a.m.peerBatch(ctx, pb, 0, &wire.Resync{})
	if err != nil {
		t.Fatal(err)
	}
	if page.Resync == nil || page.Resync.End || len(page.Messages) == 0 {
		t.Fatalf("first page: %+v", page.Resync)
	}
	if err := b.m.receiveBatch(ctx, "alpha", page); err != nil {
		t.Fatal(err)
	}
	if !b.active(stale) {
		t.Fatal("an unfinished run withdrew a decision")
	}

	// A new run starts at the beginning and runs to the end: now the stale decision goes.
	req := &wire.Resync{}
	for {
		last, err := a.m.peerBatch(ctx, pb, 0, req)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.m.receiveBatch(ctx, "alpha", last); err != nil {
			t.Fatal(err)
		}
		if last.Resync.End {
			break
		}
		req = last.Resync
	}
	if b.active(stale) {
		t.Fatal("a completed run kept the decision the sender no longer holds")
	}
}

// Resync pages hold at most a batch of messages, and together they name every active shareable decision once.
func TestResyncPagesCoverEveryActiveDecision(t *testing.T) {
	ctx := context.Background()
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	a.peer(b, "none", "{}")
	want := map[string]bool{}
	for i := 0; i < 2*wire.MaxPeerMessages+30; i++ {
		want[putDecision(t, a, prefixFor(i), true, false)] = true
	}
	pb, err := a.m.st.Peer(ctx, "beta")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	req := &wire.Resync{}
	pages := 0
	for {
		page, err := a.m.peerBatch(ctx, pb, 0, req)
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Messages) > wire.MaxPeerMessages {
			t.Fatalf("page of %d messages", len(page.Messages))
		}
		for _, m := range page.Messages {
			var d wire.Decision
			if err := json.Unmarshal(m.Decision.Origin.Payload, &d); err != nil {
				t.Fatal(err)
			}
			if got[d.ID] {
				t.Fatalf("decision %s in two pages", d.ID)
			}
			got[d.ID] = true
		}
		pages++
		if page.Resync.End {
			break
		}
		req = page.Resync
	}
	if pages < 3 {
		t.Fatalf("%d pages for %d decisions", pages, len(want))
	}
	if len(got) != len(want) {
		t.Fatalf("pages hold %d decisions, want %d", len(got), len(want))
	}
}

// prefixFor returns a distinct public /32 for the i-th test decision (i below 64000).
func prefixFor(i int) string {
	return fmt.Sprintf("91.198.%d.%d/32", i/254, i%254+1)
}
