package master

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// sentAggregates collects the aggregates of a batch.
func sentAggregates(b wire.PeerBatch) []wire.Aggregate {
	var out []wire.Aggregate
	for _, msg := range b.Messages {
		out = append(out, msg.Aggregates...)
	}
	return out
}

// Own aggregates go out periodically to a peer that asks for them: counters only, at most once per interval.
func TestOwnAggregatesAreSentPeriodicallyWithoutClientInformation(t *testing.T) {
	ctx := context.Background()
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	c := newFedNode(t, "gamma", false)
	clk := &recvClock{t: recvBase}
	a.m.clock = clk.Now
	a.peer(b, "none", `{"send_aggregates":true}`)
	a.peer(c, "none", `{}`)

	// Two clients of two subnets observe one address: the batch carries the count, not the clients.
	z, err := a.m.zone(ctx, "zone1")
	if err != nil {
		t.Fatal(err)
	}
	target := netip.MustParseAddr("45.67.89.88")
	z.mu.Lock()
	for i, id := range []string{"cl-1", "cl-2"} {
		_, _, err := z.board.Observe(scoring.Observation{ClientID: id, ClientTrust: 1,
			Subnet: netip.MustParsePrefix(fmt.Sprintf("198.18.%d.0/24", i+1)), Scenario: "ssh-bruteforce",
			Target: target, ObservedAt: clk.t.Unix()})
		if err != nil {
			z.mu.Unlock()
			t.Fatal(err)
		}
	}
	z.mu.Unlock()

	pb, err := a.m.st.Peer(ctx, "beta")
	if err != nil {
		t.Fatal(err)
	}
	batch, err := a.m.peerBatch(ctx, pb, pb.OutCursor, nil)
	if err != nil {
		t.Fatal(err)
	}
	sent := sentAggregates(batch)
	if len(sent) != 1 {
		t.Fatalf("aggregates sent = %d, want 1", len(sent))
	}
	if got := sent[0]; got.Target != netip.MustParsePrefix("45.67.89.88/32") || got.Count != 2 || got.Clients != 2 ||
		got.Scenario != "ssh-bruteforce" {
		t.Fatalf("aggregate = %+v", got)
	}

	// Within the interval nothing is sent again.
	batch, err = a.m.peerBatch(ctx, pb, pb.OutCursor, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(sentAggregates(batch)); n != 0 {
		t.Fatalf("aggregates sent within the interval: %d", n)
	}

	// A peer without send_aggregates gets none.
	pc, err := a.m.st.Peer(ctx, "gamma")
	if err != nil {
		t.Fatal(err)
	}
	batch, err = a.m.peerBatch(ctx, pc, pc.OutCursor, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(sentAggregates(batch)); n != 0 {
		t.Fatalf("aggregates sent without send_aggregates: %d", n)
	}

	// After the interval the batch is due again.
	clk.t = clk.t.Add(ownAggregateIntervalMs * time.Millisecond)
	batch, err = a.m.peerBatch(ctx, pb, pb.OutCursor, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(sentAggregates(batch)); n != 1 {
		t.Fatalf("aggregates after the interval = %d, want 1", n)
	}
}
