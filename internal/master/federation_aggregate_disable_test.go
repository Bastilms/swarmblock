package master

import (
	"context"
	"net/netip"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A batch of aggregates is checked against the peer row that was read when its message arrived. A disable that comes
// in between clears the aggregates of the peer; the batch must not write them again, or they would count until their
// TTL although the peer is disabled.
func TestAggregatesOfAPeerDisabledAfterItsRowWasReadDoNotCount(t *testing.T) {
	ctx := context.Background()
	r, _ := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", `{"scenarios":["ssh-bruteforce"],"target_zones":["zone1"],"accept_aggregates":true}`)
	target := netip.MustParsePrefix("91.198.174.90/32")
	aggs := []wire.Aggregate{{Target: target, Scenario: "ssh-bruteforce", Clients: 3, Count: 10}}
	stale, err := r.m.st.Peer(ctx, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	z, err := r.m.zone(ctx, "zone1")
	if err != nil {
		t.Fatal(err)
	}

	if err := r.m.receiveAggregates(ctx, stale, aggs); err != nil {
		t.Fatal(err)
	}
	if s := r.m.peerExternal(z, target, r.m.Now()); s <= 0 {
		t.Fatalf("aggregate of an enabled peer scores %v, want more than 0", s)
	}

	if _, err := r.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Enabled: ptrBool(false)}); err != nil {
		t.Fatal(err)
	}
	if err := r.m.receiveAggregates(ctx, stale, aggs); err != nil {
		t.Fatal(err)
	}
	if s := r.m.peerExternal(z, target, r.m.Now()); s != 0 {
		t.Fatalf("aggregate of a disabled peer scores %v, want 0", s)
	}
}
