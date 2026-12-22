package master

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// Silent DNS for more than an hour, then an answer: the first confirmed resolution is too late to count as confirmed
// by the administrator. The existing block stays, the new address protects new blocks only, and the change alarms.
func TestSilentDNSForAnHourThenAnswerLeavesBlocksAndAlarms(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	addPeer(t, r, newFedNode(t, "alpha", false), "none", recvAccept)
	dns := &dnsAnswer{}
	r.m.resolve = dns.lookup
	putDecision(t, r, "91.198.174.7/32", true, false)
	setEndpoint(t, r, "alpha:7443")
	clk.t = clk.t.Add(peerAddrWindow + time.Second)
	dns.set(t, "91.198.174.7")
	for range 2 {
		if err := r.m.refreshPeerAddrs(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := activeBlocksAt(t, r, "91.198.174.7/32"); n != 1 {
		t.Fatalf("late confirmation adjusted the existing block: %d blocks left, want 1", n)
	}
	if n := len(confirmedOf(t, r)); n != 0 {
		t.Fatalf("late confirmation was stored: %d addresses", n)
	}
	if _, ok, err := r.m.Protection(ctx, "zone1", netip.MustParsePrefix("91.198.174.7/32"), true); err != nil || !ok {
		t.Fatalf("late address does not protect new blocks: ok %v, err %v", ok, err)
	}
	if n := alarmsOf(t, r, "peer_address_changed"); n != 1 {
		t.Fatalf("%d alarms for the late confirmation, want 1", n)
	}
}

// Setting the endpoint again, also to the same value, opens a new window: the next confirmed resolution counts.
func TestEndpointSetAgainOpensANewWindow(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	addPeer(t, r, newFedNode(t, "alpha", false), "none", recvAccept)
	dns := &dnsAnswer{}
	r.m.resolve = dns.lookup
	dns.set(t, "91.198.174.7")
	setEndpoint(t, r, "alpha:7443")
	putDecision(t, r, "91.198.174.7/32", true, false)
	clk.t = clk.t.Add(peerAddrWindow + time.Second)
	if err := r.m.refreshPeerAddrs(ctx); err != nil {
		t.Fatal(err)
	}
	if n := activeBlocksAt(t, r, "91.198.174.7/32"); n != 1 || len(confirmedOf(t, r)) != 0 {
		t.Fatalf("expired window confirmed: %d blocks left, %d stored addresses", n, len(confirmedOf(t, r)))
	}
	setEndpoint(t, r, "alpha:7443")
	if err := r.m.refreshPeerAddrs(ctx); err != nil {
		t.Fatal(err)
	}
	if n := activeBlocksAt(t, r, "91.198.174.7/32"); n != 0 {
		t.Fatalf("new window did not confirm: %d blocks left, want 0", n)
	}
	if len(confirmedOf(t, r)) != 1 {
		t.Fatalf("new window stored %d addresses, want 1", len(confirmedOf(t, r)))
	}
}

// Rotating answers of a peer's host name raise one alarm, not one per answer: the alarm key is the peer.
func TestRotatingAnswersRaiseOneAlarm(t *testing.T) {
	ctx := context.Background()
	r, _ := recvNode(t, "recv")
	addPeer(t, r, newFedNode(t, "alpha", false), "none", recvAccept)
	dns := &dnsAnswer{}
	r.m.resolve = dns.lookup
	dns.set(t, "91.198.174.7")
	setEndpoint(t, r, "alpha:7443")
	if err := r.m.refreshPeerAddrs(ctx); err != nil {
		t.Fatal(err)
	}
	for _, next := range []string{"91.198.174.8", "91.198.174.9", "91.198.174.10"} {
		dns.set(t, next)
		for range 2 {
			if err := r.m.refreshPeerAddrs(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := alarmsOf(t, r, "peer_address_changed"); n != 1 {
		t.Fatalf("%d alarms for rotating answers of one peer, want 1", n)
	}
}
