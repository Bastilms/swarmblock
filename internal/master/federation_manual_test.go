package master

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// manualAccept lets a peer take decisions without scenarios, as manual blocks have none.
const manualAccept = `{"scenarios":["ssh-bruteforce","manual"],"target_zones":["zone1"]}`

// manualPair starts alpha and beta, peered with each other; beta accepts manual blocks from alpha.
func manualPair(t *testing.T) (*fedNode, *fedNode) {
	t.Helper()
	a := newFedNode(t, "alpha", true)
	b := newFedNode(t, "beta", true)
	a.peer(b, "apply", "{}")
	b.peer(a, "apply", "{}")
	setAccept(t, b, "alpha", manualAccept)
	return a, b
}

func setAccept(t *testing.T, n *fedNode, peerID, accept string) {
	t.Helper()
	if _, err := n.m.UpdatePeer(context.Background(), admin(), peerID, PeerChange{AcceptPolicy: &accept}); err != nil {
		t.Fatal(err)
	}
}

// onlyBlockID returns the ID of the single active block of n.
func onlyBlockID(t *testing.T, n *fedNode) string {
	t.Helper()
	blocks := activeBlocks(t, n)
	if len(blocks) != 1 {
		t.Fatalf("%d active blocks, want 1", len(blocks))
	}
	return blocks[0].ID
}

// refusals returns the refusals that n counted for messages of the peer.
func refusals(t *testing.T, n *fedNode, peerID string) map[string]int64 {
	t.Helper()
	v, err := n.m.PeerInfo(context.Background(), admin(), peerID)
	if err != nil {
		t.Fatal(err)
	}
	return v.DecisionResult
}

// A narrow manual block of an operator reaches a peer with k_peer 1 that accepts manual blocks. The sender
// counts no refusal and its trust is unchanged, and removing the block at the sender removes its vote at the peer.
// Beta stores the block as a single-source vote: it adds weight to a quorum but never causes a block alone (ADR-0012).
func TestFedManualBlockReachesPeer(t *testing.T) {
	ctx := context.Background()
	target := netip.MustParsePrefix("91.198.174.7/32")
	a, b := manualPair(t)
	a.start(listenAgain(t, a.addr))
	b.start(listenAgain(t, b.addr))

	trustBefore := peerTrust(t, a, "beta")
	if _, err := a.m.ManualBlock(ctx, operator(), "zone1", target, "narrow", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	fedWait(t, "beta to store the manual block as a vote", func() bool { return votes(t, b, target) == 1 })
	if got := refusals(t, b, "alpha"); len(got) != 0 {
		t.Fatalf("beta refused messages of alpha: %v", got)
	}
	if got := peerTrust(t, a, "beta"); got != trustBefore {
		t.Fatalf("alpha's view of beta: trust %v -> %v", trustBefore, got)
	}

	if err := a.m.RemoveDecision(ctx, operator(), "zone1", onlyBlockID(t, a)); err != nil {
		t.Fatal(err)
	}
	fedWait(t, "beta to drop the vote of the removed block", func() bool { return votes(t, b, target) == 0 })
}

// A new peer gets a narrow manual block by a resync, as every other decision.
func TestFedManualBlockArrivesByResync(t *testing.T) {
	ctx := context.Background()
	target := netip.MustParsePrefix("91.198.174.7/32")
	a := newFedNode(t, "alpha", true)
	b := newFedNode(t, "beta", true)
	if _, err := a.m.ManualBlock(ctx, operator(), "zone1", target, "narrow", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	pruneOutbox(t, a)
	a.peer(b, "apply", "{}")
	b.peer(a, "apply", "{}")
	setAccept(t, b, "alpha", manualAccept)
	a.start(listenAgain(t, a.addr))
	b.start(listenAgain(t, b.addr))
	fedWait(t, "beta to store the manual block by resync", func() bool { return votes(t, b, target) == 1 })
	if got := refusals(t, b, "alpha"); len(got) != 0 {
		t.Fatalf("beta refused messages of alpha: %v", got)
	}
}

// A narrow manual block of a sub-master arrives at its community master as a contribution and is not
// refused.
func TestFedManualBlockContributionAccepted(t *testing.T) {
	ctx := context.Background()
	com, _ := newCommunityNode(t, "com-z")
	sub, _ := recvNode(t, "sub-x")
	addUpstream(t, sub, com)
	addSubmaster(t, com, sub, false)
	if _, err := sub.m.ManualBlock(ctx, operator(), "zone1", netip.MustParsePrefix("91.198.174.7/32"), "narrow",
		time.Hour, false); err != nil {
		t.Fatal(err)
	}
	msgs := sentTo(t, sub, com.cfg.MasterID)
	if len(msgs) != 1 || msgs[0].Decision == nil {
		t.Fatalf("%d messages for the community, want the manual block", len(msgs))
	}
	if err := deliver(com, sub.cfg.MasterID, msgs...); err != nil {
		t.Fatalf("community refused the manual block: %v", err)
	}
	if got := refusals(t, com, sub.cfg.MasterID); len(got) != 0 {
		t.Fatalf("community's refusals of the sub-master: %v", got)
	}
}

// peerTrust returns the trust score that n holds for the peer.
func peerTrust(t *testing.T, n *fedNode, peerID string) float64 {
	t.Helper()
	v, err := n.m.PeerInfo(context.Background(), admin(), peerID)
	if err != nil {
		t.Fatal(err)
	}
	return v.TrustScore
}

// connectedAt reports whether n counts the peer as connected, and when it last exchanged with it.
func connectedAt(t *testing.T, n *fedNode, peerID string) (bool, int64) {
	t.Helper()
	v, err := n.m.PeerInfo(context.Background(), admin(), peerID)
	if err != nil {
		t.Fatal(err)
	}
	return v.Connected, v.LastExchangeMs
}

// waitExchange waits until n has exchanged with the peer after the time last, and returns that time. A poll of a
// quiet pair returns after PollWait, so this can take that long in real time.
func waitExchange(t *testing.T, n *fedNode, peerID string, last int64) int64 {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		if _, at := connectedAt(t, n, peerID); at > last {
			return at
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s has no exchange with %s after %d", n.cfg.MasterID, peerID, last)
	return 0
}

// A quiet pair stays connected on both sides for longer than connectedMs of test time, in every mode of
// the pair, and a stopped peer is no longer connected once connectedMs has passed. The master clock is the test
// clock, so connectedMs passes without waiting for real minutes.
func TestFedConnectedQuietPairAndStoppedPeer(t *testing.T) {
	cases := []struct {
		name    string
		receive string
		send    bool
	}{
		{"both directions", "apply", true},
		{"send off", "apply", false},
		{"receive none", "none", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			clock := &fakeClock{t: time.Now()}
			a := newFedNode(t, "alpha", true)
			b := newFedNode(t, "beta", true)
			a.m.clock = clock.Now
			b.m.clock = clock.Now
			a.peer(b, tc.receive, "{}")
			b.peer(a, tc.receive, "{}")
			if !tc.send {
				off := false
				for _, p := range []struct {
					n     *fedNode
					other string
				}{{a, "beta"}, {b, "alpha"}} {
					if _, err := p.n.m.UpdatePeer(ctx, admin(), p.other, PeerChange{SendEnabled: &off}); err != nil {
						t.Fatal(err)
					}
				}
			}
			a.start(listenAgain(t, a.addr))
			b.start(listenAgain(t, b.addr))

			// Each step moves the test clock by 50 s and waits for a real exchange on both sides: 100 s of test time
			// in all, more than connectedMs.
			aLast := waitExchange(t, a, "beta", 0)
			bLast := waitExchange(t, b, "alpha", 0)
			for i := 0; i < 2; i++ {
				clock.Add(50 * time.Second)
				aLast = waitExchange(t, a, "beta", aLast)
				bLast = waitExchange(t, b, "alpha", bLast)
				if ok, _ := connectedAt(t, a, "beta"); !ok {
					t.Fatalf("alpha does not count the quiet beta as connected at step %d", i+1)
				}
				if ok, _ := connectedAt(t, b, "alpha"); !ok {
					t.Fatalf("beta does not count the quiet alpha as connected at step %d", i+1)
				}
			}

			b.stop()
			time.Sleep(time.Second)
			clock.Add(time.Duration(connectedMs+1000) * time.Millisecond)
			time.Sleep(2 * time.Second)
			if ok, _ := connectedAt(t, a, "beta"); ok {
				t.Fatal("alpha still counts the stopped beta as connected")
			}
		})
	}
}
