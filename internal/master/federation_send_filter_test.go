package master

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// putDecision stores a block of n with the given sharing flags, as scoring or a manual action does.
func putDecision(t *testing.T, n *fedNode, target string, shareable, adminWide bool) string {
	t.Helper()
	id, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	d := wire.Decision{ID: id, Target: netip.MustParsePrefix(target), Action: wire.Block, Source: wire.Local,
		Shareable: shareable, AdminWide: adminWide, Score: 5, Confidence: 1, Scenarios: []string{"ssh-bruteforce"},
		CreatedAtMs: now, ExpiresAtMs: now + time.Hour.Milliseconds(), Origin: n.cfg.MasterID}
	if _, err := n.m.st.PutDecision(context.Background(), "zone1", d, nil, nil); err != nil {
		t.Fatal(err)
	}
	return id
}

// sentTo returns the decisions the node would send to the peer now, from the start of its outbox.
func sentTo(t *testing.T, n *fedNode, peerID string) []wire.PeerMessage {
	t.Helper()
	ctx := context.Background()
	p, err := n.m.st.Peer(ctx, peerID)
	if err != nil {
		t.Fatal(err)
	}
	b, err := n.m.peerBatch(ctx, p, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	return b.Messages
}

func TestSendFilterDecidesWhatLeavesTheMaster(t *testing.T) {
	cases := []struct {
		name       string
		shareable  bool
		adminWide  bool
		sendEnable bool
		want       int
	}{
		{name: "shareable narrow block goes out", shareable: true, sendEnable: true, want: 1},
		{name: "unshareable block stays", shareable: false, sendEnable: true, want: 0},
		{name: "admin-wide block never goes out", shareable: true, adminWide: true, sendEnable: true, want: 0},
		{name: "nothing goes to a peer with send disabled", shareable: true, sendEnable: false, want: 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := newFedNode(t, "alpha", false)
			b := newFedNode(t, "beta", false)
			a.peer(b, "none", "{}")
			if _, err := a.m.UpdatePeer(context.Background(), admin(), "beta",
				PeerChange{SendEnabled: &c.sendEnable}); err != nil {
				t.Fatal(err)
			}
			putDecision(t, a, "91.198.174.7/32", c.shareable, c.adminWide)
			if got := len(sentTo(t, a, "beta")); got != c.want {
				t.Fatalf("%d messages for beta, want %d", got, c.want)
			}
		})
	}
}

// Narrow manual blocks are shared as single source; admin-wide ones and allows never are (ADR-0016).
func TestManualBlocksAreSharedOnlyNarrow(t *testing.T) {
	ctx := context.Background()
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	a.peer(b, "none", "{}")

	if _, err := a.m.ManualBlock(ctx, operator(), "zone1", netip.MustParsePrefix("91.198.174.7/32"),
		"narrow", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	if _, err := a.m.ManualBlock(ctx, admin(), "zone1", netip.MustParsePrefix("91.198.175.0/24"),
		"wide", time.Hour, true); err != nil {
		t.Fatal(err)
	}
	msgs := sentTo(t, a, "beta")
	if len(msgs) != 1 {
		t.Fatalf("%d messages for beta, want only the narrow block", len(msgs))
	}
	var d wire.Decision
	if err := json.Unmarshal(msgs[0].Decision.Origin.Payload, &d); err != nil {
		t.Fatal(err)
	}
	if !d.SingleSource || d.AdminWide || !d.Shareable || d.Target != netip.MustParsePrefix("91.198.174.7/32") {
		t.Fatalf("narrow manual block sent as %+v", d)
	}
}

// A removed narrow manual block is revoked at the peers: its removal goes out as a revocation after the decision.
func TestRemovedManualBlockIsRevokedAtPeer(t *testing.T) {
	ctx := context.Background()
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	a.peer(b, "none", "{}")
	parts, err := a.m.ManualBlock(ctx, operator(), "zone1", netip.MustParsePrefix("91.198.174.7/32"), "narrow",
		time.Hour, false)
	if err != nil || len(parts) != 1 {
		t.Fatalf("manual block: %v, %d parts", err, len(parts))
	}
	var id string
	for _, d := range activeBlocks(t, a) {
		id = d.ID
	}
	if err := a.m.RemoveDecision(ctx, operator(), "zone1", id); err != nil {
		t.Fatal(err)
	}
	var revocations int
	for _, m := range sentTo(t, a, "beta") {
		if m.Revocation != nil {
			revocations++
		}
	}
	if revocations != 1 {
		t.Fatalf("%d revocations for beta, want 1", revocations)
	}
}

// A decision relayed from alpha through beta to gamma never goes back to alpha, and goes on to gamma with one hop.
func TestRelayNeverGoesBackIntoItsChain(t *testing.T) {
	a := newFedNode(t, "alpha", true)
	b := newFedNode(t, "beta", true)
	g := newFedNode(t, "gamma", false)
	a.peer(b, "apply", "{}")
	b.peer(a, "apply", "{}")
	b.peer(g, "none", `{"only_local":false}`)
	g.peer(b, "apply", "{}")
	g.peer(a, "none", "{}")
	a.start(listenAgain(t, a.addr))
	b.start(listenAgain(t, b.addr))
	g.start(nil)
	id := a.share("91.198.174.7/32")
	fedWait(t, "gamma to adopt the relayed decision", func() bool { return g.active(id) })

	for _, m := range sentTo(t, b, "alpha") {
		if m.Decision != nil {
			t.Fatal("beta sends a decision back into its chain to alpha")
		}
	}
	var relayed int
	for _, m := range sentTo(t, b, "gamma") {
		if m.Decision != nil {
			relayed++
		}
	}
	if relayed != 1 {
		t.Fatalf("beta sends %d relayed decisions to gamma, want 1", relayed)
	}
}

// A revocation from the origin goes over three masters unchanged, and the removal follows the adoption at each.
func TestRevocationOverThreeMastersIsForwardedUnchanged(t *testing.T) {
	a := newFedNode(t, "alpha", true)
	b := newFedNode(t, "beta", true)
	g := newFedNode(t, "gamma", false)
	a.peer(b, "apply", "{}")
	b.peer(a, "apply", "{}")
	b.peer(g, "none", `{"only_local":false}`)
	g.peer(b, "apply", "{}")
	g.peer(a, "none", "{}")
	a.start(listenAgain(t, a.addr))
	b.start(listenAgain(t, b.addr))
	g.start(nil)
	ctx := context.Background()
	id := a.share("91.198.174.7/32")
	fedWait(t, "gamma to adopt the relayed decision", func() bool { return g.active(id) })
	if err := a.m.RemoveDecision(ctx, admin(), "zone1", id); err != nil {
		t.Fatal(err)
	}
	fedWait(t, "gamma withdraws the revoked decision", func() bool { return !g.active(id) })
	tb, okB, err := b.m.st.Tombstone(ctx, id, a.cfg.MasterID)
	if err != nil || !okB {
		t.Fatalf("tombstone at beta: %v, %v", okB, err)
	}
	tg, okG, err := g.m.st.Tombstone(ctx, id, a.cfg.MasterID)
	if err != nil || !okG {
		t.Fatalf("tombstone at gamma: %v, %v", okG, err)
	}
	if string(tb.Revocation) != string(tg.Revocation) {
		t.Fatal("revocation changed on its way from beta to gamma")
	}
}

// activeBlocks lists the active block decisions of the node's zone.
func activeBlocks(t *testing.T, n *fedNode) []wire.Decision {
	t.Helper()
	ds, err := n.m.activeDecisions(context.Background(), "zone1", wire.Block)
	if err != nil {
		t.Fatal(err)
	}
	return ds
}
