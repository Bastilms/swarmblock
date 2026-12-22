package master

import (
	"context"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A removal goes out for every shared decision, also when the policy was narrowed after the decision was sent. A
// decision that is not shared leaves no trace at the peer.
func TestRevocationOnlyForSharedDecisions(t *testing.T) {
	cases := []struct {
		name            string
		forward         string
		shareable       bool
		wantRevocations int
	}{
		{"shared", "{}", true, 1},
		{"shared, policy narrowed later", `{"scenarios":["other"]}`, true, 1},
		{"not shared", "{}", false, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			a := newFedNode(t, "alpha", false)
			b := newFedNode(t, "beta", false)
			a.peer(b, "none", c.forward)
			id := putDecision(t, a, "91.198.174.7/32", c.shareable, false)
			if err := a.m.RemoveDecision(ctx, operator(), "zone1", id); err != nil {
				t.Fatal(err)
			}
			revocations := 0
			for _, msg := range sentTo(t, a, "beta") {
				if msg.Revocation != nil {
					revocations++
				}
			}
			if revocations != c.wantRevocations {
				t.Fatalf("%d revocations for beta, want %d", revocations, c.wantRevocations)
			}
		})
	}
}

// A run that the master does not know (after a restart, or expired) is not continued: the page starts a new run
// from the beginning, under a new ID, so that the receiver starts its staging again.
func TestUnknownResyncRunStartsANewRun(t *testing.T) {
	ctx := context.Background()
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	a.peer(b, "none", "{}")
	putDecision(t, a, "91.198.174.7/32", true, false)
	p, err := a.m.st.Peer(ctx, "beta")
	if err != nil {
		t.Fatal(err)
	}
	page, err := a.m.peerBatch(ctx, p, 0, &wire.Resync{Run: "run-lost-in-restart"})
	if err != nil {
		t.Fatal(err)
	}
	if page.Resync == nil || page.Resync.Run == "run-lost-in-restart" {
		t.Fatalf("unknown run continued: %+v", page.Resync)
	}
	if len(page.Messages) != 1 {
		t.Fatalf("%d messages on the first page of the new run, want 1", len(page.Messages))
	}
}
