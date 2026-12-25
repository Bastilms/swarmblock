package master

import (
	"context"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A peer disabled during a long poll gets no entry written after it was disabled. The batch is read with the row
// from before the disable, as a poll does, so only the check after the row is read again can stop it.
func TestPeerDisabledDuringPollGetsNoLaterEntries(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name  string
		batch func(m *Master, p store.Peer) (wire.PeerBatch, error)
	}{
		{"ordinary exchange", func(m *Master, p store.Peer) (wire.PeerBatch, error) {
			return m.peerBatch(ctx, p, 0, nil)
		}},
		{"resync page", func(m *Master, p store.Peer) (wire.PeerBatch, error) {
			return m.peerBatch(ctx, p, 0, &wire.Resync{})
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := newFedNode(t, "alpha", false)
			b := newFedNode(t, "beta", false)
			a.peer(b, "none", "{}")
			stale, err := a.m.st.Peer(ctx, "beta")
			if err != nil {
				t.Fatal(err)
			}
			updatePeerOrFail(t, a, "beta", PeerChange{Enabled: ptrBool(false)})
			putDecision(t, a, "91.198.174.7/32", true, false)
			page, err := c.batch(a.m, stale)
			if err != nil {
				t.Fatal(err)
			}
			if len(page.Messages) != 0 {
				t.Fatalf("%d messages for a peer disabled during the poll, want none", len(page.Messages))
			}
		})
	}
}
