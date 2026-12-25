package master

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A vote of one voter and target is replaced only by a vote of the same or lower weight. A heavier vote whose sender,
// origin or relay hop was disabled must not keep a valid lighter vote out: it is dropped when the peer is disabled.
func TestLighterVoteCountsAfterHeavierVoteIsDropped(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name        string
		heavySender string
		heavyOrigin string
		heavyHopBy  string // the peer whose key signs a hop of the heavy vote's relay; empty for none
		subject     string // the peer that is changed
		change      PeerChange
	}{
		{"sender disabled", "alpha", "gamma", "", "alpha", PeerChange{Enabled: ptrBool(false)}},
		{"origin disabled", "gamma", "alpha", "", "alpha", PeerChange{Enabled: ptrBool(false)}},
		{"relay hop disabled", "gamma", "gamma", "alpha", "alpha", PeerChange{Enabled: ptrBool(false)}},
		{"sender left apply", "alpha", "gamma", "", "alpha", PeerChange{Receive: ptrString("observe")}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, clk := recvNode(t, "recv")
			for _, id := range []string{"alpha", "beta", "gamma"} {
				addPeer(t, r, newFedNode(t, id, false), "apply", recvAccept)
			}
			now := clk.Now().UnixMilli()
			target := netip.MustParsePrefix("91.198.174.30/32")
			relay := []byte(`{}`)
			if c.heavyHopBy != "" {
				hop, err := r.m.st.Peer(ctx, c.heavyHopBy)
				if err != nil {
					t.Fatal(err)
				}
				relay, err = json.Marshal(wire.RelayedDecision{Hops: []wire.Signed{{KeyID: hop.KeyID}}})
				if err != nil {
					t.Fatal(err)
				}
			}
			vote := func(sender, origin string, weight float64, relay []byte) store.Report {
				return store.Report{Zone: "zone1", Target: target, Voter: "voter-1", ID: newIDOrFail(t),
					Origin: origin, Sender: sender, OriginKey: "origin-" + origin, SenderKey: "sender-" + sender,
					Weight: weight, ExpiresMs: now + time.Hour.Milliseconds(), SeenMs: now, Relay: relay}
			}
			lim := store.ReportLimits{PerSender: 10, PerVoter: 10, MaxEntries: 100}
			heavy := vote(c.heavySender, c.heavyOrigin, 2, relay)
			if err := r.m.st.AddReport(ctx, heavy, 0, lim); err != nil {
				t.Fatal(err)
			}
			light := vote("beta", "gamma", 1, []byte(`{}`))
			if err := r.m.st.AddReport(ctx, light, 0, lim); err != nil {
				t.Fatal(err)
			}
			if got := votes(t, r, target); got != 1 {
				t.Fatalf("before the change: %d votes, want the heavy one only", got)
			}
			updatePeerOrFail(t, r, c.subject, c.change)
			if err := r.m.st.AddReport(ctx, light, 0, lim); err != nil {
				t.Fatal(err)
			}
			reps, err := r.m.st.Reports(ctx, "zone1", target, now, 0)
			if err != nil {
				t.Fatal(err)
			}
			counted, err := r.m.countedVotes(ctx, reps)
			if err != nil {
				t.Fatal(err)
			}
			if len(counted) != 1 || counted[0].Sender != "beta" {
				t.Fatalf("counted votes %+v, want the lighter vote of beta", counted)
			}
		})
	}
}
