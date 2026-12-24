package master

import (
	"net/netip"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Aggregates of the access master, the counterpart of the community link, are ignored: they are unsigned, and an
// honest access master sends none (ADR-0014). Ignored means neither kept nor counted against the sender.
func TestAggregatesOverTheLinkAreIgnored(t *testing.T) {
	const withAgg = `{"scenarios":["ssh-bruteforce"],"accept_aggregates":true,"target_zones":["zone1"]}`
	agg := func(i int) wire.Aggregate {
		return wire.Aggregate{Target: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), 32),
			Scenario: "ssh-bruteforce", Clients: 1, Count: 1, FirstSeenMs: 1, LastSeenMs: 1}
	}
	kept := func(r *fedNode, from string) bool {
		for _, targets := range r.m.fed.agg {
			for _, peers := range targets {
				if _, ok := peers[from]; ok {
					return true
				}
			}
		}
		return false
	}
	setup := func(t *testing.T, asLink bool) *fedNode {
		t.Helper()
		r, _ := recvNode(t, "recv")
		a := newFedNode(t, "alpha", false)
		addPeer(t, r, a, "apply", withAgg)
		if asLink {
			r.m.link.cur.Store(&communityLink{peerID: "alpha"})
		}
		return r
	}

	t.Run("valid aggregates are kept from an ordinary peer", func(t *testing.T) {
		r := setup(t, false)
		if err := deliver(r, "alpha", wire.PeerMessage{Aggregates: []wire.Aggregate{agg(1)}}); err != nil {
			t.Fatal(err)
		}
		if !kept(r, "alpha") {
			t.Fatal("an aggregate of an ordinary peer was not kept")
		}
	})

	t.Run("valid aggregates from the link are ignored", func(t *testing.T) {
		r := setup(t, true)
		if err := deliver(r, "alpha", wire.PeerMessage{Aggregates: []wire.Aggregate{agg(1)}}); err != nil {
			t.Fatal(err)
		}
		if kept(r, "alpha") {
			t.Fatal("an aggregate of the link was kept")
		}
	})

	t.Run("malformed aggregates from the link cost no trust", func(t *testing.T) {
		bad := agg(2)
		bad.Count = -1
		r := setup(t, true)
		if err := deliver(r, "alpha", wire.PeerMessage{Aggregates: []wire.Aggregate{bad}}); err != nil {
			t.Fatal(err)
		}
		if got := trustOf(t, r, "alpha"); !sameTrust(got, 1) {
			t.Fatalf("trust of the link = %v after malformed aggregates, want 1", got)
		}
	})

	t.Run("malformed aggregates from an ordinary peer still cost trust", func(t *testing.T) {
		bad := agg(2)
		bad.Count = -1
		r := setup(t, false)
		if err := deliver(r, "alpha", wire.PeerMessage{Aggregates: []wire.Aggregate{bad}}); err != nil {
			t.Fatal(err)
		}
		if got := trustOf(t, r, "alpha"); !sameTrust(got, 0.9) {
			t.Fatalf("trust of an ordinary peer = %v after malformed aggregates, want 0.9", got)
		}
	})
}
