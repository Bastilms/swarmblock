package master

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Scenario, score and trust level of the accept policy decide whether a peer decision is taken in at all.
func TestAcceptPolicyScenarioScoreAndTrustLevel(t *testing.T) {
	cases := []struct {
		name   string
		accept string
		mut    func(*wire.Decision)
		level  string
	}{
		{"scenario not accepted", recvAccept, func(d *wire.Decision) { d.Scenarios = []string{"other"} }, ""},
		{"score below minimum", `{"scenarios":["ssh-bruteforce"],"min_score":3,"target_zones":["zone1"]}`,
			func(d *wire.Decision) { d.Score = 2 }, ""},
		{"trust level below minimum", `{"scenarios":["ssh-bruteforce"],"min_trust_level":"core","target_zones":["zone1"]}`,
			func(*wire.Decision) {}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, clk := recvNode(t, "recv")
			a := newFedNode(t, "alpha", false)
			addPeer(t, r, a, "apply", tc.accept)
			d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.150/32")
			tc.mut(&d)
			if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
				t.Fatal(err)
			}
			if stored(t, r, d.ID) {
				t.Fatal("the decision was adopted against the accept policy")
			}
			if got := trustOf(t, r, "alpha"); !sameTrust(got, 1) {
				t.Fatalf("trust = %v, want 1: a policy refusal is not the sender's fault", got)
			}
		})
	}
}

// A manual block (no scenario) needs the pseudo-scenario "manual" in the accept policy (ADR-0016).
func TestManualBlockRefusedWithoutManualAccepted(t *testing.T) {
	for _, tc := range []struct {
		name   string
		accept string
		votes  int
	}{
		{"not accepted", recvAccept, 0},
		{"accepted", `{"scenarios":["manual"],"target_zones":["zone1"]}`, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, clk := recvNode(t, "recv")
			a := newFedNode(t, "alpha", false)
			addPeer(t, r, a, "apply", tc.accept)
			d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.160/32")
			d.Scenarios = nil
			d.SingleSource = true
			if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
				t.Fatal(err)
			}
			if got := votes(t, r, d.Target); got != tc.votes {
				t.Fatalf("votes = %d, want %d", got, tc.votes)
			}
		})
	}
}

// Prefixes wider than /24 (IPv4) or /64 (IPv6), TTLs beyond the zone or accept limit are refused.
func TestPrefixAndTTLRules(t *testing.T) {
	cases := []struct {
		name   string
		accept string
		target string
		ttl    time.Duration
		stored bool
	}{
		{"prefix wider than /24", recvAccept, "91.198.0.0/16", time.Hour, false},
		{"ttl beyond the zone maximum", recvAccept, "91.198.174.170/32", 48 * time.Hour, false},
		{"ttl beyond the accept maximum", `{"scenarios":["ssh-bruteforce"],"max_ttl_secs":60,"target_zones":["zone1"]}`,
			"91.198.174.171/32", time.Hour, false},
		{"within all limits", recvAccept, "91.198.174.172/32", time.Hour, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, clk := recvNode(t, "recv")
			a := newFedNode(t, "alpha", false)
			addPeer(t, r, a, "apply", tc.accept)
			d := blockDecision(t, a, clk.Now().UnixMilli(), tc.target)
			d.ExpiresAtMs = d.CreatedAtMs + tc.ttl.Milliseconds()
			if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
				t.Fatal(err)
			}
			if got := stored(t, r, d.ID) || votes(t, r, d.Target) > 0; got != tc.stored {
				t.Fatalf("taken in = %v, want %v", got, tc.stored)
			}
		})
	}
}

// Receive mode none discards a message at once; observe stores the decision as observed, never as a block.
func TestReceiveModeNoneAndObserve(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	none := newFedNode(t, "alpha", false)
	obs := newFedNode(t, "beta", false)
	addPeer(t, r, none, "none", recvAccept)
	addPeer(t, r, obs, "observe", recvAccept)

	d := blockDecision(t, none, clk.Now().UnixMilli(), "91.198.174.180/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, none, d))); err != nil {
		t.Fatal(err)
	}
	if stored(t, r, d.ID) || votes(t, r, d.Target) != 0 {
		t.Fatal("a message of a peer with receive mode none was processed")
	}

	o := blockDecision(t, obs, clk.Now().UnixMilli(), "91.198.174.181/32")
	if err := deliver(r, "beta", decMsg(relayed(t, obs, o, obs))); err != nil {
		t.Fatal(err)
	}
	got, ok, err := r.m.st.DecisionAny(ctx, "zone1", o.ID)
	if err != nil || !ok {
		t.Fatalf("observed decision: %v, %v", ok, err)
	}
	if got.Action != wire.Observe || got.Shareable {
		t.Fatalf("observed decision has action %v shareable %v", got.Action, got.Shareable)
	}
	blocks, err := r.m.activeDecisions(ctx, "zone1", wire.Block)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range blocks {
		if b.ID == o.ID {
			t.Fatal("an observed decision is listed as a block")
		}
	}
}

// Aggregates are kept only with the accept policy, receive mode apply and valid content, within the memory limit.
func TestAggregatesNeedPolicyApplyAndValidContent(t *testing.T) {
	agg := func(i int) wire.Aggregate {
		return wire.Aggregate{Target: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32),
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
	const withAgg = `{"scenarios":["ssh-bruteforce"],"accept_aggregates":true,"target_zones":["zone1"]}`
	for _, tc := range []struct {
		name    string
		accept  string
		receive string
	}{
		{"no accept policy for aggregates", recvAccept, "apply"},
		{"receive mode observe", withAgg, "observe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := recvNode(t, "recv")
			a := newFedNode(t, "alpha", false)
			addPeer(t, r, a, tc.receive, tc.accept)
			if err := deliver(r, "alpha", wire.PeerMessage{Aggregates: []wire.Aggregate{agg(1)}}); err != nil {
				t.Fatal(err)
			}
			if kept(r, "alpha") {
				t.Fatal("an aggregate was kept without policy or with receive mode other than apply")
			}
		})
	}

	t.Run("malformed content counts", func(t *testing.T) {
		r, _ := recvNode(t, "recv")
		a := newFedNode(t, "alpha", false)
		addPeer(t, r, a, "apply", withAgg)
		bad := agg(2)
		bad.Count = -1
		if err := deliver(r, "alpha", wire.PeerMessage{Aggregates: []wire.Aggregate{bad}}); err != nil {
			t.Fatal(err)
		}
		if kept(r, "alpha") || !sameTrust(trustOf(t, r, "alpha"), 0.9) {
			t.Fatal("a malformed aggregate was kept or was not counted against the sender")
		}
	})

	t.Run("memory limit per peer", func(t *testing.T) {
		r, _ := recvNode(t, "recv")
		a := newFedNode(t, "alpha", false)
		addPeer(t, r, a, "apply", withAgg)
		var msgs []wire.PeerMessage
		for i := range aggregateMaxPerPeer {
			if i%aggregateBatchMax == 0 {
				msgs = append(msgs, wire.PeerMessage{})
			}
			msgs[len(msgs)-1].Aggregates = append(msgs[len(msgs)-1].Aggregates, agg(i))
		}
		if err := deliver(r, "alpha", msgs...); err != nil {
			t.Fatal(err)
		}
		over := agg(aggregateMaxPerPeer)
		if err := deliver(r, "alpha", wire.PeerMessage{Aggregates: []wire.Aggregate{over}}); err != nil {
			t.Fatal(err)
		}
		if _, ok := r.m.fed.agg["zone1"][over.Target]["alpha"]; ok {
			t.Fatal("an aggregate beyond the memory limit of the peer was kept")
		}
		if !sameTrust(trustOf(t, r, "alpha"), 1) {
			t.Fatal("the memory limit counted against the sender")
		}
	})
}

// Checks that need no signature run before the signature: a refusal under policy says so, not bad_signature.
func TestCheapChecksRunBeforeSignature(t *testing.T) {
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	p, err := r.m.st.Peer(context.Background(), "alpha")
	if err != nil {
		t.Fatal(err)
	}
	forge := func(d wire.Decision) wire.RelayedDecision {
		s, err := r.m.keys.Sign(sign.ContextDecision, d) // signed by the wrong key
		if err != nil {
			t.Fatal(err)
		}
		s.KeyID = p.KeyID
		return wire.RelayedDecision{Origin: s}
	}
	policy := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.190/32")
	policy.Scenarios = []string{"other"}
	if err := deliver(r, "alpha", decMsg(forge(policy))); err != nil {
		t.Fatal(err)
	}
	if !sameTrust(trustOf(t, r, "alpha"), 1) {
		t.Fatal("a refusal under policy was checked after the signature")
	}
	control := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.191/32")
	if err := deliver(r, "alpha", decMsg(forge(control))); err != nil {
		t.Fatal(err)
	}
	if !sameTrust(trustOf(t, r, "alpha"), 0.9) {
		t.Fatal("a forged signature was not counted against the sender")
	}
}

// A decision against the address of another peer is refused (ADR-0016).
func TestDecisionOnAnotherPeerAddressRefused(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", recvAccept)
	if err := r.m.SetPeerAddrs(ctx, []netip.Prefix{netip.MustParsePrefix("91.198.174.200/32")}); err != nil {
		t.Fatal(err)
	}
	d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.200/32")
	if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
		t.Fatal(err)
	}
	if stored(t, r, d.ID) {
		t.Fatal("a decision against the address of a peer was adopted")
	}
}

// A decision that was valid when the peer was read writes nothing once the peer is disabled or its mode changed.
func TestStaleSnapshotWritesNothing(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		change PeerChange
	}{
		{"disabled", PeerChange{Enabled: ptrBool(false)}},
		{"receive mode changed", PeerChange{Receive: ptrString("observe")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, clk := recvNode(t, "recv")
			a := newFedNode(t, "alpha", false)
			addPeer(t, r, a, "apply", recvAccept)
			snap, err := r.m.st.Peer(ctx, "alpha")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.m.UpdatePeer(ctx, admin(), "alpha", tc.change); err != nil {
				t.Fatal(err)
			}
			d := blockDecision(t, a, clk.Now().UnixMilli(), "91.198.174.210/32")
			_, budget := r.m.fed.peerLimiters("alpha")
			rd := relayed(t, a, d)
			err = r.m.receiveDecision(ctx, snap, rd, budget)
			// A disabled peer is no longer pinned, so its origin is unknown; a changed mode is refused under the lock.
			var rej *peer.Rejected
			if !errors.As(err, &rej) || (rej.Reason != peer.ReasonDisabled && rej.Reason != peer.ReasonUnknownOrigin) {
				t.Fatalf("stale evaluation: %v, want a refusal of the peer", err)
			}
			if stored(t, r, d.ID) || votes(t, r, d.Target) != 0 {
				t.Fatal("a stale evaluation wrote a vote or a decision")
			}
		})
	}
}

func ptrBool(v bool) *bool       { return &v }
func ptrString(v string) *string { return &v }
