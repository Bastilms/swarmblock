package master

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// The community versions reach a sub-master over the real peer exchange: the sub-master polls the community master
// (the community has the endpoint), or the community master pushes to it (the sub-master has the endpoint). Three
// sub-masters make a canary decision; the canary period passes on the shared test clock; the block arrives; an
// administrator's withdrawal revokes it at every sub-master.
func TestPollingSubmastersGetCommunityVersions(t *testing.T) { liveCommunity(t, false) }

func TestPushedSubmastersGetCommunityVersions(t *testing.T) { liveCommunity(t, true) }

// liveCommunity runs the scenario. Three contributors make the decision; two receivers take the versions, and the
// first receiver is the canary. The contributors hold their own block of the target, which covers the community
// version, so they do not adopt it: receivers are the sub-masters that must hold it.
func liveCommunity(t *testing.T, pushed bool) {
	ctx := context.Background()
	com, clock := newCommunityNodeEP(t, "com-live", !pushed)
	var all []*fedNode
	for _, id := range []string{"sub-live-a", "sub-live-b", "sub-live-c", "sub-live-d", "sub-live-e"} {
		all = append(all, newFedNode(t, id, pushed))
	}
	contributors, receivers := all[:3], all[3:]
	for i, s := range all {
		s.m.clock = clock.Now
		addSubmaster(t, com, s, i == 3)
		addUpstream(t, s, com)
		setCommunityCounts(t, s, true)
	}
	if pushed {
		com.start(nil)
		for _, s := range all {
			s.start(listenAgain(t, s.addr))
		}
	} else {
		com.start(listenAgain(t, com.addr))
		for _, s := range all {
			s.start(nil)
		}
	}
	const target = "45.33.32.0/24"
	for _, s := range contributors {
		shareLong(t, s, clock, target)
	}

	var rec store.CommunityDecision
	fedWait(t, "canary decision", func() bool {
		ds := activeCommunity(t, com)
		if len(ds) == 1 {
			rec = ds[0]
		}
		return len(ds) == 1
	})
	if rec.State != store.CommunityCanary {
		t.Fatalf("state = %s, want canary", rec.State)
	}
	canary, other := receivers[0], receivers[1]
	fedWait(t, "observe version recorded for the canary", func() bool {
		return recorded(t, com, rec.ID, canary.cfg.MasterID, store.CommunityObserve)
	})
	if !stored(t, canary, hex.EncodeToString(rec.ObserveID)) {
		t.Fatal("canary sub-master did not store the observe version")
	}
	if stored(t, other, hex.EncodeToString(rec.ObserveID)) {
		t.Fatal("non-canary sub-master got the observe version")
	}

	clock.advance(time.Hour + time.Minute)
	if err := com.m.communityJob(ctx); err != nil {
		t.Fatal(err)
	}
	for _, s := range receivers {
		fedWait(t, "block at "+s.cfg.MasterID, func() bool { return s.active(hex.EncodeToString(rec.BlockID)) })
		fedWait(t, "block recorded for "+s.cfg.MasterID, func() bool {
			return recorded(t, com, rec.ID, s.cfg.MasterID, store.CommunityBlock)
		})
	}

	if err := com.m.WithdrawCommunity(ctx, admin(), rec.ObserveID, "false positive"); err != nil {
		t.Fatal(err)
	}
	for _, s := range receivers {
		fedWait(t, "revocation of the block at "+s.cfg.MasterID, func() bool {
			return !s.active(hex.EncodeToString(rec.BlockID))
		})
	}
}

// shareLong stores a shareable block of n for the target, as its own decision that lives a day on the test clock.
func shareLong(t *testing.T, n *fedNode, clock *recvClock, target string) {
	t.Helper()
	d := blockDecision(t, n, clock.t.UnixMilli(), target)
	d.ExpiresAtMs = d.CreatedAtMs + (24 * time.Hour).Milliseconds()
	if _, err := n.m.st.PutDecision(context.Background(), "zone1", d, nil, nil); err != nil {
		t.Fatal(err)
	}
}

// recorded reports whether the community master recorded a delivery of the kind of decision id to the peer.
func recorded(t *testing.T, com *fedNode, id int64, peer, kind string) bool {
	t.Helper()
	ds, err := com.m.st.CommunityDeliveries(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return deliveredTo(ds, peer, kind)
}

// A sub-master that is not a canary when the observe version goes out, and has taken the outbox past it, becomes a
// canary later. It gets the observe version as a targeted entry, the delivery is recorded, and after the canary period
// the block arrives.
func TestPollingLateCanaryGetsObserve(t *testing.T) { liveLateCanary(t, false) }

func TestPushedLateCanaryGetsObserve(t *testing.T) { liveLateCanary(t, true) }

func liveLateCanary(t *testing.T, pushed bool) {
	ctx := context.Background()
	com, clock := newCommunityNodeEP(t, "com-late", !pushed)
	var all []*fedNode
	for _, id := range []string{"sub-late-a", "sub-late-b", "sub-late-c", "sub-late-d", "sub-late-e"} {
		all = append(all, newFedNode(t, id, pushed))
	}
	contributors, canary, late := all[:3], all[3], all[4]
	for i, s := range all {
		s.m.clock = clock.Now
		addSubmaster(t, com, s, i == 3)
		addUpstream(t, s, com)
		setCommunityCounts(t, s, true)
	}
	if pushed {
		com.start(nil)
		for _, s := range all {
			s.start(listenAgain(t, s.addr))
		}
	} else {
		com.start(listenAgain(t, com.addr))
		for _, s := range all {
			s.start(nil)
		}
	}
	const target = "45.33.32.0/24"
	for _, s := range contributors {
		shareLong(t, s, clock, target)
	}

	var rec store.CommunityDecision
	fedWait(t, "canary decision", func() bool {
		ds := activeCommunity(t, com)
		if len(ds) == 1 {
			rec = ds[0]
		}
		return len(ds) == 1
	})
	observe := hex.EncodeToString(rec.ObserveID)
	fedWait(t, "observe version recorded for the canary", func() bool {
		return recorded(t, com, rec.ID, canary.cfg.MasterID, store.CommunityObserve)
	})
	head, err := com.m.st.OutboxHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The late sub-master's cursor: the out-cursor of the push, the in-cursor of its own polls.
	cursor := func() int64 {
		if pushed {
			p, err := com.m.st.Peer(ctx, late.cfg.MasterID)
			if err != nil {
				t.Fatal(err)
			}
			return p.OutCursor
		}
		p, err := late.m.st.Peer(ctx, com.cfg.MasterID)
		if err != nil {
			t.Fatal(err)
		}
		return p.InCursor
	}
	fedWait(t, "late sub-master took the outbox past the observe entry", func() bool { return cursor() >= head })
	if stored(t, late, observe) {
		t.Fatal("non-canary sub-master got the observe version")
	}

	yes := true
	if _, err := com.m.UpdatePeer(ctx, admin(), late.cfg.MasterID, PeerChange{Canary: &yes}); err != nil {
		t.Fatal(err)
	}
	fedWait(t, "observe version recorded for the late canary", func() bool {
		return recorded(t, com, rec.ID, late.cfg.MasterID, store.CommunityObserve)
	})
	if !stored(t, late, observe) {
		t.Fatal("late canary sub-master did not store the observe version")
	}

	clock.advance(time.Hour + time.Minute)
	if err := com.m.communityJob(ctx); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*fedNode{canary, late} {
		fedWait(t, "block at "+s.cfg.MasterID, func() bool { return s.active(hex.EncodeToString(rec.BlockID)) })
	}
}
