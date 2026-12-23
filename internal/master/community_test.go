package master

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/community"
	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// newCommunityNode starts a community master on the test clock: its [community] section is enabled before it is
// opened, so the core is built with the configuration.
func newCommunityNode(t *testing.T, id string) (*fedNode, *recvClock) {
	t.Helper()
	return newCommunityNodeEP(t, id, false)
}

// newCommunityNodeEP is newCommunityNode with a peer endpoint when endpoint is set: the sub-masters then dial it.
func newCommunityNodeEP(t *testing.T, id string, endpoint bool) (*fedNode, *recvClock) {
	t.Helper()
	cfg := DefaultConfig()
	cfg.MasterID = id
	cfg.OperatorID = "op-" + id
	cfg.DataDir = filepath.Join(t.TempDir(), "data")
	cfg.Community.Enabled = true
	n := &fedNode{t: t, cfg: cfg}
	if endpoint {
		ln := listenLoopback(t)
		n.addr = ln.Addr().String()
		n.cfg.PeerEndpoint = n.addr
		ln.Close()
	}
	if err := Init(context.Background(), n.cfg, []byte(fedPass)); err != nil {
		t.Fatal(err)
	}
	n.open()
	c := &recvClock{t: recvBase}
	n.m.clock = c.Now
	pol := scoring.DefaultPolicy()
	pol.Peer.KPeer = 1
	if err := n.m.CreateZone(context.Background(), admin(), "zone1", pol); err != nil {
		t.Fatal(err)
	}
	return n, c
}

// addSubmaster makes com pin sub as a downstream sub-master that applies what it receives and that com sends to.
func addSubmaster(t *testing.T, com, sub *fedNode, canary bool) {
	t.Helper()
	raw := sub.offer()
	_, prints, err := PreviewPeerOffer(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, err = com.m.AddPeer(context.Background(), admin(), raw, prints, PeerSpec{
		Role: RoleDownstreamSubmaster, Canary: canary, Receive: "apply", SendEnabled: true, TrustLevel: "trusted",
		Trust: 1, AcceptPolicy: recvAccept, ForwardPolicy: "{}",
	})
	if err != nil {
		t.Fatal(err)
	}
}

// contributeFrom makes sub send a block of target to com as an own decision. The TTL is a day, longer than the
// canary period of the tests, so that a decision is still live when it is promoted.
func contributeFrom(t *testing.T, com, sub *fedNode, target string) error {
	t.Helper()
	d := blockDecision(t, sub, com.m.Now(), target)
	d.ExpiresAtMs = d.CreatedAtMs + (24 * time.Hour).Milliseconds()
	return deliver(com, sub.cfg.MasterID, decMsg(signedDecision(t, sub, d)))
}

func activeCommunity(t *testing.T, com *fedNode) []store.CommunityDecision {
	t.Helper()
	ds, err := com.m.st.ActiveCommunityDecisions(context.Background(), com.m.Now())
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

// Step 1: an unsafe [community] section is refused at start; the defaults are those of the core.
func TestCommunityConfigRefusesUnsafe(t *testing.T) {
	enable := func(c CommunityConfig) CommunityConfig { c.Enabled = true; return c }
	cases := map[string]CommunityConfig{
		"one operator forms a quorum": func() CommunityConfig { c := defaultCommunityConfig(); c.K = 1; return enable(c) }(),
		"dispute by one operator":     func() CommunityConfig { c := defaultCommunityConfig(); c.KDispute = 1; return enable(c) }(),
		"single vote reaches T":       func() CommunityConfig { c := defaultCommunityConfig(); c.MaxWeightPerVote = 1; return enable(c) }(),
		"canary shorter than 10 min": func() CommunityConfig {
			c := defaultCommunityConfig()
			c.CanaryPeriod = Duration(time.Minute)
			return enable(c)
		}(),
	}
	for name, c := range cases {
		if err := c.Validate(); err == nil {
			t.Errorf("%s: config accepted", name)
		}
	}
	disabled := defaultCommunityConfig()
	disabled.K = 1
	if err := disabled.Validate(); err != nil {
		t.Errorf("disabled section is checked: %v", err)
	}
	if err := enable(defaultCommunityConfig()).Validate(); err != nil {
		t.Errorf("defaults refused: %v", err)
	}
}

func TestCommunityDefaultsMatchCore(t *testing.T) {
	if got, want := defaultCommunityConfig().core(), community.DefaultConfig(); !reflect.DeepEqual(got, want) {
		t.Fatalf("defaults differ from community.DefaultConfig:\n got %+v\nwant %+v", got, want)
	}
}

// Step 2: three independent sub-masters make a canary decision; a protected target is never collected.
func TestCommunityThreeSubmastersMakeCanary(t *testing.T) {
	com, _ := newCommunityNode(t, "com-a")
	subs := []*fedNode{newFedNode(t, "sub-a", false), newFedNode(t, "sub-b", false), newFedNode(t, "sub-c", false)}
	for _, s := range subs {
		addSubmaster(t, com, s, false)
	}
	const target = "45.33.32.0/24"
	for _, s := range subs[:2] {
		if err := contributeFrom(t, com, s, target); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(activeCommunity(t, com)); n != 0 {
		t.Fatalf("two submasters made %d decisions, want none", n)
	}
	if err := contributeFrom(t, com, subs[2], target); err != nil {
		t.Fatal(err)
	}
	ds := activeCommunity(t, com)
	if len(ds) != 1 || ds[0].State != store.CommunityCanary {
		t.Fatalf("active community decisions = %+v, want one canary", ds)
	}
}

func TestCommunityNeverCollectsProtectedTarget(t *testing.T) {
	com, _ := newCommunityNode(t, "com-b")
	subs := []*fedNode{newFedNode(t, "sub-d", false), newFedNode(t, "sub-e", false), newFedNode(t, "sub-f", false)}
	for _, s := range subs {
		addSubmaster(t, com, s, false)
		// 10.0.0.0/8 is in the built-in never-block set (ADR-0016): the contribution is refused, not collected.
		if err := contributeFrom(t, com, s, "10.1.2.0/24"); err != nil {
			t.Fatal(err)
		}
	}
	if ds := activeCommunity(t, com); len(ds) != 0 {
		t.Fatalf("protected target became %d community decisions", len(ds))
	}
	if c := com.m.com.Candidates(); len(c) != 0 {
		t.Fatalf("protected target is a candidate: %+v", c)
	}
}

// batchFor returns the community messages that the next exchange with the sub-master would carry: the sub-master
// polls with the position it acknowledged last (accepted).
func batchFor(t *testing.T, com *fedNode, sub string) []wire.PeerMessage {
	t.Helper()
	ctx := context.Background()
	p, err := com.m.st.Peer(ctx, sub)
	if err != nil {
		t.Fatal(err)
	}
	b, err := com.m.peerBatch(ctx, p, com.acks[sub], nil)
	if err != nil {
		t.Fatal(err)
	}
	return b.Messages
}

// accepted is the sub-master's poll after it processed the batches so far: it acknowledges the outbox up to its head,
// which is what the real exchange does with the position of the last batch (see federation_net.go).
func accepted(t *testing.T, com *fedNode, sub string) {
	t.Helper()
	ctx := context.Background()
	head, err := com.m.st.OutboxHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := com.m.st.RecordCommunityAck(ctx, sub, head, com.m.Now()); err != nil {
		t.Fatal(err)
	}
	if com.acks == nil {
		com.acks = map[string]int64{}
	}
	com.acks[sub] = head
}

// restart closes the community master and opens it again on the same data, on the same clock.
func restart(t *testing.T, com *fedNode, clock *recvClock) {
	t.Helper()
	if err := com.m.Close(); err != nil {
		t.Fatal(err)
	}
	com.open()
	com.m.clock = clock.Now
}

// decisionIDs returns the wire IDs of the community decision messages in msgs.
func decisionIDs(msgs []wire.PeerMessage) []string {
	var out []string
	for _, m := range msgs {
		if m.Decision == nil {
			continue
		}
		var d wire.Decision
		if err := json.Unmarshal(m.Decision.Origin.Payload, &d); err == nil {
			out = append(out, d.ID)
		}
	}
	return out
}

// contributeThree makes a canary decision for target from three independent sub-masters (the first is the canary).
func contributeThree(t *testing.T, com *fedNode, subs []*fedNode, target string) store.CommunityDecision {
	t.Helper()
	for _, s := range subs {
		if err := contributeFrom(t, com, s, target); err != nil {
			t.Fatal(err)
		}
	}
	ds := activeCommunity(t, com)
	if len(ds) != 1 {
		t.Fatalf("active community decisions = %d, want 1", len(ds))
	}
	return ds[0]
}

func newSubmasters(t *testing.T, names ...string) []*fedNode {
	t.Helper()
	var out []*fedNode
	for _, n := range names {
		out = append(out, newFedNode(t, n, false))
	}
	return out
}

// Step 5: the canary goes to the canary sub-master only; after the observation period the block goes to all.
func TestCommunityCanaryThenBlockReachesSubmasters(t *testing.T) {
	com, clock := newCommunityNode(t, "com-d")
	subs := newSubmasters(t, "sub-g", "sub-h", "sub-i")
	for i, s := range subs {
		addSubmaster(t, com, s, i == 0)
	}
	rec := contributeThree(t, com, subs, "45.33.32.0/24")

	if got := decisionIDs(batchFor(t, com, "sub-h")); len(got) != 0 {
		t.Fatalf("non-canary sub-master got the canary: %v", got)
	}
	observe := batchFor(t, com, "sub-g")
	if got := decisionIDs(observe); len(got) != 1 || got[0] != hex.EncodeToString(rec.ObserveID) {
		t.Fatalf("canary sub-master batch = %v, want the observe version", got)
	}
	accepted(t, com, "sub-g")

	clock.t = clock.t.Add(time.Hour + time.Minute)
	if err := com.m.communityJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, s := range subs {
		got := decisionIDs(batchFor(t, com, s.cfg.MasterID))
		if len(got) != 1 || got[0] != hex.EncodeToString(rec.BlockID) {
			t.Fatalf("%s batch after promotion = %v, want the block version", s.cfg.MasterID, got)
		}
	}
}

// Step 5: a restart between the accepted batch and the recording loses nothing: the version is sent again, and
// once recorded it is not sent again.
func TestCommunityRestartBetweenAcceptAndRecordLosesNothing(t *testing.T) {
	com, clock := newCommunityNode(t, "com-e")
	subs := newSubmasters(t, "sub-j", "sub-k", "sub-l")
	for i, s := range subs {
		addSubmaster(t, com, s, i == 0)
	}
	rec := contributeThree(t, com, subs, "45.33.32.0/24")
	want := hex.EncodeToString(rec.ObserveID)

	if got := decisionIDs(batchFor(t, com, "sub-j")); len(got) != 1 || got[0] != want {
		t.Fatalf("first batch = %v", got)
	}
	// The peer accepted it, but the master stopped before recording the delivery.
	restart(t, com, clock)
	if got := decisionIDs(batchFor(t, com, "sub-j")); len(got) != 1 || got[0] != want {
		t.Fatalf("after restart the observe version is not sent again: %v", got)
	}
	accepted(t, com, "sub-j")
	restart(t, com, clock)
	if got := decisionIDs(batchFor(t, com, "sub-j")); len(got) != 0 {
		t.Fatalf("recorded delivery is sent again after restart: %v", got)
	}
}

// Step 5/6: a removed sub-master's votes are gone; the remaining ones count alone.
func TestCommunityRemovedSubmasterVotesAreGone(t *testing.T) {
	com, _ := newCommunityNode(t, "com-f")
	subs := newSubmasters(t, "sub-m", "sub-n", "sub-o")
	for _, s := range subs {
		addSubmaster(t, com, s, false)
	}
	const target = "45.33.32.0/24"
	for _, s := range subs[:2] {
		if err := contributeFrom(t, com, s, target); err != nil {
			t.Fatal(err)
		}
	}
	if err := com.m.RemovePeer(context.Background(), admin(), "sub-m", false); err != nil {
		t.Fatal(err)
	}
	if c := com.m.com.Candidates(); len(c) != 1 || c[0].Voters != 1 {
		t.Fatalf("candidates after removing a sub-master = %+v, want one voter left", c)
	}
	if err := contributeFrom(t, com, subs[2], target); err != nil {
		t.Fatal(err)
	}
	if ds := activeCommunity(t, com); len(ds) != 0 {
		t.Fatalf("two votes reached the quorum of three after a removal: %d decisions", len(ds))
	}
}

// distributedDecision makes a decision for target and promotes it: the first sub-master is the canary, and every
// sub-master has received the block version.
func distributedDecision(t *testing.T, com *fedNode, clock *recvClock, subs []*fedNode, target string) store.CommunityDecision {
	t.Helper()
	rec := contributeThree(t, com, subs, target)
	accepted(t, com, subs[0].cfg.MasterID)
	clock.t = clock.t.Add(time.Hour + time.Minute)
	if err := com.m.communityJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, s := range subs {
		accepted(t, com, s.cfg.MasterID)
	}
	out, err := com.m.st.CommunityDecision(context.Background(), rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if out.State != store.CommunityDistributed {
		t.Fatalf("decision state = %s, want distributed", out.State)
	}
	return out
}

// disputeFrom sends a manual (or automatic) dispute of the block version of rec from the sub-master to com.
func disputeFrom(t *testing.T, com, sub *fedNode, rec store.CommunityDecision, automatic bool) {
	t.Helper()
	signed, err := sub.m.keys.Sign(sign.ContextDispute, wire.Dispute{Target: rec.Target,
		DecisionID: hex.EncodeToString(rec.BlockID), Reason: "false positive", ObservedMs: com.m.Now(),
		Origin: sub.cfg.MasterID, Automatic: automatic})
	if err != nil {
		t.Fatal(err)
	}
	if err := deliver(com, sub.cfg.MasterID, wire.PeerMessage{Dispute: &signed}); err != nil {
		t.Fatal(err)
	}
}

// Step 6: one manual dispute pauses the decision; it stays active and is not sent while paused.
func TestCommunityManualDisputePausesDecision(t *testing.T) {
	com, clock := newCommunityNode(t, "com-g")
	subs := newSubmasters(t, "sub-p", "sub-q", "sub-r")
	for i, s := range subs {
		addSubmaster(t, com, s, i == 0)
	}
	rec := distributedDecision(t, com, clock, subs, "45.33.32.0/24")
	disputeFrom(t, com, subs[1], rec, false)

	got, err := com.m.st.CommunityDecision(context.Background(), rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PausedUntilMs <= com.m.Now() || got.WithdrawnAtMs != 0 {
		t.Fatalf("after one dispute: paused until %d, withdrawn at %d; want paused and active", got.PausedUntilMs, got.WithdrawnAtMs)
	}
	if n := len(batchFor(t, com, "sub-p")); n != 0 {
		t.Fatalf("paused decision sent %d messages", n)
	}
}

// Step 6: a dispute quorum withdraws the decision; the revocations reach every sub-master that received it, also
// after a restart, and a delivered revocation is not sent again.
func TestCommunityDisputeQuorumRevocationSurvivesRestart(t *testing.T) {
	com, clock := newCommunityNode(t, "com-h")
	subs := newSubmasters(t, "sub-s", "sub-u", "sub-v")
	for i, s := range subs {
		addSubmaster(t, com, s, i == 0)
	}
	rec := distributedDecision(t, com, clock, subs, "45.33.32.0/24")
	for _, s := range subs {
		disputeFrom(t, com, s, rec, false)
	}
	if ds := activeCommunity(t, com); len(ds) != 0 {
		t.Fatalf("dispute quorum left %d active decisions", len(ds))
	}
	restart(t, com, clock)
	for _, s := range subs {
		if n := len(batchFor(t, com, s.cfg.MasterID)); n != 2 {
			t.Fatalf("%s: %d revocations after restart, want 2 (observe and block)", s.cfg.MasterID, n)
		}
	}
	accepted(t, com, "sub-s")
	if n := len(batchFor(t, com, "sub-s")); n != 0 {
		t.Fatalf("delivered revocation is sent again: %d", n)
	}
	if n := len(batchFor(t, com, "sub-u")); n != 2 {
		t.Fatalf("sub-u no longer gets its revocations: %d", n)
	}
}

// Step 9: an administrator withdraws a community decision; the request is audited with the actor, the withdrawal and
// its revocations are stored, and a second withdrawal is a conflict. An operator may not withdraw.
func TestCommunityWithdrawByAdministratorIsAudited(t *testing.T) {
	ctx := context.Background()
	com, _ := newCommunityNode(t, "com-adm")
	subs := newSubmasters(t, "sub-adm-a", "sub-adm-b", "sub-adm-c")
	for _, s := range subs {
		addSubmaster(t, com, s, false)
	}
	rec := contributeThree(t, com, subs, "45.33.32.0/24")

	if err := com.m.WithdrawCommunity(ctx, operator(), rec.ObserveID, "test"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator withdrawal = %v, want forbidden", err)
	}
	if err := com.m.WithdrawCommunity(ctx, admin(), rec.ObserveID, "false positive"); err != nil {
		t.Fatal(err)
	}
	if ds := activeCommunity(t, com); len(ds) != 0 {
		t.Fatalf("withdrawn decision is still active: %d", len(ds))
	}
	if err := com.m.WithdrawCommunity(ctx, admin(), rec.ObserveID, "again"); !errors.Is(err, ErrConflict) {
		t.Fatalf("second withdrawal = %v, want conflict", err)
	}
	audits, err := com.m.st.AuditEvents(ctx, store.AuditFilter{Action: "community.withdraw_requested"}, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(audits) == 0 || audits[0].Actor != admin().Name {
		t.Fatalf("withdrawal not audited with the administrator: %+v", audits)
	}
	v, err := com.m.CommunityStatus(ctx, admin())
	if err != nil {
		t.Fatal(err)
	}
	if !v.Enabled || len(v.Decisions) != 0 {
		t.Fatalf("status after withdrawal = %+v", v)
	}
}

// Step 5: a full resync carries the community decisions too: the canary to the canary sub-master, the block to all,
// in pages that end with the zone decisions. The run covers every decision the sub-master must hold.
func TestCommunityResyncCarriesCommunityDecisions(t *testing.T) {
	ctx := context.Background()
	com, clock := newCommunityNode(t, "com-rs")
	subs := newSubmasters(t, "sub-rs-a", "sub-rs-b", "sub-rs-c")
	for i, s := range subs {
		addSubmaster(t, com, s, i == 0)
	}
	rec := distributedDecision(t, com, clock, subs, "45.33.32.0/24")
	p, err := com.m.st.Peer(ctx, "sub-rs-b")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	req := &wire.Resync{}
	for i := 0; i < 10; i++ {
		b, err := com.m.peerBatch(ctx, p, 0, req)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, decisionIDs(b.Messages)...)
		if b.Resync == nil || b.Resync.End {
			break
		}
		req = &wire.Resync{Run: b.Resync.Run}
	}
	if len(got) != 1 || got[0] != hex.EncodeToString(rec.BlockID) {
		t.Fatalf("resync to sub-rs-b carried %v, want the block version once", got)
	}
}

// Step 3: the reasons of the community protection follow the reference; a target that no list covers is not protected.
func TestCommunityProtectReasons(t *testing.T) {
	com, _ := newCommunityNode(t, "com-pr")
	ctx := context.Background()
	if err := com.m.SetPeerAddrs(ctx, []netip.Prefix{netip.MustParsePrefix("45.33.40.7/32")}); err != nil {
		t.Fatal(err)
	}
	if _, err := com.m.SetAllowlist(ctx, admin(), "global", []string{"45.33.50.0/24"}, "test"); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"10.1.2.0/24":   "never_block",
		"45.33.50.0/24": "allowlisted",
		"45.33.40.7/32": "peer",
		"45.33.60.0/24": "",
	}
	for target, want := range cases {
		if got := com.m.communityProtect(netip.MustParsePrefix(target)); got != want {
			t.Errorf("protect(%s) = %q, want %q", target, got, want)
		}
	}
}

// Security: a sub-master that was changed to another role while a block was withdrawn gets the revocations of that
// block when it is a downstream sub-master again. As a plain peer it polled past the broadcast, so only the targeted
// revocations can reach it.
func TestSubmasterChangedBackGetsMissedRevocation(t *testing.T) {
	ctx := context.Background()
	com, clock := newCommunityNode(t, "com-r5")
	subs := newSubmasters(t, "sub-r5-a", "sub-r5-b", "sub-r5-c")
	for i, s := range subs {
		addSubmaster(t, com, s, i == 0) // the first one is the canary that observes the decision
	}
	rec := distributedDecision(t, com, clock, subs, "45.33.32.0/24")
	back := subs[0].cfg.MasterID
	role, canary := RolePeer, false
	if _, err := com.m.UpdatePeer(ctx, admin(), back, PeerChange{Role: &role, Canary: &canary}); err != nil {
		t.Fatal(err)
	}
	if err := com.m.WithdrawCommunity(ctx, admin(), rec.ObserveID, "test"); err != nil {
		t.Fatal(err)
	}
	accepted(t, com, back)
	down := RoleDownstreamSubmaster
	if _, err := com.m.UpdatePeer(ctx, admin(), back, PeerChange{Role: &down}); err != nil {
		t.Fatal(err)
	}
	if n := revocationCount(batchFor(t, com, back)); n != 2 {
		t.Fatalf("revocations after the change back = %d, want 2 (observe and block)", n)
	}
}
