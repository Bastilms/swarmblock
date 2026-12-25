package master

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/access"
	"git.ar21.de/sebleh/swarmblock/internal/community"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// The tests in this file run with the default configuration of every component. The state they seed is only what
// an earlier life of the zone would have left: the trust of clients and accounts, their approval, the peers and
// their trust, and the clock. No lifetime, period or quorum is changed, so a default that is too short for the
// flow shows up as a failure here, as it did in production.

// defaultAttacker is the address that the client signals report. It is public, so no protection applies.
const defaultAttacker = "45.33.32.10"

// newDefaultNode starts a master with DefaultConfig and the default zone policy on the shared clock. Unlike
// newFedNode and newCommunityNode it keeps KPeer at its default.
func newDefaultNode(t *testing.T, id string, community bool, clock *recvClock) *fedNode {
	t.Helper()
	cfg := DefaultConfig()
	cfg.MasterID = id
	cfg.OperatorID = "op-" + id
	cfg.DataDir = filepath.Join(t.TempDir(), "data")
	cfg.Community.Enabled = community
	n := &fedNode{t: t, cfg: cfg}
	if err := Init(context.Background(), n.cfg, []byte(fedPass)); err != nil {
		t.Fatal(err)
	}
	n.open()
	n.m.clock = clock.Now
	if err := n.m.CreateZone(context.Background(), admin(), "zone1", scoring.DefaultPolicy()); err != nil {
		t.Fatal(err)
	}
	return n
}

// enrollReporters enrolls n clients of zone1 on sub through its enrollment handler (the real join path, without
// TLS) and approves them with the trust they earned earlier. Five approved clients are what the default key tiers
// need before a block is shareable (k >= 2); the zone is otherwise fresh.
func enrollReporters(t *testing.T, sub *fedNode, n int) []caller {
	t.Helper()
	ctx := context.Background()
	addrs := []string{"198.51.100.1", "203.0.113.1", "192.0.9.1", "91.198.174.1", "185.1.20.1"}
	if n > len(addrs) {
		t.Fatal("too many reporters")
	}
	trust := 0.9
	var out []caller
	for i := 0; i < n; i++ {
		token, err := sub.m.CreateEnrollmentToken(ctx, operator(), "zone1", store.KindClient, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		csrKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		csr, err := pki.NewCSR(csrKey)
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(wire.EnrollRequest{Token: token, CSR: csr})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, wire.PathEnroll, bytes.NewReader(body))
		// The enrollment is rate limited per address: each client comes from its own network.
		req.RemoteAddr = fmt.Sprintf("100.64.%d.1:443", i+1)
		rec := httptest.NewRecorder()
		sub.m.EnrollHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("enroll: status %d", rec.Code)
		}
		var er wire.EnrollResponse
		if err := json.NewDecoder(rec.Body).Decode(&er); err != nil {
			t.Fatal(err)
		}
		if _, err := sub.m.ApproveClient(ctx, operator(), "zone1", er.ID, nil, &trust); err != nil {
			t.Fatal(err)
		}
		out = append(out, caller{zone: "zone1", id: er.ID, kind: store.KindClient, client: store.Client{Trust: trust},
			addr: netip.MustParseAddr(addrs[i])})
	}
	return out
}

// formLocalBlock makes sub form its first local block of defaultAttacker from the reporters through the real
// signal path (processBatch, scoring, issueDecisions). Two rounds, each more than the minimum span apart.
func formLocalBlock(t *testing.T, sub *fedNode, clock *recvClock) {
	t.Helper()
	ctx := context.Background()
	ip := netip.MustParseAddr(defaultAttacker)
	clients := enrollReporters(t, sub, 5)
	span := time.Duration(scoring.DefaultPolicy().MinSpanSecs)*time.Second + time.Minute
	seq := 0
	for round := 0; round < 2; round++ {
		for _, c := range clients {
			var sigs []wire.Signal
			for k := 0; k < 2; k++ {
				seq++
				sigs = append(sigs, wire.Signal{ID: fmt.Sprintf("%032x", seq), IP: ip, Scenario: "ssh-bruteforce",
					ObservedAtMs: sub.m.Now()})
			}
			b := wire.SignalBatch{ID: fmt.Sprintf("%032x", 1<<40+seq), SentAtMs: sub.m.Now(), Signals: sigs}
			if _, err := sub.m.processBatch(ctx, c, b); err != nil {
				t.Fatal(err)
			}
		}
		clock.t = clock.t.Add(span)
	}
	ds, err := sub.m.activeDecisions(ctx, "zone1", wire.Block)
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 1 {
		t.Fatalf("%s formed %d local blocks, want 1", sub.cfg.MasterID, len(ds))
	}
}

// sendBatch is the send path of from towards to: the batch that from's peer loop would send, built from its outbox,
// delivered to the receive path of to.
func sendBatch(t *testing.T, from, to *fedNode) {
	t.Helper()
	ctx := context.Background()
	p, err := from.m.st.Peer(ctx, to.cfg.MasterID)
	if err != nil {
		t.Fatal(err)
	}
	b, err := from.m.peerBatch(ctx, p, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := deliver(to, from.cfg.MasterID, b.Messages...); err != nil {
		t.Fatalf("%s -> %s: %v", from.cfg.MasterID, to.cfg.MasterID, err)
	}
}

// decisionsIn returns the decisions of the community messages in msgs.
func decisionsIn(msgs []wire.PeerMessage) []wire.Decision {
	var out []wire.Decision
	for _, m := range msgs {
		if m.Decision == nil {
			continue
		}
		var d wire.Decision
		if err := json.Unmarshal(m.Decision.Origin.Payload, &d); err == nil {
			out = append(out, d)
		}
	}
	return out
}

// Test (a): three independent sub-masters form first local blocks of the same address. Their decisions reach the
// community master over the federation send and receive path; the first is the canary. After the default canary
// period and the canary's confirmation the block is promoted, and every sub-master gets it with remaining life.
//
// Seeded state: each sub-master has five approved clients with trust 0.9, which the trust earned earlier stands for
// (a fresh zone blocks nothing). Five active clients are what the default key tiers need before a block is shareable
// (k >= 2), so without them no decision would leave the sub-master. The sub-masters are pinned as peers with trust 1,
// the first one as canary. Everything else is the default configuration; the clock moves only by the canary period.
func TestCommunityDefaultsAcceptFirstBlocks(t *testing.T) {
	ctx := context.Background()
	clock := &recvClock{t: recvBase}
	com := newDefaultNode(t, "com-first", true, clock)
	subs := []*fedNode{
		newDefaultNode(t, "sub-first-a", false, clock),
		newDefaultNode(t, "sub-first-b", false, clock),
		newDefaultNode(t, "sub-first-c", false, clock),
	}
	for i, s := range subs {
		addSubmaster(t, com, s, i == 0)
		s.peer(com, "none", "{}")
	}
	for _, s := range subs {
		formLocalBlock(t, s, clock)
		sendBatch(t, s, com)
	}
	ds := activeCommunity(t, com)
	if len(ds) != 1 || ds[0].State != store.CommunityCanary {
		t.Fatalf("active community decisions = %+v, want one canary", ds)
	}
	rec := ds[0]

	canary := subs[0].cfg.MasterID
	if got := decisionIDs(batchFor(t, com, canary)); len(got) != 1 || got[0] != hex.EncodeToString(rec.ObserveID) {
		t.Fatalf("canary batch = %v, want the observe version", got)
	}
	accepted(t, com, canary)

	canaryPeriod := time.Duration(defaultCommunityConfig().CanaryPeriod)
	clock.t = clock.t.Add(canaryPeriod)
	if err := com.m.communityJob(ctx); err != nil {
		t.Fatal(err)
	}
	for _, s := range subs {
		var block *wire.Decision
		for _, d := range decisionsIn(batchFor(t, com, s.cfg.MasterID)) {
			if d.ID == hex.EncodeToString(rec.BlockID) {
				block = &d
			}
		}
		if block == nil {
			t.Fatalf("%s did not receive the block version after the canary period", s.cfg.MasterID)
		}
		if left := time.UnixMilli(block.ExpiresAtMs).Sub(time.UnixMilli(com.m.Now())); left <= canaryPeriod {
			t.Fatalf("%s received a block with %v left, want more than the canary period %v", s.cfg.MasterID, left, canaryPeriod)
		}
	}
}

// accessMember is an account of the access master with the key it votes with.
type accessMember struct {
	acct  store.AccessAccount
	kp    *sign.KeyPair
	addr  string
	keyID []byte
}

// startAccessMaster runs acc as a real access master (enrollment listener on loopback, the test's community key
// pinned) and joins two accounts whose trust is what they earned earlier. The clock moves past their waiting period.
func startAccessMaster(t *testing.T, com, acc *fedNode, clock *recvClock) (*access.Service, []accessMember) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ln := listenLoopback(t)
	ks, err := pki.NewFileKeyStore(filepath.Join(t.TempDir(), "keys"), []byte("test passphrase, long enough"))
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "community.pub")
	if err := os.WriteFile(keyFile, com.m.keys.Public().Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	a, err := acc.m.StartAccess(ctx, ks, AccessConfig{Enabled: true, Endpoint: fmt.Sprintf("localhost:%d", port),
		ClientEndpoint: "localhost:1", CommunityID: "c1", CommunityKeyFile: keyFile})
	if err != nil {
		t.Fatal(err)
	}
	if err := acc.m.IssueServerCert(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = acc.m.ServeEnroll(ctx, ln) }()
	a.Service.SetClock(clock.Now)

	var members []accessMember
	for i, login := range []string{"alice@example.com", "bob@example.com"} {
		acct, err := a.Service.CreateAccount(ctx, accessAdmin, login, false)
		if err != nil {
			t.Fatal(err)
		}
		tok, _, err := a.Service.IssueToken(ctx, accessAdmin, acct.ID)
		if err != nil {
			t.Fatal(err)
		}
		kp, err := sign.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		csrKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := access.Join(ctx, tok, kp, csrKey); err != nil {
			t.Fatalf("join: %v", err)
		}
		if err := acc.m.st.SetAccessTrust(ctx, acct.ID, 0.9); err != nil {
			t.Fatal(err)
		}
		keyID, err := hex.DecodeString(kp.Public().KeyID())
		if err != nil {
			t.Fatal(err)
		}
		members = append(members, accessMember{acct: acct, kp: kp, addr: fmt.Sprintf("198.51.100.%d", 10+i), keyID: keyID})
	}
	// A new key has minimal weight until its waiting period ends; the clock moves past it.
	clock.t = clock.t.Add(access.DefaultConfig().KeyGrace)
	return a.Service, members
}

// accessVote has each member report target once, in order, and returns the outcomes of each report.
func accessVote(t *testing.T, svc *access.Service, members []accessMember, target string, clock *recvClock) []map[string]int {
	t.Helper()
	ctx := context.Background()
	var outs []map[string]int
	for _, mb := range members {
		m, err := svc.Authorize(ctx, mb.acct.ID, mb.keyID)
		if err != nil {
			t.Fatal(err)
		}
		batch := wire.PeerBatch{Messages: []wire.PeerMessage{memberReport(t, mb.kp, target, clock.Now())}}
		out, err := svc.Receive(ctx, m, netip.MustParseAddr(mb.addr), batch)
		if err != nil {
			t.Fatal(err)
		}
		outs = append(outs, out)
	}
	return outs
}

// pinAccess makes acc a downstream sub-master of com with its access zone in the accept policy, and sends what
// acc has issued.
func pinAccess(t *testing.T, com, acc *fedNode) {
	t.Helper()
	ctx := context.Background()
	raw := acc.offer()
	_, prints, err := PreviewPeerOffer(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := com.m.AddPeer(ctx, admin(), raw, prints, PeerSpec{
		Role: RoleDownstreamSubmaster, Receive: "apply", SendEnabled: true, TrustLevel: "trusted", Trust: 1,
		AcceptPolicy: `{"scenarios":["ssh-bruteforce"],"target_zones":["access"]}`, ForwardPolicy: "{}",
	}); err != nil {
		t.Fatal(err)
	}
	acc.peer(com, "none", "{}")
	sendBatch(t, acc, com)
}

// Test (b): an access master issues a decision from the votes of two of its accounts through the real vote path.
// Its decision reaches the community master, where it counts as a vote of its operator; two sub-masters with their
// own first local blocks of the same address make the quorum.
//
// Seeded state: two accounts that joined through the real join path, with trust 0.9 (earned earlier); the clock moves
// past the default waiting period of a new key, so their votes carry full weight. The access master is pinned at the
// community as a downstream sub-master with trust 1 and accepts the access zone. The community key is the one the
// access master pins. Nothing else is changed from the default configuration.
func TestCommunityDefaultsAcceptAccessDecisions(t *testing.T) {
	ctx := context.Background()
	clock := &recvClock{t: recvBase}
	com := newDefaultNode(t, "com-access", true, clock)
	acc := newDefaultNode(t, "access-def", false, clock)
	svc, members := startAccessMaster(t, com, acc, clock)

	target := defaultAttacker + "/32"
	for i, out := range accessVote(t, svc, members, target, clock) {
		// The first account, trusted, already gives a single-source decision; the second one is applied as the upgrade.
		if out["applied"] != 1 {
			t.Fatalf("vote %d outcomes = %v, want the decision applied", i+1, out)
		}
	}
	issued, err := acc.m.activeDecisions(ctx, "access", wire.Block)
	if err != nil {
		t.Fatal(err)
	}
	if len(issued) == 0 {
		t.Fatal("the access master issued no decision")
	}

	pinAccess(t, com, acc)
	if v := candidateVoters(com, target); v != 1 {
		t.Fatalf("access decision counts %d votes at the community, want 1", v)
	}

	// Two sub-masters of other operators make their own first local blocks of the same address.
	for _, name := range []string{"sub-access-b", "sub-access-c"} {
		s := newDefaultNode(t, name, false, clock)
		addSubmaster(t, com, s, false)
		s.peer(com, "none", "{}")
		formLocalBlock(t, s, clock)
		sendBatch(t, s, com)
	}
	ds := activeCommunity(t, com)
	if len(ds) != 1 || ds[0].State != store.CommunityCanary {
		t.Fatalf("active community decisions = %+v, want one canary", ds)
	}
}

// The access master renews its decision once per window: the community counts a vote for one window only, so a
// decision that stays alive for four hours must not stop the renewal. Here the first access vote lapses at the
// community, two sub-masters report alone, and the renewed access vote completes the quorum. A fresh access decision
// that reaches the community while the canary is active is covered: no second decision, no trust effect.
//
// Seeded state as in test (b), with the sub-masters pinned as in test (a).
func TestCommunityDefaultsAccessVoteIsRenewed(t *testing.T) {
	ctx := context.Background()
	clock := &recvClock{t: recvBase}
	com := newDefaultNode(t, "com-renew", true, clock)
	acc := newDefaultNode(t, "access-renew", false, clock)
	svc, members := startAccessMaster(t, com, acc, clock)
	target := defaultAttacker + "/32"

	for i, out := range accessVote(t, svc, members, target, clock) {
		if out["applied"] != 1 {
			t.Fatalf("first vote %d outcomes = %v, want the decision applied", i+1, out)
		}
	}
	pinAccess(t, com, acc)
	if v := candidateVoters(com, target); v != 1 {
		t.Fatalf("access decision counts %d votes at the community, want 1", v)
	}

	// The access vote leaves the community's window after one hour; the attack goes on.
	clock.t = clock.t.Add(time.Hour + time.Minute)
	for _, name := range []string{"sub-renew-b", "sub-renew-c"} {
		s := newDefaultNode(t, name, false, clock)
		addSubmaster(t, com, s, false)
		s.peer(com, "none", "{}")
		formLocalBlock(t, s, clock)
		sendBatch(t, s, com)
	}
	if ds := activeCommunity(t, com); len(ds) != 0 {
		t.Fatalf("two sub-masters decided without the access vote: %+v", ds)
	}

	// The members still see the attack: the access master renews its decision and sends it.
	for i, out := range accessVote(t, svc, members, target, clock) {
		if out["applied"] != 1 {
			t.Fatalf("renewal vote %d outcomes = %v, want the decision applied", i+1, out)
		}
	}
	sendBatch(t, acc, com)
	ds := activeCommunity(t, com)
	if len(ds) != 1 || ds[0].State != store.CommunityCanary {
		t.Fatalf("active community decisions = %+v, want one canary", ds)
	}

	// Another fresh decision of the access master while the canary is active: covered, no second decision, no trust
	// lost by the access master.
	before, err := com.m.st.Peer(ctx, acc.cfg.MasterID)
	if err != nil {
		t.Fatal(err)
	}
	id, err := hex.DecodeString(newIDOrFail(t))
	if err != nil {
		t.Fatal(err)
	}
	res, err := com.m.com.Contribute(ctx, community.Report{
		Sender: acc.cfg.MasterID, Origin: acc.cfg.MasterID, OriginOperator: acc.cfg.OperatorID, DecisionID: id,
		Target: netip.MustParsePrefix(target), Scenarios: []string{"ssh-bruteforce"},
		ExpiresAtMs: com.m.Now() + (4 * time.Hour).Milliseconds(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != community.OutcomeCovered {
		t.Fatalf("fresh access decision outcome = %v, want covered", res.Outcome)
	}
	if after, _ := com.m.st.Peer(ctx, acc.cfg.MasterID); after.Trust != before.Trust || len(res.Trust) != 0 {
		t.Fatalf("access master trust %v -> %v, effects %v: covered must cost nothing", before.Trust, after.Trust, res.Trust)
	}
	if ds := activeCommunity(t, com); len(ds) != 1 {
		t.Fatalf("active community decisions = %d after the fresh decision, want 1", len(ds))
	}
}

// memberReport is a block decision of a small master, signed with its key, as it arrives in a batch.
func memberReport(t *testing.T, kp *sign.KeyPair, target string, now time.Time) wire.PeerMessage {
	t.Helper()
	d := wire.Decision{
		ID: newIDOrFail(t), Target: netip.MustParsePrefix(target), Action: wire.Block, Source: wire.Local,
		Shareable: true, Scenarios: []string{"ssh-bruteforce"}, CreatedAtMs: now.UnixMilli(),
		ExpiresAtMs: now.Add(time.Hour).UnixMilli(),
	}
	s, err := kp.Sign(sign.ContextDecision, d)
	if err != nil {
		t.Fatal(err)
	}
	return wire.PeerMessage{Decision: &wire.RelayedDecision{Origin: s}}
}

// candidateVoters returns the number of operators that vote for target in the community's open candidates, 0 if none.
func candidateVoters(com *fedNode, target string) int {
	for _, c := range com.m.com.Candidates() {
		if c.Target.String() == target {
			return c.Voters
		}
	}
	return 0
}
