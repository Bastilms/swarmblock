package access

import (
	"math"
	"net/netip"
	"slices"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// recvAs files the messages of kp's key from remote and returns the outcomes.
func (f *fixture) recvAs(t *testing.T, kp *sign.KeyPair, remote string, msgs ...wire.PeerMessage) map[string]int {
	t.Helper()
	m, err := f.svc.Authorize(f.ctx, accountOf(t, f, kp), keyIDOf(t, kp))
	if err != nil {
		t.Fatal(err)
	}
	out, err := f.svc.Receive(f.ctx, m, netip.MustParseAddr(remote), wire.PeerBatch{Messages: msgs})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// aggregateOf is an aggregate of a small master with clients clients for target.
func aggregateOf(target string, clients int, now time.Time) wire.PeerMessage {
	return wire.PeerMessage{Aggregates: []wire.Aggregate{{
		Target: netip.MustParsePrefix(target), Scenario: "ssh-bruteforce", FirstSeenMs: now.UnixMilli(),
		LastSeenMs: now.UnixMilli(), Clients: clients, Count: 5,
	}}}
}

// addKey joins a second small master of the account of kp.
func (f *fixture) addKey(t *testing.T, kp *sign.KeyPair) *sign.KeyPair {
	t.Helper()
	tok, _, err := f.svc.IssueToken(f.ctx, admin, accountOf(t, f, kp))
	if err != nil {
		t.Fatal(err)
	}
	second, _ := sign.GenerateKeyPair()
	if _, err := f.join(tok, second); err != nil {
		t.Fatal(err)
	}
	return second
}

func TestSourceLimitRefusesNewTargetsButNotKnownOnes(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.NewTargetsPerHour = 2 })
	_, a := f.enroll("alice@example.com")
	for i, target := range []string{"203.0.113.41/32", "203.0.113.42/32"} {
		if out := f.recvAs(t, a, "192.0.2.10", report(t, a, newID32(10+i), target, f.now)); out[OutcomeApplied] != 1 {
			t.Fatalf("target %d within the limit: %v", i, out)
		}
	}
	if out := f.recvAs(t, a, "192.0.2.10", report(t, a, newID32(12), "203.0.113.43/32", f.now)); out[OutcomeRateLimit] != 1 {
		t.Fatalf("third new target: %v, want rate_limited", out)
	}
	if len(f.issuer.issued) != 2 {
		t.Fatalf("issued %d decisions, want 2", len(f.issuer.issued))
	}
	// A target the account already votes on is not a new target.
	if out := f.recvAs(t, a, "192.0.2.10", report(t, a, newID32(13), "203.0.113.41/32", f.now)); out[OutcomeRateLimit] != 0 {
		t.Fatalf("known target refused: %v", out)
	}
}

func TestTwoKeysOfOneAccountCountOnce(t *testing.T) {
	f := newFixture(t, nil)
	_, a := f.enroll("alice@example.com")
	b := f.addKey(t, a)
	target := "203.0.113.50/32"
	f.recvAs(t, a, "192.0.2.10", report(t, a, newID32(20), target, f.now))
	f.recvAs(t, b, "198.51.100.10", report(t, b, newID32(21), target, f.now))
	if len(f.issuer.issued) != 1 || !f.issuer.issued[0].SingleSource || f.issuer.issued[0].Access != nil {
		t.Fatalf("two keys of one account made %+v, want one single-source decision", f.issuer.issued)
	}
	// Aggregates of both keys with several clients still count the account once.
	agg := "203.0.113.51/32"
	f.recvAs(t, a, "192.0.2.10", aggregateOf(agg, 3, f.now))
	f.recvAs(t, b, "198.51.100.10", aggregateOf(agg, 2, f.now))
	if len(f.issuer.issued) != 2 || !f.issuer.issued[1].SingleSource || f.issuer.issued[1].Access != nil {
		t.Fatalf("aggregates of two keys: %+v, want one single-source decision", f.issuer.issued)
	}
}

func TestAccessMasterScoresItselfAndIgnoresReportedScore(t *testing.T) {
	f := newFixture(t, nil)
	_, a := f.enroll("alice@example.com")
	high := reportScored(t, a, newID32(30), "203.0.113.60/32", f.now, 3e38, 3e38)
	low := reportScored(t, a, newID32(31), "203.0.113.61/32", f.now, -5, -1)
	f.recvAs(t, a, "192.0.2.10", high, low)
	if len(f.issuer.issued) != 2 {
		t.Fatalf("issued %d, want 2: a reported score must not suppress or inflate", len(f.issuer.issued))
	}
	want := f.svc.cfg.InitialTrust // the weight of one account; the score is the sum of the weights
	for _, d := range f.issuer.issued {
		if math.Abs(d.Score-want) > 1e-9 || math.Abs(d.Confidence-want/(2*f.svc.cfg.TLocal)) > 1e-9 {
			t.Fatalf("score %v confidence %v, want %v and %v", d.Score, d.Confidence, want, want/(2*f.svc.cfg.TLocal))
		}
	}
}

// reportScored is report with the score and confidence a small master might send.
func reportScored(t *testing.T, kp *sign.KeyPair, id, target string, now time.Time, score, conf float64) wire.PeerMessage {
	t.Helper()
	d := wire.Decision{
		ID: id, Target: netip.MustParsePrefix(target), Action: wire.Block, Source: wire.Local, Shareable: true,
		Scenarios: []string{"ssh-bruteforce"}, Score: score, Confidence: conf,
		CreatedAtMs: now.UnixMilli(), ExpiresAtMs: now.Add(time.Hour).UnixMilli(),
	}
	s, err := kp.Sign(sign.ContextDecision, d)
	if err != nil {
		t.Fatal(err)
	}
	return wire.PeerMessage{Decision: &wire.RelayedDecision{Origin: s}}
}

func TestAccessMemberIsTrustedForNothingButItsOwnDecisions(t *testing.T) {
	f := newFixture(t, nil)
	_, a := f.enroll("alice@example.com")
	_, other := f.enroll("bob@example.org")
	// A decision that claims to come from the community is refused even when signed by the member.
	community := wire.Decision{ID: newID32(40), Target: netip.MustParsePrefix("203.0.113.70/32"), Action: wire.Block,
		Source: wire.Community, Shareable: true, Scenarios: []string{"ssh-bruteforce"},
		CreatedAtMs: f.now.UnixMilli(), ExpiresAtMs: f.now.Add(time.Hour).UnixMilli()}
	s, err := a.Sign(sign.ContextDecision, community)
	if err != nil {
		t.Fatal(err)
	}
	if out := f.recvAs(t, a, "192.0.2.10", wire.PeerMessage{Decision: &wire.RelayedDecision{Origin: s}}); out[OutcomeInvalid] != 1 {
		t.Fatalf("community decision from a member: %v", out)
	}
	// A decision signed by another account's key is refused.
	foreign := report(t, other, newID32(41), "203.0.113.71/32", f.now)
	if out := f.recvAs(t, a, "192.0.2.10", foreign); out[OutcomeDenied] != 1 {
		t.Fatalf("decision signed by a foreign key: %v", out)
	}
	// Revocations and other control messages are not accepted from a member.
	rev, err := a.Sign(sign.ContextDecision, community)
	if err != nil {
		t.Fatal(err)
	}
	if out := f.recvAs(t, a, "192.0.2.10", wire.PeerMessage{Revocation: &rev}); out["not_accepted"] != 1 {
		t.Fatalf("revocation from a member: %v", out)
	}
	if len(f.issuer.issued) != 0 || len(f.issuer.withdrawn) != 0 {
		t.Fatalf("a member changed decisions: issued %d, withdrawn %d", len(f.issuer.issued), len(f.issuer.withdrawn))
	}
}

func TestVotesLiveAsLongAsTheirDecision(t *testing.T) {
	f := newFixture(t, nil)
	_, a := f.enroll("alice@example.com")
	f.recvAs(t, a, "192.0.2.10", report(t, a, newID32(50), "203.0.113.80/32", f.now))
	if len(f.issuer.issued) != 1 {
		t.Fatal("no decision issued")
	}
	f.now = f.now.Add(f.svc.cfg.DecisionTTL / 2)
	if _, err := f.st.PruneAccess(f.ctx, f.now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if recs, _ := f.st.AccessVoteRecords(f.ctx, f.now.UnixMilli()); len(recs) != 1 {
		t.Fatalf("votes of a live decision pruned: %d records", len(recs))
	}
	f.now = f.now.Add(f.svc.cfg.DecisionTTL)
	if _, err := f.st.PruneAccess(f.ctx, f.now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if recs, _ := f.st.AccessVoteRecords(f.ctx, 0); len(recs) != 0 {
		t.Fatalf("votes of an expired decision kept: %d records", len(recs))
	}
}

// Votes outlive their window while their decision lives: a later vote must not replace the votes of the decision,
// so suspending the earlier supporters still withdraws the decision.
func TestVotesOfAnEarlierWindowStayWithTheirDecision(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Window = 10 * time.Minute })
	alice, a := f.enroll("alice@example.com")
	bob, b := f.enroll("bob@example.org")
	_, c := f.enroll("carol@example.net")
	recv := func(kp *sign.KeyPair, remote string, id int) {
		t.Helper()
		m, err := f.svc.Authorize(f.ctx, accountOf(t, f, kp), keyIDOf(t, kp))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.Receive(f.ctx, m, netip.MustParseAddr(remote),
			wire.PeerBatch{Messages: []wire.PeerMessage{report(t, kp, newID32(id), "203.0.113.40/32", f.now)}}); err != nil {
			t.Fatal(err)
		}
	}
	recv(a, "192.0.2.10", 40)
	recv(b, "198.51.100.10", 41) // quorum of alice and bob
	if len(f.issuer.issued) != 2 {
		t.Fatalf("issued %d decisions, want 2", len(f.issuer.issued))
	}
	quorum := f.issuer.issued[1].ID
	// The window of the first votes passes; the decision lives on.
	f.now = f.now.Add(30 * time.Minute)
	f.svc.Maintain()
	recv(c, "203.0.113.10", 42) // a later vote refreshes the records of the target
	if err := f.svc.Suspend(f.ctx, admin, alice.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Suspend(f.ctx, admin, bob.ID); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(f.issuer.withdrawn, quorum) {
		t.Fatalf("quorum decision survives without its supporters: withdrawn %v", f.issuer.withdrawn)
	}
}
