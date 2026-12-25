package access

import (
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/sign"
)

// Votes of two accounts for one target, one after the other, as the members of an access master report them.
// alice and bob are trusted members; the target is the same in every test.
const windowTarget = "203.0.113.50/32"

// quorumAt makes alice and bob report windowTarget at the current time, alice first.
func quorumAt(t *testing.T, f *fixture, alice, bob *sign.KeyPair, id int) (map[string]int, map[string]int) {
	t.Helper()
	first := f.recvAs(t, alice, "192.0.2.10", report(t, alice, newID32(id), windowTarget, f.now))
	second := f.recvAs(t, bob, "198.51.100.10", report(t, bob, newID32(id+1), windowTarget, f.now))
	return first, second
}

// Within one window of its issue a decision covers further votes of its target: nothing new goes out.
func TestVoteWithinWindowIsCoveredByIssuedDecision(t *testing.T) {
	f := newFixture(t, nil)
	_, alice := f.enroll("alice@example.com")
	_, bob := f.enroll("bob@example.org")
	quorumAt(t, f, alice, bob, 60)
	if len(f.issuer.issued) != 2 {
		t.Fatalf("issued %d decisions, want 2 (single, then quorum)", len(f.issuer.issued))
	}
	f.now = f.now.Add(f.svc.cfg.Window / 2)
	out := f.recvAs(t, alice, "192.0.2.10", report(t, alice, newID32(62), windowTarget, f.now))
	if out[OutcomeCovered] != 1 {
		t.Fatalf("vote within the window: outcomes %v, want covered", out)
	}
	if len(f.issuer.issued) != 2 {
		t.Fatalf("a covered vote issued a decision: %d issued", len(f.issuer.issued))
	}
}

// After one window the decision still lives, but the community master no longer counts the votes behind it. A
// continuing attack must renew the decision, so a vote after the window issues a fresh one.
func TestVoteAfterWindowIssuesFreshDecisionWhileFirstLives(t *testing.T) {
	f := newFixture(t, nil)
	_, alice := f.enroll("alice@example.com")
	_, bob := f.enroll("bob@example.org")
	quorumAt(t, f, alice, bob, 70)
	first := f.issuer.issued[1].ID
	f.now = f.now.Add(f.svc.cfg.Window + time.Minute)
	f.svc.Maintain()
	quorumAt(t, f, alice, bob, 72)
	if len(f.issuer.issued) != 4 {
		t.Fatalf("issued %d decisions, want 4: the first two and a fresh single and quorum decision", len(f.issuer.issued))
	}
	if fresh := f.issuer.issued[3]; fresh.SingleSource || fresh.Access == nil || fresh.Access.Accounts != 2 {
		t.Fatalf("fresh decision = %+v, want a quorum decision", fresh)
	}
	for _, id := range f.issuer.withdrawn {
		if id == first {
			t.Fatal("the first decision was withdrawn although nothing withdrew it")
		}
	}
	if recs, _ := f.st.AccessVoteRecords(f.ctx, f.now.UnixMilli()); len(recs) < 2 {
		t.Fatalf("live decisions with vote records: %d, want the first and the fresh ones", len(recs))
	}
}

// A barred account withdraws every live decision that rests on its votes, including a fresh one issued after the
// first window.
func TestBarredAccountWithdrawsEveryLiveDecisionOfItsVotes(t *testing.T) {
	f := newFixture(t, nil)
	acct, alice := f.enroll("alice@example.com")
	_, bob := f.enroll("bob@example.org")
	quorumAt(t, f, alice, bob, 80)
	f.now = f.now.Add(f.svc.cfg.Window + time.Minute)
	f.svc.Maintain()
	quorumAt(t, f, alice, bob, 82)
	if len(f.issuer.issued) != 4 {
		t.Fatalf("issued %d decisions, want 4", len(f.issuer.issued))
	}
	if err := f.svc.Suspend(f.ctx, admin, acct.ID); err != nil {
		t.Fatal(err)
	}
	if len(f.issuer.withdrawn) != 4 {
		t.Fatalf("withdrawn %v, want all four decisions that rest on alice", f.issuer.withdrawn)
	}
	if _, ok := f.svc.issued[netip.MustParsePrefix(windowTarget)]; ok {
		t.Fatal("marker of a withdrawn decision kept")
	}
}
