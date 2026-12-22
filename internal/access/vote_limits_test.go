package access

import (
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// fillTarget puts one vote of account a at time at into the table for key.
func fillTarget(s *Service, key netip.Prefix, at time.Time) {
	s.votes[key] = map[string]*vote{"a": {account: "a", at: at}}
}

// At the target limit, expired targets are swept once before a new target is refused.
func TestAtTheTargetLimitExpiredTargetsAreSweptOnceBeforeRejecting(t *testing.T) {
	f := newFixture(t, nil)
	s := f.svc
	s.targetLimit = 2
	t0 := f.now
	k1, k2, k3 := netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("192.0.2.2/32"), netip.MustParsePrefix("192.0.2.3/32")
	fillTarget(s, k1, t0)
	fillTarget(s, k2, t0)
	if err := s.checkLimits(k3, "a", t0); err == nil {
		t.Fatal("new target accepted at the limit while the votes are valid")
	}
	if len(s.votes) != 2 {
		t.Fatalf("a valid vote was evicted: %d targets", len(s.votes))
	}
	if err := s.checkLimits(k3, "a", t0.Add(2*time.Hour)); err != nil {
		t.Fatalf("expired targets not swept at the limit: %v", err)
	}
	if len(s.votes) != 0 {
		t.Fatalf("expired targets kept: %d", len(s.votes))
	}
}

// The sweep at the target limit runs at most once per second.
func TestTheSweepAtTheTargetLimitIsThrottled(t *testing.T) {
	f := newFixture(t, nil)
	s := f.svc
	s.targetLimit = 2
	t0 := f.now
	k := func(i int) netip.Prefix { return netip.MustParsePrefix("192.0.2." + string(rune('0'+i)) + "/32") }
	fillTarget(s, k(1), t0)
	fillTarget(s, k(2), t0)
	if err := s.checkLimits(k(3), "a", t0.Add(2*time.Hour)); err != nil {
		t.Fatalf("first sweep: %v", err)
	}
	// Two targets that expire within the next second; the sweep just ran, so they are not swept.
	fillTarget(s, k(4), t0.Add(time.Hour))
	fillTarget(s, k(5), t0.Add(time.Hour))
	if err := s.checkLimits(k(6), "a", t0.Add(2*time.Hour+500*time.Millisecond)); err == nil {
		t.Fatal("a second sweep ran within the throttle time")
	}
	if err := s.checkLimits(k(6), "a", t0.Add(2*time.Hour+1100*time.Millisecond)); err != nil {
		t.Fatalf("no sweep after the throttle time: %v", err)
	}
}

// A vote counts only inside the window.
func TestExpiredVotesDoNotCount(t *testing.T) {
	f := newFixture(t, nil)
	s := f.svc
	key := netip.MustParsePrefix("203.0.113.9/32")
	t0 := f.now
	fillTarget(s, key, t0)
	if n := len(s.live(key, t0.Add(s.cfg.Window-time.Millisecond))); n != 1 {
		t.Fatalf("vote inside the window not counted: %d", n)
	}
	if n := len(s.live(key, t0.Add(s.cfg.Window))); n != 0 {
		t.Fatalf("expired vote counted: %d", n)
	}
}

// A barred account cannot vote, even with a member obtained before it was barred.
func TestBarredAccountCannotVoteWithAnEarlierMember(t *testing.T) {
	f := newFixture(t, nil)
	alice, a := f.enroll("alice@example.com")
	m, err := f.svc.Authorize(f.ctx, alice.ID, keyIDOf(t, a))
	if err != nil {
		t.Fatal(err)
	}
	vote := func(id int) map[string]int {
		t.Helper()
		out, err := f.svc.Receive(f.ctx, m, netip.MustParseAddr("192.0.2.10"),
			wire.PeerBatch{Messages: []wire.PeerMessage{report(t, a, newID32(id), "203.0.113.50/32", f.now)}})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if err := f.svc.Suspend(f.ctx, admin, alice.ID); err != nil {
		t.Fatal(err)
	}
	if out := vote(60); out[OutcomeDenied] != 1 || out[OutcomeApplied] != 0 {
		t.Fatalf("barred account voted: %v", out)
	}
	if err := f.svc.Resume(f.ctx, admin, alice.ID); err != nil {
		t.Fatal(err)
	}
	if out := vote(61); out[OutcomeApplied] != 1 {
		t.Fatalf("resumed account refused: %v", out)
	}
}

func TestDefaultConfigIsValid(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Zone, cfg.Endpoint = "access", "127.0.0.1:8443" // the values every deployment sets
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default configuration invalid: %v", err)
	}
}

// Votes count per /24 of an IPv4 address and per /48 of an IPv6 address.
func TestVoteSubnetsAre24And48(t *testing.T) {
	cases := map[string]string{
		"203.0.113.5":        "203.0.113.0/24",
		"::ffff:203.0.113.5": "203.0.113.0/24",
		"2001:db8:1:2:3::9":  "2001:db8:1::/48",
	}
	for addr, want := range cases {
		if got := subnetOf(netip.MustParseAddr(addr)).String(); got != want {
			t.Fatalf("subnetOf(%s) = %s, want %s", addr, got, want)
		}
	}
}
