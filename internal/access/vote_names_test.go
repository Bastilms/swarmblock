package access

import (
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A scenario name with a control character or invalid UTF-8 is refused on both paths: such a name cannot be stored
// in JSON that the database queries later.
var badScenarioNames = []string{"ssh\x00", "ssh\nbrute", "ssh\x7f", "ssh\xff"}

// goodScenarioNames are legal and must pass.
var goodScenarioNames = []string{`ssh "brute" force`, `back\slash`, "Überprüfung-日本", "emoji-🚨"}

func TestCheckDecisionRefusesControlScenarioNames(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	decision := func(scenarios ...string) wire.Decision {
		return wire.Decision{
			ID: "00112233445566778899aabbccddeeff", Target: netip.MustParsePrefix("203.0.113.7/32"),
			Action: wire.Block, Source: wire.Local, Shareable: true, Scenarios: scenarios,
			CreatedAtMs: now.UnixMilli(), ExpiresAtMs: now.Add(time.Hour).UnixMilli(),
		}
	}
	for _, name := range badScenarioNames {
		if _, _, ok := checkDecision(decision(name), now); ok {
			t.Fatalf("scenario %q accepted", name)
		}
		if _, _, ok := checkDecision(decision("ssh-bruteforce", name), now); ok {
			t.Fatalf("second scenario %q accepted", name)
		}
	}
	for _, name := range goodScenarioNames {
		if _, _, ok := checkDecision(decision(name), now); !ok {
			t.Fatalf("scenario %q refused", name)
		}
	}
}

func TestAggregateScenarioNamesAreChecked(t *testing.T) {
	f := newFixture(t, func(*Config) {})
	_, a := f.enroll("alice@example.com")
	for _, name := range badScenarioNames {
		msg := aggregateOf("203.0.113.5/32", 2, f.now)
		msg.Aggregates[0].Scenario = name
		if out := f.recvAs(t, a, "192.0.2.10", msg); out[OutcomeInvalid] != 1 {
			t.Fatalf("aggregate %q: %v, want invalid", name, out)
		}
	}
	for _, name := range goodScenarioNames {
		msg := aggregateOf("203.0.113.6/32", 2, f.now)
		msg.Aggregates[0].Scenario = name
		if out := f.recvAs(t, a, "192.0.2.10", msg); out[OutcomeInvalid] != 0 {
			t.Fatalf("aggregate %q: %v, want accepted", name, out)
		}
	}
}

func TestDecisionWithNULScenarioIsRefusedOnReceive(t *testing.T) {
	f := newFixture(t, func(*Config) {})
	_, a := f.enroll("alice@example.com")
	d := wire.Decision{
		ID: newID32(20), Target: netip.MustParsePrefix("203.0.113.9/32"), Action: wire.Block, Source: wire.Local,
		Shareable: true, Scenarios: []string{"ssh\x00"}, CreatedAtMs: f.now.UnixMilli(),
		ExpiresAtMs: f.now.Add(time.Hour).UnixMilli(),
	}
	s, err := a.Sign(sign.ContextDecision, d)
	if err != nil {
		t.Fatal(err)
	}
	msg := wire.PeerMessage{Decision: &wire.RelayedDecision{Origin: s}}
	if out := f.recvAs(t, a, "192.0.2.10", msg); out[OutcomeInvalid] != 1 {
		t.Fatalf("decision with NUL: %v, want invalid", out)
	}
}
