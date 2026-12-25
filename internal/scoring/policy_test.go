package scoring

import (
	"errors"
	"strings"
	"testing"
)

func TestDefaultPolicyValidAndParsesFromEmptyObject(t *testing.T) {
	if err := DefaultPolicy().Validate(); err != nil {
		t.Fatal(err)
	}
	p, err := ParsePolicy([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.TLocal != 3 || len(p.Scenarios) != len(DefaultPolicy().Scenarios) || p.Trust.InitialTrust != 0.1 {
		t.Errorf("empty object must give the defaults: %+v", p)
	}
}

func TestParsePolicyRefusesRemovedAndUnknownFields(t *testing.T) {
	for _, js := range []string{
		`{"trust":{"require_both":true}}`,
		`{"unknown_setting":1}`,
	} {
		if _, err := ParsePolicy([]byte(js)); !errors.Is(err, ErrPolicy) || !strings.Contains(err.Error(), "unknown field") {
			t.Errorf("%s: err = %v", js, err)
		}
	}
}

func TestPolicyValidation(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Policy)
	}{
		{"empty tiers", func(p *Policy) { p.KTiers = nil }},
		{"first tier above 0", func(p *Policy) { p.KTiers = []KTier{{1, 1}} }},
		{"tiers not rising", func(p *Policy) { p.KTiers = []KTier{{0, 1}, {5, 2}, {5, 3}} }},
		{"k falling", func(p *Policy) { p.KTiers = []KTier{{0, 2}, {5, 1}} }},
		{"k zero", func(p *Policy) { p.KTiers = []KTier{{0, 0}} }},
		{"span above window", func(p *Policy) { p.MinSpanSecs = p.WindowSecs + 1 }},
		{"ttl max below base", func(p *Policy) { p.TTLMaxSecs = p.TTLBaseSecs - 1 }},
		{"backoff below 2", func(p *Policy) { p.BackoffFactor = 1 }},
		{"full quorum below 2", func(p *Policy) { p.FullQuorumK = 1 }},
		{"max trust above 1", func(p *Policy) { p.MaxTrust = 1.5 }},
		{"initial trust above max", func(p *Policy) { p.Trust.InitialTrust = p.MaxTrust + 0.1 }},
		{"threshold above max trust", func(p *Policy) { p.NewClientTrustThreshold = p.MaxTrust + 0.1 }},
		{"zero period", func(p *Policy) { p.Trust.PeriodSecs = 0 }},
		{"aggregate too high", func(p *Policy) { p.Peer.AggregateMaxScore = 1.2 }},
		{"lower t_local breaks aggregate bound", func(p *Policy) { p.TLocal = 2.5 }},
		{"single client cannot reach t_local", func(p *Policy) { p.AllowSingleClient = true; p.TLocal = 5 }},
		{"no scenario", func(p *Policy) { p.Scenarios = map[string]Scenario{} }},
		{"zero weight", func(p *Policy) { p.Scenarios["ssh-bruteforce"] = Scenario{Weight: 0, HalfLifeSecs: 1} }},
		{"unknown block scope", func(p *Policy) {
			p.Scenarios["ssh-bruteforce"] = Scenario{Weight: 1, HalfLifeSecs: 1, BlockScope: "/24"}
		}},
		{"peer k zero", func(p *Policy) { p.Peer.KPeer = 0 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := DefaultPolicy()
			tt.change(&p)
			if err := p.Validate(); !errors.Is(err, ErrPolicy) {
				t.Errorf("err = %v, want ErrPolicy", err)
			}
		})
	}
}

func TestSingleClientModeAcceptedWhenReachable(t *testing.T) {
	p := DefaultPolicy()
	p.AllowSingleClient = true // 0.9 * 2.0 = 1.8 >= 3.0 is false: must be refused
	if err := p.Validate(); err == nil {
		t.Fatal("single-client mode with 1.8 < t_local 3.0 must be refused")
	}
	p.TLocal = 1.5
	if err := p.Validate(); err != nil {
		t.Errorf("single-client mode with t_local 1.5: %v", err)
	}
}

func TestParsePolicyKTiersAreNotMergedWithDefaults(t *testing.T) {
	// A tier without k must fail, not take k from the default tier at the same position.
	_, err := ParsePolicy([]byte(`{"k_tiers":[{"min_clients":0,"k":1},{"min_clients":7},{"min_clients":30}]}`))
	if !errors.Is(err, ErrPolicy) || !strings.Contains(err.Error(), "k must be at least 1") {
		t.Errorf("err = %v, want k must be at least 1", err)
	}
	// An explicit empty list is refused.
	_, err = ParsePolicy([]byte(`{"k_tiers":[]}`))
	if !errors.Is(err, ErrPolicy) || !strings.Contains(err.Error(), "k_tiers must not be empty") {
		t.Errorf("empty list: err = %v", err)
	}
	// A stored policy without k_tiers keeps the default tiers.
	p, err := ParsePolicy([]byte(`{"t_local":3}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.KTiers) != len(DefaultPolicy().KTiers) || p.KTiers[1] != (KTier{5, 2}) {
		t.Errorf("k_tiers = %+v, want the defaults", p.KTiers)
	}
}
