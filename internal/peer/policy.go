package peer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"slices"
)

// Limits of the policy lists (strict parsing, as in the reference).
const (
	maxPolicyList  = 64
	maxScenarioLen = 64
	maxPolicySecs  = 315_360_000 // 10 years
	ManualScenario = "manual"    // pseudo-scenario of decisions without scenarios
)

// AcceptPolicy says which decisions of a peer are adopted and where. Anything not allowed is refused: without
// scenarios no decision is adopted, without target zones nothing flows in.
type AcceptPolicy struct {
	Scenarios        []string `json:"scenarios,omitempty"`
	MaxTTLSecs       uint64   `json:"max_ttl_secs,omitempty"` // 0: only the zone maximum applies
	MinScore         float64  `json:"min_score,omitempty"`
	MinTrustLevel    string   `json:"min_trust_level,omitempty"`
	TargetZones      []string `json:"target_zones,omitempty"`
	AcceptAggregates bool     `json:"accept_aggregates,omitempty"`
}

// ForwardPolicy says which decisions go to a peer. OnlyLocal (the default) sends only own decisions; with it
// off, adopted decisions go on with an appended hop.
type ForwardPolicy struct {
	OnlyLocal  bool     `json:"only_local"`
	MinScore   float64  `json:"min_score,omitempty"`
	Scenarios  []string `json:"scenarios,omitempty"`
	MaxTTLSecs uint64   `json:"max_ttl_secs,omitempty"`
	// SendAggregates sends own aggregates periodically, without client information; MinScore and Scenarios filter.
	SendAggregates bool `json:"send_aggregates,omitempty"`
}

var trustRank = map[string]int{"untrusted": 0, "observer": 1, "trusted": 2, "core": 3}

// TrustLevels are the valid trust levels of a peer, lowest first.
var TrustLevels = []string{"untrusted", "observer", "trusted", "core"}

// ParseAccept decodes and validates an accept policy; unknown fields are refused. An empty text is the default.
func ParseAccept(text string) (AcceptPolicy, error) {
	var p AcceptPolicy
	if err := strictDecode(text, &p); err != nil {
		return AcceptPolicy{}, fmt.Errorf("%w: accept_policy: %v", ErrOffer, err)
	}
	if err := checkScenarios(p.Scenarios); err != nil {
		return AcceptPolicy{}, err
	}
	if p.MaxTTLSecs > maxPolicySecs || math.IsNaN(p.MinScore) || p.MinScore < 0 {
		return AcceptPolicy{}, fmt.Errorf("%w: accept_policy limits", ErrOffer)
	}
	if p.MinTrustLevel != "" {
		if _, ok := trustRank[p.MinTrustLevel]; !ok {
			return AcceptPolicy{}, fmt.Errorf("%w: accept_policy.min_trust_level", ErrOffer)
		}
	}
	if len(p.TargetZones) > maxPolicyList {
		return AcceptPolicy{}, fmt.Errorf("%w: accept_policy.target_zones too long", ErrOffer)
	}
	for _, z := range p.TargetZones {
		if !ValidID(z) {
			return AcceptPolicy{}, fmt.Errorf("%w: accept_policy.target_zones %q", ErrOffer, z)
		}
	}
	return p, nil
}

// ParseForward decodes and validates a forward policy. An empty text is the default: own decisions only.
func ParseForward(text string) (ForwardPolicy, error) {
	p := ForwardPolicy{OnlyLocal: true}
	if err := strictDecode(text, &p); err != nil {
		return ForwardPolicy{}, fmt.Errorf("%w: forward_policy: %v", ErrOffer, err)
	}
	if err := checkScenarios(p.Scenarios); err != nil {
		return ForwardPolicy{}, err
	}
	if p.MaxTTLSecs > maxPolicySecs || math.IsNaN(p.MinScore) || p.MinScore < 0 {
		return ForwardPolicy{}, fmt.Errorf("%w: forward_policy limits", ErrOffer)
	}
	return p, nil
}

// AllowsDecision reports whether every scenario of a decision is permitted; a decision without scenarios is a
// manual one and needs the pseudo-scenario.
func (p AcceptPolicy) AllowsDecision(scenarios []string) bool {
	if len(scenarios) == 0 {
		return slices.Contains(p.Scenarios, ManualScenario)
	}
	for _, s := range scenarios {
		if !slices.Contains(p.Scenarios, s) {
			return false
		}
	}
	return true
}

// Permits reports whether a decision with this score and these scenarios may go to the peer.
func (p ForwardPolicy) Permits(score float64, scenarios []string) bool {
	if score < p.MinScore {
		return false
	}
	if len(p.Scenarios) == 0 {
		return true
	}
	if len(scenarios) == 0 {
		return slices.Contains(p.Scenarios, ManualScenario)
	}
	for _, s := range scenarios {
		if !slices.Contains(p.Scenarios, s) {
			return false
		}
	}
	return true
}

// MinTrustLevel returns the lower of two trust levels; an unknown level counts as the lowest.
func MinTrustLevel(a, b string) string {
	if trustRank[a] <= trustRank[b] {
		return a
	}
	return b
}

// TrustAtLeast reports whether level is at least min. An unknown level is below every level.
func TrustAtLeast(level, min string) bool {
	if min == "" {
		return true
	}
	return trustRank[level] >= trustRank[min]
}

func strictDecode(text string, v any) error {
	if text == "" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(text)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("trailing data")
	}
	return nil
}

func checkScenarios(list []string) error {
	if len(list) > maxPolicyList {
		return fmt.Errorf("%w: too many scenarios", ErrOffer)
	}
	for _, s := range list {
		if s == "" || len(s) > maxScenarioLen || containsControl(s) {
			return fmt.Errorf("%w: scenario name %q", ErrOffer, s)
		}
	}
	return nil
}

func containsControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
