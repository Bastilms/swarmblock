// Package scoring holds the scoring model of a zone (ADR-0012): the zone policy, the score board that
// turns observations into block proposals, and the trust ledger of clients. Time is always passed in, in
// Unix seconds; nothing here reads a clock, does I/O or starts goroutines.
package scoring

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
)

// Errors of the package.
var (
	ErrPolicy          = errors.New("invalid policy")
	ErrUnknownScenario = errors.New("unknown scenario")
	ErrNonFinite       = errors.New("non-finite value")
)

// maxSecs bounds every duration in seconds (about 10 years), so no computation overflows.
const maxSecs = 315_360_000

// KTier sets the quorum k from MinClients active clients upwards.
type KTier struct {
	MinClients uint32 `json:"min_clients"`
	K          uint32 `json:"k"`
}

// Scenario is the weight and decay of one detection scenario.
type Scenario struct {
	Weight       float64 `json:"weight"`
	HalfLifeSecs uint64  `json:"half_life_secs"`
	// BlockScope is "single" (default: the reported addresses) or "slash64" (IPv6: the whole /64).
	BlockScope string `json:"block_scope,omitempty"`
}

// TrustPolicy holds the trust parameters of clients (ADR-0012).
type TrustPolicy struct {
	InitialTrust              float64 `json:"initial_trust"`
	GainPerConfirmation       float64 `json:"gain_per_confirmation"`
	OtherOperatorFactor       float64 `json:"other_operator_factor"`
	GainCapPerPeriod          float64 `json:"gain_cap_per_period"`
	PeriodSecs                uint64  `json:"period_secs"`
	MaxConfirmationsPerSource uint32  `json:"max_confirmations_per_source"`
	LockoutSecs               uint64  `json:"lockout_secs"`
	Penalty                   float64 `json:"penalty"`
}

// PeerPolicy is the quorum for decisions adopted from peers.
type PeerPolicy struct {
	KPeer                   uint32  `json:"k_peer"`
	TPeer                   float64 `json:"t_peer"`
	SingleSourceWeight      float64 `json:"single_source_weight"`
	WindowSecs              uint64  `json:"window_secs"`
	MaxTTLSecs              uint64  `json:"max_ttl_secs"`
	MaxEntries              int     `json:"max_entries"`
	IncludeLocalScore       bool    `json:"include_local_score"`
	AggregateWeight         float64 `json:"aggregate_weight"`
	AggregateMaxScore       float64 `json:"aggregate_max_score"`
	CommunityCountsAsQuorum bool    `json:"community_counts_as_quorum"`
}

// Policy is the scoring configuration of a zone. Durations are in seconds. Unknown JSON fields are
// refused, so a setting that no longer exists (such as require_both) fails loudly.
type Policy struct {
	TLocal                  float64             `json:"t_local"`
	KTiers                  []KTier             `json:"k_tiers"`
	KHysteresis             uint32              `json:"k_hysteresis"`
	WindowSecs              uint64              `json:"window_secs"`
	MinSpanSecs             uint64              `json:"min_span_secs"`
	PerClientCap            float64             `json:"per_client_cap"`
	DedupBucketSecs         uint64              `json:"dedup_bucket_secs"`
	MaxCountPerBucket       uint32              `json:"max_count_per_bucket"`
	Scenarios               map[string]Scenario `json:"scenarios"`
	TTLBaseSecs             uint64              `json:"ttl_base_secs"`
	TTLMaxSecs              uint64              `json:"ttl_max_secs"`
	BackoffFactor           uint32              `json:"backoff_factor"`
	NewClientTrustThreshold float64             `json:"new_client_trust_threshold"`
	MaxTrust                float64             `json:"max_trust"`
	Trust                   TrustPolicy         `json:"trust"`
	MinDistinctIPsPerPrefix uint32              `json:"min_distinct_ips_per_prefix"`
	PrefixThresholdFactor   float64             `json:"prefix_threshold_factor"`
	MaxKeys                 int                 `json:"max_keys"`
	FullQuorumK             uint32              `json:"full_quorum_k"`
	MaxTargetsPerKey        int                 `json:"max_targets_per_key"`
	AllowSingleClient       bool                `json:"allow_single_client"`
	Peer                    PeerPolicy          `json:"peer"`
}

// DefaultPolicy returns the defaults. The scenarios are placeholders; a zone configures its own table.
func DefaultPolicy() Policy {
	return Policy{
		TLocal:            3.0,
		KTiers:            []KTier{{0, 1}, {5, 2}, {20, 3}},
		KHysteresis:       2,
		WindowSecs:        3_600,
		MinSpanSecs:       300,
		PerClientCap:      2.0,
		DedupBucketSecs:   300,
		MaxCountPerBucket: 3,
		Scenarios: map[string]Scenario{
			"ssh-bruteforce": {Weight: 1.0, HalfLifeSecs: 3_600, BlockScope: "single"},
			"http-exploit":   {Weight: 2.0, HalfLifeSecs: 7_200, BlockScope: "slash64"},
			// The scenarios of the shipped package (scenarios/default.toml): the master refuses signals of unknown ones.
			"ssh-failed-password":  {Weight: 1.0, HalfLifeSecs: 3_600, BlockScope: "single"},
			"ssh-invalid-user":     {Weight: 1.0, HalfLifeSecs: 3_600, BlockScope: "single"},
			"ssh-preauth-scan":     {Weight: 1.0, HalfLifeSecs: 3_600, BlockScope: "single"},
			"http-auth-failure":    {Weight: 1.0, HalfLifeSecs: 3_600, BlockScope: "single"},
			"http-auth-flood":      {Weight: 1.0, HalfLifeSecs: 3_600, BlockScope: "single"},
			"http-scanner":         {Weight: 1.0, HalfLifeSecs: 3_600, BlockScope: "single"},
			"postfix-sasl-failure": {Weight: 1.0, HalfLifeSecs: 3_600, BlockScope: "single"},
			"dovecot-auth-failure": {Weight: 1.0, HalfLifeSecs: 3_600, BlockScope: "single"},
		},
		TTLBaseSecs:             3_600,
		TTLMaxSecs:              7 * 86_400,
		BackoffFactor:           4,
		NewClientTrustThreshold: 0.3,
		MaxTrust:                0.9,
		Trust: TrustPolicy{
			InitialTrust:              0.1,
			GainPerConfirmation:       0.02,
			OtherOperatorFactor:       2.0,
			GainCapPerPeriod:          0.1,
			PeriodSecs:                86_400,
			MaxConfirmationsPerSource: 3,
			LockoutSecs:               7 * 86_400,
			Penalty:                   0.2,
		},
		MinDistinctIPsPerPrefix: 5,
		PrefixThresholdFactor:   2.0,
		MaxKeys:                 100_000,
		FullQuorumK:             2,
		MaxTargetsPerKey:        16,
		Peer: PeerPolicy{
			KPeer:              2,
			TPeer:              1.0,
			SingleSourceWeight: 0.1,
			WindowSecs:         3_600,
			MaxTTLSecs:         86_400,
			MaxEntries:         10_000,
			AggregateWeight:    0.5,
			AggregateMaxScore:  1.0,
		},
	}
}

// ParsePolicy reads a zone policy from JSON. Missing fields take their defaults; the result is validated.
func ParsePolicy(data []byte) (Policy, error) {
	p := DefaultPolicy()
	p.Scenarios = nil // a decoded table replaces the placeholders, not merges into them
	p.KTiers = nil    // so do decoded tiers: encoding/json would otherwise reuse the default elements
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("%w: %w", ErrPolicy, err)
	}
	if p.Scenarios == nil {
		p.Scenarios = DefaultPolicy().Scenarios
	}
	if p.KTiers == nil { // absent (or null): the default tiers; an explicit [] stays empty and is refused
		p.KTiers = DefaultPolicy().KTiers
	}
	return p, p.Validate()
}

// Validate checks all invariants of the policy.
func (p Policy) Validate() error {
	checks := []error{
		positive("t_local", p.TLocal),
		positive("per_client_cap", p.PerClientCap),
		positive("max_trust", p.MaxTrust),
		positive("new_client_trust_threshold", p.NewClientTrustThreshold),
		positive("trust.gain_per_confirmation", p.Trust.GainPerConfirmation),
		positive("trust.gain_cap_per_period", p.Trust.GainCapPerPeriod),
		positive("trust.penalty", p.Trust.Penalty),
		finite("trust.initial_trust", p.Trust.InitialTrust),
		finite("trust.other_operator_factor", p.Trust.OtherOperatorFactor),
		finite("prefix_threshold_factor", p.PrefixThresholdFactor),
		seconds("window_secs", p.WindowSecs),
		seconds("dedup_bucket_secs", p.DedupBucketSecs),
		seconds("ttl_base_secs", p.TTLBaseSecs),
		seconds("ttl_max_secs", p.TTLMaxSecs),
		seconds("trust.period_secs", p.Trust.PeriodSecs),
		seconds("trust.lockout_secs", p.Trust.LockoutSecs),
		p.Peer.validate(),
	}
	if err := errors.Join(checks...); err != nil {
		return fmt.Errorf("%w: %w", ErrPolicy, err)
	}
	if err := p.validateRules(); err != nil {
		return fmt.Errorf("%w: %w", ErrPolicy, err)
	}
	return nil
}

// validateRules holds the checks that relate several fields.
func (p Policy) validateRules() error {
	if err := p.validateTiers(); err != nil {
		return err
	}
	switch {
	case p.MinSpanSecs > p.WindowSecs:
		return errors.New("min_span_secs must not exceed window_secs")
	case p.TTLMaxSecs < p.TTLBaseSecs:
		return errors.New("ttl_max_secs must be at least ttl_base_secs")
	case p.Trust.LockoutSecs > maxSecs:
		return errors.New("trust.lockout_secs too large")
	case p.BackoffFactor < 2:
		return errors.New("backoff_factor must be at least 2")
	case p.MaxCountPerBucket == 0:
		return errors.New("max_count_per_bucket must be at least 1")
	case p.MaxKeys < 1:
		return errors.New("max_keys must be at least 1")
	case p.FullQuorumK < 2:
		return errors.New("full_quorum_k must be at least 2")
	case p.MinDistinctIPsPerPrefix < 2:
		return errors.New("min_distinct_ips_per_prefix must be at least 2")
	case p.PrefixThresholdFactor < 1:
		return errors.New("prefix_threshold_factor must be at least 1")
	case p.Trust.MaxConfirmationsPerSource == 0:
		return errors.New("trust.max_confirmations_per_source must be at least 1")
	case p.Trust.OtherOperatorFactor < 1:
		return errors.New("trust.other_operator_factor must be at least 1")
	case p.MaxTrust > 1:
		return errors.New("max_trust must be in (0, 1]")
	case p.NewClientTrustThreshold > p.MaxTrust:
		return errors.New("new_client_trust_threshold must not exceed max_trust")
	case p.Trust.InitialTrust < 0 || p.Trust.InitialTrust > p.MaxTrust:
		return errors.New("trust.initial_trust must be within [0, max_trust]")
	case p.MaxTargetsPerKey < 1:
		return errors.New("max_targets_per_key must be at least 1")
	}
	// Foreign aggregates must never reach the threshold together with the strongest single local client,
	// unless single-client mode is on, where one client may decide alone.
	single := p.MaxTrust * p.PerClientCap
	if p.AllowSingleClient {
		if single < p.TLocal {
			return fmt.Errorf("allow_single_client: max_trust * per_client_cap (%g) must reach t_local (%g)", single, p.TLocal)
		}
	} else if p.Peer.AggregateMaxScore+single >= p.TLocal {
		return fmt.Errorf("peer.aggregate_max_score (%g) + max_trust * per_client_cap (%g) must stay below t_local (%g)",
			p.Peer.AggregateMaxScore, single, p.TLocal)
	}
	if len(p.Scenarios) == 0 {
		return errors.New("at least one scenario is required")
	}
	for name, s := range p.Scenarios {
		if name == "" {
			return errors.New("scenario name must not be empty")
		}
		if err := errors.Join(positive("scenario.weight", s.Weight), seconds("scenario.half_life_secs", s.HalfLifeSecs)); err != nil {
			return fmt.Errorf("scenario %q: %w", name, err)
		}
		if s.BlockScope != "" && s.BlockScope != "single" && s.BlockScope != "slash64" {
			return fmt.Errorf("scenario %q: unknown block_scope %q", name, s.BlockScope)
		}
	}
	return nil
}

// validateTiers requires tiers that start at 0 active clients, rise strictly in clients and do not lower k.
func (p Policy) validateTiers() error {
	if len(p.KTiers) == 0 {
		return errors.New("k_tiers must not be empty")
	}
	if p.KTiers[0].MinClients != 0 {
		return errors.New("the first k tier must start at 0 active clients")
	}
	for i, t := range p.KTiers {
		if t.K == 0 {
			return errors.New("k must be at least 1")
		}
		if i > 0 && t.MinClients <= p.KTiers[i-1].MinClients {
			return errors.New("k_tiers must rise strictly in min_clients")
		}
		if i > 0 && t.K < p.KTiers[i-1].K {
			return errors.New("k must not fall across k_tiers")
		}
	}
	return nil
}

func (p PeerPolicy) validate() error {
	if p.TPeer <= 0 || math.IsNaN(p.TPeer) || math.IsInf(p.TPeer, 0) {
		return errors.New("peer.t_peer must be a finite value > 0")
	}
	if p.SingleSourceWeight < 0 || math.IsNaN(p.SingleSourceWeight) || math.IsInf(p.SingleSourceWeight, 0) {
		return errors.New("peer.single_source_weight must be a finite value >= 0")
	}
	if p.AggregateWeight < 0 || p.AggregateMaxScore < 0 || math.IsNaN(p.AggregateWeight) || math.IsNaN(p.AggregateMaxScore) ||
		math.IsInf(p.AggregateWeight, 0) || math.IsInf(p.AggregateMaxScore, 0) {
		return errors.New("peer.aggregate_* must be finite and >= 0")
	}
	if p.KPeer == 0 {
		return errors.New("peer.k_peer must be at least 1")
	}
	if p.MaxEntries < 1 {
		return errors.New("peer.max_entries must be at least 1")
	}
	return errors.Join(seconds("peer.window_secs", p.WindowSecs), seconds("peer.max_ttl_secs", p.MaxTTLSecs))
}

func positive(name string, v float64) error {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fmt.Errorf("%s: %w", name, ErrNonFinite)
	}
	if v <= 0 {
		return fmt.Errorf("%s must be > 0", name)
	}
	return nil
}

func finite(name string, v float64) error {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fmt.Errorf("%s: %w", name, ErrNonFinite)
	}
	return nil
}

func seconds(name string, v uint64) error {
	if v == 0 || v > maxSecs {
		return fmt.Errorf("%s must be within 1..%d", name, maxSecs)
	}
	return nil
}

// finiteOrZero maps NaN and infinities to 0, so a bad input never poisons a score.
func finiteOrZero(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return v
}

// floorDiv divides rounding towards minus infinity, so that buckets and periods of negative times
// still align.
func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}
