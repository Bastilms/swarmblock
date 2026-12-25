// Package community is the consensus core of the community master (ADR-0004, ADR-0012, ADR-0016; TECH_STACK
// 5.8). It takes verified contributions and disputes of sub-masters and decides which targets become community
// decisions. It knows neither network nor HTTP: the caller verifies signatures, origins and operators, and
// distributes what the results name. Decisions are proposals with confidence and TTL; each sub-master applies
// its own policy.
package community

import (
	"errors"
	"fmt"
	"math"
	"time"
)

// Config holds the thresholds of the community master. The defaults are those of the Rust reference.
type Config struct {
	// K is k_c: the number of independent operators, each with a contribution that is not single_source.
	K int
	// T is t_c: the threshold for the sum of the vote weights.
	T float64
	// Window is the time in which contributions count together.
	Window time.Duration
	// MaxWeightPerVote caps the weight of one vote; it must stay below T.
	MaxWeightPerVote float64
	// SingleSourceWeight caps the weight of a single_source contribution; it never counts toward K.
	SingleSourceWeight float64
	// MaxPerSender, MaxPerVoter and MaxCandidates limit the collected contributions (memory).
	MaxPerSender  int
	MaxPerVoter   int
	MaxCandidates int
	// MaxDecisions limits the active community decisions.
	MaxDecisions int
	// MaxTTL caps the lifetime of a community decision.
	MaxTTL time.Duration
	// CanaryPeriod is the observation time of the observe version before promotion (at least 10 minutes).
	CanaryPeriod time.Duration
	// CanaryRequired makes the observation period start with the delivery to a canary peer.
	CanaryRequired bool
	// DisputePause pauses promotion and sending after a manual dispute; DisputePauseMax caps the total pause.
	DisputePause    time.Duration
	DisputePauseMax time.Duration
	// DisputeMinTrust is the trust a sub-master needs to pause a decision with a dispute.
	DisputeMinTrust float64
	// KDispute and TDispute form a dispute quorum (2 <= KDispute <= K). They also decide when a later report
	// confirms a decision and makes the earlier dispute false.
	KDispute int
	TDispute float64
	// DisputeMaxPerHour limits the disputes per operator and hour; automatic and manual disputes have
	// separate budgets.
	DisputeMaxPerHour int
	// MaxNewPerHour, MaxNewPerOperatorPerHour and MaxCoveredAddresses limit the community as a whole.
	MaxNewPerHour            int
	MaxNewPerOperatorPerHour int
	MaxCoveredAddresses      int64
	// WithdrawCooldown blocks new candidates for a target withdrawn by a dispute quorum.
	WithdrawCooldown time.Duration
	// DecisionRetention keeps expired and withdrawn decisions at least this long; a withdrawn decision also stays
	// while its cooldown or its revocations are relevant.
	DecisionRetention time.Duration
	// PenalizeContributorsOnWithdraw lowers the trust of the contributors of a decision withdrawn by disputes.
	PenalizeContributorsOnWithdraw bool
	// TrustPenalty is the trust deduction per fault; TrustPenaltyInterval limits the faults that are
	// penalized per sub-master.
	TrustPenalty         float64
	TrustPenaltyInterval time.Duration
}

// MinCanaryPeriod is the shortest observation time of the canary stage.
const MinCanaryPeriod = 10 * time.Minute

// DefaultConfig returns the defaults of the Rust reference.
func DefaultConfig() Config {
	return Config{
		K:                              3,
		T:                              1.0,
		Window:                         time.Hour,
		MaxWeightPerVote:               0.6,
		SingleSourceWeight:             0.1,
		MaxPerSender:                   1000,
		MaxPerVoter:                    1000,
		MaxCandidates:                  10000,
		MaxDecisions:                   10000,
		MaxTTL:                         24 * time.Hour,
		CanaryPeriod:                   15 * time.Minute,
		CanaryRequired:                 true,
		DisputePause:                   30 * time.Minute,
		DisputePauseMax:                24 * time.Hour,
		DisputeMinTrust:                0.2,
		KDispute:                       3,
		TDispute:                       0.8,
		DisputeMaxPerHour:              10,
		MaxNewPerHour:                  200,
		MaxNewPerOperatorPerHour:       50,
		MaxCoveredAddresses:            20000,
		WithdrawCooldown:               24 * time.Hour,
		DecisionRetention:              7 * 24 * time.Hour,
		PenalizeContributorsOnWithdraw: true,
		TrustPenalty:                   0.1,
		TrustPenaltyInterval:           10 * time.Minute,
	}
}

// Validate checks the invariants that make the quorums safe: no single operator, single source or dispute can
// reach a threshold alone.
func (c Config) Validate() error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if c.K < 2 {
		bad("K must be at least 2: no single operator may form a quorum")
	}
	if c.KDispute < 2 || c.KDispute > c.K {
		bad("KDispute must be between 2 and K (%d): fewer disputers than reporters must not withdraw", c.K)
	}
	if !finitePositive(c.T) || !finitePositive(c.MaxWeightPerVote) || !finitePositive(c.TDispute) {
		bad("T, MaxWeightPerVote and TDispute must be finite and greater than 0")
	}
	if c.MaxWeightPerVote >= c.T {
		bad("MaxWeightPerVote must be below T: a single vote must never reach the threshold alone")
	}
	if c.TDispute <= c.MaxWeightPerVote {
		bad("TDispute must be above MaxWeightPerVote: a single dispute must never reach the threshold alone")
	}
	if !finiteNonNegative(c.SingleSourceWeight) || !finiteNonNegative(c.DisputeMinTrust) ||
		!finiteNonNegative(c.TrustPenalty) {
		bad("SingleSourceWeight, DisputeMinTrust and TrustPenalty must be finite and not negative")
	}
	if c.CanaryPeriod < MinCanaryPeriod {
		bad("CanaryPeriod must be at least %s", MinCanaryPeriod)
	}
	if c.DisputePauseMax < c.DisputePause {
		bad("DisputePauseMax must not be shorter than DisputePause")
	}
	for name, d := range map[string]time.Duration{
		"Window": c.Window, "MaxTTL": c.MaxTTL, "DisputePause": c.DisputePause,
		"DisputePauseMax": c.DisputePauseMax, "WithdrawCooldown": c.WithdrawCooldown, "DecisionRetention": c.DecisionRetention,
	} {
		if d < time.Second {
			bad("%s must be at least 1s", name)
		}
	}
	if c.TrustPenaltyInterval < 0 {
		bad("TrustPenaltyInterval must not be negative")
	}
	for name, n := range map[string]int{
		"MaxPerSender": c.MaxPerSender, "MaxPerVoter": c.MaxPerVoter, "MaxCandidates": c.MaxCandidates,
		"MaxDecisions": c.MaxDecisions, "DisputeMaxPerHour": c.DisputeMaxPerHour,
		"MaxNewPerHour": c.MaxNewPerHour, "MaxNewPerOperatorPerHour": c.MaxNewPerOperatorPerHour,
	} {
		if n < 1 {
			bad("%s must be at least 1", name)
		}
	}
	if c.MaxCoveredAddresses < 1 {
		bad("MaxCoveredAddresses must be at least 1")
	}
	return errors.Join(errs...)
}

// minLifeMs is the remaining life a contribution needs: more than one canary period when canaries are required,
// else one second. The intake (Contribute) and the verdict (take) both use it.
func (c Config) minLifeMs() int64 {
	if c.CanaryRequired {
		return c.CanaryPeriod.Milliseconds()
	}
	return 1000
}

func finitePositive(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v > 0 }

func finiteNonNegative(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 }
