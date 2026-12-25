package master

import (
	"context"
	"net/netip"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/community"
	"git.ar21.de/sebleh/swarmblock/internal/netset"
)

// CommunityConfig is the [community] section of master.toml (ADR-0004, ADR-0012). A master with enabled = true is a
// community master. The thresholds map one to one to community.Config; the defaults are those of the reference,
// and a test keeps them equal to community.DefaultConfig.
type CommunityConfig struct {
	Enabled                        bool     `toml:"enabled"`
	K                              int      `toml:"k"`
	T                              float64  `toml:"t"`
	Window                         Duration `toml:"window"`
	MaxWeightPerVote               float64  `toml:"max_weight_per_vote"`
	SingleSourceWeight             float64  `toml:"single_source_weight"`
	MaxPerSender                   int      `toml:"max_per_sender"`
	MaxPerVoter                    int      `toml:"max_per_voter"`
	MaxCandidates                  int      `toml:"max_candidates"`
	MaxDecisions                   int      `toml:"max_decisions"`
	MaxTTL                         Duration `toml:"max_ttl"`
	CanaryPeriod                   Duration `toml:"canary_period"`
	CanaryRequired                 bool     `toml:"canary_required"`
	DisputePause                   Duration `toml:"dispute_pause"`
	DisputePauseMax                Duration `toml:"dispute_pause_max"`
	DisputeMinTrust                float64  `toml:"dispute_min_trust"`
	KDispute                       int      `toml:"k_dispute"`
	TDispute                       float64  `toml:"t_dispute"`
	DisputeMaxPerHour              int      `toml:"dispute_max_per_hour"`
	MaxNewPerHour                  int      `toml:"max_new_per_hour"`
	MaxNewPerOperatorPerHour       int      `toml:"max_new_per_operator_per_hour"`
	MaxCoveredAddresses            int64    `toml:"max_covered_addresses"`
	WithdrawCooldown               Duration `toml:"withdraw_cooldown"`
	DecisionRetention              Duration `toml:"decision_retention"`
	PenalizeContributorsOnWithdraw bool     `toml:"penalize_contributors_on_withdraw"`
	TrustPenalty                   float64  `toml:"trust_penalty"`
	TrustPenaltyInterval           Duration `toml:"trust_penalty_interval"`
}

// defaultCommunityConfig mirrors community.DefaultConfig (see TestCommunityDefaultsMatchCore).
func defaultCommunityConfig() CommunityConfig {
	return CommunityConfig{
		K: 3, T: 1.0, Window: Duration(time.Hour), MaxWeightPerVote: 0.6, SingleSourceWeight: 0.1,
		MaxPerSender: 1000, MaxPerVoter: 1000, MaxCandidates: 10000, MaxDecisions: 10000,
		MaxTTL: Duration(24 * time.Hour), CanaryPeriod: Duration(15 * time.Minute), CanaryRequired: true,
		DisputePause: Duration(30 * time.Minute), DisputePauseMax: Duration(24 * time.Hour),
		DisputeMinTrust: 0.2, KDispute: 3, TDispute: 0.8, DisputeMaxPerHour: 10,
		MaxNewPerHour: 200, MaxNewPerOperatorPerHour: 50, MaxCoveredAddresses: 20000,
		WithdrawCooldown: Duration(24 * time.Hour), DecisionRetention: Duration(7 * 24 * time.Hour),
		PenalizeContributorsOnWithdraw: true, TrustPenalty: 0.1, TrustPenaltyInterval: Duration(10 * time.Minute),
	}
}

// core maps the section to the thresholds of the community core.
func (c CommunityConfig) core() community.Config {
	return community.Config{
		K: c.K, T: c.T, Window: time.Duration(c.Window), MaxWeightPerVote: c.MaxWeightPerVote,
		SingleSourceWeight: c.SingleSourceWeight, MaxPerSender: c.MaxPerSender, MaxPerVoter: c.MaxPerVoter,
		MaxCandidates: c.MaxCandidates, MaxDecisions: c.MaxDecisions, MaxTTL: time.Duration(c.MaxTTL),
		CanaryPeriod: time.Duration(c.CanaryPeriod), CanaryRequired: c.CanaryRequired,
		DisputePause: time.Duration(c.DisputePause), DisputePauseMax: time.Duration(c.DisputePauseMax),
		DisputeMinTrust: c.DisputeMinTrust, KDispute: c.KDispute, TDispute: c.TDispute,
		DisputeMaxPerHour: c.DisputeMaxPerHour, MaxNewPerHour: c.MaxNewPerHour,
		MaxNewPerOperatorPerHour: c.MaxNewPerOperatorPerHour, MaxCoveredAddresses: c.MaxCoveredAddresses,
		WithdrawCooldown: time.Duration(c.WithdrawCooldown), DecisionRetention: time.Duration(c.DecisionRetention),
		PenalizeContributorsOnWithdraw: c.PenalizeContributorsOnWithdraw, TrustPenalty: c.TrustPenalty,
		TrustPenaltyInterval: time.Duration(c.TrustPenaltyInterval),
	}
}

// Validate refuses an enabled section whose thresholds are unsafe (see community.Config.Validate). A disabled
// section is not checked.
func (c CommunityConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	return c.core().Validate()
}

// communityPeriod is how often the community maintenance runs: withdrawals, promotions and pruning.
const communityPeriod = time.Minute

// newCommunity builds the community core of a community master; nil if the master is not one.
func (m *Master) newCommunity() (*community.Consensus, error) {
	if !m.cfg.Community.Enabled {
		return nil, nil
	}
	c, err := community.New(m.cfg.MasterID, m.keys, m.st, m.cfg.Community.core(), m.Now, m.communityProtect)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// communityProtect returns why a target must never become a community decision, or "" if it may. The reasons
// follow the reference: "allowlisted" (global and community allowlists), "never_block" (built-in and admin
// networks), "own_address" and "peer". Only the confirmed addresses of peers and of this host count (ADR-0022):
// the core also withdraws existing decisions on this check, and an unconfirmed address must not lift them. The core
// calls it without a context, so the active clients of the zones are not part of it (see the report).
func (m *Master) communityProtect(p netip.Prefix) string {
	p = netset.Normalize(p)
	m.allowMu.RLock()
	defer m.allowMu.RUnlock()
	if m.builtin.Overlaps(p) || netset.New(m.adminNet...).Overlaps(p) {
		return "never_block"
	}
	if netset.New(append(append([]netip.Prefix{}, m.allow[globalScope]...), m.known.adopted(scopeCommunity)...)...).Overlaps(p) {
		return "allowlisted"
	}
	if netset.New(m.own.protectAdjust()...).Overlaps(p) {
		return "own_address"
	}
	if netset.New(m.peers...).Overlaps(p) {
		return "peer"
	}
	return ""
}

// communityJob runs the community maintenance. The core stores its changes in its own transactions; a failed run is
// retried at the next period, and the revocations it made are read by the sender (see federation_community.go).
func (m *Master) communityJob(ctx context.Context) error {
	res, err := m.com.Maintain(ctx)
	if err != nil {
		return err
	}
	if len(res.Withdrawn)+len(res.Promoted) > 0 {
		m.log.Info("community maintenance", "withdrawn", len(res.Withdrawn), "promoted", len(res.Promoted))
	}
	return nil
}
