//! Scoring model (TECH_STACK 5.3 to 5.6): pure domain logic without IO.
//!
//! Time is always passed in as a parameter ([`UnixSecs`], seconds since the
//! Unix epoch); the module reads no clock and is deterministically testable.
//!
//! Building blocks:
//! * [`ZonePolicy`] - configuration with defaults and validation.
//! * [`KTracker`] - quorum `k` from the number of active clients, with hysteresis.
//! * [`ScoreBoard`] - observations, dedup, score, decision proposals,
//!   hard key cap.
//! * [`next_ttl`] - exponential backoff.
//! * [`aggregate_prefixes`] - prefix aggregation (never wider than /24 or /64).
//! * [`TrustLedger`] - client reputation.
//!
//! # Definitions
//!
//! * Score of a key:
//!   `Σ_c min(cap, Σ_s count_s * w_s * 0.5^(age_s / half_life_s)) * trust(c)`
//!   over the observations in the window; `trust(c)` is limited to `[0, max_trust]`.
//!   Only clients with a contribution > 0 count as `distinct_clients`.
//! * `confidence`: clients are grouped into independence groups
//!   (same client subnet OR same known ASN, transitive).
//!   `confidence = 1 - (score of the strongest group / total score)` in
//!   `[0, 1]`: 0 if everything comes from one group; approaches 1 with
//!   many equally strong, independent groups.
//! * Hysteresis (`KTracker`): switching to a higher tier happens immediately as soon as
//!   `active >= tier minimum`. Switching down only happens when `active`
//!   is at least `k_hysteresis` below the minimum of the current tier
//!   (`min - active >= k_hysteresis`); then the highest tier whose
//!   minimum is `<= active` applies.
//! * Block scope: counting is always per [`aggregation_key`] (IPv6: /64).
//!   For IPv6 the /64 is only proposed if ALL contributing scenarios are
//!   `Slash64`; otherwise `Single` applies. For `Single`,
//!   [`DecisionProposal::targets`] contains all contributing individual
//!   addresses (/128) of the key observed in the window, deduplicated and sorted.
//!   There are at most `max_targets_per_key` addresses (selected by highest
//!   contribution, tie-break by address). Each observation entry holds at most
//!   `max_targets_per_key` addresses with a report counter; its contribution is
//!   distributed proportionally according to reports per address (score and count
//!   remain unchanged per /64 and dedup bucket). If addresses are discarded or
//!   truncated, [`DecisionProposal::targets_truncated`] is set. Networks larger
//!   than the /64 are never proposed.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::net::{aggregation_key, normalize_ip};

/// Seconds since the Unix epoch.
pub type UnixSecs = i64;

/// Largest permissible duration value in seconds (about 10 years); prevents
/// overflows.
const MAX_SECS: u64 = 315_360_000;

/// Errors of the scoring module.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum ScoringError {
    /// Policy violates an invariant.
    #[error("ungültige Policy: {0}")]
    InvalidPolicy(String),
    /// Scenario is not defined in the policy.
    #[error("unbekanntes Szenario: {0}")]
    UnknownScenario(String),
    /// A floating-point value is not finite (NaN/Inf).
    #[error("nicht endlicher Wert: {0}")]
    NonFinite(&'static str),
}

fn secs_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn finite_or_zero(v: f64) -> f64 {
    if v.is_finite() {
        v
    } else {
        0.0
    }
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

/// Block scope of a scenario (relevant for IPv6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockScope {
    /// Block only the individual address.
    #[default]
    Single,
    /// Block the entire /64 (IPv6).
    Slash64,
}

/// Parameters of a scenario.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioPolicy {
    /// Base weight `w_s` (> 0).
    pub weight: f64,
    /// Half-life of the decay in seconds.
    pub half_life_secs: u64,
    /// Block scope.
    #[serde(default)]
    pub block_scope: BlockScope,
}

/// Trust parameters (5.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TrustPolicy {
    /// Starting trust of a new client.
    pub initial_trust: f64,
    /// Increase per counting confirmation (same operator).
    pub gain_per_confirmation: f64,
    /// Factor on the increase for a confirmation by another operator.
    pub other_operator_factor: f64,
    /// Maximum increase per period and client.
    pub gain_cap_per_period: f64,
    /// Length of the period in seconds (fixed grid periods).
    pub period_secs: u64,
    /// Maximum number of counting confirmations per confirming source
    /// (`client_id`) per period and per confirmed client.
    pub max_confirmations_per_source: u32,
    /// Blocking period after an anomaly in seconds (no trust increase).
    pub lockout_secs: u64,
    /// Trust deduction per anomaly.
    pub penalty: f64,
    /// `true`: a confirmation only counts if it comes from a different subnet AND a
    /// different ASN; `false`: subnet OR ASN suffices.
    pub require_both: bool,
}

impl Default for TrustPolicy {
    fn default() -> Self {
        Self {
            initial_trust: 0.1,
            gain_per_confirmation: 0.02,
            other_operator_factor: 2.0,
            gain_cap_per_period: 0.1,
            period_secs: 86_400,
            max_confirmations_per_source: 3,
            lockout_secs: 7 * 86_400,
            penalty: 0.2,
            require_both: false,
        }
    }
}

/// Zone policy (5.3 to 5.6). All durations in seconds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ZonePolicy {
    /// Score threshold `T_local`.
    pub t_local: f64,
    /// Tiers `(min_active_clients, k)`, ascending; first tier from 0.
    pub k_tiers: Vec<(u32, u32)>,
    /// Hysteresis in clients (see module documentation).
    pub k_hysteresis: u32,
    /// Evaluation window.
    pub window_secs: u64,
    /// Minimum distribution of the observations within the window.
    pub min_span_secs: u64,
    /// Cap on a client's contribution (before trust weighting).
    pub per_client_cap: f64,
    /// Length of a dedup bucket.
    pub dedup_bucket_secs: u64,
    /// Counting reports per `(client, key, scenario, bucket)`.
    pub max_count_per_bucket: u32,
    /// Scenario table.
    pub scenarios: BTreeMap<String, ScenarioPolicy>,
    /// Base TTL of the first decision.
    pub ttl_base_secs: u64,
    /// Maximum TTL.
    pub ttl_max_secs: u64,
    /// Backoff factor (>= 2; default 4: 1 h, 4 h, 16 h).
    pub backoff_factor: u32,
    /// From this trust on, a client counts as "not new" (Sybil protection).
    pub new_client_trust_threshold: f64,
    /// Cap on trust.
    pub max_trust: f64,
    /// Trust parameters.
    pub trust: TrustPolicy,
    /// Minimum number of individual IPs with a decision per prefix for aggregation.
    pub min_distinct_ips_per_prefix: u32,
    /// Factor on `t_local` for the sum threshold of the aggregation.
    pub prefix_threshold_factor: f64,
    /// Hard cap on keys per board.
    pub max_keys: usize,
    /// Minimum `k` and minimum number of clients for a full quorum
    /// (`single_source = false`); per 5.3 at least 2.
    pub full_quorum_k: u32,
    /// Maximum number of proposed individual addresses per key (>= 1).
    pub max_targets_per_key: usize,
    /// Single-client mode (opt-in, default `false`): a single local client may
    /// trigger a decision on its own (only sensible for zones with one host).
    /// For this, `max_trust * per_client_cap >= t_local` must hold; the coupling
    /// `aggregate_max_score + max_trust * per_client_cap < t_local` does not apply.
    /// Foreign signals (peer aggregates) never count towards the score in this
    /// mode, regardless of the number of local clients. Such decisions have `k = 1`,
    /// are not `shareable` and never leave the zone. If the zone grows into a
    /// `k_tiers` tier with `k >= 2`, single clients no longer trigger anything.
    pub allow_single_client: bool,
    /// Evaluation of foreign decisions from peers (5.7, quorum at peer level).
    pub peer: PeerPolicy,
}

/// Quorum at peer level per zone (5.7): when foreign decisions from peers are
/// adopted into this zone.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PeerPolicy {
    /// Minimum number of independent votes (operator or origin master) without
    /// `single_source`.
    pub k_peer: u32,
    /// Threshold `T_peer` for the sum of the weighted contributions.
    pub t_peer: f64,
    /// Maximum weight of a contribution with `single_source = true`.
    pub single_source_weight: f64,
    /// Time window within which contributions count together.
    pub window_secs: u64,
    /// Highest TTL of adopted peer decisions of this zone.
    pub max_ttl_secs: u64,
    /// Maximum number of contributions collected at the same time (memory limit).
    pub max_entries: usize,
    /// The local score of the same target is added to the sum.
    pub include_local_score: bool,
    /// Weight of an aggregate (factor on `trust(peer)`), see
    /// [`ScoreBoard::evaluate_with_external`].
    pub aggregate_weight: f64,
    /// Upper limit on the entire foreign aggregate contribution per target in the local score.
    pub aggregate_max_score: f64,
    /// Community quorum option (default `false`): a block decision that the pinned
    /// `upstream_community` master originates itself (verified chain, `source = community`,
    /// `action = block`, i.e. confirmed by its `k_c` quorum and promoted) counts as a full
    /// peer quorum on its own in this zone. Accept policy and all other checks still apply.
    pub community_counts_as_quorum: bool,
}

impl Default for PeerPolicy {
    fn default() -> Self {
        Self {
            k_peer: 2,
            t_peer: 1.0,
            single_source_weight: 0.1,
            window_secs: 3_600,
            max_ttl_secs: 86_400,
            max_entries: 10_000,
            include_local_score: false,
            aggregate_weight: 0.5,
            aggregate_max_score: 1.0,
            community_counts_as_quorum: false,
        }
    }
}

impl PeerPolicy {
    /// Checks the invariants.
    ///
    /// # Errors
    /// [`ScoringError::InvalidPolicy`] or [`ScoringError::NonFinite`].
    pub fn validate(&self) -> Result<(), ScoringError> {
        check_pos("peer.t_peer", self.t_peer)?;
        if !self.single_source_weight.is_finite() {
            return Err(ScoringError::NonFinite("peer.single_source_weight"));
        }
        if self.single_source_weight < 0.0 {
            return Err(invalid("peer.single_source_weight muss >= 0 sein"));
        }
        if self.k_peer == 0 {
            return Err(invalid("peer.k_peer muss >= 1 sein"));
        }
        check_secs("peer.window_secs", self.window_secs)?;
        check_secs("peer.max_ttl_secs", self.max_ttl_secs)?;
        if self.max_entries == 0 {
            return Err(invalid("peer.max_entries muss >= 1 sein"));
        }
        for (name, v) in [
            ("peer.aggregate_weight", self.aggregate_weight),
            ("peer.aggregate_max_score", self.aggregate_max_score),
        ] {
            if !v.is_finite() {
                return Err(ScoringError::NonFinite(name));
            }
            if v < 0.0 {
                return Err(invalid("peer.aggregate_* muss >= 0 sein"));
            }
        }
        Ok(())
    }
}

impl Default for ZonePolicy {
    fn default() -> Self {
        let mut scenarios = BTreeMap::new();
        // Placeholder scenarios; the real table comes from the zone configuration.
        scenarios.insert(
            "ssh-bruteforce".to_owned(),
            ScenarioPolicy {
                weight: 1.0,
                half_life_secs: 3_600,
                block_scope: BlockScope::Single,
            },
        );
        scenarios.insert(
            "http-exploit".to_owned(),
            ScenarioPolicy {
                weight: 2.0,
                half_life_secs: 7_200,
                block_scope: BlockScope::Slash64,
            },
        );
        Self {
            t_local: 3.0,
            k_tiers: vec![(0, 1), (5, 2), (20, 3)],
            k_hysteresis: 2,
            window_secs: 3_600,
            min_span_secs: 300,
            per_client_cap: 2.0,
            dedup_bucket_secs: 300,
            max_count_per_bucket: 3,
            scenarios,
            ttl_base_secs: 3_600,
            ttl_max_secs: 7 * 86_400,
            backoff_factor: 4,
            new_client_trust_threshold: 0.3,
            max_trust: 0.9,
            trust: TrustPolicy::default(),
            min_distinct_ips_per_prefix: 5,
            prefix_threshold_factor: 2.0,
            max_keys: 100_000,
            full_quorum_k: 2,
            max_targets_per_key: 16,
            allow_single_client: false,
            peer: PeerPolicy::default(),
        }
    }
}

fn invalid(msg: &str) -> ScoringError {
    ScoringError::InvalidPolicy(msg.to_owned())
}

fn check_pos(name: &'static str, v: f64) -> Result<(), ScoringError> {
    if !v.is_finite() {
        return Err(ScoringError::NonFinite(name));
    }
    if v <= 0.0 {
        return Err(ScoringError::InvalidPolicy(format!("{name} muss > 0 sein")));
    }
    Ok(())
}

fn check_secs(name: &str, v: u64) -> Result<(), ScoringError> {
    if v == 0 || v > MAX_SECS {
        return Err(ScoringError::InvalidPolicy(format!(
            "{name} muss in 1..={MAX_SECS} liegen"
        )));
    }
    Ok(())
}

impl ZonePolicy {
    /// Checks all invariants of a new policy.
    ///
    /// # Errors
    /// [`ScoringError::InvalidPolicy`] or [`ScoringError::NonFinite`].
    pub fn validate(&self) -> Result<(), ScoringError> {
        // No ASN source exists, so `require_both` can never be met and no client could gain trust.
        if self.trust.require_both {
            return Err(invalid(
                "trust.require_both is not supported: no ASN source exists, so no client could ever gain trust",
            ));
        }
        self.check_invariants()
    }

    /// All invariants except `require_both`. Boards and ledgers are built from this check, so a
    /// zone whose stored policy contains `require_both` still loads (the master logs a warning).
    fn check_invariants(&self) -> Result<(), ScoringError> {
        check_pos("t_local", self.t_local)?;
        check_pos("per_client_cap", self.per_client_cap)?;
        check_pos("max_trust", self.max_trust)?;
        check_pos(
            "new_client_trust_threshold",
            self.new_client_trust_threshold,
        )?;
        check_pos(
            "trust.gain_per_confirmation",
            self.trust.gain_per_confirmation,
        )?;
        check_pos("trust.gain_cap_per_period", self.trust.gain_cap_per_period)?;
        check_pos("trust.penalty", self.trust.penalty)?;
        if !self.trust.initial_trust.is_finite() {
            return Err(ScoringError::NonFinite("trust.initial_trust"));
        }
        if !self.trust.other_operator_factor.is_finite() {
            return Err(ScoringError::NonFinite("trust.other_operator_factor"));
        }
        if !self.prefix_threshold_factor.is_finite() {
            return Err(ScoringError::NonFinite("prefix_threshold_factor"));
        }

        // k tiers
        let Some(first) = self.k_tiers.first() else {
            return Err(invalid("k_tiers darf nicht leer sein"));
        };
        if first.0 != 0 {
            return Err(invalid("erste k-Stufe muss bei 0 aktiven Clients beginnen"));
        }
        for w in self.k_tiers.windows(2) {
            if w[1].0 <= w[0].0 {
                return Err(invalid("k_tiers müssen strikt aufsteigend sein"));
            }
            if w[1].1 < w[0].1 {
                return Err(invalid("k darf über die Stufen nicht sinken"));
            }
        }
        if self.k_tiers.iter().any(|t| t.1 == 0) {
            return Err(invalid("k muss >= 1 sein"));
        }

        check_secs("window_secs", self.window_secs)?;
        check_secs("dedup_bucket_secs", self.dedup_bucket_secs)?;
        check_secs("ttl_base_secs", self.ttl_base_secs)?;
        check_secs("ttl_max_secs", self.ttl_max_secs)?;
        check_secs("trust.period_secs", self.trust.period_secs)?;
        if self.min_span_secs > self.window_secs {
            return Err(invalid(
                "min_span_secs darf window_secs nicht überschreiten",
            ));
        }
        if self.ttl_max_secs < self.ttl_base_secs {
            return Err(invalid("ttl_max_secs muss >= ttl_base_secs sein"));
        }
        if self.trust.lockout_secs > MAX_SECS {
            return Err(invalid("trust.lockout_secs zu groß"));
        }
        if self.backoff_factor < 2 {
            return Err(invalid("backoff_factor muss >= 2 sein"));
        }
        if self.max_count_per_bucket == 0 {
            return Err(invalid("max_count_per_bucket muss >= 1 sein"));
        }
        if self.max_keys == 0 {
            return Err(invalid("max_keys muss >= 1 sein"));
        }
        if self.full_quorum_k < 2 {
            return Err(invalid("full_quorum_k muss >= 2 sein"));
        }
        if self.min_distinct_ips_per_prefix < 2 {
            return Err(invalid("min_distinct_ips_per_prefix muss >= 2 sein"));
        }
        if self.prefix_threshold_factor < 1.0 {
            return Err(invalid("prefix_threshold_factor muss >= 1 sein"));
        }
        if self.trust.max_confirmations_per_source == 0 {
            return Err(invalid("trust.max_confirmations_per_source muss >= 1 sein"));
        }
        if self.trust.other_operator_factor < 1.0 {
            return Err(invalid("trust.other_operator_factor muss >= 1 sein"));
        }
        if !(0.0..=1.0).contains(&self.max_trust) {
            return Err(invalid("max_trust muss in (0, 1] liegen"));
        }
        if self.new_client_trust_threshold > self.max_trust {
            return Err(invalid(
                "new_client_trust_threshold darf max_trust nicht überschreiten",
            ));
        }
        if !(0.0..=self.max_trust).contains(&self.trust.initial_trust) {
            return Err(invalid("trust.initial_trust muss in [0, max_trust] liegen"));
        }

        if self.max_targets_per_key == 0 {
            return Err(invalid("max_targets_per_key muss >= 1 sein"));
        }
        self.peer.validate()?;
        let single_client_max = self.max_trust * self.per_client_cap;
        if self.allow_single_client {
            // Single-client mode: a client must be able to reach the threshold on its
            // own, otherwise the switch has no effect. Foreign signals are ignored with
            // fewer than 2 local clients in the evaluation, even with two or more local
            // clients (see `evaluate_with_external`).
            if single_client_max < self.t_local {
                return Err(invalid(&format!(
                    "allow_single_client: max_trust * per_client_cap ({single_client_max}) muss >= t_local ({}) sein; per_client_cap oder max_trust erhöhen bzw. t_local senken",
                    self.t_local
                )));
            }
        } else if self.peer.aggregate_max_score + single_client_max >= self.t_local {
            // Foreign aggregates must never reach the threshold together with the
            // strongest single local client (`per_client_cap * max_trust`): a foreign
            // signal thus never replaces local evidence.
            return Err(invalid(&format!(
                "peer.aggregate_max_score ({}) + max_trust * per_client_cap ({}) muss < t_local ({}) sein",
                self.peer.aggregate_max_score, single_client_max, self.t_local
            )));
        }
        if self.scenarios.is_empty() {
            return Err(invalid("mindestens ein Szenario erforderlich"));
        }
        for (name, s) in &self.scenarios {
            if name.is_empty() {
                return Err(invalid("Szenario-Name darf nicht leer sein"));
            }
            check_pos("scenario.weight", s.weight)?;
            check_secs("scenario.half_life_secs", s.half_life_secs)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// KTracker
// ---------------------------------------------------------------------------

/// Derives the quorum `k` from the number of active clients (with hysteresis).
#[derive(Debug, Clone)]
pub struct KTracker {
    tiers: Vec<(u32, u32)>,
    hysteresis: u32,
    idx: usize,
}

impl KTracker {
    /// Creates a tracker at the lowest tier.
    ///
    /// # Errors
    /// For invalid tiers (empty, not ascending, first tier != 0, `k == 0`).
    /// `k == 0`).
    pub fn new(tiers: Vec<(u32, u32)>, hysteresis: u32) -> Result<Self, ScoringError> {
        let p = ZonePolicy {
            k_tiers: tiers.clone(),
            ..ZonePolicy::default()
        };
        p.validate()?;
        Ok(Self {
            tiers,
            hysteresis,
            idx: 0,
        })
    }

    fn plain_index(&self, active: u32) -> usize {
        self.tiers.iter().rposition(|t| t.0 <= active).unwrap_or(0)
    }

    /// Current `k`.
    #[must_use]
    pub fn k(&self) -> u32 {
        self.tiers.get(self.idx).map_or(1, |t| t.1)
    }

    /// Updates the tier based on the number of active clients and returns `k`.
    /// Rule: see the module documentation (hysteresis).
    pub fn update(&mut self, active: u32) -> u32 {
        let target = self.plain_index(active);
        if target > self.idx {
            self.idx = target;
        } else if target < self.idx {
            let cur_min = self.tiers.get(self.idx).map_or(0, |t| t.0);
            if active < cur_min && cur_min - active >= self.hysteresis {
                self.idx = target;
            }
        }
        self.k()
    }
}

// ---------------------------------------------------------------------------
// Backoff
// ---------------------------------------------------------------------------

/// Next TTL (seconds) and strike.
///
/// `previous_strike = None`: first decision (`ttl_base`, strike 0).
/// `Some(s)`: strike `s + 1`, TTL `ttl_base * backoff_factor^(s+1)`,
/// capped at `ttl_max`.
#[must_use]
pub fn next_ttl(previous_strike: Option<u32>, policy: &ZonePolicy) -> (u64, u32) {
    let strike = previous_strike.map_or(0, |s| s.saturating_add(1));
    let factor = u64::from(policy.backoff_factor);
    let mut ttl = policy.ttl_base_secs;
    for _ in 0..strike {
        ttl = ttl.saturating_mul(factor);
        if ttl >= policy.ttl_max_secs {
            break;
        }
    }
    (ttl.min(policy.ttl_max_secs), strike)
}

// ---------------------------------------------------------------------------
// Observations and ScoreBoard
// ---------------------------------------------------------------------------

/// One observation of a client.
#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    /// Reporter.
    pub client_id: String,
    /// Current trust of the reporter (limited to `[0, max_trust]`).
    pub client_trust: f64,
    /// Subnet of the client (/24 or /48).
    pub client_subnet: IpNet,
    /// ASN of the client, if known.
    pub client_asn: Option<u32>,
    /// Scenario.
    pub scenario: String,
    /// Reported IP.
    pub target: IpAddr,
    /// Time of the observation.
    pub observed_at: UnixSecs,
}

/// Result of [`ScoreBoard::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObserveReport {
    /// `false` if the report did not count because of the dedup limit.
    pub counted: bool,
    /// Keys evicted because of the key cap.
    pub evicted_keys: usize,
}

/// Result of [`ScoreBoard::prune`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PruneReport {
    /// Removed observation entries.
    pub removed_entries: usize,
    /// Removed (empty) keys.
    pub removed_keys: usize,
}

/// Proposal for a decision.
#[derive(Debug, Clone, PartialEq)]
pub struct DecisionProposal {
    /// Networks to block (never empty): for `Single` the contributing individual
    /// addresses (sorted, deduplicated), otherwise the /64 or the IPv4 address.
    pub targets: Vec<IpNet>,
    /// The list was truncated to `max_targets_per_key`.
    pub targets_truncated: bool,
    /// Contributing scenarios (sorted).
    pub scenarios: Vec<String>,
    /// Score.
    pub score: f64,
    /// Independence share, see module documentation.
    pub confidence: f64,
    /// TTL in seconds.
    pub ttl_secs: u64,
    /// Strike (0 = first decision).
    pub strike: u32,
    /// May leave the zone (`k >= 2`).
    pub shareable: bool,
    /// Full diversity quorum not met.
    pub single_source: bool,
}

/// Result of [`ScoreBoard::evaluate`].
#[derive(Debug, Clone, PartialEq)]
pub struct Evaluation {
    /// Score (finite).
    pub score: f64,
    /// Clients with a positive contribution.
    pub distinct_clients: u32,
    /// Only `score >= t_local` (without quorum/spread/trust check).
    pub meets_threshold: bool,
    /// Current `k` of the zone.
    pub k: u32,
    /// Distribution of the contributing observations in seconds.
    pub span_secs: u64,
    /// At least one contribution from a client above the newcomer threshold.
    pub trusted_contributor: bool,
    /// Proposal, if all conditions are met.
    pub decision: Option<DecisionProposal>,
}

/// Exportable summary of a key per scenario (TECH_STACK 5.10:
/// only prefix, scenario, time window and counters; no client IDs).
#[derive(Debug, Clone, PartialEq)]
pub struct AggregateSummary {
    /// Counting key (IPv4 /32, IPv6 /64).
    pub key: IpNet,
    /// Scenario.
    pub scenario: String,
    /// First observation in the window.
    pub first_seen: UnixSecs,
    /// Last observation in the window.
    pub last_seen: UnixSecs,
    /// Number of distinct clients of the scenario (without identities).
    pub distinct_clients: u32,
    /// Sum of the reports in the window.
    pub count: u32,
    /// Total score of the key (only for sorting/filtering).
    pub score: f64,
    /// Full diversity quorum not met.
    pub single_source: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EntryKey {
    client_id: String,
    scenario: String,
    bucket: i64,
}

#[derive(Debug, Clone)]
struct Entry {
    count: u32,
    first_at: UnixSecs,
    last_at: UnixSecs,
    trust: f64,
    subnet: IpNet,
    asn: Option<u32>,
    /// Reported individual addresses with the number of reports per address (at most
    /// `max_targets_per_key` addresses per entry).
    targets: BTreeMap<IpAddr, u32>,
    /// Further addresses were not stored because of the cap.
    targets_overflow: bool,
}

impl Entry {
    /// Records a target address; when the set is full, only the overflow flag is set
    /// (memory remains limited by `max_targets_per_key`).
    fn record_target(&mut self, ip: IpAddr, max: usize) {
        if let Some(n) = self.targets.get_mut(&ip) {
            *n = n.saturating_add(1);
        } else if self.targets.len() < max {
            self.targets.insert(ip, 1);
        } else {
            self.targets_overflow = true;
        }
    }
}

#[derive(Debug, Clone, Default)]
struct KeyState {
    entries: HashMap<EntryKey, Entry>,
}

#[derive(Debug, Clone, Copy)]
struct StrikeRecord {
    strike: u32,
    expires_at: UnixSecs,
}

struct ClientAgg {
    raw: f64,
    trust: f64,
    trust_at: UnixSecs,
    subnet: IpNet,
    asn: Option<u32>,
    first: UnixSecs,
    last: UnixSecs,
}

struct Analysis {
    score: f64,
    distinct: u32,
    span: u64,
    trusted: bool,
    confidence: f64,
    scenarios: BTreeSet<String>,
    /// All contributing scenarios are `Slash64` (and there is at least one).
    all_slash64: bool,
    /// Contribution per observed individual address (only contributing clients).
    addr_contrib: BTreeMap<IpAddr, f64>,
    /// At least one contributing entry has discarded addresses.
    targets_overflow: bool,
    last_seen: UnixSecs,
}

/// Scoreboard of a zone.
#[derive(Debug, Clone)]
pub struct ScoreBoard {
    policy: ZonePolicy,
    ktracker: KTracker,
    keys: HashMap<IpNet, KeyState>,
    strikes: HashMap<IpNet, StrikeRecord>,
    evictions_total: u64,
}

fn find(parent: &mut [usize], i: usize) -> usize {
    let mut root = i;
    while parent[root] != root {
        root = parent[root];
    }
    let mut cur = i;
    while parent[cur] != root {
        let next = parent[cur];
        parent[cur] = root;
        cur = next;
    }
    root
}

impl ScoreBoard {
    /// Creates a board.
    ///
    /// # Errors
    /// If the policy is invalid.
    pub fn new(policy: ZonePolicy) -> Result<Self, ScoringError> {
        policy.check_invariants()?;
        let ktracker = KTracker::new(policy.k_tiers.clone(), policy.k_hysteresis)?;
        Ok(Self {
            policy,
            ktracker,
            keys: HashMap::new(),
            strikes: HashMap::new(),
            evictions_total: 0,
        })
    }

    /// Policy used.
    #[must_use]
    pub fn policy(&self) -> &ZonePolicy {
        &self.policy
    }

    /// Number of stored keys.
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Sum of all evictions since creation.
    #[must_use]
    pub fn evictions_total(&self) -> u64 {
        self.evictions_total
    }

    /// Combines keys with `score >= min_score` per scenario into exportable
    /// aggregates (at most `max`, strongest first). Contains no client IDs, subnets
    /// or ASNs of the reporters.
    pub fn export_aggregates(
        &mut self,
        now: UnixSecs,
        active_clients: u32,
        min_score: f64,
        max: usize,
    ) -> Vec<AggregateSummary> {
        let window = secs_i64(self.policy.window_secs);
        let full_k = self.policy.full_quorum_k;
        let mut keys: Vec<IpNet> = self.keys.keys().copied().collect();
        keys.sort();
        let mut out: Vec<AggregateSummary> = Vec::new();
        for key in keys {
            let ev = self.evaluate(key, now, active_clients);
            if ev.distinct_clients == 0 || ev.score < min_score {
                continue;
            }
            let single_source = !(ev.k >= full_k && ev.distinct_clients >= full_k);
            let Some(state) = self.keys.get(&key) else {
                continue;
            };
            let mut per: BTreeMap<&str, (UnixSecs, UnixSecs, u32, BTreeSet<&str>)> =
                BTreeMap::new();
            for (ek, e) in &state.entries {
                if now.saturating_sub(e.last_at).max(0) >= window {
                    continue;
                }
                let p = per.entry(ek.scenario.as_str()).or_insert((
                    e.first_at,
                    e.last_at,
                    0,
                    BTreeSet::new(),
                ));
                p.0 = p.0.min(e.first_at);
                p.1 = p.1.max(e.last_at);
                p.2 = p.2.saturating_add(e.count);
                p.3.insert(ek.client_id.as_str());
            }
            for (scenario, (first, last, count, clients)) in per {
                out.push(AggregateSummary {
                    key,
                    scenario: scenario.to_owned(),
                    first_seen: first,
                    last_seen: last,
                    distinct_clients: u32::try_from(clients.len()).unwrap_or(u32::MAX),
                    count,
                    score: ev.score,
                    single_source,
                });
            }
        }
        out.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then(a.key.cmp(&b.key))
                .then(a.scenario.cmp(&b.scenario))
        });
        out.truncate(max);
        out
    }

    /// Counting key of an IP (IPv6: /64).
    #[must_use]
    pub fn key_for(ip: IpAddr) -> IpNet {
        aggregation_key(ip)
    }

    /// Records an observation.
    ///
    /// # Errors
    /// Unknown scenario or non-finite trust.
    pub fn observe(&mut self, obs: &Observation) -> Result<ObserveReport, ScoringError> {
        if !obs.client_trust.is_finite() {
            return Err(ScoringError::NonFinite("client_trust"));
        }
        if !self.policy.scenarios.contains_key(&obs.scenario) {
            return Err(ScoringError::UnknownScenario(obs.scenario.clone()));
        }
        let trust = obs.client_trust.clamp(0.0, self.policy.max_trust);
        let key = aggregation_key(obs.target);
        let mut evicted = 0;
        if !self.keys.contains_key(&key) {
            evicted = self.evict_for_insert(obs.observed_at);
        }
        let bucket = obs
            .observed_at
            .div_euclid(secs_i64(self.policy.dedup_bucket_secs));
        let ek = EntryKey {
            client_id: obs.client_id.clone(),
            scenario: obs.scenario.clone(),
            bucket,
        };
        let max_count = self.policy.max_count_per_bucket;
        let max_targets = self.policy.max_targets_per_key;
        let target = normalize_ip(obs.target);
        let state = self.keys.entry(key).or_default();
        let counted = match state.entries.get_mut(&ek) {
            Some(e) => {
                // Addresses are recorded independently of the counting limit; only
                // score and count remain limited by `max_count`.
                e.record_target(target, max_targets);
                if e.count >= max_count {
                    false
                } else {
                    e.count += 1;
                    e.first_at = e.first_at.min(obs.observed_at);
                    if obs.observed_at >= e.last_at {
                        e.last_at = obs.observed_at;
                        e.trust = trust;
                        e.subnet = obs.client_subnet;
                        e.asn = obs.client_asn;
                    }
                    true
                }
            }
            None => {
                let mut e = Entry {
                    count: 1,
                    first_at: obs.observed_at,
                    last_at: obs.observed_at,
                    trust,
                    subnet: obs.client_subnet,
                    asn: obs.client_asn,
                    targets: BTreeMap::new(),
                    targets_overflow: false,
                };
                e.record_target(target, max_targets);
                state.entries.insert(ek, e);
                true
            }
        };
        Ok(ObserveReport {
            counted,
            evicted_keys: evicted,
        })
    }

    /// Removes observations outside the window and expired strike entries.
    pub fn prune(&mut self, now: UnixSecs) -> PruneReport {
        let window = secs_i64(self.policy.window_secs);
        let mut report = PruneReport::default();
        for state in self.keys.values_mut() {
            let before = state.entries.len();
            state
                .entries
                .retain(|_, e| now.saturating_sub(e.last_at).max(0) < window);
            report.removed_entries += before - state.entries.len();
        }
        let before = self.keys.len();
        self.keys.retain(|_, s| !s.entries.is_empty());
        report.removed_keys = before - self.keys.len();
        let keep = secs_i64(self.policy.ttl_max_secs);
        self.strikes
            .retain(|_, r| now < r.expires_at.saturating_add(keep));
        report
    }

    /// Records an issued decision (strike/expiry) for the backoff.
    pub fn commit_decision(&mut self, proposal: &DecisionProposal, now: UnixSecs) {
        let Some(first) = proposal.targets.first() else {
            return;
        };
        let key = aggregation_key(first.addr());
        let max = self.policy.max_keys;
        if self.strikes.len() >= max && !self.strikes.contains_key(&key) {
            let oldest = self
                .strikes
                .iter()
                .min_by_key(|(k, r)| (r.expires_at, **k))
                .map(|(k, _)| *k);
            if let Some(k) = oldest {
                self.strikes.remove(&k);
            }
        }
        self.strikes.insert(
            key,
            StrikeRecord {
                strike: proposal.strike,
                expires_at: now.saturating_add(secs_i64(proposal.ttl_secs)),
            },
        );
    }

    /// Evaluates a key (see module documentation). `active_clients` is the number
    /// of clients in status `active`.
    pub fn evaluate(&mut self, key: IpNet, now: UnixSecs, active_clients: u32) -> Evaluation {
        self.evaluate_with_external(key, now, active_clients, 0.0)
    }

    /// Like [`Self::evaluate`], but additionally an already weighted and capped
    /// contribution of foreign aggregates (`external_score`, foreign signals 5.7)
    /// flows into the score. The contribution only increases the score: `k` (distinct
    /// local clients), time span and trustworthy contribution are determined
    /// exclusively from local observations; a foreign signal can therefore never
    /// alone trigger a decision. In single-client mode (`allow_single_client`)
    /// `external_score` is ignored regardless of the number of local clients.
    /// Non-finite/negative values count as 0.
    pub fn evaluate_with_external(
        &mut self,
        key: IpNet,
        now: UnixSecs,
        active_clients: u32,
        external_score: f64,
    ) -> Evaluation {
        let k = self.ktracker.update(active_clients);
        let empty = KeyState::default();
        let state = self.keys.get(&key).unwrap_or(&empty);
        let mut a = self.analyze(state, now);
        // In single-client mode a foreign signal never counts towards the score,
        // not even with two or more local clients (no cap relative to `t_local`).
        let external_allowed = !self.policy.allow_single_client;
        if a.distinct > 0 && external_allowed {
            a.score = finite_or_zero(a.score + finite_or_zero(external_score).max(0.0));
        }

        let meets_threshold = a.score >= self.policy.t_local;
        let ok =
            meets_threshold && a.distinct >= k && a.span >= self.policy.min_span_secs && a.trusted;

        let decision = if ok {
            let prev = self
                .strikes
                .get(&key)
                .filter(|r| {
                    now < r
                        .expires_at
                        .saturating_add(secs_i64(self.policy.ttl_max_secs))
                })
                .map(|r| r.strike);
            let (ttl_secs, strike) = next_ttl(prev, &self.policy);
            let (targets, targets_truncated) = match key {
                IpNet::V6(_) if !a.all_slash64 && !a.addr_contrib.is_empty() => {
                    let max = self.policy.max_targets_per_key;
                    let mut ranked: Vec<(IpAddr, f64)> =
                        a.addr_contrib.iter().map(|(ip, c)| (*ip, *c)).collect();
                    let truncated = ranked.len() > max || a.targets_overflow;
                    if ranked.len() > max {
                        ranked.sort_by(|x, y| y.1.total_cmp(&x.1).then(x.0.cmp(&y.0)));
                        ranked.truncate(max);
                    }
                    let mut v: Vec<IpNet> = ranked.iter().map(|(ip, _)| IpNet::from(*ip)).collect();
                    v.sort();
                    (v, truncated)
                }
                _ => (vec![key], false),
            };
            let full = k >= self.policy.full_quorum_k && a.distinct >= self.policy.full_quorum_k;
            Some(DecisionProposal {
                targets,
                targets_truncated,
                scenarios: a.scenarios.iter().cloned().collect(),
                score: a.score,
                confidence: a.confidence,
                ttl_secs,
                strike,
                shareable: k >= 2,
                single_source: !full,
            })
        } else {
            None
        };

        Evaluation {
            score: a.score,
            distinct_clients: a.distinct,
            meets_threshold,
            k,
            span_secs: a.span,
            trusted_contributor: a.trusted,
            decision,
        }
    }

    fn analyze(&self, state: &KeyState, now: UnixSecs) -> Analysis {
        let window = secs_i64(self.policy.window_secs);
        let window_start = now.saturating_sub(window);
        let max_trust = self.policy.max_trust;

        let mut clients: HashMap<&str, ClientAgg> = HashMap::new();
        let mut last_seen = i64::MIN;
        for (ek, e) in &state.entries {
            let age = now.saturating_sub(e.last_at).max(0);
            if age >= window {
                continue;
            }
            let Some(sc) = self.policy.scenarios.get(&ek.scenario) else {
                continue;
            };
            last_seen = last_seen.max(e.last_at);
            let decay = 0.5_f64.powf(age as f64 / sc.half_life_secs as f64);
            let raw = finite_or_zero(f64::from(e.count) * sc.weight * decay);
            let agg = clients.entry(ek.client_id.as_str()).or_insert(ClientAgg {
                raw: 0.0,
                trust: e.trust,
                trust_at: e.last_at,
                subnet: e.subnet,
                asn: e.asn,
                first: e.first_at,
                last: e.last_at,
            });
            agg.raw += raw;
            agg.first = agg.first.min(e.first_at);
            agg.last = agg.last.max(e.last_at);
            if e.last_at >= agg.trust_at {
                agg.trust_at = e.last_at;
                agg.trust = e.trust;
                agg.subnet = e.subnet;
                agg.asn = e.asn;
            }
        }

        // Contributions per client.
        let mut counted: Vec<(&str, f64, &ClientAgg)> = Vec::new();
        for (id, agg) in &clients {
            let trust = finite_or_zero(agg.trust).clamp(0.0, max_trust);
            let contrib = finite_or_zero(agg.raw.min(self.policy.per_client_cap) * trust);
            if contrib > 0.0 {
                counted.push((id, contrib, agg));
            }
        }
        counted.sort_by(|a, b| a.0.cmp(b.0));

        let score = finite_or_zero(counted.iter().map(|c| c.1).sum());
        let distinct = u32::try_from(counted.len()).unwrap_or(u32::MAX);
        let trusted = counted
            .iter()
            .any(|c| c.2.trust >= self.policy.new_client_trust_threshold);

        let span = if counted.is_empty() {
            0
        } else {
            let min_first = counted
                .iter()
                .map(|c| c.2.first.max(window_start))
                .min()
                .unwrap_or(now);
            let max_last = counted.iter().map(|c| c.2.last).max().unwrap_or(now);
            u64::try_from(max_last.saturating_sub(min_first)).unwrap_or(0)
        };

        // Independence groups (same subnet or same ASN).
        let n = counted.len();
        let mut parent: Vec<usize> = (0..n).collect();
        for i in 0..n {
            for j in (i + 1)..n {
                let (a, b) = (counted[i].2, counted[j].2);
                let same_asn = matches!((a.asn, b.asn), (Some(x), Some(y)) if x == y);
                if a.subnet == b.subnet || same_asn {
                    let (ri, rj) = (find(&mut parent, i), find(&mut parent, j));
                    if ri != rj {
                        parent[rj] = ri;
                    }
                }
            }
        }
        let mut group_scores: HashMap<usize, f64> = HashMap::new();
        for (i, c) in counted.iter().enumerate() {
            *group_scores.entry(find(&mut parent, i)).or_insert(0.0) += c.1;
        }
        let max_group = group_scores.values().copied().fold(0.0_f64, f64::max);
        let confidence = if score > 0.0 {
            finite_or_zero(1.0 - max_group / score).clamp(0.0, 1.0)
        } else {
            0.0
        };

        // Scenarios/addresses only from contributing clients.
        let counted_ids: BTreeSet<&str> = counted.iter().map(|c| c.0).collect();
        let mut scenarios = BTreeSet::new();
        let mut any_single = false;
        let mut any_slash64 = false;
        let mut addr_contrib: BTreeMap<IpAddr, f64> = BTreeMap::new();
        let mut targets_overflow = false;
        for (ek, e) in &state.entries {
            let age = now.saturating_sub(e.last_at).max(0);
            if age >= window || !counted_ids.contains(ek.client_id.as_str()) {
                continue;
            }
            let Some(sc) = self.policy.scenarios.get(&ek.scenario) else {
                continue;
            };
            scenarios.insert(ek.scenario.clone());
            let decay = 0.5_f64.powf(age as f64 / sc.half_life_secs as f64);
            let raw = finite_or_zero(f64::from(e.count) * sc.weight * decay);
            targets_overflow |= e.targets_overflow;
            // Contribution of the entry, proportionally according to reports per address.
            let reports: f64 = e.targets.values().map(|n| f64::from(*n)).sum();
            if reports > 0.0 {
                for (ip, n) in &e.targets {
                    *addr_contrib.entry(*ip).or_insert(0.0) += raw * f64::from(*n) / reports;
                }
            }
            match sc.block_scope {
                BlockScope::Slash64 => any_slash64 = true,
                BlockScope::Single => any_single = true,
            }
        }

        Analysis {
            score,
            distinct,
            span,
            trusted,
            confidence,
            scenarios,
            all_slash64: any_slash64 && !any_single,
            addr_contrib,
            targets_overflow,
            last_seen,
        }
    }

    /// Evicts, when `max_keys` is reached, the keys with the lowest score (batch
    /// down to 90 %), so that the effort stays amortized.
    fn evict_for_insert(&mut self, now: UnixSecs) -> usize {
        let max = self.policy.max_keys;
        if self.keys.len() < max {
            return 0;
        }
        let target = (max - max / 10).min(max - 1);
        let mut scored: Vec<(f64, i64, IpNet)> = self
            .keys
            .iter()
            .map(|(k, s)| {
                let a = self.analyze(s, now);
                (a.score, a.last_seen, *k)
            })
            .collect();
        scored.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
        let n = scored.len().saturating_sub(target);
        for (_, _, k) in scored.into_iter().take(n) {
            self.keys.remove(&k);
        }
        self.evictions_total = self.evictions_total.saturating_add(n as u64);
        n
    }
}

// ---------------------------------------------------------------------------
// Prefix aggregation
// ---------------------------------------------------------------------------

/// Aggregates individual IP decisions `(IpNet /32 or /128, score)` into /24
/// (IPv4) or /64 (IPv6).
///
/// A prefix is only output if it contains at least `min_distinct_ips_per_prefix`
/// different individual IPs AND their total score is `>= t_local *
/// prefix_threshold_factor`. Inputs that are not individual addresses (wider
/// networks) are ignored; the output is never wider than /24 or /64. Entries with a
/// non-finite score are ignored.
#[must_use]
pub fn aggregate_prefixes(decisions: &[(IpNet, f64)], policy: &ZonePolicy) -> Vec<IpNet> {
    let mut groups: BTreeMap<IpNet, BTreeMap<IpAddr, f64>> = BTreeMap::new();
    for (net, score) in decisions {
        let (prefix, addr) = match net {
            IpNet::V4(n) if n.prefix_len() == 32 => {
                let Ok(p) = Ipv4Net::new(n.addr(), 24) else {
                    continue;
                };
                (IpNet::V4(p.trunc()), IpAddr::V4(n.addr()))
            }
            IpNet::V6(n) if n.prefix_len() == 128 => {
                let Ok(p) = Ipv6Net::new(n.addr(), 64) else {
                    continue;
                };
                (IpNet::V6(p.trunc()), IpAddr::V6(n.addr()))
            }
            _ => continue,
        };
        if !score.is_finite() {
            continue;
        }
        let s = score.max(0.0);
        let slot = groups.entry(prefix).or_default().entry(addr).or_insert(0.0);
        *slot = slot.max(s);
    }
    let min_ips = usize::try_from(policy.min_distinct_ips_per_prefix).unwrap_or(usize::MAX);
    let threshold = policy.t_local * policy.prefix_threshold_factor;
    groups
        .into_iter()
        .filter(|(_, ips)| {
            ips.len() >= min_ips && finite_or_zero(ips.values().sum::<f64>()) >= threshold
        })
        .map(|(p, _)| p)
        .collect()
}

// ---------------------------------------------------------------------------
// Trust
// ---------------------------------------------------------------------------

/// Identity of a client for the trust evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientInfo {
    /// Client ID.
    pub client_id: String,
    /// Subnet (/24 or /48).
    pub subnet: IpNet,
    /// ASN, if known.
    pub asn: Option<u32>,
    /// Operator.
    pub operator_id: String,
}

/// Reason for a trust deduction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PenaltyReason {
    /// False alarm / allowlist match.
    FalsePositive,
    /// Rate-limit violation.
    RateLimitViolation,
    /// Repeatedly invalid signatures.
    InvalidSignature,
}

/// Result of [`TrustLedger::confirm`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ConfirmOutcome {
    /// Trust increased by this amount.
    Gained(f64),
    /// Confirmation from the same client.
    SameClient,
    /// Same subnet/ASN (depending on `require_both`): does not count.
    NotIndependent,
    /// Blocking period after an anomaly is active.
    Locked,
    /// `max_trust` already reached.
    AtMaxTrust,
    /// Source cap reached.
    SourceCapReached,
    /// Period cap reached.
    PeriodCapReached,
}

#[derive(Debug, Clone)]
struct TrustState {
    trust: f64,
    period: i64,
    gained: f64,
    locked_until: UnixSecs,
    per_source: HashMap<String, u32>,
    last_penalty: Option<(PenaltyReason, UnixSecs)>,
}

/// Trust account per client.
#[derive(Debug, Clone)]
pub struct TrustLedger {
    policy: ZonePolicy,
    clients: HashMap<String, TrustState>,
}

impl TrustLedger {
    /// Creates a ledger.
    ///
    /// # Errors
    /// If the policy is invalid.
    pub fn new(policy: &ZonePolicy) -> Result<Self, ScoringError> {
        policy.check_invariants()?;
        Ok(Self {
            policy: policy.clone(),
            clients: HashMap::new(),
        })
    }

    fn fresh(&self, now: UnixSecs) -> TrustState {
        TrustState {
            trust: self.policy.trust.initial_trust,
            period: now.div_euclid(secs_i64(self.policy.trust.period_secs)),
            gained: 0.0,
            locked_until: i64::MIN,
            per_source: HashMap::new(),
            last_penalty: None,
        }
    }

    /// Current trust (starting trust, if unknown).
    #[must_use]
    pub fn trust(&self, client_id: &str) -> f64 {
        self.clients
            .get(client_id)
            .map_or(self.policy.trust.initial_trust, |s| s.trust)
    }

    /// Sets the trust of a client (e.g. from persistence); the value is limited to
    /// `[0, max_trust]`, non-finite values count as 0. Blocking period and period
    /// counters remain unaffected.
    pub fn set_trust(&mut self, client_id: &str, trust: f64, now: UnixSecs) {
        let trust = if trust.is_finite() {
            trust.clamp(0.0, self.policy.max_trust)
        } else {
            0.0
        };
        let fresh = self.fresh(now);
        self.clients
            .entry(client_id.to_owned())
            .or_insert(fresh)
            .trust = trust;
    }

    /// Last deduction (reason, time).
    #[must_use]
    pub fn last_penalty(&self, client_id: &str) -> Option<(PenaltyReason, UnixSecs)> {
        self.clients.get(client_id).and_then(|s| s.last_penalty)
    }

    fn independent(&self, a: &ClientInfo, b: &ClientInfo) -> bool {
        let subnet_differs = a.subnet != b.subnet;
        let asn_differs = matches!((a.asn, b.asn), (Some(x), Some(y)) if x != y);
        if self.policy.trust.require_both {
            subnet_differs && asn_differs
        } else {
            subnet_differs || asn_differs
        }
    }

    /// `confirming` confirms a report from `confirmed`.
    pub fn confirm(
        &mut self,
        confirmed: &ClientInfo,
        confirming: &ClientInfo,
        now: UnixSecs,
    ) -> ConfirmOutcome {
        if confirmed.client_id == confirming.client_id {
            return ConfirmOutcome::SameClient;
        }
        if !self.independent(confirmed, confirming) {
            return ConfirmOutcome::NotIndependent;
        }
        let tp = self.policy.trust.clone();
        let max_trust = self.policy.max_trust;
        let fresh = self.fresh(now);
        let st = self
            .clients
            .entry(confirmed.client_id.clone())
            .or_insert(fresh);

        let idx = now.div_euclid(secs_i64(tp.period_secs));
        if st.period != idx {
            st.period = idx;
            st.gained = 0.0;
            st.per_source.clear();
        }
        if now < st.locked_until {
            return ConfirmOutcome::Locked;
        }
        if st.trust >= max_trust {
            return ConfirmOutcome::AtMaxTrust;
        }
        let used = st
            .per_source
            .get(&confirming.client_id)
            .copied()
            .unwrap_or(0);
        if used >= tp.max_confirmations_per_source {
            return ConfirmOutcome::SourceCapReached;
        }
        let mut gain = tp.gain_per_confirmation;
        if confirmed.operator_id != confirming.operator_id {
            gain *= tp.other_operator_factor;
        }
        let room = tp.gain_cap_per_period - st.gained;
        if room <= 0.0 {
            return ConfirmOutcome::PeriodCapReached;
        }
        let gain = finite_or_zero(gain).min(room).min(max_trust - st.trust);
        st.trust += gain;
        st.gained += gain;
        st.per_source.insert(confirming.client_id.clone(), used + 1);
        ConfirmOutcome::Gained(gain)
    }

    /// Lowers the trust and starts the blocking period. Returns the new trust value.
    pub fn penalize(&mut self, client_id: &str, reason: PenaltyReason, now: UnixSecs) -> f64 {
        let penalty = self.policy.trust.penalty;
        let lock = secs_i64(self.policy.trust.lockout_secs);
        let fresh = self.fresh(now);
        let st = self.clients.entry(client_id.to_owned()).or_insert(fresh);
        st.trust = (st.trust - penalty).max(0.0);
        st.locked_until = now.saturating_add(lock);
        st.last_penalty = Some((reason, now));
        st.trust
    }
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;

    const H: i64 = 3_600;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn policy() -> ZonePolicy {
        let mut p = ZonePolicy {
            t_local: 1.0,
            per_client_cap: 2.0,
            dedup_bucket_secs: 60,
            max_count_per_bucket: 3,
            ..ZonePolicy::default()
        };
        p.scenarios.clear();
        p.scenarios.insert(
            "ssh".into(),
            ScenarioPolicy {
                weight: 1.0,
                half_life_secs: 3_600,
                block_scope: BlockScope::Single,
            },
        );
        p.scenarios.insert(
            "web".into(),
            ScenarioPolicy {
                weight: 1.0,
                half_life_secs: 3_600,
                block_scope: BlockScope::Slash64,
            },
        );
        p
    }

    fn obs(client: u8, trust: f64, scenario: &str, target: &str, t: i64) -> Observation {
        Observation {
            client_id: format!("c{client}"),
            client_trust: trust,
            client_subnet: net(&format!("10.0.{client}.0/24")),
            client_asn: Some(64_000 + u32::from(client)),
            scenario: scenario.into(),
            target: ip(target),
            observed_at: t,
        }
    }

    fn key(s: &str) -> IpNet {
        aggregation_key(ip(s))
    }

    // ---- Policy ----

    #[test]
    fn default_policy_is_valid_and_deserializes_from_empty() {
        let p = ZonePolicy::default();
        p.validate().unwrap();
        let de = serde::de::value::MapDeserializer::<_, serde::de::value::Error>::new(
            std::iter::empty::<(&str, &str)>(),
        );
        let q = ZonePolicy::deserialize(de).unwrap();
        assert_eq!(p, q);
    }

    #[test]
    fn policy_validation_rejects_bad_values() {
        let mut p = ZonePolicy::default();
        p.t_local = f64::NAN;
        assert!(matches!(p.validate(), Err(ScoringError::NonFinite(_))));
        let mut p = ZonePolicy::default();
        p.k_tiers = vec![(1, 1)];
        assert!(p.validate().is_err());
        let mut p = ZonePolicy::default();
        p.k_tiers = vec![(0, 1), (5, 2), (5, 3)];
        assert!(p.validate().is_err());
        let mut p = ZonePolicy::default();
        p.k_tiers = vec![(0, 0)];
        assert!(p.validate().is_err());
        let mut p = ZonePolicy::default();
        p.backoff_factor = 1;
        assert!(p.validate().is_err());
        let mut p = ZonePolicy::default();
        p.ttl_max_secs = 10;
        assert!(p.validate().is_err());
        let mut p = ZonePolicy::default();
        p.min_span_secs = p.window_secs + 1;
        assert!(p.validate().is_err());
        let mut p = ZonePolicy::default();
        p.scenarios.clear();
        assert!(p.validate().is_err());
        let mut p = ZonePolicy::default();
        p.window_secs = u64::MAX;
        assert!(p.validate().is_err());
        assert!(ScoreBoard::new(p).is_err());
    }

    #[test]
    fn aggregate_max_score_is_bound_to_t_local() {
        // Default: 1.0 + 0.9 * 2.0 = 2.8 < 3.0.
        ZonePolicy::default().validate().unwrap();
        let mut p = ZonePolicy::default();
        p.peer.aggregate_max_score = 0.2; // 0.2 + 1.8 = 2.0 < 3.0
        p.validate().unwrap();
        p.peer.aggregate_max_score = 1.2; // 1.2 + 1.8 = 3.0, not < t_local
        let err = p.validate().unwrap_err().to_string();
        assert!(
            err.contains("aggregate_max_score") && err.contains("t_local"),
            "{err}"
        );
        p.peer.aggregate_max_score = 50.0;
        assert!(p.validate().is_err());
        // t_local lowered: the same aggregate limit is now too high.
        let mut p = ZonePolicy::default();
        p.t_local = 2.5;
        assert!(p.validate().is_err());
    }

    #[test]
    fn allow_single_client_defaults_off_and_old_policies_load() {
        assert!(!ZonePolicy::default().allow_single_client);
        // Loading old JSON policies without the field is checked by the master test
        // `policy_without_single_client_field_still_loads`.
        ZonePolicy::default().validate().unwrap();
    }

    #[test]
    fn allow_single_client_validation() {
        // Switch on, default values: 0.9 * 2.0 = 1.8 < 3.0 -> ineffective -> error.
        let mut p = ZonePolicy::default();
        p.allow_single_client = true;
        let err = p.validate().unwrap_err().to_string();
        assert!(
            err.contains("allow_single_client") && err.contains("per_client_cap"),
            "{err}"
        );
        // Matching values: 0.9 * 4.0 = 3.6 >= 3.0; the aggregate coupling does not apply.
        p.per_client_cap = 4.0;
        p.validate().unwrap();
        // The same values without the switch remain forbidden.
        p.allow_single_client = false;
        assert!(p.validate().is_err());
        // Just below that remains an error.
        p.allow_single_client = true;
        p.t_local = 3.7;
        assert!(p.validate().is_err());
    }

    #[test]
    fn single_client_mode_decides_alone_but_stays_in_zone() {
        let mut p = policy();
        p.allow_single_client = true;
        p.per_client_cap = 2.0;
        p.t_local = 1.0;
        p.validate().unwrap();
        let mut b = ScoreBoard::new(p).unwrap();
        let t = "203.0.113.5";
        b.observe(&obs(1, 0.9, "ssh", t, 0)).unwrap();
        b.observe(&obs(1, 0.9, "ssh", t, 400)).unwrap();
        let ev = b.evaluate(key(t), 500, 2);
        assert_eq!(ev.k, 1);
        assert_eq!(ev.distinct_clients, 1);
        let d = ev.decision.expect("ein Client allein löst aus");
        assert!(!d.shareable);
        assert!(d.single_source);
    }

    #[test]
    fn single_client_mode_stops_in_tier_with_k2() {
        let mut p = policy();
        p.allow_single_client = true;
        let mut b = ScoreBoard::new(p).unwrap();
        let t = "203.0.113.5";
        b.observe(&obs(1, 0.9, "ssh", t, 0)).unwrap();
        b.observe(&obs(1, 0.9, "ssh", t, 400)).unwrap();
        let ev = b.evaluate(key(t), 500, 10); // k = 2
        assert_eq!(ev.k, 2);
        assert!(ev.decision.is_none());
    }

    #[test]
    fn single_client_mode_ignores_external_score() {
        let mut p = policy();
        p.allow_single_client = true;
        p.t_local = 1.5;
        p.per_client_cap = 2.0; // 0.9 * 2.0 >= 1.5
        let mut b = ScoreBoard::new(p.clone()).unwrap();
        let t = "203.0.113.5";
        // A single local client alone yields < t_local (one hit, trust 0.5).
        b.observe(&obs(1, 0.5, "ssh", t, 0)).unwrap();
        b.observe(&obs(1, 0.5, "ssh", t, 400)).unwrap();
        let own = b.evaluate(key(t), 500, 2).score;
        assert!(own < 1.5, "{own}");
        let ev = b.evaluate_with_external(key(t), 500, 2, 5.0);
        assert!(
            (ev.score - own).abs() < 1e-9,
            "Fremdscore darf nicht zählen"
        );
        assert!(ev.decision.is_none());
        // Even with two local clients the foreign score does not count in this mode.
        b.observe(&obs(2, 0.5, "ssh", t, 400)).unwrap();
        let own2 = b.evaluate(key(t), 500, 2).score;
        let ev = b.evaluate_with_external(key(t), 500, 2, 5.0);
        assert!(ev.distinct_clients >= 2);
        assert!(
            (ev.score - own2).abs() < 1e-9,
            "Fremdscore darf auch mit zwei Clients nicht zählen"
        );
    }

    #[test]
    fn external_score_counts_with_two_clients_when_single_client_mode_off() {
        let mut p = policy();
        p.t_local = 3.0;
        p.per_client_cap = 2.0; // 0.0 + 0.9 * 2.0 < 3.0
        p.peer.aggregate_max_score = 0.0;
        assert!(!p.allow_single_client);
        let mut b = ScoreBoard::new(p).unwrap();
        let t = "203.0.113.5";
        b.observe(&obs(1, 0.5, "ssh", t, 0)).unwrap();
        b.observe(&obs(2, 0.5, "ssh", t, 400)).unwrap();
        let own = b.evaluate(key(t), 500, 2).score;
        let ev = b.evaluate_with_external(key(t), 500, 2, 5.0);
        assert!(ev.distinct_clients >= 2);
        assert!(ev.score > own + 4.9, "Fremdscore muss bei Modus aus zählen");
    }

    // ---- KTracker ----

    #[test]
    fn k_hysteresis_no_flapping() {
        let mut t = KTracker::new(vec![(0, 1), (5, 2), (20, 3)], 2).unwrap();
        assert_eq!(t.update(4), 1);
        assert_eq!(t.update(5), 2, "hoch sofort");
        for a in [4, 5, 4, 5, 4] {
            assert_eq!(t.update(a), 2, "kein Flattern bei {a}");
        }
        assert_eq!(t.update(3), 1, "runter erst bei min - active >= hysteresis");
        assert_eq!(t.update(4), 1, "kein Hochschalten unterhalb der Stufe");
        assert_eq!(t.update(5), 2);
        assert_eq!(t.update(20), 3);
        assert_eq!(t.update(19), 3);
        assert_eq!(t.update(18), 2);
    }

    #[test]
    fn k_tracker_rejects_bad_tiers() {
        assert!(KTracker::new(vec![], 1).is_err());
        assert!(KTracker::new(vec![(2, 1)], 1).is_err());
    }

    // ---- Backoff ----

    #[test]
    fn backoff_1h_4h_16h_capped() {
        let mut p = ZonePolicy::default();
        p.ttl_max_secs = 40 * 3_600;
        assert_eq!(next_ttl(None, &p), (3_600, 0));
        assert_eq!(next_ttl(Some(0), &p), (4 * 3_600, 1));
        assert_eq!(next_ttl(Some(1), &p), (16 * 3_600, 2));
        assert_eq!(next_ttl(Some(2), &p), (40 * 3_600, 3), "Deckel");
        assert_eq!(next_ttl(Some(u32::MAX), &p).0, 40 * 3_600);
    }

    // ---- Score ----

    /// Board without `ZonePolicy::validate`: many tests deliberately need a single
    /// client above `t_local` (to check `k`/spread/trust), which is forbidden by the
    /// coupling `aggregate_max_score` <-> `t_local`.
    fn board(p: ZonePolicy) -> ScoreBoard {
        let ktracker = KTracker::new(p.k_tiers.clone(), p.k_hysteresis).unwrap();
        ScoreBoard {
            policy: p,
            ktracker,
            keys: HashMap::new(),
            strikes: HashMap::new(),
            evictions_total: 0,
        }
    }

    #[test]
    fn single_client_never_reaches_quorum_with_k2() {
        let mut b = board(policy());
        let target = "203.0.113.5";
        for i in 0..20 {
            b.observe(&obs(1, 0.9, "ssh", target, i * 120)).unwrap();
        }
        let ev = b.evaluate(key(target), 20 * 120, 10); // k = 2
        assert_eq!(ev.k, 2);
        assert!(ev.meets_threshold);
        assert_eq!(ev.distinct_clients, 1);
        assert!(ev.decision.is_none());
    }

    #[test]
    fn burst_without_min_span_triggers_nothing() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        b.observe(&obs(1, 0.9, "ssh", t, 1_000)).unwrap();
        b.observe(&obs(2, 0.9, "ssh", t, 1_000)).unwrap();
        let ev = b.evaluate(key(t), 1_001, 10);
        assert!(ev.meets_threshold);
        assert_eq!(ev.distinct_clients, 2);
        assert_eq!(ev.span_secs, 0);
        assert!(ev.decision.is_none());
        b.observe(&obs(2, 0.9, "ssh", t, 1_400)).unwrap();
        let ev = b.evaluate(key(t), 1_401, 10);
        assert!(ev.span_secs >= 300);
        assert!(ev.decision.is_some());
    }

    #[test]
    fn only_new_clients_cannot_trigger() {
        let mut p = policy();
        p.t_local = 0.1;
        let mut b = board(p);
        let t = "203.0.113.5";
        for (c, tm) in [(1, 0), (2, 0), (1, 600), (2, 600)] {
            b.observe(&obs(c, 0.1, "ssh", t, tm)).unwrap();
        }
        let ev = b.evaluate(key(t), 700, 10);
        assert!(ev.meets_threshold);
        assert_eq!(ev.distinct_clients, 2);
        assert!(!ev.trusted_contributor);
        assert!(ev.decision.is_none());
        b.observe(&obs(3, 0.5, "ssh", t, 650)).unwrap();
        let ev = b.evaluate(key(t), 700, 10);
        assert!(ev.trusted_contributor);
        assert!(ev.decision.is_some());
    }

    #[test]
    fn external_score_raises_score_but_never_triggers_alone() {
        let mut p = policy();
        p.t_local = 100.0;
        let mut b = board(p);
        let t = "203.0.113.5";
        // Without a local observation: a foreign signal alone has no effect.
        let ev = b.evaluate_with_external(key(t), 1_000, 10, 1_000.0);
        assert_eq!(ev.score, 0.0);
        assert!(!ev.meets_threshold && ev.decision.is_none());
        // A single local client never reaches k = 2, not even with a foreign score.
        for i in 0..5 {
            b.observe(&obs(1, 0.9, "ssh", t, i * 120)).unwrap();
        }
        let ev = b.evaluate_with_external(key(t), 600, 10, 1_000.0);
        assert!(ev.meets_threshold);
        assert!(ev.decision.is_none());
        // With two local clients and a time span, the foreign score lifts it above the threshold.
        for i in 0..5 {
            b.observe(&obs(2, 0.9, "ssh", t, i * 120)).unwrap();
        }
        let local = b.evaluate(key(t), 600, 10);
        assert!(!local.meets_threshold && local.decision.is_none());
        let with = b.evaluate_with_external(key(t), 600, 10, 1_000.0);
        assert!(with.decision.is_some());
        // Non-finite and negative values count as 0.
        for bad in [f64::NAN, f64::INFINITY, -5.0] {
            let ev = b.evaluate_with_external(key(t), 600, 10, bad);
            assert!((ev.score - local.score).abs() < 1e-9);
        }
    }

    #[test]
    fn export_aggregates_has_no_client_identities() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        for c in 1..=2 {
            for i in 0..3 {
                b.observe(&obs(c, 0.9, "ssh", t, i * 200)).unwrap();
            }
        }
        b.observe(&obs(3, 0.9, "ssh", "198.51.100.9", 10)).unwrap();
        let out = b.export_aggregates(700, 10, 1.0, 10);
        assert_eq!(out.len(), 1, "{out:?}");
        let a = &out[0];
        assert_eq!(a.key, key(t));
        assert_eq!(a.scenario, "ssh");
        assert_eq!((a.distinct_clients, a.count), (2, 6));
        assert!(a.first_seen == 0 && a.last_seen == 400);
        assert!(b.export_aggregates(700, 10, 1.0, 0).is_empty());
    }

    #[test]
    fn per_client_cap_limits_contribution() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        for i in 0..30 {
            b.observe(&obs(1, 0.5, "ssh", t, i * 60)).unwrap();
        }
        let ev = b.evaluate(key(t), 30 * 60, 1);
        // Cap 2.0 * trust 0.5
        assert!((ev.score - 1.0).abs() < 1e-9, "score {}", ev.score);
    }

    #[test]
    fn trust_is_clamped_to_max_trust() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        for i in 0..5 {
            b.observe(&obs(1, 5.0, "ssh", t, i * 60)).unwrap();
        }
        let ev = b.evaluate(key(t), 300, 1);
        assert!((ev.score - 2.0 * 0.9).abs() < 1e-9);
        assert!(b.observe(&obs(1, f64::NAN, "ssh", t, 0)).is_err());
        assert!(matches!(
            b.observe(&obs(1, 0.5, "nope", t, 0)),
            Err(ScoringError::UnknownScenario(_))
        ));
    }

    #[test]
    fn decay_halves_after_half_life_and_window_is_enforced() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        b.observe(&obs(1, 0.8, "ssh", t, 0)).unwrap();
        let ev0 = b.evaluate(key(t), 0, 1);
        assert!((ev0.score - 0.8).abs() < 1e-9);
        let ev1 = b.evaluate(key(t), H - 1, 1);
        assert!(ev1.score > 0.4 && ev1.score < 0.41, "{}", ev1.score);
        let ev2 = b.evaluate(key(t), H, 1);
        assert_eq!(ev2.score, 0.0, "außerhalb des Fensters");
        assert!(ev2.score.is_finite());
        // Future timestamp: age is clamped to 0.
        let ev3 = b.evaluate(key(t), -500, 1);
        assert!((ev3.score - 0.8).abs() < 1e-9);
    }

    #[test]
    fn dedup_limits_repeat_counts_per_bucket() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        let mut counted = 0;
        for i in 0..10 {
            if b.observe(&obs(1, 0.5, "ssh", t, 10 + i)).unwrap().counted {
                counted += 1;
            }
        }
        assert_eq!(counted, 3);
        let ev = b.evaluate(key(t), 20, 1);
        assert!((ev.score - 1.0).abs() < 0.01, "{}", ev.score);
        // different bucket counts again
        assert!(b.observe(&obs(1, 0.5, "ssh", t, 130)).unwrap().counted);
        // different scenario likewise
        assert!(b.observe(&obs(1, 0.5, "web", t, 20)).unwrap().counted);
    }

    // ---- k / shareable / single_source ----

    fn two_client_decision(b: &mut ScoreBoard, active: u32) -> Evaluation {
        let t = "203.0.113.5";
        b.observe(&obs(1, 0.9, "ssh", t, 0)).unwrap();
        b.observe(&obs(2, 0.9, "ssh", t, 400)).unwrap();
        b.evaluate(key(t), 500, active)
    }

    #[test]
    fn k1_is_not_shareable_and_single_source() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        b.observe(&obs(1, 0.9, "ssh", t, 0)).unwrap();
        b.observe(&obs(1, 0.9, "ssh", t, 400)).unwrap();
        let ev = b.evaluate(key(t), 500, 2);
        assert_eq!(ev.k, 1);
        let d = ev.decision.unwrap();
        assert!(!d.shareable);
        assert!(d.single_source);
    }

    #[test]
    fn k2_is_shareable_without_single_source() {
        let mut b = board(policy());
        let d = two_client_decision(&mut b, 6).decision.unwrap();
        assert!(d.shareable);
        assert!(!d.single_source);
        assert_eq!(d.scenarios, vec!["ssh".to_string()]);
        assert_eq!(d.strike, 0);
        assert_eq!(d.ttl_secs, 3_600);
        assert_eq!(d.targets, vec![net("203.0.113.5/32")]);
        assert!(!d.targets_truncated);
        assert!(d.confidence > 0.0 && d.confidence <= 1.0);
    }

    #[test]
    fn single_source_below_full_quorum_threshold() {
        // The zone requires a minimum k of 3 for a full quorum; k = 2 suffices for
        // a decision, but not for a full quorum.
        let mut p = policy();
        p.full_quorum_k = 3;
        let mut b = board(p);
        let d = two_client_decision(&mut b, 6).decision.unwrap();
        assert!(d.shareable, "k = 2");
        assert!(d.single_source);
    }

    #[test]
    fn confidence_reflects_independence() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        // Two clients in the same subnet: one group -> confidence 0.
        let mut o1 = obs(1, 0.9, "ssh", t, 0);
        let mut o2 = obs(2, 0.9, "ssh", t, 400);
        o2.client_subnet = o1.client_subnet;
        b.observe(&o1).unwrap();
        b.observe(&o2).unwrap();
        let d = b.evaluate(key(t), 500, 10).decision.unwrap();
        assert!(d.confidence.abs() < 1e-9);
        // The same ASN also connects them.
        let t2 = "203.0.113.6";
        o1.target = ip(t2);
        o2.target = ip(t2);
        o2.client_subnet = net("10.9.9.0/24");
        o2.client_asn = o1.client_asn;
        b.observe(&o1).unwrap();
        b.observe(&o2).unwrap();
        let d = b.evaluate(key(t2), 500, 10).decision.unwrap();
        assert!(d.confidence.abs() < 1e-9);
        // Independent clients: 2 equal groups -> 0.5.
        let t3 = "203.0.113.7";
        b.observe(&obs(5, 0.9, "ssh", t3, 0)).unwrap();
        b.observe(&obs(6, 0.9, "ssh", t3, 400)).unwrap();
        let d = b.evaluate(key(t3), 500, 10).decision.unwrap();
        assert!(
            d.confidence > 0.4 && d.confidence <= 0.5,
            "{}",
            d.confidence
        );
    }

    // ---- IPv6 ----

    #[test]
    fn ipv6_counted_per_slash64_blocked_per_scenario() {
        let mut b = board(policy());
        let a1 = "2001:db8:1:2::1";
        let a2 = "2001:db8:1:2::ffff";
        // Two clients, two addresses in the same /64 count together.
        b.observe(&obs(1, 0.9, "ssh", a1, 0)).unwrap();
        b.observe(&obs(2, 0.9, "ssh", a2, 400)).unwrap();
        let k = key(a1);
        assert_eq!(k, net("2001:db8:1:2::/64"));
        assert_eq!(key(a2), k);
        let ev = b.evaluate(k, 500, 10);
        assert_eq!(ev.distinct_clients, 2);
        let d = ev.decision.unwrap();
        assert_eq!(
            d.targets,
            vec![net("2001:db8:1:2::1/128"), net("2001:db8:1:2::ffff/128")],
            "alle beitragenden Einzeladressen, sortiert"
        );
        assert!(!d.targets_truncated);

        // Only scenario Slash64: one /64.
        let b6 = "2001:db8:7:8::5";
        b.observe(&obs(1, 0.9, "web", b6, 0)).unwrap();
        b.observe(&obs(2, 0.9, "web", "2001:db8:7:8::6", 400))
            .unwrap();
        let d = b.evaluate(key(b6), 500, 10).decision.unwrap();
        assert_eq!(d.targets, vec![net("2001:db8:7:8::/64")]);
        assert!(!d.targets_truncated);
    }

    #[test]
    fn ipv6_mixed_scenarios_fall_back_to_single() {
        let mut b = board(policy());
        let a1 = "2001:db8:9:9::1";
        let a2 = "2001:db8:9:9::2";
        b.observe(&obs(1, 0.9, "web", a1, 0)).unwrap();
        b.observe(&obs(2, 0.9, "ssh", a2, 400)).unwrap();
        let d = b.evaluate(key(a1), 500, 10).decision.unwrap();
        assert_eq!(
            d.targets,
            vec![net("2001:db8:9:9::1/128"), net("2001:db8:9:9::2/128")]
        );
    }

    #[test]
    fn ipv6_single_targets_limited_by_max_targets_per_key() {
        let mut p = policy();
        p.max_targets_per_key = 2;
        let mut b = board(p);
        let k = "2001:db8:5:5::1";
        // ::1 and ::3 get more contribution (two clients), ::2 only one.
        // Different dedup buckets, so that every address is retained.
        let a3 = "2001:db8:5:5::3";
        b.observe(&obs(1, 0.9, "ssh", a3, 0)).unwrap();
        b.observe(&obs(2, 0.9, "ssh", a3, 400)).unwrap();
        b.observe(&obs(1, 0.9, "ssh", k, 120)).unwrap();
        b.observe(&obs(2, 0.9, "ssh", k, 520)).unwrap();
        b.observe(&obs(1, 0.9, "ssh", "2001:db8:5:5::2", 240))
            .unwrap();
        let d = b.evaluate(key(k), 600, 10).decision.unwrap();
        assert!(d.targets_truncated);
        assert_eq!(
            d.targets,
            vec![net("2001:db8:5:5::1/128"), net("2001:db8:5:5::3/128")]
        );
    }

    #[test]
    fn one_client_many_addresses_in_same_bucket_all_targeted() {
        let mut b = board(policy());
        let k = "2001:db8:6:6::1";
        // Client 1: five addresses in the same bucket; client 2 provides the quorum.
        for i in 1..=5 {
            b.observe(&obs(
                1,
                0.9,
                "ssh",
                &format!("2001:db8:6:6::{i}"),
                i64::from(i),
            ))
            .unwrap();
        }
        b.observe(&obs(2, 0.9, "ssh", k, 400)).unwrap();
        let d = b.evaluate(key(k), 500, 10).decision.unwrap();
        assert_eq!(d.targets.len(), 5);
        assert!(!d.targets_truncated);

        // Score like that of a single address (counting per /64 + bucket).
        let mut b2 = board(policy());
        for i in 1..=5 {
            b2.observe(&obs(1, 0.9, "ssh", k, i64::from(i))).unwrap();
        }
        b2.observe(&obs(2, 0.9, "ssh", k, 400)).unwrap();
        let s1 = b.evaluate(key(k), 500, 10).score;
        let s2 = b2.evaluate(key(k), 500, 10).score;
        assert!((s1 - s2).abs() < 1e-9);
    }

    #[test]
    fn entry_address_limit_sets_truncated() {
        let mut p = policy();
        p.max_targets_per_key = 3;
        let mut b = board(p);
        let k = "2001:db8:6:7::1";
        for i in 1..=5 {
            b.observe(&obs(
                1,
                0.9,
                "ssh",
                &format!("2001:db8:6:7::{i}"),
                i64::from(i),
            ))
            .unwrap();
        }
        b.observe(&obs(2, 0.9, "ssh", k, 400)).unwrap();
        let d = b.evaluate(key(k), 500, 10).decision.unwrap();
        assert!(d.targets_truncated);
        assert!(d.targets.len() <= 3);
    }

    #[test]
    fn max_targets_per_key_zero_is_invalid() {
        let p = ZonePolicy {
            max_targets_per_key: 0,
            ..ZonePolicy::default()
        };
        assert!(p.validate().is_err());
    }

    // ---- Eviction / prune ----

    #[test]
    fn hard_cap_evicts_lowest_score() {
        let mut p = policy();
        p.max_keys = 10;
        let mut b = board(p);
        // High score
        for c in 1..=3 {
            b.observe(&obs(c, 0.9, "ssh", "198.51.100.1", 0)).unwrap();
        }
        let mut total_evicted = 0;
        for i in 0..40u8 {
            let r = b
                .observe(&obs(9, 0.1, "ssh", &format!("192.0.2.{}", i + 10), 10))
                .unwrap();
            total_evicted += r.evicted_keys;
            assert!(b.key_count() <= 10);
        }
        assert!(total_evicted > 0);
        assert_eq!(b.evictions_total(), total_evicted as u64);
        let ev = b.evaluate(key("198.51.100.1"), 20, 1);
        assert!(ev.score > 0.0, "hochwertiger Schlüssel bleibt");
    }

    #[test]
    fn max_keys_one_works() {
        let mut p = policy();
        p.max_keys = 1;
        let mut b = board(p);
        b.observe(&obs(1, 0.5, "ssh", "192.0.2.1", 0)).unwrap();
        let r = b.observe(&obs(1, 0.5, "ssh", "192.0.2.2", 0)).unwrap();
        assert_eq!(r.evicted_keys, 1);
        assert_eq!(b.key_count(), 1);
    }

    #[test]
    fn prune_removes_out_of_window() {
        let mut b = board(policy());
        b.observe(&obs(1, 0.5, "ssh", "192.0.2.1", 0)).unwrap();
        b.observe(&obs(1, 0.5, "ssh", "192.0.2.2", 3_000)).unwrap();
        let r = b.prune(3_700);
        assert_eq!(r.removed_entries, 1);
        assert_eq!(r.removed_keys, 1);
        assert_eq!(b.key_count(), 1);
    }

    #[test]
    fn commit_decision_drives_backoff_and_prune_forgets() {
        let mut b = board(policy());
        let t = "203.0.113.5";
        let d1 = two_client_decision(&mut b, 6).decision.unwrap();
        assert_eq!(d1.strike, 0);
        b.commit_decision(&d1, 500);
        let ev = b.evaluate(key(t), 600, 6);
        let d2 = ev.decision.unwrap();
        assert_eq!((d2.strike, d2.ttl_secs), (1, 4 * 3_600));
        b.commit_decision(&d2, 600);
        let d3 = b.evaluate(key(t), 700, 6).decision.unwrap();
        assert_eq!((d3.strike, d3.ttl_secs), (2, 16 * 3_600));
        // Forgotten long after expiry + ttl_max.
        let far = 600 + 4 * 3_600 + 8 * 86_400;
        b.prune(far);
        b.observe(&obs(1, 0.9, "ssh", t, far)).unwrap();
        b.observe(&obs(2, 0.9, "ssh", t, far + 400)).unwrap();
        let d = b.evaluate(key(t), far + 500, 6).decision.unwrap();
        assert_eq!(d.strike, 0);
    }

    // ---- Prefix aggregation ----

    #[test]
    fn prefix_aggregation_rules() {
        let p = ZonePolicy::default(); // min 5 IPs, threshold 3.0 * 2.0 = 6.0
        let v4: Vec<(IpNet, f64)> = (1..=5)
            .map(|i| (net(&format!("192.0.2.{i}/32")), 1.5))
            .collect();
        assert_eq!(aggregate_prefixes(&v4, &p), vec![net("192.0.2.0/24")]);

        // too few IPs
        assert!(aggregate_prefixes(&v4[..4], &p).is_empty());
        // score too low
        let low: Vec<_> = v4.iter().map(|(n, _)| (*n, 1.0)).collect();
        assert!(aggregate_prefixes(&low, &p).is_empty());
        // duplicates do not count twice
        let dup: Vec<_> = std::iter::repeat_n((net("192.0.2.1/32"), 5.0), 6).collect();
        assert!(aggregate_prefixes(&dup, &p).is_empty());
        // NaN counts as 0
        let mut nan = v4.clone();
        nan[0].1 = f64::NAN;
        assert!(aggregate_prefixes(&nan, &p).is_empty());

        // IPv6: /128 -> /64
        let v6: Vec<_> = (1..=5)
            .map(|i| (net(&format!("2001:db8:1:2::{i}/128")), 1.5))
            .collect();
        assert_eq!(aggregate_prefixes(&v6, &p), vec![net("2001:db8:1:2::/64")]);

        // Wider inputs are ignored, output is never wider.
        let wide = vec![(net("10.0.0.0/16"), 100.0), (net("2001:db8::/32"), 100.0)];
        assert!(aggregate_prefixes(&wide, &p).is_empty());
        let mut all = v4.clone();
        all.extend(v6);
        all.extend(wide);
        for n in aggregate_prefixes(&all, &p) {
            match n {
                IpNet::V4(x) => assert!(x.prefix_len() >= 24),
                IpNet::V6(x) => assert!(x.prefix_len() >= 64),
            }
        }
    }

    // ---- Trust ----

    fn ci(id: &str, subnet: &str, asn: Option<u32>, op: &str) -> ClientInfo {
        ClientInfo {
            client_id: id.into(),
            subnet: net(subnet),
            asn,
            operator_id: op.into(),
        }
    }

    fn ledger() -> TrustLedger {
        TrustLedger::new(&ZonePolicy::default()).unwrap()
    }

    #[test]
    fn trust_same_subnet_and_asn_gives_nothing() {
        let mut l = ledger();
        let a = ci("a", "10.0.1.0/24", Some(1), "op");
        let b = ci("b", "10.0.1.0/24", Some(1), "op");
        assert_eq!(l.confirm(&a, &b, 0), ConfirmOutcome::NotIndependent);
        assert_eq!(l.confirm(&a, &a, 0), ConfirmOutcome::SameClient);
        assert!((l.trust("a") - 0.1).abs() < 1e-12);
    }

    #[test]
    fn trust_other_subnet_counts_other_operator_counts_more() {
        let mut l = ledger();
        let a = ci("a", "10.0.1.0/24", Some(1), "op");
        let b = ci("b", "10.0.2.0/24", Some(1), "op");
        let c = ci("c", "10.0.3.0/24", Some(2), "other");
        let ConfirmOutcome::Gained(g1) = l.confirm(&a, &b, 0) else {
            panic!("kein Zuwachs");
        };
        let ConfirmOutcome::Gained(g2) = l.confirm(&a, &c, 0) else {
            panic!("kein Zuwachs");
        };
        assert!((g1 - 0.02).abs() < 1e-12);
        assert!((g2 - 0.04).abs() < 1e-12);
        assert!(g2 > g1);
        assert!((l.trust("a") - 0.16).abs() < 1e-12);
    }

    #[test]
    fn trust_asn_only_and_require_both() {
        let a = ci("a", "10.0.1.0/24", Some(1), "op");
        let b = ci("b", "10.0.1.0/24", Some(2), "op"); // same subnet, different ASN
        let c = ci("c", "10.0.9.0/24", None, "op"); // other subnet, ASN unknown
        let mut l = ledger();
        assert!(matches!(l.confirm(&a, &b, 0), ConfirmOutcome::Gained(_)));
        let mut p = ZonePolicy::default();
        p.trust.require_both = true;
        let mut l = TrustLedger::new(&p).unwrap();
        assert_eq!(l.confirm(&a, &b, 0), ConfirmOutcome::NotIndependent);
        assert_eq!(l.confirm(&a, &c, 0), ConfirmOutcome::NotIndependent);
        let d = ci("d", "10.0.8.0/24", Some(3), "op");
        assert!(matches!(l.confirm(&a, &d, 0), ConfirmOutcome::Gained(_)));
    }

    #[test]
    fn require_both_is_rejected_for_new_policies_but_loads_as_stored() {
        let mut p = ZonePolicy::default();
        p.trust.require_both = true;
        let err = p.validate().unwrap_err().to_string();
        assert!(err.contains("require_both"), "{err}");
        assert!(TrustLedger::new(&p).is_ok());
        assert!(ScoreBoard::new(p).is_ok());
    }

    #[test]
    fn trust_period_and_source_caps() {
        let mut p = ZonePolicy::default();
        p.trust.gain_cap_per_period = 0.05;
        p.trust.max_confirmations_per_source = 2;
        let mut l = TrustLedger::new(&p).unwrap();
        let a = ci("a", "10.0.1.0/24", Some(1), "op");
        let b = ci("b", "10.0.2.0/24", Some(2), "op");
        assert!(matches!(l.confirm(&a, &b, 0), ConfirmOutcome::Gained(_)));
        assert!(matches!(l.confirm(&a, &b, 1), ConfirmOutcome::Gained(_)));
        assert_eq!(l.confirm(&a, &b, 2), ConfirmOutcome::SourceCapReached);
        let c = ci("c", "10.0.3.0/24", Some(3), "op");
        // 0.04 won, remainder 0.01 -> partial
        let ConfirmOutcome::Gained(g) = l.confirm(&a, &c, 3) else {
            panic!("kein Zuwachs");
        };
        assert!((g - 0.01).abs() < 1e-12);
        let d = ci("d", "10.0.4.0/24", Some(4), "op");
        assert_eq!(l.confirm(&a, &d, 4), ConfirmOutcome::PeriodCapReached);
        assert!((l.trust("a") - 0.15).abs() < 1e-12);
        // New period: possible again.
        assert!(matches!(
            l.confirm(&a, &b, 86_400 + 1),
            ConfirmOutcome::Gained(_)
        ));
    }

    #[test]
    fn trust_lockout_after_penalty() {
        let mut l = ledger();
        let a = ci("a", "10.0.1.0/24", Some(1), "op");
        let b = ci("b", "10.0.2.0/24", Some(2), "op");
        assert!(matches!(l.confirm(&a, &b, 0), ConfirmOutcome::Gained(_)));
        let t = l.penalize("a", PenaltyReason::FalsePositive, 100);
        assert!((t - 0.0).abs() < 1e-12, "0.12 - 0.2 geklemmt auf 0");
        assert_eq!(
            l.last_penalty("a"),
            Some((PenaltyReason::FalsePositive, 100))
        );
        assert_eq!(l.confirm(&a, &b, 200), ConfirmOutcome::Locked);
        let after = 100 + 7 * 86_400;
        assert_eq!(l.confirm(&a, &b, after - 1), ConfirmOutcome::Locked);
        assert!(matches!(
            l.confirm(&a, &b, after),
            ConfirmOutcome::Gained(_)
        ));
    }

    #[test]
    fn trust_never_exceeds_max_trust() {
        let mut p = ZonePolicy::default();
        p.trust.gain_cap_per_period = 10.0;
        p.trust.max_confirmations_per_source = 1_000;
        p.trust.gain_per_confirmation = 0.3;
        let mut l = TrustLedger::new(&p).unwrap();
        let a = ci("a", "10.0.1.0/24", Some(1), "op");
        let b = ci("b", "10.0.2.0/24", Some(2), "other");
        let mut last = ConfirmOutcome::SameClient;
        for i in 0..10 {
            last = l.confirm(&a, &b, i);
            assert!(l.trust("a") <= p.max_trust + 1e-12);
        }
        assert_eq!(last, ConfirmOutcome::AtMaxTrust);
        assert!((l.trust("a") - p.max_trust).abs() < 1e-12);
    }
    #[test]
    fn set_trust_clamps_and_keeps_penalty_state() {
        let p = ZonePolicy::default();
        let mut l = TrustLedger::new(&p).unwrap();
        l.set_trust("a", 0.5, 0);
        assert!((l.trust("a") - 0.5).abs() < 1e-12);
        l.set_trust("a", 5.0, 0);
        assert!((l.trust("a") - p.max_trust).abs() < 1e-12);
        l.set_trust("a", f64::NAN, 0);
        assert!(l.trust("a").abs() < 1e-12);
        l.penalize("a", PenaltyReason::FalsePositive, 10);
        l.set_trust("a", 0.4, 11);
        assert!(l.last_penalty("a").is_some());
    }

    // ---- Community quorum option (peer policy) ----

    #[test]
    fn community_counts_as_quorum_defaults_to_false() {
        assert!(!PeerPolicy::default().community_counts_as_quorum);
        assert!(!ZonePolicy::default().peer.community_counts_as_quorum);
    }

    #[test]
    fn community_counts_as_quorum_validates_with_the_zone_policy() {
        let mut p = ZonePolicy::default();
        p.peer.community_counts_as_quorum = true;
        assert!(p.validate().is_ok());
        p.peer.community_counts_as_quorum = false;
        assert!(p.validate().is_ok());
    }
}
