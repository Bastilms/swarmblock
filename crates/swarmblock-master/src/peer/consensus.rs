//! Community master logic (TECH_STACK 2.4 "Community master", 5.8, milestone 7c2).
//! Only active with `[community] enabled`; the dispute acceptance and `auto_dispute` also
//! apply to sub-masters in the same way.
//!
//! # Independence quorum `k_c`
//!
//! Decisions from peers with role `downstream_submaster` do not flow into a zone,
//! but into a separate candidate collection (same quorum logic as at peer level,
//! `quorum.rs`, with `k_peer = k_c`, `t_peer = t_c`). A community-
//! Decision arises only if
//!
//! * at least `k_c` different `operator_id` (required: contributions without a known
//!   `operator_id` of the verified origin are discarded) are involved,
//!   only verified origin signatures count, and per `(operator_id, target, window)`
//!   at most one vote counts (dedup independent of the path; contributions that share an
//!   operator or sender form one vote),
//! * at least `k_c` contributions without `single_source` are among them (`single_source`
//!   counts only with `single_source_weight`, never alone), and
//! * the sum of the weights reaches `t_c`. The weight per vote is the trust of the
//!   sub-master, capped at `max_weight_per_vote` (< `t_c`, so no single party ever forms
//!   a quorum alone; new sub-masters with low trust count little).
//!
//! Only sub-masters with `receive_mode = apply` count toward the quorum; the sender is
//! checked against the registry again after acquiring the lock. If a sub-master drops out
//! (emergency stop, removal, deactivation, change away from `apply`), its
//! contributions are discarded and community decisions that no longer meet the quorum
//! without its vote are withdrawn (revocation to all, reason `submaster_removed`).
//!
//! # Quellen-Limits
//! # Source limits
//! Community-wide `max_new_per_hour` (new decisions per hour),
//! `max_covered_addresses` (covered address units of all active decisions) and per
//! participating operator `max_new_per_operator_per_hour` apply. They are checked when a
//! contribution enters and when the decision is created; an overrun rejects
//! (`community_limit`) and raises an alarm (throttled). Score and scenarios of the
//! decision are conservative: score = minimum, scenarios = intersection of the
//! contributions without `single_source` (empty: `scenario_disagreement`).
//!
//! # Allowlist
//!
//! Targets that overlap the community allowlist or the master's API-maintained global
//! allowlist are never collected and never distributed (checked on entry, at promotion
//! and when sending). The community allowlist consists of the built-in list and
//! `[community] allowlist`/`allowlist_file`. Only reserved/private networks are built in
//! (RFC 1918, CGNAT, loopback, link-local, documentation, multicast, ULA, etc.). Search
//! engines, CDNs, root servers and large resolvers are not built in: the operator must
//! maintain them via `allowlist`/`allowlist_file` (template:
//! `examples/community-allowlist.txt`); without either, the master warns at startup.
//! The file is re-read periodically (every 5 minutes); on an error the previous state
//! remains and an alarm is raised.
//!
//! **ASN weighting** is not yet implemented (there is no ASN database): the
//! hook `asn_weight_bonus` currently returns 0. Later it may raise the weight of a vote
//! only if the receiver itself derived the ASN from the connection IP
//! (never from self-declaration); the result remains
//! capped at `max_weight_per_vote`.
//!
//! # Canary stage
//!
//! A new community decision is first sent only to peers with `canary = true`, as
//! `action = observe` (own `decision_id`); every delivery is recorded in the dispatch
//! log (`community_deliveries`). After `canary_period` (at least 10 minutes) without a
//! running dispute pause, it is distributed with `action = block` (second `decision_id`,
//! same origin signature of the community master) to all sub-masters allowed to send.
//! With `canary_required` (default), the observation period starts with the delivery to
//! the first canary peer; if none is connected/supplied, the decision waits and an alarm is
//! raised (`community_no_
//! canary_peers`). A pause (see below) postpones the promotion.
//!
//! # Counter-evidence (`dispute`)
//!
//! A sub-master sends an origin-signed [`swarmblock_proto::v1::Dispute`]
//! (automatically on a local allowlist/allow hit of a received community
//! decision, `auto_dispute`; or via the API). On the community master the following applies:
//!
//! * Automatic disputes (`Dispute.automatic`, set only by `auto_dispute`) are
//!   pure hints: they are stored and visible, pause nothing, count neither toward
//!   operators nor toward the weight sum of the quorum, and cost no trust.
//! * per `operator_id` at most `dispute_max_per_hour` disputes (every attempt counts,
//!   except duplicates of the same operator for the same decision),
//! * only sub-masters with trust >= `dispute_min_trust` that demonstrably received the
//!   decision (this exact version, per the dispatch log) may dispute,
//! * a single dispute marks the decision and pauses promotion and further
//!   sending for `dispute_pause`; the pause ends at the latest `dispute_pause_max` after
//!   the first dispute,
//! * a dispute quorum of manual disputes (at least `k_dispute` different
//!   `operator_id`, sum of weights >= `t_dispute`, weight per vote capped as above;
//!   `2 <= k_dispute <= k_c`) withdraws an unconfirmed decision: signed revocations
//!   (canary and, if applicable, block version) to all peers; for
//!   `withdraw_cooldown` candidates for the target are rejected (`cooldown`), and the
//!   contributors receive (throttled) a trust deduction
//!   (`penalize_contributors_on_withdraw`),
//! * if the decision is already confirmed (see below), the quorum does not withdraw it:
//!   it is marked as `review_needed`, there is an alarm and the audit entry
//!   `community.dispute_review`; the admin decides on the withdrawal
//!   (`withdraw_community_by_admin`, without trust deduction for the contributors),
//! * if after a dispute further independent reports (other `operator_id`,
//!   not `single_source`, weight > 0) arrive for the same target and reach `k_dispute`
//!   with weight sum >= `t_dispute`, the decision counts as confirmed and the manual
//!   dispute senders receive a trust deduction (false dispute). Automatic
//!   disputes are not affected by this. Legitimate disputes do not increase trust.
//!
//! # Distribution rule
//!
//! Community decisions carry confidence and TTL and are only proposals: the receiver
//! decides via `accept_policy`, `receive_mode` and the zone quorum (`federation.rs`).
//! `action = observe` is never enforced or distributed there. On sub-masters,
//! `forward.rs` forwards adopted community decisions only with
//! `forward_policy.only_local = false`.

use std::collections::BTreeSet;

use ipnet::IpNet;
use prost::Message;
use swarmblock_core::blocklist::{ip_prefix_to_net, net_to_ip_prefix};
use swarmblock_core::net::normalize_net;
use swarmblock_core::provenance::{sign_dispute, sign_origin, verify_dispute};
use swarmblock_core::scoring::PeerPolicy;
use swarmblock_proto::v1::{
    Action, Decision, DecisionBody, DecisionSource, Dispute, OverrideClass, Signed,
};

use super::directory::KeyDirectory;
use super::federation::{address_units, Incoming};
use super::quorum::{Contribution, QuorumError, QuorumLimits, Verdict};
use super::receive::PeerBody;
use super::ForwardPolicy;
use crate::admin::AdminError;
use crate::error::MasterError;
use crate::state::{InfraKind, MasterState, MasterStore};
use crate::store::{
    CommunityDecisionRecord, CommunityEventKind, CommunityEventRecord, CommunityState,
    CommunityVote, Millis, NewCommunityDecision, NewCommunityEvent, PeerRecord, PeerRole,
    ReceiveMode,
};
use crate::util::{hex, uuid_v7};

/// Zone name of the candidate collection in the quorum store (not a real zone).
const COMMUNITY_ZONE: &str = "community";
/// Longest dispute reason (characters).
const MAX_REASON: usize = swarmblock_core::provenance::MAX_DISPUTE_REASON_CHARS;
/// Interval for reloading the community allowlist.
const ALLOWLIST_RELOAD_MS: Millis = 5 * 60 * 1000;
const HOUR_MS: Millis = 3_600_000;

fn ms(d: std::time::Duration) -> Millis {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// Open candidate (no quorum yet).
#[derive(Debug, Clone, PartialEq)]
pub struct CandidateInfo {
    /// Target.
    pub target: String,
    /// Number of independent votes.
    pub voters: usize,
    /// Sum of the weighted votes.
    pub weight: f64,
}

/// Community decision including counter-evidence (display).
#[derive(Debug, Clone, PartialEq)]
pub struct CommunityDecisionInfo {
    /// Stored decision.
    pub record: CommunityDecisionRecord,
    /// Disputes.
    pub disputes: Vec<CommunityEventRecord>,
    /// Number of late confirmations.
    pub confirmations: usize,
}

/// Status of the community logic (display).
#[derive(Debug, Clone, PartialEq)]
pub struct CommunityStatus {
    /// Is the role `community` active?
    pub enabled: bool,
    /// Open candidates.
    pub candidates: Vec<CandidateInfo>,
    /// Community decisions (newest first).
    pub decisions: Vec<CommunityDecisionInfo>,
}

impl<S: MasterStore> MasterState<S> {
    fn candidate_policy(&self) -> PeerPolicy {
        let c = &self.peers.community;
        PeerPolicy {
            k_peer: c.k_c,
            t_peer: c.t_c,
            single_source_weight: c.single_source_weight,
            window_secs: c.window.as_secs().max(1),
            max_entries: c.max_candidates,
            ..PeerPolicy::default()
        }
    }

    /// Hook for ASN weighting (5.8): still without an ASN database, hence 0. The
    /// result is capped at `max_weight_per_vote`.
    #[allow(clippy::unused_self)]
    fn asn_weight_bonus(&self, _inc: &Incoming) -> f64 {
        0.0
    }

    /// Does `net` overlap the community allowlist (built-in list, `[community]
    /// allowlist`/`allowlist_file`) or the API-maintained global allowlist?
    pub(super) fn community_protected(&self, net: &IpNet) -> bool {
        self.peers.community_allow_overlaps(net) || self.allow().global_overlaps(net)
    }

    /// Reason why the master never takes over a community result for `net` (community and
    /// global allowlist, own active clients, admin/peer networks); otherwise `None`.
    pub(super) fn community_never_block_reason(&self, net: &IpNet) -> Option<&'static str> {
        if self.community_protected(net) {
            return Some("allowlisted");
        }
        if self.active_client_overlaps_any_zone(net) {
            return Some("own_client");
        }
        if self.own_overlaps(net) {
            return Some("own_address");
        }
        if self.infra_overlaps(net) {
            return Some("never_block");
        }
        None
    }

    /// Rereads the community allowlist (configuration, file, known services). The file is read
    /// before `allowlist_lock` is taken; the store is read under it, so a fresh adoption is never
    /// overwritten by an older list. On an error the previous state remains; an alarm is raised
    /// (throttled).
    ///
    /// # Errors
    /// Invalid entry or unreadable file.
    pub async fn reload_community_allowlist(&self) -> Result<usize, MasterError> {
        let file = self.read_community_file().await;
        let _guard = self.allowlist_lock.write().await;
        self.apply_community_locked(file).await
    }

    /// Reads `[community]` `allowlist` and `allowlist_file` in the blocking pool, so that a
    /// hanging file system (e.g. NFS) does not block a runtime worker. A panic of the task counts
    /// like a load error.
    pub(crate) async fn read_community_file(&self) -> Result<Vec<ipnet::IpNet>, MasterError> {
        let peers = self.peers.clone();
        match tokio::task::spawn_blocking(move || peers.community.allowlist_nets()).await {
            Ok(Ok(nets)) => Ok(nets),
            Ok(Err(e)) => Err(MasterError::Invalid(e.to_string())),
            Err(e) => Err(MasterError::Invalid(format!(
                "community allowlist reload task failed: {e}"
            ))),
        }
    }

    /// Installs the community allowlist from a file read (`file`) and the stored known services.
    /// The caller holds `allowlist_lock` (write side).
    pub(crate) async fn apply_community_locked(
        &self,
        file: Result<Vec<ipnet::IpNet>, MasterError>,
    ) -> Result<usize, MasterError> {
        let services = self
            .known_service_nets(crate::config::KnownServiceScope::Community, "", &[])
            .await?;
        let loaded = file.map(|file| self.peers.reload_community_allow(&file, &services));
        match loaded {
            Ok(n) => Ok(n),
            Err(e) => {
                self.peers
                    .alarm(
                        self.store.as_ref(),
                        &self.master_id,
                        "community_allowlist_reload_failed",
                        serde_json::json!({ "error": e.to_string() }),
                    )
                    .await;
                Err(e)
            }
        }
    }

    /// Community-wide source limits (new per hour, covered addresses, new
    /// decisions per participating operator). `peer` is the sender for the alarm.
    async fn check_community_limits(
        &self,
        operators: &[String],
        net: &IpNet,
        peer: &str,
        now: Millis,
    ) -> Result<(), &'static str> {
        let cfg = &self.peers.community;
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, "community limit check failed");
            "internal"
        };
        let since = now.saturating_sub(HOUR_MS);
        let usage = self
            .store
            .community_usage(since, now)
            .await
            .map_err(|e| internal(&e))?;
        let mut exceeded = if usage.new_since >= u64::from(cfg.max_new_per_hour) {
            Some(("new_per_hour", String::new()))
        } else if usage.active_units.saturating_add(address_units(net)) > cfg.max_covered_addresses
        {
            Some(("covered_addresses", String::new()))
        } else {
            None
        };
        if exceeded.is_none() {
            for op in operators {
                let n = self
                    .store
                    .community_operator_new_since(op, since)
                    .await
                    .map_err(|e| internal(&e))?;
                if n >= u64::from(cfg.max_new_per_operator_per_hour) {
                    exceeded = Some(("new_per_operator", op.clone()));
                    break;
                }
            }
        }
        if let Some((which, operator)) = exceeded {
            self.peers
                .alarm_for(
                    self.store.as_ref(),
                    peer,
                    "community_limit_exceeded",
                    which,
                    serde_json::json!({
                        "limit": which,
                        "operator": operator,
                        "new_last_hour": usage.new_since,
                        "active_units": usage.active_units,
                    }),
                )
                .await;
            return Err("community_limit");
        }
        Ok(())
    }

    // -------------------------------------------------------- Entry

    /// Contribution of a sub-master to the candidate collection. Result label: `applied`
    /// (quorum reached, community decision created), `pending`, `covered` or
    /// rejection reason.
    pub(super) async fn community_contribution(
        &self,
        inc: &Incoming,
    ) -> Result<&'static str, &'static str> {
        let cfg = &self.peers.community;
        let now = inc.now;
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, "community contribution failed");
            "internal"
        };
        // Only sub-masters with `receive_mode = apply` count toward the quorum.
        if inc.sender.receive_mode != ReceiveMode::Apply {
            return Err("receive_mode_observe");
        }
        if self.community_protected(&inc.net) {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    &inc.sender.peer_id,
                    "community_allowlisted",
                    serde_json::json!({ "target": inc.net.to_string(), "origin": inc.origin }),
                )
                .await;
            self.peer_trust_penalty_limited(&inc.sender.peer_id, "allowlisted")
                .await;
            return Err("allowlisted");
        }
        // Never block own active clients (any zone of this master) and admin/peer networks.
        if self.active_client_overlaps_any_zone(&inc.net) {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    &inc.sender.peer_id,
                    "community_own_client",
                    serde_json::json!({ "target": inc.net.to_string(), "origin": inc.origin }),
                )
                .await;
            self.peer_trust_penalty_limited(&inc.sender.peer_id, "own_client")
                .await;
            return Err("own_client");
        }
        // Admin and peer networks are never taken over. A hit on an address resolved from a
        // peer endpoint's DNS name also drops the contribution, but does not penalise the
        // sender: whoever controls the DNS name can set that address freely.
        if let Some(kind) = self.infra_hit_kind(&inc.net) {
            // Own addresses of the master host are named as such: the sender cannot know them.
            let (alarm, reason) = if kind == InfraKind::Own {
                ("community_own_address", "own_address")
            } else {
                ("community_never_block", "never_block")
            };
            self.peers
                .alarm(
                    self.store.as_ref(),
                    &inc.sender.peer_id,
                    alarm,
                    serde_json::json!({ "target": inc.net.to_string(), "origin": inc.origin }),
                )
                .await;
            if kind == InfraKind::Configured {
                self.peer_trust_penalty_limited(&inc.sender.peer_id, "allowlisted")
                    .await;
            }
            return Err(reason);
        }
        let _guard = self.peers.community_lock.lock().await;
        // Emergency stop/removal/deactivation may have run since the sender was read
        // (they also hold `community_lock`): check the sender again.
        self.recheck_sources(inc)?;
        let active = self
            .store
            .active_community_decisions(now)
            .await
            .map_err(|e| internal(&e))?;
        for rec in &active {
            let Ok(rn) = rec.target.parse::<IpNet>() else {
                continue;
            };
            if rn.contains(&inc.net) || inc.net.contains(&rn) {
                return self.community_confirmation(rec, inc).await;
            }
        }
        let cooldown_since = now.saturating_sub(ms(cfg.withdraw_cooldown));
        let cooling = self
            .store
            .withdrawn_community_targets(cooldown_since, "dispute_quorum")
            .await
            .map_err(|e| internal(&e))?;
        if cooling.iter().any(|t| {
            t.parse::<IpNet>()
                .is_ok_and(|n| n.contains(&inc.net) || inc.net.contains(&n))
        }) {
            return Err("cooldown");
        }
        if active.len() >= cfg.max_decisions {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    &inc.sender.peer_id,
                    "community_decisions_full",
                    serde_json::json!({ "limit": cfg.max_decisions }),
                )
                .await;
            return Err("community_full");
        }
        self.check_community_limits(
            std::slice::from_ref(&inc.voter),
            &inc.net,
            &inc.sender.peer_id,
            now,
        )
        .await?;
        let mut weight =
            (inc.base_weight + self.asn_weight_bonus(inc)).min(cfg.max_weight_per_vote);
        if inc.body.single_source {
            weight = weight.min(cfg.single_source_weight);
        }
        let weight = if weight.is_finite() {
            weight.max(0.0)
        } else {
            0.0
        };
        let expires = inc
            .body
            .expires_at_ms
            .min(now.saturating_add(ms(cfg.max_ttl)));
        if expires <= now.saturating_add(1000) {
            return Err("expired");
        }
        let contribution = Contribution {
            voter: inc.voter.clone(),
            keys: inc.keys.clone(),
            sender: inc.sender.peer_id.clone(),
            origin: inc.origin.clone(),
            at: now,
            weight,
            single_source: inc.body.single_source,
            expires_at: expires,
            decision: inc.decision.clone(),
            body: inc.body.clone(),
        };
        let policy = self.candidate_policy();
        let limits = QuorumLimits {
            max_per_sender: self.peers.cfg.quorum_max_per_sender,
            max_per_voter: self.peers.cfg.quorum_max_per_voter,
        };
        let added: Result<(Option<String>, Option<Verdict>), QuorumError> = {
            let mut q = self.peers.community_quorum();
            q.add(COMMUNITY_ZONE, inc.net, contribution, &policy, &limits, now)
                .map(|evicted| {
                    let v = q.take_if_satisfied(COMMUNITY_ZONE, &inc.net, &policy, 0.0, now);
                    (evicted, v)
                })
        };
        let (evicted, verdict) = match added {
            Ok(r) => r,
            Err(e) => {
                let label = match e {
                    QuorumError::SenderLimit => "quorum_sender_limit",
                    QuorumError::Full => "quorum_full",
                };
                self.peers
                    .alarm(
                        self.store.as_ref(),
                        &inc.sender.peer_id,
                        label,
                        serde_json::json!({ "zone": COMMUNITY_ZONE }),
                    )
                    .await;
                return Err(label);
            }
        };
        if let Some(victim) = evicted {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    &victim,
                    "quorum_evicted",
                    serde_json::json!({ "zone": COMMUNITY_ZONE, "by": inc.sender.peer_id }),
                )
                .await;
        }
        let Some(v) = verdict else {
            return Ok("pending");
        };
        self.create_community_decision(&v, inc.net, &inc.sender.peer_id, now)
            .await?;
        Ok("applied")
    }

    /// Creates the community decision (canary version) once the quorum is reached.
    async fn create_community_decision(
        &self,
        v: &Verdict,
        net: IpNet,
        peer: &str,
        now: Millis,
    ) -> Result<(), &'static str> {
        let cfg = &self.peers.community;
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, "creating community decision failed");
            "internal"
        };
        // Participating operators must not exceed their limits.
        self.check_community_limits(&v.voters, &net, peer, now)
            .await?;
        // Protection may have arisen since the contributions: discard without trust deduction.
        if let Some(reason) = self.community_never_block_reason(&net) {
            self.audit(
                "system",
                "community.contribution_dropped",
                Some(net.to_string()),
                serde_json::json!({ "reason": reason, "by": peer, "voters": v.voters }),
            )
            .await;
            return Err(reason);
        }
        // Score and scenarios are never determined by a single contribution: minimum resp.
        // intersection of the strong votes.
        if v.common_scenarios.is_empty() || !v.min_score.is_finite() {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    peer,
                    "community_scenario_disagreement",
                    serde_json::json!({ "target": net.to_string(), "voters": v.voters }),
                )
                .await;
            return Err("scenario_disagreement");
        }
        let (Some(observe_id), Some(block_id)) = (uuid_v7(now), uuid_v7(now)) else {
            return Err("internal");
        };
        let expires = v.expires_at.min(now.saturating_add(ms(cfg.max_ttl)));
        let canary_until = now.saturating_add(ms(cfg.canary_period));
        // Confidence: 0.5 at the threshold `t_c`, 1.0 from twice that.
        #[allow(clippy::cast_possible_truncation)]
        let confidence = (v.weight_sum / (2.0 * cfg.t_c)).clamp(0.0, 1.0) as f32;
        let score = v.min_score;
        let scenarios = v.common_scenarios.clone();
        let body = community_body(
            &self.master_id,
            observe_id.to_vec(),
            net,
            Action::Observe,
            score,
            confidence,
            &scenarios,
            now,
            // The canary version remains valid until the decision expires: a canary
            // peer that connects only later can still receive it.
            expires,
        );
        let origin = sign_origin(&self.identity.signing_key, &body).map_err(|e| internal(&e))?;
        let signed = Decision {
            origin: Some(origin),
            provenance: Vec::new(),
        };
        self.store
            .add_community_decision(&NewCommunityDecision {
                observe_id: observe_id.to_vec(),
                block_id: block_id.to_vec(),
                target: net.to_string(),
                created_at: now,
                canary_until,
                expires_at: expires,
                score,
                confidence,
                scenarios,
                contributors: v.voters.clone(),
                votes: v.votes.clone(),
                covered: address_units(&net),
                signed_observe: signed.encode_to_vec(),
            })
            .await
            .map_err(|e| internal(&e))?;
        self.audit(
            "system",
            "community.decision_created",
            Some(net.to_string()),
            serde_json::json!({
                "decision_id": hex(&observe_id),
                "voters": v.voters,
                "confidence": confidence,
                "canary_until": canary_until,
                "expires_at": expires,
            }),
        )
        .await;
        self.peers.request_forward();
        Ok(())
    }

    /// Confirmation of an already covered community decision by a further
    /// independent report (relevant only after a dispute).
    async fn community_confirmation(
        &self,
        rec: &CommunityDecisionRecord,
        inc: &Incoming,
    ) -> Result<&'static str, &'static str> {
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, "community confirmation failed");
            "internal"
        };
        let cfg = &self.peers.community;
        let weight = inc.base_weight.min(cfg.max_weight_per_vote);
        // Confirmers with trust 0 (weight 0) do not count.
        if rec.disputed_at.is_none()
            || rec.state == CommunityState::Withdrawn
            || inc.body.single_source
            || !weight.is_finite()
            || weight <= 0.0
            || rec.contributors.contains(&inc.voter)
        {
            return Ok("covered");
        }
        let events = self
            .store
            .community_events(rec.id)
            .await
            .map_err(|e| internal(&e))?;
        if events
            .iter()
            .any(|e| e.kind == "dispute" && !e.automatic && e.operator_id == inc.voter)
        {
            return Ok("covered");
        }
        let added = self
            .store
            .add_community_event(&NewCommunityEvent {
                decision_id: rec.id,
                kind: CommunityEventKind::Confirm,
                operator_id: inc.voter.clone(),
                peer_id: inc.sender.peer_id.clone(),
                at: inc.now,
                reason: String::new(),
                weight,
                automatic: false,
            })
            .await
            .map_err(|e| internal(&e))?;
        if !added {
            return Ok("covered");
        }
        let events = self
            .store
            .community_events(rec.id)
            .await
            .map_err(|e| internal(&e))?;
        let confirms = events.iter().filter(|e| e.kind == "confirm").count();
        let confirm_weight: f64 = events
            .iter()
            .filter(|e| e.kind == "confirm")
            .map(|e| e.weight)
            .sum();
        if confirms >= usize::try_from(cfg.k_dispute).unwrap_or(usize::MAX)
            && confirm_weight >= cfg.t_dispute
            && self
                .store
                .confirm_community_decision(rec.id, inc.now)
                .await
                .map_err(|e| internal(&e))?
        {
            self.audit(
                "system",
                "community.decision_confirmed",
                Some(rec.target.clone()),
                serde_json::json!({ "decision_id": hex(&rec.observe_id), "confirmations": confirms }),
            )
            .await;
            self.penalize_false_disputes(&events).await;
        }
        Ok("covered")
    }

    /// Trust deduction for dispute senders of a later confirmed decision (once per
    /// dispute).
    async fn penalize_false_disputes(&self, events: &[CommunityEventRecord]) {
        // Automatic disputes (hints) are never penalized; only manual disputes are
        // penalized.
        for e in events
            .iter()
            .filter(|e| e.kind == "dispute" && !e.automatic && !e.penalized)
        {
            if self
                .store
                .mark_community_event_penalized(e.id)
                .await
                .unwrap_or(false)
            {
                self.peer_trust_penalty(std::slice::from_ref(&e.peer_id), "false_dispute")
                    .await;
            }
        }
    }

    // ---------------------------------------------------------- Dispute

    /// Evaluates an incoming dispute (result label: `paused`, `withdrawn`,
    /// `duplicate` or rejection reason).
    pub async fn handle_peer_dispute(
        &self,
        dir: &dyn KeyDirectory,
        peer_id: &str,
        signed: Signed,
    ) -> &'static str {
        let label = match self.evaluate_peer_dispute(dir, peer_id, signed).await {
            Ok(l) | Err(l) => l,
        };
        self.peers.count_decision(peer_id, label);
        label
    }

    async fn evaluate_peer_dispute(
        &self,
        dir: &dyn KeyDirectory,
        peer_id: &str,
        signed: Signed,
    ) -> Result<&'static str, &'static str> {
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, "dispute processing failed");
            "internal"
        };
        let cfg = &self.peers.community;
        let sender = self
            .peers
            .registry
            .get(peer_id)
            .filter(|p| p.enabled)
            .ok_or("peer_removed")?;
        if sender.receive_mode == ReceiveMode::Off {
            return Err("receive_mode_none");
        }
        if !cfg.enabled || sender.role != PeerRole::DownstreamSubmaster {
            return Err("not_submaster");
        }
        if sender.receive_mode != ReceiveMode::Apply {
            return Err("receive_mode_observe");
        }
        let operator = sender.operator_id.clone().ok_or("no_operator")?;
        // Too little trust: the dispute may not pause anything (and does not count).
        if sender.trust_score < cfg.dispute_min_trust {
            return Err("dispute_low_trust");
        }
        // The kind selects the budget before the signature is checked (the budget is charged
        // first). Only the budget of the authenticated sender's operator is affected, so a
        // forged kind cannot touch another operator's budget.
        let automatic = Dispute::decode(signed.payload.as_slice()).is_ok_and(|d| d.automatic);
        if !self
            .peers
            .dispute_allowed(&operator, cfg.dispute_max_per_hour, automatic)
        {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    peer_id,
                    "dispute_rate_limited",
                    serde_json::json!({ "operator": operator, "automatic": automatic }),
                )
                .await;
            return Err("dispute_rate_limited");
        }
        let d = verify_dispute(&signed, |kid| {
            dir.resolve(kid).map(|e| (e.public_key, e.master_id))
        })
        .map_err(|e| match e {
            swarmblock_core::provenance::ProvenanceError::UnknownKey(_) => "unknown_origin",
            _ => "bad_dispute",
        })?;
        if d.origin_master_id != peer_id {
            return Err("wrong_sender");
        }
        let now = self.now();
        let tolerance =
            i64::try_from(self.peers.cfg.clock_skew_tolerance.as_millis()).unwrap_or(i64::MAX);
        // Time tolerance: not counted as invalid (as `not_yet_valid` of the envelope).
        if d.observed_at_ms > now.saturating_add(tolerance) {
            return Err("not_yet_valid");
        }
        let net = d
            .target
            .as_ref()
            .and_then(|t| ip_prefix_to_net(t).ok())
            .map(normalize_net)
            .ok_or("invalid")?;
        let _guard = self.peers.community_lock.lock().await;
        let rec = self
            .store
            .get_community_decision_by_wire_id(&d.community_decision_id, now)
            .await
            .map_err(|e| internal(&e))?
            .ok_or("unknown_decision")?;
        if rec.state == CommunityState::Withdrawn {
            return Err("withdrawn");
        }
        let rn = rec.target.parse::<IpNet>().map_err(|e| internal(&e))?;
        if !rn.contains(&net) {
            return Err("target_mismatch");
        }
        // Duplicates from the same operator do not consume the rate limit again.
        let events = self
            .store
            .community_events(rec.id)
            .await
            .map_err(|e| internal(&e))?;
        if events
            .iter()
            .any(|e| e.kind == "dispute" && e.operator_id == operator && e.automatic == d.automatic)
        {
            self.peers.dispute_refund(&operator, automatic);
            return Ok("duplicate");
        }
        // Only those who have demonstrably received exactly this version may dispute.
        let kind = if d.community_decision_id == rec.block_id {
            "block"
        } else {
            "observe"
        };
        let delivered = self
            .store
            .community_deliveries(rec.id)
            .await
            .map_err(|e| internal(&e))?
            .iter()
            .any(|x| x.peer_id == peer_id && x.kind == kind);
        if !delivered {
            return Err("not_delivered");
        }
        let weight = sender.trust_score.max(0.0).min(cfg.max_weight_per_vote);
        let reason: String = d.reason.chars().filter(|c| !c.is_control()).collect();
        let added = self
            .store
            .add_community_event(&NewCommunityEvent {
                decision_id: rec.id,
                kind: CommunityEventKind::Dispute,
                operator_id: operator.clone(),
                peer_id: peer_id.to_owned(),
                at: now,
                reason: reason.clone(),
                weight,
                automatic: d.automatic,
            })
            .await
            .map_err(|e| internal(&e))?;
        if !added {
            self.peers.dispute_refund(&operator, automatic);
            return Ok("duplicate");
        }
        if d.automatic {
            // Note: no pausing, no quorum, no trust deduction.
            self.audit(
                "system",
                "community.dispute",
                Some(rec.target.clone()),
                serde_json::json!({
                    "decision_id": hex(&d.community_decision_id),
                    "operator": operator,
                    "peer": peer_id,
                    "reason": reason,
                    "automatic": true,
                }),
            )
            .await;
            return Ok("hint");
        }
        self.store
            .pause_community_decision(
                rec.id,
                now,
                now.saturating_add(ms(cfg.dispute_pause)),
                ms(cfg.dispute_pause_max),
            )
            .await
            .map_err(|e| internal(&e))?;
        self.audit(
            "system",
            "community.dispute",
            Some(rec.target.clone()),
            serde_json::json!({
                "decision_id": hex(&d.community_decision_id),
                "operator": operator,
                "peer": peer_id,
                "reason": reason,
                "automatic": false,
            }),
        )
        .await;
        let events = self
            .store
            .community_events(rec.id)
            .await
            .map_err(|e| internal(&e))?;
        if rec.confirmed_at.is_some() {
            // Already confirmed by independent reports: false dispute.
            self.penalize_false_disputes(&events).await;
        }
        // Only manual disputes count.
        let ops: BTreeSet<&str> = events
            .iter()
            .filter(|e| e.kind == "dispute" && !e.automatic)
            .map(|e| e.operator_id.as_str())
            .collect();
        let sum: f64 = events
            .iter()
            .filter(|e| e.kind == "dispute" && !e.automatic)
            .map(|e| e.weight)
            .sum();
        if ops.len() >= usize::try_from(cfg.k_dispute).unwrap_or(usize::MAX) && sum >= cfg.t_dispute
        {
            if rec.confirmed_at.is_some() {
                // Confirmed: no automatic withdrawal, but admin review.
                let marked = self
                    .store
                    .mark_community_review_needed(rec.id)
                    .await
                    .map_err(|e| internal(&e))?;
                if marked {
                    self.peers
                        .alarm(
                            self.store.as_ref(),
                            peer_id,
                            "community_dispute_review",
                            serde_json::json!({
                                "decision_id": hex(&rec.observe_id),
                                "operator": operator,
                            }),
                        )
                        .await;
                    self.audit(
                        "system",
                        "community.dispute_review",
                        Some(rec.target.clone()),
                        serde_json::json!({
                            "decision_id": hex(&rec.observe_id),
                            "disputing_operators": ops.len(),
                        }),
                    )
                    .await;
                }
                return Ok("review_needed");
            }
            self.withdraw_community_locked(&rec, "dispute_quorum")
                .await
                .map_err(|e| internal(&e))?;
            if cfg.penalize_contributors_on_withdraw {
                self.penalize_contributors(&rec).await;
            }
            return Ok("withdrawn");
        }
        Ok("paused")
    }

    /// Admin withdrawal of an active community decision (e.g. after `review_needed`).
    /// Without trust deduction for the contributors. Returns `false` if no active decision
    /// with this ID exists.
    ///
    /// # Errors
    /// Storage error.
    pub async fn withdraw_community_by_admin(&self, decision_id: i64) -> Result<bool, MasterError> {
        let _guard = self.peers.community_lock.lock().await;
        let now = self.now();
        let Some(rec) = self
            .store
            .active_community_decisions(now)
            .await?
            .into_iter()
            .find(|r| r.id == decision_id)
        else {
            return Ok(false);
        };
        self.withdraw_community_locked(&rec, "admin_withdraw")
            .await?;
        Ok(true)
    }

    /// Whether the community master role (`[community] enabled`) is active on this master.
    #[must_use]
    pub fn community_enabled(&self) -> bool {
        self.peers.community.enabled
    }

    /// Throttled trust deduction for the sub-masters that contributed to a decision
    /// withdrawn by dispute quorum.
    async fn penalize_contributors(&self, rec: &CommunityDecisionRecord) {
        let mut peers: BTreeSet<String> = rec.votes.iter().map(|v| v.sender.clone()).collect();
        if peers.is_empty() {
            // Legacy data without stored votes: sub-masters of the participating operators.
            peers = self
                .peers
                .registry
                .all()
                .iter()
                .filter(|p| {
                    p.role == PeerRole::DownstreamSubmaster
                        && p.operator_id
                            .as_ref()
                            .is_some_and(|o| rec.contributors.contains(o))
                })
                .map(|p| p.peer_id.clone())
                .collect();
        }
        for peer in peers {
            self.peer_trust_penalty_limited(&peer, "withdrawn_decision")
                .await;
        }
    }

    /// Checks the stored votes of all active community decisions against the
    /// registry (sender/origin still enabled, `apply`); if the remaining ones no longer
    /// meet the quorum (`k_c`, `t_c`), the decision is withdrawn
    /// (`submaster_removed`). Callers hold `community_lock`.
    pub(super) async fn reevaluate_community_votes_locked(&self) -> Result<(), MasterError> {
        let cfg = &self.peers.community;
        let reg = &self.peers.registry;
        let now = self.now();
        for rec in self.store.active_community_decisions(now).await? {
            if rec.votes.is_empty() {
                continue;
            }
            let valid: Vec<&CommunityVote> = rec
                .votes
                .iter()
                .filter(|v| {
                    reg.get(&v.sender).is_some_and(|p| {
                        p.enabled
                            && p.role == PeerRole::DownstreamSubmaster
                            && p.receive_mode == ReceiveMode::Apply
                    }) && !reg.get(&v.origin).is_some_and(|p| !p.enabled)
                })
                .collect();
            let strong = valid.iter().filter(|v| v.strong).count();
            let sum: f64 = valid.iter().map(|v| v.weight).sum();
            if strong < usize::try_from(cfg.k_c).unwrap_or(usize::MAX) || sum < cfg.t_c {
                self.withdraw_community_locked(&rec, "submaster_removed")
                    .await?;
            }
        }
        Ok(())
    }

    /// Withdraws a community decision and revokes all distributed versions
    /// (signed revocations to all peers). Callers hold `community_lock`.
    async fn withdraw_community_locked(
        &self,
        rec: &CommunityDecisionRecord,
        reason: &str,
    ) -> Result<(), MasterError> {
        let now = self.now();
        if !self
            .store
            .withdraw_community_decision(rec.id, now, reason)
            .await?
        {
            return Ok(());
        }
        let mut versions = vec![&rec.signed_observe];
        if let Some(b) = &rec.signed_block {
            versions.push(b);
        }
        for raw in versions {
            let body = Decision::decode(raw.as_slice())
                .ok()
                .and_then(|d| d.origin)
                .and_then(|o| DecisionBody::decode(o.payload.as_slice()).ok());
            let Some(body) = body else { continue };
            // Revocation until the decision expires (receivers ignore unknown ones).
            let mut body = body;
            body.expires_at_ms = body.expires_at_ms.max(rec.expires_at);
            self.store_own_revocation(&body, reason).await?;
        }
        self.audit(
            "system",
            "community.decision_withdrawn",
            Some(rec.target.clone()),
            serde_json::json!({ "decision_id": hex(&rec.observe_id), "reason": reason }),
        )
        .await;
        self.peers.request_forward();
        Ok(())
    }

    // --------------------------------------------------- Send dispute

    /// Sends an origin-signed dispute to an `upstream_community` peer.
    ///
    /// # Errors
    /// Unknown peer, wrong role, invalid input, no sending/no session.
    pub async fn send_dispute(
        &self,
        peer_id: &str,
        target: IpNet,
        community_decision_id: Vec<u8>,
        reason: &str,
    ) -> Result<(), AdminError> {
        self.send_dispute_inner(peer_id, target, community_decision_id, reason, false)
            .await
    }

    /// Common dispatch; `automatic` is set only by `auto_dispute`.
    async fn send_dispute_inner(
        &self,
        peer_id: &str,
        target: IpNet,
        community_decision_id: Vec<u8>,
        reason: &str,
        automatic: bool,
    ) -> Result<(), AdminError> {
        let peer = self
            .peers
            .registry
            .get(peer_id)
            .filter(|p| p.enabled)
            .ok_or(AdminError::NotFound)?;
        if peer.role != PeerRole::UpstreamCommunity {
            return Err(AdminError::Invalid(
                "peer is not an upstream community master".into(),
            ));
        }
        if community_decision_id.len() != 16 {
            return Err(AdminError::Invalid(
                "community_decision_id must be 16 bytes".into(),
            ));
        }
        if reason.chars().count() > MAX_REASON || reason.chars().any(char::is_control) {
            return Err(AdminError::Invalid(
                "reason is too long or contains control characters".into(),
            ));
        }
        let dispute = Dispute {
            target: Some(net_to_ip_prefix(&target)),
            community_decision_id: community_decision_id.clone(),
            reason: reason.to_owned(),
            observed_at_ms: self.now(),
            origin_master_id: self.master_id.clone(),
            automatic,
        };
        let signed = sign_dispute(&self.identity.signing_key, &dispute)
            .map_err(|e| AdminError::Invalid(format!("signing dispute failed: {e}")))?;
        self.peers
            .send(self.store.as_ref(), peer_id, PeerBody::Dispute(signed))
            .await
            .map_err(|e| match e {
                super::SendError::SendDisabled => {
                    AdminError::InvalidState("sending to this peer is disabled")
                }
                super::SendError::NotConnected => AdminError::InvalidState("peer is not connected"),
                other => AdminError::Invalid(other.to_string()),
            })?;
        self.audit(
            "system",
            "peer.dispute_sent",
            Some(peer_id.to_owned()),
            serde_json::json!({
                "target": target.to_string(),
                "decision_id": hex(&community_decision_id),
                "reason": reason,
                "automatic": automatic,
            }),
        )
        .await;
        Ok(())
    }

    /// Automatic dispute on a local allowlist/allow hit of a community decision
    /// received directly from the community master (`auto_dispute`).
    pub(super) async fn auto_dispute(&self, inc: &Incoming, reason: &str) {
        if !self.peers.community.auto_dispute
            || inc.sender.role != PeerRole::UpstreamCommunity
            || inc.origin != inc.sender.peer_id
            || DecisionSource::try_from(inc.body.source) != Ok(DecisionSource::Community)
        {
            return;
        }
        // Per decision at most one successfully sent automatic dispute (not per zone); a failed
        // send releases the mark (see below).
        if !self.peers.auto_dispute_once(&inc.body.decision_id) {
            return;
        }
        if let Err(e) = self
            .send_dispute_inner(
                &inc.sender.peer_id,
                inc.net,
                inc.body.decision_id.clone(),
                reason,
                true,
            )
            .await
        {
            // Not sent: release the mark so that a later hit for this decision retries.
            self.peers.auto_dispute_release(&inc.body.decision_id);
            tracing::warn!(peer = %inc.sender.peer_id, error = %e, "auto dispute not sent; will retry");
        }
    }

    // -------------------------------------------- Promotion / maintenance

    /// Promotes canary decisions after the observation period (unless paused),
    /// withdraws decisions on the allowlist and cleans up (only `[community] enabled`).
    pub async fn community_maintenance(&self) -> Result<(), MasterError> {
        let cfg = &self.peers.community;
        if !cfg.enabled {
            return Ok(());
        }
        if self.peers.community_allow_reload_due(ALLOWLIST_RELOAD_MS) {
            if let Err(e) = self.reload_community_allowlist().await {
                tracing::error!(error = %e, "reloading the community allowlist failed; keeping the old one");
            }
        }
        let _guard = self.peers.community_lock.lock().await;
        let now = self.now();
        self.reevaluate_community_votes_locked().await?;
        for rec in self.store.active_community_decisions(now).await? {
            if rec.state != CommunityState::Canary
                || now < rec.canary_until
                || now < rec.paused_until
            {
                continue;
            }
            let Ok(net) = rec.target.parse::<IpNet>() else {
                continue;
            };
            if let Some(reason) = self.community_never_block_reason(&net) {
                self.withdraw_community_locked(&rec, reason).await?;
                continue;
            }
            if rec.expires_at <= now.saturating_add(1000) {
                continue;
            }
            if cfg.canary_required && !self.canary_observed(&rec, now).await? {
                continue;
            }
            let body = community_body(
                &self.master_id,
                rec.block_id.clone(),
                net,
                Action::Block,
                rec.score,
                rec.confidence,
                &rec.scenarios,
                now,
                rec.expires_at,
            );
            let origin = sign_origin(&self.identity.signing_key, &body)
                .map_err(|e| MasterError::Invalid(format!("signing failed: {e}")))?;
            let signed = Decision {
                origin: Some(origin),
                provenance: Vec::new(),
            };
            if self
                .store
                .promote_community_decision(rec.id, now, &signed.encode_to_vec())
                .await?
            {
                self.audit(
                    "system",
                    "community.decision_promoted",
                    Some(rec.target.clone()),
                    serde_json::json!({ "decision_id": hex(&rec.block_id) }),
                )
                .await;
                self.peers.request_forward();
            }
        }
        // Withdrawn decisions remain at least until the end of the block period.
        let retention = ms(self.peers.cfg.decision_retention).max(ms(cfg.withdraw_cooldown));
        self.store
            .prune_community(now.saturating_sub(retention))
            .await?;
        let window = ms(cfg.window);
        self.peers.community_quorum().prune(now, |_| window);
        Ok(())
    }

    /// Has the observation period elapsed, counted from the verified delivery of the
    /// canary version to the first (still enabled) canary peer? Without a delivery the
    /// decision waits and an alarm is raised.
    async fn canary_observed(
        &self,
        rec: &CommunityDecisionRecord,
        now: Millis,
    ) -> Result<bool, MasterError> {
        let cfg = &self.peers.community;
        let first = self
            .store
            .community_deliveries(rec.id)
            .await?
            .into_iter()
            .filter(|d| {
                d.kind == "observe"
                    && self.peers.registry.get(&d.peer_id).is_some_and(|p| {
                        p.enabled && p.canary && p.role == PeerRole::DownstreamSubmaster
                    })
            })
            .map(|d| d.at)
            .min();
        let Some(first) = first else {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    &self.master_id,
                    "community_no_canary_peers",
                    serde_json::json!({
                        "target": rec.target,
                        "decision_id": hex(&rec.observe_id),
                    }),
                )
                .await;
            return Ok(false);
        };
        Ok(now >= first.saturating_add(ms(cfg.canary_period)))
    }

    // ---------------------------------------------------------- Sending

    /// Sends community decisions to the connected sub-masters: canary version only to
    /// canary peers, promoted version to all; paused decisions are not sent.
    /// Returns the number of messages sent and the marks of the current decisions.
    pub(super) async fn forward_community(
        &self,
        peers: &[std::sync::Arc<PeerRecord>],
        now: Millis,
    ) -> Result<(usize, Vec<String>), MasterError> {
        if !self.peers.community.enabled {
            return Ok((0, Vec::new()));
        }
        let rows = self.store.active_community_decisions(now).await?;
        let mut keys = Vec::new();
        for r in &rows {
            keys.push(format!("c:o:{}", r.id));
            keys.push(format!("c:b:{}", r.id));
        }
        let mut sent = 0;
        for peer in peers
            .iter()
            .filter(|p| p.role == PeerRole::DownstreamSubmaster)
        {
            let Ok(policy) = ForwardPolicy::parse(&peer.forward_policy_json) else {
                continue;
            };
            for r in &rows {
                if now < r.paused_until || !policy.permits(r.score, &r.scenarios) {
                    continue;
                }
                let Ok(net) = r.target.parse::<IpNet>() else {
                    continue;
                };
                if self.community_protected(&net) {
                    continue;
                }
                let (key, raw, kind) = match r.state {
                    CommunityState::Canary if peer.canary => {
                        (format!("c:o:{}", r.id), Some(&r.signed_observe), "observe")
                    }
                    CommunityState::Distributed => {
                        (format!("c:b:{}", r.id), r.signed_block.as_ref(), "block")
                    }
                    _ => continue,
                };
                let Some(raw) = raw else { continue };
                let Ok(decision) = Decision::decode(raw.as_slice()) else {
                    continue;
                };
                if !self.peers.mark_sent(&peer.peer_id, key.clone()) {
                    continue;
                }
                let n = self.send_decision(&peer.peer_id, &key, decision).await;
                sent += n;
                if n > 0 {
                    // Dispatch log: delivery of this version to this sub-master.
                    if let Err(e) = self
                        .store
                        .record_community_delivery(r.id, &peer.peer_id, kind, now)
                        .await
                    {
                        tracing::error!(error = %e, "recording community delivery failed");
                    }
                }
            }
        }
        Ok((sent, keys))
    }

    // ---------------------------------------------------------- Status

    /// Open candidates, community decisions and disputes (display).
    pub async fn community_status(&self, limit: u32) -> Result<CommunityStatus, MasterError> {
        let cfg = &self.peers.community;
        let now = self.now();
        let candidates = if cfg.enabled {
            self.peers
                .community_quorum()
                .candidates(COMMUNITY_ZONE, now, ms(cfg.window))
                .into_iter()
                .map(|(net, voters, weight)| CandidateInfo {
                    target: net.to_string(),
                    voters,
                    weight,
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut decisions = Vec::new();
        for record in self.store.list_community_decisions(limit).await? {
            let events = self.store.community_events(record.id).await?;
            let confirmations = events.iter().filter(|e| e.kind == "confirm").count();
            let disputes = events.into_iter().filter(|e| e.kind == "dispute").collect();
            decisions.push(CommunityDecisionInfo {
                record,
                disputes,
                confirmations,
            });
        }
        Ok(CommunityStatus {
            enabled: cfg.enabled,
            candidates,
            decisions,
        })
    }
}

/// Origin body of a community decision (data scope as for local decisions: only
/// target, scenarios, score/confidence, times, flags; no zone, version, strikes).
#[allow(clippy::too_many_arguments)]
fn community_body(
    master_id: &str,
    decision_id: Vec<u8>,
    net: IpNet,
    action: Action,
    score: f32,
    confidence: f32,
    scenarios: &[String],
    created_at_ms: Millis,
    expires_at_ms: Millis,
) -> DecisionBody {
    DecisionBody {
        decision_id,
        version: 0,
        zone_id: String::new(),
        shareable: true,
        override_class: OverrideClass::None.into(),
        audit_id: String::new(),
        single_source: false,
        target: Some(net_to_ip_prefix(&net)),
        action: action.into(),
        source: DecisionSource::Community.into(),
        score,
        confidence,
        scenarios: scenarios.to_vec(),
        created_at_ms,
        expires_at_ms,
        strike: 0,
        origin_master_id: master_id.to_owned(),
        access_evidence: None,
    }
}
