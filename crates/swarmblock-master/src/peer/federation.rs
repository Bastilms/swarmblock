//! Evaluation of foreign decisions (milestone 7b, TECH_STACK 5.2, 5.5, 5.7):
//! origin check, acceptance policy, protection of own addresses, quorum at
//! peer level, source limits, adoption (`apply`) or observation
//! (`observe`), emergency stop and trust feedback.

use std::sync::Arc;

use async_trait::async_trait;
use ipnet::IpNet;
use prost::Message;
use swarmblock_core::blocklist::{ip_prefix_to_net, validate_decision, DecisionError};
use swarmblock_core::net::normalize_net;
use swarmblock_core::provenance::{verify_chain, ProvenanceError, VerifiedDecision};
use swarmblock_core::scoring::PeerPolicy;
use swarmblock_proto::v1::{Action, Decision, DecisionBody, DecisionSource, OverrideClass};

use super::directory::KeyDirectory;
use super::quorum::{Contribution, QuorumError, QuorumLimits, Verdict};
use super::receive::{InboundMessage, PeerBody, PeerInbox, StoreInbox};
use super::{AcceptPolicy, RateLimitOverrides};
use crate::error::MasterError;
use crate::state::{InfraKind, MasterState, MasterStore};
use crate::store::{
    CommunityVote, Millis, NewPeerDecision, PeerDecisionRecord, PeerRecord, PeerRole, ReceiveMode,
    TrustLevel,
};
use crate::util::{hex, uuid_v7};

/// Maximum number of scenarios of a foreign decision.
const MAX_SCENARIOS: usize = 16;
/// Longest scenario name.
const MAX_SCENARIO_LEN: usize = 64;

/// Standard inbox from 7b: evaluates decisions functionally ([`MasterState::handle_peer_decision`])
/// and stores every message as metadata (sender, kind, size, BLAKE3 hash) in
/// `peer_inbox` (audit; limited in rows per peer). The full payload is kept only
/// for adopted or observed decisions.
pub struct FederationInbox<S> {
    state: Arc<MasterState<S>>,
    raw: StoreInbox<S>,
    directory: Arc<dyn KeyDirectory>,
}

impl<S: MasterStore> FederationInbox<S> {
    /// Inbox with key resolution via the peer table and the directory of the
    /// upstream community master.
    #[must_use]
    pub fn new(state: Arc<MasterState<S>>) -> Self {
        let dir = state.peers.key_directory();
        Self::with_directory(state, dir)
    }

    /// Inbox with its own key directory.
    #[must_use]
    pub fn with_directory(state: Arc<MasterState<S>>, directory: Arc<dyn KeyDirectory>) -> Self {
        Self {
            raw: StoreInbox::new(state.store.clone())
                .with_max_rows(state.peers.cfg.inbox_max_rows_per_peer),
            state,
            directory,
        }
    }
}

#[async_trait]
impl<S: MasterStore> PeerInbox for FederationInbox<S> {
    async fn deliver(&self, msg: InboundMessage) -> Result<(), MasterError> {
        let (label, keep_payload) = match &msg.body {
            PeerBody::Decision(d) => {
                let label = self
                    .state
                    .handle_peer_decision(self.directory.as_ref(), &msg.peer_id, d.clone())
                    .await;
                (label, matches!(label, "applied" | "observed"))
            }
            PeerBody::Aggregates(a) => (
                self.state
                    .handle_peer_aggregates(&msg.peer_id, a.clone())
                    .await,
                false,
            ),
            PeerBody::Revocation(r) => (
                self.state
                    .handle_peer_revocation(self.directory.as_ref(), &msg.peer_id, r.clone())
                    .await,
                false,
            ),
            PeerBody::KeyDirectory(k) => (
                self.state
                    .handle_peer_key_directory(&msg.peer_id, k.clone())
                    .await,
                false,
            ),
            PeerBody::Dispute(d) => (
                self.state
                    .handle_peer_dispute(self.directory.as_ref(), &msg.peer_id, d.clone())
                    .await,
                false,
            ),
        };
        // A store error is not stored as processed: the session ends, and the sender resends
        // the message in its next session (with a new sequence number).
        if label == "internal" {
            return Err(MasterError::Invalid(
                "internal error while delivering a peer message".into(),
            ));
        }
        self.raw.store(msg, keep_payload).await
    }
}

/// Rank of a result when merging across several target zones.
fn rank(r: &Result<&'static str, &'static str>) -> u8 {
    match r {
        Ok("applied") => 6,
        Ok("observed") => 5,
        Ok("pending") => 4,
        Ok("covered") => 3,
        Ok(_) => 2,
        Err(_) => 1,
    }
}

/// Address units of a target (IPv4 /32 = 1, /24 = 256; at most 256 per entry).
#[must_use]
pub fn address_units(net: &IpNet) -> u64 {
    1u64 << (net.max_prefix_len() - net.prefix_len()).min(8)
}

/// Label of a failed check of a VERIFIED origin body (the provenance chain was verified and
/// its last hop is the sender). Only the sender's own decisions count as invalid (`invalid`).
/// For a relayed body the check depends on clock and policy of the origin and of this master,
/// which an honest relay cannot see: it is labelled `relayed_invalid` and not counted.
fn origin_body_label(label: &'static str, sender_is_origin: bool) -> &'static str {
    if label == "invalid" && !sender_is_origin {
        "relayed_invalid"
    } else {
        label
    }
}

/// Label of a provenance failure. Shared by the verified path and the unverified-body path
/// (`unverified_body_label`), so an unknown key gets the same label in both.
fn provenance_label(e: &ProvenanceError) -> &'static str {
    match e {
        ProvenanceError::HopLimit { .. } => "hop_limit",
        ProvenanceError::UnknownKey(None) => "unknown_origin",
        ProvenanceError::UnknownKey(Some(_)) => "unknown_hop",
        _ => "bad_chain",
    }
}

/// Master that relayed a verified decision: its last hop, or the origin if there is none.
fn last_relay(verified: &VerifiedDecision) -> &str {
    verified
        .hops
        .last()
        .unwrap_or(&verified.origin_master_id)
        .as_str()
}

fn ms(secs: u64) -> Millis {
    i64::try_from(secs).unwrap_or(i64::MAX).saturating_mul(1000)
}

/// Option `community_counts_as_quorum`: is this decision a community block that counts as a
/// full peer quorum on its own? Only if the pinned `upstream_community` master sent it
/// directly and is its origin (empty provenance, so origin == sender, verified by
/// `verify_chain`), with `source = community` (set by the community master only for
/// decisions it created after the `k_c` quorum) and `action = block` (the canary version
/// is `observe` and never qualifies). Relayed decisions with another origin, decisions of
/// other roles and decisions of the access path are never direct. The sender's weight must
/// reach the zone's `t_peer`, as for the weighted sum of a normal quorum: a community peer whose
/// trust was reduced by penalties does not count alone (it takes the normal quorum path).
/// Accept policy, never-block, receive mode and source limits are checked before and after
/// this (see `adopt_verdict`).
fn counts_as_community_quorum(inc: &Incoming, policy: &PeerPolicy) -> bool {
    policy.community_counts_as_quorum
        && inc.sender.role == PeerRole::UpstreamCommunity
        && inc.origin == inc.sender.peer_id
        && inc.decision.provenance.is_empty()
        && !inc.body.single_source
        && inc.base_weight >= policy.t_peer
        && DecisionSource::try_from(inc.body.source) == Ok(DecisionSource::Community)
        && Action::try_from(inc.body.action) == Ok(Action::Block)
}

/// Verdict of a decision that counts alone: the sender is the origin, one vote, full
/// weight of the sender, score and scenarios of the decision itself (the community master
/// already determined them conservatively), expiry as for a contribution.
fn community_verdict(inc: &Incoming, expires: Millis) -> Verdict {
    Verdict {
        contributors: vec![inc.origin.clone()],
        lead: Contribution {
            voter: inc.voter.clone(),
            keys: inc.keys.clone(),
            sender: inc.sender.peer_id.clone(),
            origin: inc.origin.clone(),
            at: inc.now,
            weight: inc.base_weight,
            single_source: false,
            expires_at: expires,
            decision: inc.decision.clone(),
            body: inc.body.clone(),
        },
        expires_at: expires,
        voters: vec![inc.voter.clone()],
        weight_sum: inc.base_weight,
        min_score: inc.body.score,
        common_scenarios: inc.body.scenarios.clone(),
        votes: vec![CommunityVote {
            operator: inc.voter.clone(),
            weight: inc.base_weight,
            strong: true,
            sender: inc.sender.peer_id.clone(),
            origin: inc.origin.clone(),
        }],
    }
}

pub(super) struct Incoming {
    pub(super) sender: Arc<PeerRecord>,
    pub(super) origin: String,
    pub(super) voter: String,
    /// Identity key for the independence of the vote (origin, sender).
    pub(super) keys: Vec<String>,
    pub(super) body: DecisionBody,
    pub(super) decision: Decision,
    pub(super) net: IpNet,
    pub(super) accept: AcceptPolicy,
    pub(super) base_weight: f64,
    pub(super) now: Millis,
}

impl<S: MasterStore> MasterState<S> {
    /// Evaluates an incoming decision and returns the result label
    /// (`applied`, `observed`, `pending`, `duplicate`, `covered` or rejection reason).
    pub async fn handle_peer_decision(
        &self,
        dir: &dyn KeyDirectory,
        peer_id: &str,
        decision: Decision,
    ) -> &'static str {
        let sender = self.peers.registry.get(peer_id);
        self.handle_with_sender(dir, peer_id, sender, decision)
            .await
    }

    /// As [`Self::handle_peer_decision`] with an already read sender image
    /// (test helper for the race between evaluation and disabling/emergency stop: the
    /// evaluation must check the sender again under `decide_lock`).
    #[doc(hidden)]
    pub async fn handle_peer_decision_with_sender(
        &self,
        dir: &dyn KeyDirectory,
        sender: Arc<PeerRecord>,
        decision: Decision,
    ) -> &'static str {
        let peer_id = sender.peer_id.clone();
        self.handle_with_sender(dir, &peer_id, Some(sender), decision)
            .await
    }

    async fn handle_with_sender(
        &self,
        dir: &dyn KeyDirectory,
        peer_id: &str,
        sender: Option<Arc<PeerRecord>>,
        decision: Decision,
    ) -> &'static str {
        let label = match self
            .evaluate_peer_decision(dir, peer_id, sender, decision)
            .await
        {
            Ok(l) | Err(l) => l,
        };
        self.peers.count_decision(peer_id, label);
        label
    }

    async fn evaluate_peer_decision(
        &self,
        dir: &dyn KeyDirectory,
        peer_id: &str,
        sender: Option<Arc<PeerRecord>>,
        decision: Decision,
    ) -> Result<&'static str, &'static str> {
        let sender = sender.filter(|p| p.enabled).ok_or("peer_removed")?;
        if sender.receive_mode == ReceiveMode::Off {
            return Err("receive_mode_none");
        }
        // Cheap, signature-independent pre-checks before `verify_chain` (only
        // discarding is safe; the values come from the still unchecked body).
        let accept =
            AcceptPolicy::parse(&sender.accept_policy_json).map_err(|_| "policy_invalid")?;
        // On a community master, decisions of the sub-masters flow into the candidate
        // collection (5.8), not into a zone.
        let community_intake =
            self.peers.community.enabled && sender.role == PeerRole::DownstreamSubmaster;
        if accept.target_zones.is_empty() && !community_intake {
            return Err("no_target_zone");
        }
        if decision.provenance.len() > self.peers.cfg.hop_limit {
            return Err("hop_limit");
        }
        let claimed = decision
            .origin
            .as_ref()
            .and_then(|o| DecisionBody::decode(o.payload.as_slice()).ok())
            .ok_or("bad_chain")?;
        if claimed.origin_master_id == self.master_id {
            return Err("loop");
        }
        // From the access master a small master accepts only community proposals: the
        // origin must be the community master pinned at join (2.12).
        let access_origin = self.access_peer_origin(&sender)?;
        if access_origin
            .as_deref()
            .is_some_and(|o| claimed.origin_master_id != o)
        {
            return Err("not_community_origin");
        }
        if let Err(label) = self.check_foreign_body(
            &claimed,
            self.now(),
            self.is_community_origin(&claimed.origin_master_id),
        ) {
            return Err(self.unverified_body_label(dir, peer_id, &decision, &claimed, label));
        }
        if !accept.allows_decision(&claimed.scenarios) {
            return Err("scenario");
        }
        if claimed.score < accept.min_score {
            return Err("min_score");
        }
        // Expensive: chain signatures (already booked in the peer's check cost budget).
        let verified = self
            .verify_provenance(dir, &decision)
            .map_err(|e| provenance_label(&e))?;
        if last_relay(&verified) != peer_id {
            return Err("wrong_sender");
        }
        if verified.origin_master_id == self.master_id || verified.hops.contains(&self.master_id) {
            return Err("loop");
        }
        let origin = verified.origin_master_id;
        if access_origin.as_deref().is_some_and(|o| origin != o) {
            return Err("not_community_origin");
        }
        let body = verified.body;
        let now = self.now();
        // The chain is verified and ends at the sender: `origin_body_label` may apply.
        let net = self
            .check_foreign_body(&body, now, self.is_community_origin(&origin))
            .map_err(|l| origin_body_label(l, origin == peer_id))?;
        // Already (verified) withdrawn? See tombstones in `revocation.rs`.
        if self.is_revoked_tombstone(&origin, &body, now).await? {
            return Err("revoked");
        }
        // Origin: local peer (pin, trust) or - not adjacent - a master resolved via the
        // key directory of the community master; then the sender trust and the
        // `operator_id` from the directory decide.
        let origin_peer = self.peers.registry.get(&origin);
        if origin_peer.as_ref().is_some_and(|p| !p.enabled) {
            return Err("unknown_origin");
        }
        let origin_operator = match &origin_peer {
            Some(p) => p.operator_id.clone(),
            None => dir.operator_of(&origin),
        };
        if let Some(min) = accept.min_trust() {
            let level: TrustLevel = origin_peer.as_ref().map_or(sender.trust_level, |o| {
                sender.trust_level.min(o.trust_level)
            });
            if level < min {
                return Err("trust_level");
            }
        }
        if community_intake && origin_operator.is_none() {
            // Contributions without `operator_id` never count (mandatory criterion, 5.8).
            return Err("no_operator");
        }
        let voter = origin_operator.clone().unwrap_or_else(|| origin.clone());
        let identity = |op: &Option<String>, id: &str| {
            op.as_ref()
                .map_or_else(|| format!("id:{id}"), |o| format!("op:{o}"))
        };
        let keys = vec![
            identity(&origin_operator, &origin),
            identity(&sender.operator_id, &sender.peer_id),
        ];
        let base_weight = origin_peer
            .as_ref()
            .map_or(sender.trust_score, |o| {
                sender.trust_score.min(o.trust_score)
            })
            .max(0.0);
        let inc = Incoming {
            sender,
            origin,
            voter,
            keys,
            body,
            decision,
            net,
            accept,
            base_weight,
            now,
        };
        if community_intake {
            return self.community_contribution(&inc).await;
        }
        let mut best: Result<&'static str, &'static str> = Err("no_target_zone");
        for zone in inc.accept.target_zones.clone() {
            let r = self.peer_decision_for_zone(&inc, &zone).await;
            if rank(&r) > rank(&best) || best == Err("no_target_zone") {
                best = r;
            }
        }
        best
    }

    /// Verifies the provenance chain of a decision (origin signature, every hop, identities).
    /// The cost is booked before delivery in `receive.rs` (origin plus one per hop).
    fn verify_provenance(
        &self,
        dir: &dyn KeyDirectory,
        decision: &Decision,
    ) -> Result<VerifiedDecision, ProvenanceError> {
        verify_chain(
            decision,
            |kid| dir.resolve(kid).map(|e| (e.public_key, e.master_id)),
            self.peers.cfg.hop_limit,
        )
    }

    /// Label of a failed check of an UNVERIFIED body (before `verify_chain`). The claimed
    /// origin is not trusted yet, so only a verified chain that ends at the sender can make
    /// the failure the origin's and not the sender's: `relayed_invalid` (not counted).
    /// A chain with an unknown signing key gets the label of the valid-body path
    /// (`unknown_origin` / `unknown_hop`, not counted): this master may simply not know the
    /// origin's key (e.g. a community decision relayed to a master without a community pin),
    /// so the failure cannot be pinned on the sender. Not counting gives no protection
    /// against a forged body: a sender could make the body valid and get the uncounted
    /// `unknown_origin` anyway, so the per-peer message and verify budgets limit that case.
    /// Any other outcome (broken chain with known keys, wrong last hop) leaves the failure
    /// with the sender: `invalid` (counted). Other labels are returned unchanged.
    fn unverified_body_label(
        &self,
        dir: &dyn KeyDirectory,
        peer_id: &str,
        decision: &Decision,
        claimed: &DecisionBody,
        label: &'static str,
    ) -> &'static str {
        if label != "invalid" || claimed.origin_master_id == peer_id {
            return label;
        }
        match self.verify_provenance(dir, decision) {
            Ok(verified) if last_relay(&verified) == peer_id => "relayed_invalid",
            Err(e @ ProvenanceError::UnknownKey(_)) => provenance_label(&e),
            _ => "invalid",
        }
    }

    /// For peers with role `access`: master ID of the community master pinned at join
    /// (only it may originate decisions and revocations); otherwise `None`.
    pub(super) fn access_peer_origin(
        &self,
        sender: &PeerRecord,
    ) -> Result<Option<String>, &'static str> {
        if sender.role != PeerRole::Access {
            return Ok(None);
        }
        self.peers
            .pins
            .get(&sender.peer_id)
            .map(|p| Some(p.master_id))
            .ok_or("no_pin")
    }

    /// Is `origin` a locally pinned, enabled community master (role
    /// `upstream_community`)? Only its decisions may carry `source = community`.
    fn is_community_origin(&self, origin: &str) -> bool {
        self.peers
            .registry
            .get(origin)
            .is_some_and(|p| p.enabled && p.role == PeerRole::UpstreamCommunity)
            || self.peers.pins.is_issuer(origin, &self.peers.registry)
    }

    /// Checks the signed statement itself and returns the normalized target.
    /// Community decisions (`community_origin`) carry `source = community` and
    /// `action = block` or `observe` (canary, 5.8); all others `source = local`
    /// and `action = block`.
    fn check_foreign_body(
        &self,
        b: &DecisionBody,
        now: Millis,
        community_origin: bool,
    ) -> Result<IpNet, &'static str> {
        let tolerance =
            i64::try_from(self.peers.cfg.clock_skew_tolerance.as_millis()).unwrap_or(i64::MAX);
        // Time tolerance: not a fault of the sender (as `not_yet_valid` of the envelope).
        if b.created_at_ms > now.saturating_add(tolerance) {
            return Err("not_yet_valid");
        }
        if b.decision_id.len() != 16
            || DecisionSource::try_from(b.source)
                != Ok(if community_origin {
                    DecisionSource::Community
                } else {
                    DecisionSource::Local
                })
            || OverrideClass::try_from(b.override_class) != Ok(OverrideClass::None)
            || !b.score.is_finite()
            || !b.confidence.is_finite()
            // Manual blocks carry no scenarios; they are always `single_source`
            // and never count toward `k_peer` (TECH_STACK 5.3, 5.7).
            || (b.scenarios.is_empty() && !b.single_source)
            || b.scenarios.len() > MAX_SCENARIOS
            || b.scenarios
                .iter()
                .any(|s| s.is_empty() || s.len() > MAX_SCENARIO_LEN)
            || b.expires_at_ms <= b.created_at_ms
        {
            return Err("invalid");
        }
        let action_ok = match Action::try_from(b.action) {
            Ok(Action::Block) => true,
            Ok(Action::Observe) => community_origin,
            _ => false,
        };
        if !action_ok {
            return Err("action");
        }
        if !b.shareable {
            return Err("not_shareable");
        }
        if b.expires_at_ms <= now {
            return Err("expired");
        }
        let net = b
            .target
            .as_ref()
            .and_then(|t| ip_prefix_to_net(t).ok())
            .map(normalize_net)
            .ok_or("invalid")?;
        let min_len = match net {
            IpNet::V4(_) => 24,
            IpNet::V6(_) => 64,
        };
        if net.prefix_len() < min_len {
            return Err("prefix_too_wide");
        }
        Ok(net)
    }

    async fn peer_decision_for_zone(
        &self,
        inc: &Incoming,
        zone: &str,
    ) -> Result<&'static str, &'static str> {
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, zone, "peer decision processing failed");
            "internal"
        };
        let Some(_) = self.store.get_zone(zone).await.map_err(|e| internal(&e))? else {
            return Err("zone_missing");
        };
        let policy = self.zone_policy(zone).await.map_err(|e| internal(&e))?;
        let now = inc.now;
        // Already known?
        if let Some(r) = self
            .store
            .get_peer_decision_by_remote(zone, &inc.origin, &inc.body.decision_id)
            .await
            .map_err(|e| internal(&e))?
        {
            return match (r.removed_at, r.removed_reason.as_deref()) {
                (Some(_), Some("withdrawn")) => Err("withdrawn"),
                (Some(_), Some("revoked")) => Err("revoked"),
                (Some(_), Some("covered")) => Ok("duplicate"),
                (Some(_), _) => Err("removed_locally"),
                (None, _) => Ok("duplicate"),
            };
        }
        let contributors = vec![inc.sender.peer_id.clone(), inc.origin.clone()];
        // Protection of own addresses and local precedence (5.5).
        if self.allow().overlaps(zone, &inc.net) {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    &inc.sender.peer_id,
                    "decision_protected",
                    serde_json::json!({ "zone": zone, "target": inc.net.to_string(), "origin": inc.origin }),
                )
                .await;
            self.peer_trust_penalty_limited(&inc.sender.peer_id, "allowlisted")
                .await;
            self.auto_dispute(inc, "allowlisted").await;
            return Err("allowlisted");
        }
        // Admin/management networks and peer endpoints are never blocked (5.5). Hits on
        // configured networks act like an allowlist hit (trust deduction and dispute).
        // The master discards addresses from the name resolution of a peer endpoint as well,
        // without penalizing the sender: the DNS operator can set them freely.
        if let Some(kind) = self.infra_hit_kind(&inc.net) {
            // Own addresses of the master host are named as such: the peer cannot know them.
            let (alarm, reason) = if kind == InfraKind::Own {
                ("decision_own_address", "own_address")
            } else {
                ("decision_never_block", "never_block")
            };
            self.peers
                .alarm(
                    self.store.as_ref(),
                    &inc.sender.peer_id,
                    alarm,
                    serde_json::json!({ "zone": zone, "target": inc.net.to_string(), "origin": inc.origin }),
                )
                .await;
            if kind == InfraKind::Configured {
                self.peer_trust_penalty_limited(&inc.sender.peer_id, "allowlisted")
                    .await;
                self.auto_dispute(inc, "allowlisted").await;
            }
            return Err(reason);
        }
        let own_hit = self
            .known_client_ips()
            .into_iter()
            .any(|(z, _, ip)| z == zone && inc.net.contains(&ip));
        if own_hit {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    &inc.sender.peer_id,
                    "decision_own_client",
                    serde_json::json!({ "zone": zone, "target": inc.net.to_string() }),
                )
                .await;
            self.peer_trust_penalty_limited(&inc.sender.peer_id, "own_client")
                .await;
            self.auto_dispute(inc, "own_client").await;
            return Err("own_client");
        }
        let _guard = self.decide_lock.lock().await;
        // Emergency stop/deactivation may have run since the sender was read:
        // check again against the registry under the lock before anything is written.
        self.recheck_sources(inc)?;
        // A revocation may have arrived since the first check.
        if self
            .is_revoked_tombstone(&inc.origin, &inc.body, now)
            .await?
        {
            return Err("revoked");
        }
        let active = self
            .store
            .active_decisions_overlapping(zone, now, &inc.net)
            .await
            .map_err(|e| internal(&e))?;
        let allow = i32::from(Action::Allow);
        let mut covered_by_local = None;
        let mut covered = false;
        for d in &active {
            let Some(dn) = d.target.as_ref().and_then(|t| ip_prefix_to_net(t).ok()) else {
                continue;
            };
            if d.action == allow {
                if dn.contains(&inc.net) || inc.net.contains(&dn) {
                    drop(_guard);
                    self.peer_trust_penalty_limited(&inc.sender.peer_id, "local_allow")
                        .await;
                    self.auto_dispute(inc, "local_allow").await;
                    return Err("local_allow");
                }
            } else if dn.contains(&inc.net) {
                covered = true;
                if d.source == i32::from(DecisionSource::Local) {
                    covered_by_local = Some(d.decision_id.clone());
                }
            }
        }
        if covered {
            // Independent local confirmation: record once and increase trust.
            if covered_by_local.is_some() {
                self.check_source_limits(inc, now).await?;
                let new = self.new_row(inc, zone, None, false, now, now, &contributors);
                if self
                    .store
                    .add_peer_decision(&new)
                    .await
                    .map_err(|e| internal(&e))?
                {
                    if let Some(row) = self
                        .store
                        .get_peer_decision_by_remote(zone, &inc.origin, &inc.body.decision_id)
                        .await
                        .map_err(|e| internal(&e))?
                    {
                        let _ = self
                            .store
                            .mark_peer_decision_removed(row.id, now, "covered")
                            .await;
                        let _ = self.store.mark_peer_decision_confirmed(row.id, now).await;
                    }
                    self.peer_trust_gain(&contributors).await;
                }
            }
            return Ok("covered");
        }
        // `action = observe` (canary) is treated like `receive_mode = observe`:
        // store/display, never enforce, never distribute.
        let observe = inc.sender.receive_mode == ReceiveMode::Observe
            || Action::try_from(inc.body.action) == Ok(Action::Observe);
        let ttl_cap = |secs: u64| now.saturating_add(ms(secs));
        let mut expires = inc
            .body
            .expires_at_ms
            .min(ttl_cap(policy.peer.max_ttl_secs))
            .min(ttl_cap(policy.ttl_max_secs));
        if let Some(t) = inc.accept.max_ttl_secs {
            expires = expires.min(ttl_cap(t));
        }
        if expires <= now.saturating_add(1000) {
            return Err("expired");
        }
        if observe {
            self.check_source_limits(inc, now).await?;
            let row = self.new_row(inc, zone, None, false, now, expires, &contributors);
            self.store
                .add_peer_decision(&row)
                .await
                .map_err(|e| internal(&e))?;
            self.audit(
                "system",
                "peer.decision_observed",
                Some(format!("{zone}/{}", inc.net)),
                serde_json::json!({ "peer": inc.sender.peer_id, "origin": inc.origin }),
            )
            .await;
            return Ok("observed");
        }
        // apply: quorum at peer level. The source limit already applies on entry
        // into the collection (not only on adoption).
        self.check_source_limits(inc, now).await?;
        // Option `community_counts_as_quorum`: the confirmed community block counts as a
        // full peer quorum on its own, it is not collected.
        if counts_as_community_quorum(inc, &policy.peer) {
            let v = community_verdict(inc, expires);
            return self
                .adopt_verdict(zone, inc, v, now, "community_counts_as_quorum")
                .await;
        }
        let mut weight = inc.base_weight;
        if inc.body.single_source {
            weight = weight.min(policy.peer.single_source_weight);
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
        let local_score = if policy.peer.include_local_score {
            let active_clients = self.active_clients(zone).await.map_err(|e| internal(&e))?;
            let key = swarmblock_core::scoring::ScoreBoard::key_for(inc.net.network());
            self.with_zone(zone, |z| {
                z.board
                    .evaluate(key, now.div_euclid(1000), active_clients)
                    .score
            })
            .await
            .map_err(|e| internal(&e))?
        } else {
            0.0
        };
        let limits = QuorumLimits {
            max_per_sender: self.peers.cfg.quorum_max_per_sender,
            max_per_voter: self.peers.cfg.quorum_max_per_voter,
        };
        let added: Result<(Option<String>, Option<Verdict>), QuorumError> = {
            let mut q = self.peers.quorum();
            q.add(zone, inc.net, contribution, &policy.peer, &limits, now)
                .map(|evicted| {
                    let v = q.take_if_satisfied(zone, &inc.net, &policy.peer, local_score, now);
                    (evicted, v)
                })
        };
        let (evicted, verdict) = match added {
            Ok(r) => r,
            Err(e) => {
                let (key, label) = match e {
                    QuorumError::SenderLimit => ("quorum_sender_limit", "quorum_sender_limit"),
                    QuorumError::Full => ("quorum_full", "quorum_full"),
                };
                self.peers
                    .alarm(
                        self.store.as_ref(),
                        &inc.sender.peer_id,
                        key,
                        serde_json::json!({ "zone": zone }),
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
                    serde_json::json!({ "zone": zone, "by": inc.sender.peer_id }),
                )
                .await;
        }
        let Some(v) = verdict else {
            return Ok("pending");
        };
        self.adopt_verdict(zone, inc, v, now, "peer_quorum").await
    }

    /// Adopts a verdict of the quorum (or the community option) as a local decision:
    /// never-block check, receive mode and source limits of the lead contribution, audit
    /// with the adoption reason (`reason`), then distribution.
    async fn adopt_verdict(
        &self,
        zone: &str,
        inc: &Incoming,
        v: Verdict,
        now: Millis,
        reason: &'static str,
    ) -> Result<&'static str, &'static str> {
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, zone, "peer decision processing failed");
            "internal"
        };
        // The check, the store and the publication run under the read side of `allowlist_lock`:
        // a never-block adjustment (write side) cannot plan in between and miss this block.
        let allow_guard = self.allowlist_lock.read().await;
        // The protection may have arisen since the contribution entered (allowlist, own
        // client, admin/peer network). No trust deduction: the peer could not know that.
        if let Some(reason) = self.never_block_reason(zone, &inc.net) {
            self.audit(
                "system",
                "peer.decision_dropped",
                Some(format!("{zone}/{}", inc.net)),
                serde_json::json!({ "reason": reason, "origin": v.lead.origin, "contributors": v.contributors }),
            )
            .await;
            return Err(reason);
        }
        // Adoption; the limit applies to the sender of the triggering contribution.
        let lead_sender = self
            .peers
            .registry
            .get(&v.lead.sender)
            .ok_or("peer_removed")?;
        let lead_inc = Incoming {
            sender: lead_sender,
            origin: v.lead.origin.clone(),
            voter: v.lead.voter.clone(),
            keys: v.lead.keys.clone(),
            body: v.lead.body.clone(),
            decision: v.lead.decision.clone(),
            net: inc.net,
            accept: inc.accept.clone(),
            base_weight: inc.base_weight,
            now,
        };
        self.recheck_sources(&lead_inc)?;
        if lead_inc.sender.receive_mode != ReceiveMode::Apply {
            return Err("receive_mode_none");
        }
        self.check_source_limits(&lead_inc, now).await?;
        let Some(id) = uuid_v7(now) else {
            return Err("internal");
        };
        let mut local = v.lead.body.clone();
        local.decision_id = id.to_vec();
        local.zone_id = zone.to_owned();
        local.version = 0;
        local.shareable = false;
        local.source = DecisionSource::Peer.into();
        local.override_class = OverrideClass::None.into();
        local.audit_id = String::new();
        local.created_at_ms = now;
        local.expires_at_ms = v.expires_at;
        local.strike = 0;
        local.origin_master_id = v.lead.origin.clone();
        // Input-dependent: the local prefix limits may be stricter than the sender's. Not
        // a store error and not the sender's fault (ADR-0022): never `internal`, which would
        // end the session and resend the same message forever.
        validate_decision(&local, &self.limits).map_err(|e| match e {
            DecisionError::Prefix(_) | DecisionError::WideWithoutAdminWide => {
                tracing::info!(zone, error = %e, "peer decision rejected by local prefix limits");
                "prefix_too_wide"
            }
            _ => {
                tracing::warn!(zone, error = %e, "peer decision rejected by local validation");
                "relayed_invalid"
            }
        })?;
        let row = self.new_row(
            &lead_inc,
            zone,
            Some(id.to_vec()),
            true,
            now,
            v.expires_at,
            &v.contributors,
        );
        let saved = self
            .store
            .put_decision(zone, local)
            .await
            .map_err(|e| internal(&e))?;
        self.store
            .add_peer_decision(&row)
            .await
            .map_err(|e| internal(&e))?;
        self.publish_upsert(zone, saved.clone()).await;
        drop(allow_guard);
        crate::metrics::peer_decision_applied(zone);
        self.audit(
            "system",
            "peer.decision_applied",
            Some(format!("{zone}/{}", inc.net)),
            serde_json::json!({
                "decision_id": hex(&saved.decision_id),
                "origin": v.lead.origin,
                "contributors": v.contributors,
                "expires_at": v.expires_at,
                // Why it was adopted: `peer_quorum` (k_peer/T_peer met) or
                // `community_counts_as_quorum` (single confirmed community block, see
                // `counts_as_community_quorum`).
                "adoption": reason,
                "votes": v.voters.len(),
            }),
        )
        .await;
        self.peers.request_forward();
        Ok("applied")
    }

    #[allow(clippy::too_many_arguments)]
    fn new_row(
        &self,
        inc: &Incoming,
        zone: &str,
        local_id: Option<Vec<u8>>,
        enforced: bool,
        now: Millis,
        expires: Millis,
        contributors: &[String],
    ) -> NewPeerDecision {
        let mut body = inc.body.clone();
        body.zone_id = zone.to_owned();
        body.expires_at_ms = expires;
        NewPeerDecision {
            zone_id: zone.to_owned(),
            origin_master_id: inc.origin.clone(),
            remote_decision_id: inc.body.decision_id.clone(),
            peer_id: inc.sender.peer_id.clone(),
            contributors: contributors.to_vec(),
            local_decision_id: local_id,
            enforced,
            target: inc.net.to_string(),
            covered: address_units(&inc.net),
            created_at: now,
            expires_at: expires,
            foreign_decision: inc.decision.encode_to_vec(),
            body: body.encode_to_vec(),
        }
    }

    /// Source limits of the sender (5.7), also for `observe`.
    async fn check_source_limits(&self, inc: &Incoming, now: Millis) -> Result<(), &'static str> {
        let peer = &inc.sender.peer_id;
        let limits = RateLimitOverrides::parse(&inc.sender.rate_limits_json)
            .map_err(|_| "policy_invalid")?
            .effective(&self.peers.cfg);
        let usage = self
            .store
            .peer_source_usage(peer, now.saturating_sub(3_600_000), now)
            .await
            .map_err(|_| "internal")?;
        let (new_last_hour, active_units) = (usage.new_since, usage.active_units);
        let exceeded = if new_last_hour >= u64::from(limits.max_new_decisions_per_hour) {
            Some("new_per_hour")
        } else if active_units.saturating_add(address_units(&inc.net))
            > limits.max_covered_addresses
        {
            Some("covered_addresses")
        } else {
            None
        };
        if let Some(which) = exceeded {
            crate::metrics::peer_source_limit_exceeded(peer);
            self.peers
                .alarm(
                    self.store.as_ref(),
                    peer,
                    "source_limit_exceeded",
                    serde_json::json!({ "limit": which, "new_last_hour": new_last_hour, "active_units": active_units }),
                )
                .await;
            return Err("source_limit");
        }
        Ok(())
    }

    // ------------------------------------------------------------- Trust

    /// Lowers the trust of the named peers (floor `peer.trust_floor`).
    pub(crate) async fn peer_trust_penalty(&self, peers: &[String], reason: &str) {
        let cfg = &self.peers.cfg;
        self.adjust_trust(peers, -cfg.trust_penalty, reason).await;
    }

    /// Increases the trust after independent local confirmation (cap `peer.trust_cap`).
    pub(crate) async fn peer_trust_gain(&self, peers: &[String]) {
        let cfg = &self.peers.cfg;
        self.adjust_trust(peers, cfg.trust_gain, "confirmed").await;
    }

    /// Trust deduction because of an incoming decision discarded locally: per peer
    /// at most once per `peer.trust_penalty_interval` (otherwise only the rejection).
    pub(super) async fn peer_trust_penalty_limited(&self, peer: &str, reason: &str) {
        if self.peers.allow_trust_penalty(peer) {
            self.peer_trust_penalty(std::slice::from_ref(&peer.to_owned()), reason)
                .await;
        }
    }

    /// Checks under `decide_lock` that sender and origin are still enabled and
    /// the receive mode of the sender is unchanged.
    pub(super) fn recheck_sources(&self, inc: &Incoming) -> Result<(), &'static str> {
        let reg = &self.peers.registry;
        let sender = reg
            .get(&inc.sender.peer_id)
            .filter(|p| p.enabled)
            .ok_or("peer_removed")?;
        if sender.receive_mode != inc.sender.receive_mode || sender.receive_mode == ReceiveMode::Off
        {
            return Err("receive_mode_none");
        }
        // Origin: a locally pinned peer must be enabled; non-adjacent
        // origins come from the directory (checked on entry).
        if reg.get(&inc.origin).is_some_and(|p| !p.enabled) {
            return Err("unknown_origin");
        }
        Ok(())
    }

    async fn adjust_trust(&self, peers: &[String], delta: f64, reason: &str) {
        let cfg = &self.peers.cfg;
        let mut seen = std::collections::BTreeSet::new();
        for p in peers {
            if !seen.insert(p.clone()) || self.peers.registry.get(p).is_none() {
                continue;
            }
            match self
                .store
                .adjust_peer_trust(p, delta, cfg.trust_floor, cfg.trust_cap)
                .await
            {
                Ok(Some(new)) => {
                    self.peers.registry.set_trust_score(p, new);
                    self.peers
                        .alarm_for(
                            self.store.as_ref(),
                            p,
                            "trust_adjusted",
                            reason,
                            serde_json::json!({ "reason": reason, "delta": delta, "trust_score": new }),
                        )
                        .await;
                }
                Ok(None) => {}
                Err(e) => tracing::error!(error = %e, "peer trust update failed"),
            }
        }
    }

    // ------------------------------------------------- Feedback locally

    /// A local decision was created: if it confirms active peer decisions of the
    /// same target, the trust of the involved parties rises (once per decision).
    pub async fn confirm_peer_decisions_for(&self, zone: &str, net: &IpNet) {
        let now = self.now();
        let Ok(rows) = self.store.active_peer_decisions(now, Some(zone)).await else {
            return;
        };
        for r in rows {
            let Ok(rn) = r.target.parse::<IpNet>() else {
                continue;
            };
            if r.confirmed_at.is_some() || !(net.contains(&rn) || rn.contains(net)) {
                continue;
            }
            if self
                .store
                .mark_peer_decision_confirmed(r.id, now)
                .await
                .unwrap_or(false)
            {
                self.peer_trust_gain(&r.contributors).await;
            }
        }
    }

    /// A local decision was removed by the administrator or an allow decision: if peers
    /// had adopted it, their trust falls.
    pub(crate) async fn peer_decision_removed_locally(
        &self,
        zone: &str,
        decision_id: &[u8],
        reason: &'static str,
    ) {
        let Ok(Some(r)) = self
            .store
            .get_peer_decision_by_local(zone, decision_id)
            .await
        else {
            return;
        };
        if self
            .store
            .mark_peer_decision_removed(r.id, self.now(), reason)
            .await
            .unwrap_or(false)
            // An allowlist change affects peers without foreknowledge of the new list: no
            // deduction.
            && !crate::allowlist_apply::is_adjustment_reason(reason)
        {
            self.peer_trust_penalty(&r.contributors, reason).await;
        }
    }

    // ---------------------------------------------------------- Emergency stop

    /// Withdraws all decisions originating from `peer_id` or adopted via it
    /// (delta to the clients) and discards its collected contributions.
    /// Withdrawn origin decisions are not adopted again.
    pub async fn withdraw_peer_decisions(
        &self,
        peer_id: &str,
        actor: &str,
    ) -> Result<usize, MasterError> {
        // Order: first `community_lock`, then `decide_lock` (community entry holds
        // only `community_lock`): a running entry cannot store contributions of the peer
        // after the emergency stop.
        let _community_guard = self.peers.community_lock.lock().await;
        let _guard = self.decide_lock.lock().await;
        let now = self.now();
        let purged = self.peers.quorum().purge_peer(peer_id)
            + self.peers.community_quorum().purge_peer(peer_id);
        let purged_aggregates = self.peers.aggregates().purge_peer(peer_id);
        // Community decisions that no longer meet the quorum without the peer's vote
        // are withdrawn.
        if self.peers.community.enabled {
            self.reevaluate_community_votes_locked().await?;
        }
        let rows: Vec<PeerDecisionRecord> = self
            .store
            .active_peer_decisions(now, None)
            .await?
            .into_iter()
            .filter(|r| {
                r.peer_id == peer_id
                    || r.origin_master_id == peer_id
                    || r.contributors.iter().any(|c| c == peer_id)
            })
            .collect();
        let mut n = 0;
        for r in rows {
            if !self
                .store
                .mark_peer_decision_removed(r.id, now, "withdrawn")
                .await?
            {
                continue;
            }
            n += 1;
            if let Some(id) = &r.local_decision_id {
                if let Some(version) = self.store.remove_decision(&r.zone_id, id, now).await? {
                    self.publish_remove(&r.zone_id, id.clone(), version).await;
                }
            }
        }
        self.audit(
            actor,
            "peer.withdraw",
            Some(peer_id.to_owned()),
            serde_json::json!({ "withdrawn": n, "pending_contributions_dropped": purged, "aggregates_dropped": purged_aggregates }),
        )
        .await;
        Ok(n)
    }

    /// Number of active peer decisions per sender: `(enforced, observed)`.
    pub async fn peer_decision_counts(&self, peer_id: &str) -> Result<(u64, u64), MasterError> {
        let rows = self.store.active_peer_decisions(self.now(), None).await?;
        let (mut e, mut o) = (0, 0);
        for r in rows.iter().filter(|r| r.peer_id == peer_id) {
            if r.enforced {
                e += 1;
            } else {
                o += 1;
            }
        }
        Ok((e, o))
    }

    /// Observed (not enforced) decisions of the zone for display.
    pub async fn observed_decisions(
        &self,
        zone_id: &str,
    ) -> Result<Vec<(PeerDecisionRecord, DecisionBody)>, MasterError> {
        let rows = self
            .store
            .active_peer_decisions(self.now(), Some(zone_id))
            .await?;
        Ok(rows
            .into_iter()
            .filter(|r| !r.enforced)
            .filter_map(|r| DecisionBody::decode(r.body.as_slice()).ok().map(|b| (r, b)))
            .collect())
    }
}
