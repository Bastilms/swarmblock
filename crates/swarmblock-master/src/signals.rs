//! Signal processing: validation, evaluation (ScoreBoard), trust and
//! creation of decisions (TECH_STACK 5.3 to 5.6, 5.5 "Protection of own IPs").
//!
//! The checks before the functional processing (identity, limits, replay,
//! signature) are in `service`; stage (e) of the check order begins here.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use swarmblock_core::blocklist::{net_to_ip_prefix, validate_decision};
use swarmblock_core::net::{aggregation_key, normalize_ip};
use swarmblock_core::scoring::{
    next_ttl, ClientInfo, ConfirmOutcome, DecisionProposal, Observation, PenaltyReason,
};
use swarmblock_proto::v1::{
    Action, DecisionBody, DecisionSource, OverrideClass, PushAck, Signal, SignalBatch,
};

use crate::error::MasterError;
use crate::state::{MasterState, MasterStore, Reporter, MAX_REPORTERS_PER_KEY};
use crate::store::{Millis, Strike};
use crate::util::uuid_v7;

/// Bound for counter values in the evidence.
const MAX_EVIDENCE_COUNT: u32 = 1_000_000;
/// Length limits.
const MAX_SCENARIO_LEN: usize = 64;
const MAX_PROTOCOL_LEN: usize = 32;

/// True if `blocked` holds `target` or one of its supernets (a block covers its sub-prefixes).
fn covered_by_block(blocked: &BTreeSet<IpNet>, target: &IpNet) -> bool {
    (0..=target.prefix_len())
        .any(|len| IpNet::new(target.addr(), len).is_ok_and(|net| blocked.contains(&net.trunc())))
}

/// Authenticated sender of a batch (only from identity and store).
#[derive(Debug, Clone)]
pub struct ClientCtx {
    /// Zone (from the certificate).
    pub zone_id: String,
    /// Client (from the certificate).
    pub client_id: String,
    /// Remote address of the connection.
    pub remote_addr: SocketAddr,
    /// Trust value from the store.
    pub trust: f64,
}

/// Reason for discarding a single signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalReject {
    /// Format error (ID, address, lengths, number ranges).
    Malformed,
    /// `observed_at` outside the time window.
    Window,
    /// Address is on an allowlist (built-in, global, zonal).
    Protected,
    /// Scenario not in the zone policy.
    UnknownScenario,
}

impl SignalReject {
    /// Metric label of the reason.
    fn label(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Window => "window",
            Self::Protected => "protected",
            Self::UnknownScenario => "unknown_scenario",
        }
    }
}

fn penalty_label(reason: PenaltyReason) -> &'static str {
    match reason {
        PenaltyReason::FalsePositive => "false_positive",
        PenaltyReason::RateLimitViolation => "rate_limit_violation",
        PenaltyReason::InvalidSignature => "invalid_signature",
    }
}

fn subnet_of(addr: IpAddr) -> IpNet {
    match normalize_ip(addr) {
        IpAddr::V4(v4) => Ipv4Net::new(v4, 24)
            .map_or_else(|_| IpNet::V4(Ipv4Net::from(v4)), |n| IpNet::V4(n.trunc())),
        IpAddr::V6(v6) => Ipv6Net::new(v6, 48)
            .map_or_else(|_| IpNet::V6(Ipv6Net::from(v6)), |n| IpNet::V6(n.trunc())),
    }
}

fn ip_from_bytes(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => {
            let mut a = [0u8; 4];
            a.copy_from_slice(b);
            Some(IpAddr::from(a))
        }
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            Some(IpAddr::from(a))
        }
        _ => None,
    }
}

impl<S: MasterStore> MasterState<S> {
    /// Checks a signal (without side effects). Returns the normalized address.
    pub(crate) fn validate_signal(
        &self,
        zone_id: &str,
        sig: &Signal,
        now_ms: Millis,
        has_scenario: impl Fn(&str) -> bool,
    ) -> Result<IpAddr, SignalReject> {
        use SignalReject::{Malformed, Protected, UnknownScenario, Window};
        if sig.signal_id.len() != 16 {
            return Err(Malformed);
        }
        let ip = ip_from_bytes(&sig.source_ip)
            .map(normalize_ip)
            .ok_or(Malformed)?;
        if sig.scenario.is_empty() || sig.scenario.len() > MAX_SCENARIO_LEN {
            return Err(Malformed);
        }
        if sig.severity > self.cfg.max_severity {
            return Err(Malformed);
        }
        if let Some(e) = &sig.evidence {
            if e.count > MAX_EVIDENCE_COUNT
                || e.distinct_accounts > MAX_EVIDENCE_COUNT
                || e.distinct_paths > MAX_EVIDENCE_COUNT
                || e.protocol.len() > MAX_PROTOCOL_LEN
                || e.first_seen_ms < 0
                || e.last_seen_ms < 0
                || (e.first_seen_ms > 0 && e.last_seen_ms > 0 && e.first_seen_ms > e.last_seen_ms)
            {
                return Err(Malformed);
            }
        }
        let window = i64::try_from(self.cfg.signal_window.as_millis()).unwrap_or(i64::MAX);
        if sig.observed_at_ms.saturating_sub(now_ms).saturating_abs() > window {
            return Err(Window);
        }
        if self.allow().is_protected_ip(zone_id, ip) {
            return Err(Protected);
        }
        if !has_scenario(&sig.scenario) {
            return Err(UnknownScenario);
        }
        Ok(ip)
    }

    /// Processes an authentic, replay-free batch (stage (e)).
    ///
    /// Signals are deduplicated per client by `signal_id`; a repetition of a
    /// partially processed batch (after an internal error, see `service`) therefore
    /// does not count already recorded signals twice.
    pub async fn process_batch(
        &self,
        ctx: &ClientCtx,
        batch: &SignalBatch,
    ) -> Result<PushAck, MasterError> {
        let now_ms = self.now();
        let now_s = now_ms.div_euclid(1000);
        let zone = ctx.zone_id.as_str();
        self.ensure_zone(zone).await?;
        let active = self.active_clients(zone).await?;
        let subnet = subnet_of(ctx.remote_addr.ip());
        let me = ClientInfo {
            client_id: ctx.client_id.clone(),
            subnet,
            asn: None, // ASN database follows later
            operator_id: self.master_id.clone(),
        };

        // Stage 1: check signals (without state change).
        let scenarios: BTreeSet<String> = self
            .with_zone(zone, |z| z.policy.scenarios.keys().cloned().collect())
            .await?;
        let mut valid: Vec<(IpAddr, &Signal)> = Vec::new();
        let mut rejected = 0u32;
        let mut allow_hits = 0u32;
        let mut reasons: BTreeMap<&'static str, u64> = BTreeMap::new();
        for sig in &batch.signals {
            match self.validate_signal(zone, sig, now_ms, |s| scenarios.contains(s)) {
                Ok(ip) => valid.push((ip, sig)),
                Err(reject) => {
                    if reject == SignalReject::Protected {
                        allow_hits += 1;
                    }
                    rejected += 1;
                    *reasons.entry(reject.label()).or_default() += 1;
                }
            }
        }
        for (reason, n) in reasons {
            crate::metrics::signals_rejected(zone, reason, n);
        }

        self.record_signals(
            zone,
            &ctx.client_id,
            valid.iter().map(|(_, s)| s.scenario.as_str()),
            now_ms,
        );

        // Signals on IPs of own active clients (also of other zones): audit + alarm.
        let own_hits = self.own_ip_hits(valid.iter().map(|(ip, _)| *ip));
        if !own_hits.is_empty() {
            tracing::error!(
                zone,
                client = %ctx.client_id,
                targets = ?own_hits,
                "ALARM: signals concern addresses of own active clients"
            );
            self.audit(
                "system",
                "signal.own_client_ip",
                Some(format!("{zone}/{}", ctx.client_id)),
                serde_json::json!({ "targets": own_hits.iter().map(ToString::to_string).collect::<Vec<_>>() }),
            )
            .await;
        }

        // Stage 2: record observations and evaluate the key (synchronous, brief).
        let me_ref = &me;
        let proposals = self
            .with_zone(zone, |z| {
                if z.seeded.insert(ctx.client_id.clone()) {
                    z.ledger.set_trust(&ctx.client_id, ctx.trust, now_s);
                }
                let trust = z.ledger.trust(&ctx.client_id);
                let mut keys: BTreeSet<IpNet> = BTreeSet::new();
                let mut accepted_here = 0u32;
                let mut obs_rejected = 0u32;
                let mut duplicates = 0u32;
                let dedup_ms =
                    i64::try_from(self.cfg.signal_dedup_window.as_millis()).unwrap_or(i64::MAX);
                let seen = z.seen_signals.entry(ctx.client_id.clone()).or_default();
                // Idempotency: already seen `signal_id`s (also from an earlier partially
                // processed, repeated batch) are not counted a second time.
                let mut fresh: Vec<&(IpAddr, &Signal)> = Vec::new();
                for entry in &valid {
                    let mut id = [0u8; 16];
                    id.copy_from_slice(&entry.1.signal_id);
                    if seen.insert(id, now_ms, dedup_ms, self.cfg.signal_dedup_capacity) {
                        fresh.push(entry);
                    } else {
                        duplicates += 1;
                        // The key is re-evaluated anyway: so the decision of a processing that
                        // previously failed internally arises on
                        // the repetition of the batch.
                        keys.insert(aggregation_key(entry.0));
                    }
                }
                for (ip, sig) in fresh {
                    let obs = Observation {
                        client_id: ctx.client_id.clone(),
                        client_trust: trust,
                        client_subnet: subnet,
                        client_asn: None,
                        scenario: sig.scenario.clone(),
                        target: *ip,
                        observed_at: sig.observed_at_ms.div_euclid(1000),
                    };
                    match z.board.observe(&obs) {
                        Ok(_) => {
                            accepted_here += 1;
                            let key = aggregation_key(*ip);
                            keys.insert(key);
                            // Trust confirmations for earlier reporters of the same key.
                            let window = i64::try_from(z.policy.window_secs).unwrap_or(i64::MAX);
                            let max_keys = z.policy.max_keys;
                            if z.reporters.contains_key(&key) || z.reporters.len() < max_keys {
                                let entry = z.reporters.entry(key).or_default();
                                let earlier: Vec<Reporter> = entry
                                    .iter()
                                    .filter(|(id, r)| {
                                        **id != ctx.client_id && now_s.saturating_sub(r.at) < window
                                    })
                                    .map(|(_, r)| r.clone())
                                    .collect();
                                if entry.len() < MAX_REPORTERS_PER_KEY
                                    || entry.contains_key(&ctx.client_id)
                                {
                                    entry.insert(
                                        ctx.client_id.clone(),
                                        Reporter {
                                            info: me_ref.clone(),
                                            at: now_s,
                                        },
                                    );
                                }
                                for prev in earlier {
                                    if let ConfirmOutcome::Gained(_) =
                                        z.ledger.confirm(&prev.info, me_ref, now_s)
                                    {
                                        z.dirty.insert(prev.info.client_id.clone());
                                    }
                                }
                            }
                        }
                        Err(_) => obs_rejected += 1,
                    }
                }
                let mut out: Vec<DecisionProposal> = Vec::new();
                for key in keys {
                    let external =
                        self.external_score(zone, &key, z.policy.peer.aggregate_max_score);
                    if let Some(p) = z
                        .board
                        .evaluate_with_external(key, now_s, active, external)
                        .decision
                    {
                        out.push(p);
                    }
                }
                (accepted_here, obs_rejected, duplicates, out)
            })
            .await?;
        let (accepted, obs_rejected, duplicates, proposals) = proposals;
        rejected += obs_rejected + duplicates;
        crate::metrics::signals_rejected(zone, "duplicate", u64::from(duplicates));
        crate::metrics::signals_accepted(zone, u64::from(accepted));
        crate::metrics::signals_rejected(zone, "observation", u64::from(obs_rejected));

        // Abuse: many allowlist hits.
        if allow_hits >= self.cfg.abuse_allowlist_hits {
            self.report_abuse(
                ctx,
                PenaltyReason::FalsePositive,
                serde_json::json!({ "allowlist_hits": allow_hits, "signals": batch.signals.len() }),
            )
            .await;
        }

        // Stage 3: create decisions.
        if !proposals.is_empty() {
            self.issue_decisions(zone, proposals, now_ms).await?;
        }
        Ok(PushAck { accepted, rejected })
    }

    /// Reports abuse of a client: trust deduction and audit, at most once
    /// per `abuse_report_interval` and client.
    pub(crate) async fn report_abuse(
        &self,
        ctx: &ClientCtx,
        reason: PenaltyReason,
        details: serde_json::Value,
    ) {
        let key = format!("{}/{}", ctx.zone_id, ctx.client_id);
        if self.abuse_limiter.check_key(&key).is_err() {
            tracing::debug!(client = %key, ?reason, "abuse report suppressed (rate limited)");
            return;
        }
        let now_s = self.now().div_euclid(1000);
        let trust = self
            .with_zone(&ctx.zone_id, |z| {
                if z.seeded.insert(ctx.client_id.clone()) {
                    z.ledger.set_trust(&ctx.client_id, ctx.trust, now_s);
                }
                let t = z.ledger.penalize(&ctx.client_id, reason, now_s);
                z.dirty.insert(ctx.client_id.clone());
                t
            })
            .await;
        crate::metrics::trust_penalty(&ctx.zone_id, penalty_label(reason));
        tracing::warn!(client = %key, ?reason, "client abuse: trust reduced");
        self.audit(
            "system",
            "client.abuse",
            Some(key),
            serde_json::json!({
                "reason": format!("{reason:?}"),
                "trust_after": trust.ok(),
                "details": details,
            }),
        )
        .await;
    }

    /// Addresses from `ips` that belong to an active client (of any zone).
    fn own_ip_hits(&self, ips: impl Iterator<Item = IpAddr>) -> Vec<IpAddr> {
        let known = self.known_client_ips();
        if known.is_empty() {
            return Vec::new();
        }
        let wanted: BTreeSet<IpAddr> = ips.collect();
        let mut hits = BTreeSet::new();
        for (zone, client, ip) in known {
            if wanted.contains(&ip) && self.client_is_active(&zone, &client) {
                hits.insert(ip);
            }
        }
        hits.into_iter().collect()
    }

    /// Creates decisions from proposals (serialized per master).
    async fn issue_decisions(
        &self,
        zone: &str,
        proposals: Vec<DecisionProposal>,
        now_ms: Millis,
    ) -> Result<(), MasterError> {
        let _guard = self.decide_lock.lock().await;
        // Protection check, store and publication run under the read side of `allowlist_lock`:
        // a never-block adjustment (write side) cannot plan in between and miss a new block.
        let _allow_guard = self.allowlist_lock.read().await;
        let policy = self.zone_policy(zone).await?;
        let active = self.store.active_decisions(zone, now_ms).await?;
        // Parsed once per call: blocks as a set (a target is covered by a block that is the
        // target or one of its supernets), allows as a list for the overlap check.
        let mut blocked: BTreeSet<IpNet> = BTreeSet::new();
        let mut allowed: Vec<IpNet> = Vec::new();
        for d in &active {
            let Some(net) = d
                .target
                .as_ref()
                .and_then(|t| swarmblock_core::blocklist::ip_prefix_to_net(t).ok())
            else {
                continue;
            };
            if d.action == i32::from(Action::Allow) {
                allowed.push(net);
            } else {
                blocked.insert(net.trunc());
            }
        }
        let own_ips: Vec<(String, IpAddr)> = self
            .known_client_ips()
            .into_iter()
            .filter(|(z, c, _)| z == zone && self.client_is_active(z, c))
            .map(|(_, c, ip)| (c, ip))
            .collect();
        let ttl_max_ms = i64::try_from(policy.ttl_max_secs)
            .unwrap_or(i64::MAX)
            .saturating_mul(1000);
        for proposal in proposals {
            let mut issued = None;
            for target in &proposal.targets {
                let covered = covered_by_block(&blocked, target)
                    || allowed
                        .iter()
                        .any(|net| net.contains(target) || target.contains(net));
                if covered {
                    continue;
                }
                if self.allow().overlaps(zone, target) {
                    self.audit(
                        "system",
                        "decision.suppressed_allowlist",
                        Some(format!("{zone}/{target}")),
                        serde_json::json!({ "score": proposal.score }),
                    )
                    .await;
                    continue;
                }
                if let Some((client, _)) = own_ips.iter().find(|(_, ip)| target.contains(ip)) {
                    tracing::error!(
                        zone,
                        %target,
                        client,
                        "ALARM: decision would block the address of an own active client; suppressed"
                    );
                    self.audit(
                        "system",
                        "decision.suppressed_own_client",
                        Some(format!("{zone}/{target}")),
                        serde_json::json!({ "client_id": client, "score": proposal.score }),
                    )
                    .await;
                    continue;
                }
                if self.own_overlaps(target) {
                    self.audit(
                        "system",
                        "decision.suppressed_own_address",
                        Some(format!("{zone}/{target}")),
                        serde_json::json!({ "score": proposal.score }),
                    )
                    .await;
                    continue;
                }
                if self.infra_overlaps(target) {
                    self.audit(
                        "system",
                        "decision.suppressed_never_block",
                        Some(format!("{zone}/{target}")),
                        serde_json::json!({ "score": proposal.score }),
                    )
                    .await;
                    continue;
                }
                let prefix = net_to_ip_prefix(target);
                let prev = self
                    .store
                    .get_strike(&prefix)
                    .await?
                    .filter(|s| now_ms < s.last_expires_at.saturating_add(ttl_max_ms))
                    .map(|s| u32::from(s.strike));
                let (ttl_secs, strike) = next_ttl(prev, &policy);
                let expires = now_ms.saturating_add(
                    i64::try_from(ttl_secs)
                        .unwrap_or(i64::MAX)
                        .saturating_mul(1000),
                );
                let Some(id) = uuid_v7(now_ms) else {
                    return Err(MasterError::Invalid("random generator failed".into()));
                };
                let body = DecisionBody {
                    decision_id: id.to_vec(),
                    version: 0,
                    zone_id: zone.to_owned(),
                    shareable: proposal.shareable,
                    override_class: OverrideClass::None.into(),
                    audit_id: String::new(),
                    single_source: proposal.single_source,
                    target: Some(prefix.clone()),
                    action: Action::Block.into(),
                    source: DecisionSource::Local.into(),
                    score: proposal.score as f32,
                    confidence: proposal.confidence as f32,
                    scenarios: proposal.scenarios.clone(),
                    created_at_ms: now_ms,
                    expires_at_ms: expires,
                    strike,
                    origin_master_id: self.master_id.clone(),
                    access_evidence: None,
                };
                if let Err(e) = validate_decision(&body, &self.limits) {
                    tracing::warn!(zone, %target, error = %e, "generated decision invalid; skipped");
                    continue;
                }
                let saved = self.store.put_decision(zone, body).await?;
                blocked.insert(target.trunc());
                crate::metrics::decision_created(zone);
                // The decision is stored, so it is audited and published even if the strike fails.
                let strike_stored = self
                    .store
                    .set_strike(
                        &prefix,
                        Strike {
                            strike: u8::try_from(strike).unwrap_or(u8::MAX),
                            last_expires_at: expires,
                        },
                    )
                    .await;
                if let Err(e) = strike_stored {
                    tracing::error!(zone, %target, error = %e, "strike not stored; decision kept");
                }
                self.audit(
                    "system",
                    "decision.create",
                    Some(format!("{zone}/{target}")),
                    serde_json::json!({
                        "decision_id": crate::util::hex(&saved.decision_id),
                        "version": saved.version,
                        "score": proposal.score,
                        "strike": strike,
                        "ttl_secs": ttl_secs,
                        "scenarios": proposal.scenarios,
                    }),
                )
                .await;
                self.publish_upsert(zone, saved).await;
                self.confirm_peer_decisions_for(zone, target).await;
                self.peers.request_forward();
                issued = Some((ttl_secs, strike));
            }
            if let Some((ttl_secs, strike)) = issued {
                let mut committed = proposal.clone();
                committed.ttl_secs = ttl_secs;
                committed.strike = strike;
                let now_s = now_ms.div_euclid(1000);
                self.with_zone(zone, |z| z.board.commit_decision(&committed, now_s))
                    .await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod covered_tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn block_covers_its_sub_prefixes_and_itself_only() {
        let blocked: BTreeSet<IpNet> = [net("10.1.0.0/16"), net("2001:db8::/32")]
            .into_iter()
            .collect();
        // Supernet of the target blocks it, also when the target is not truncated.
        assert!(covered_by_block(&blocked, &net("10.1.2.0/24")));
        assert!(covered_by_block(&blocked, &net("10.1.2.7/32")));
        assert!(covered_by_block(&blocked, &net("10.1.0.0/16")));
        // A wider target and a sibling are not covered.
        assert!(!covered_by_block(&blocked, &net("10.0.0.0/8")));
        assert!(!covered_by_block(&blocked, &net("10.2.0.0/24")));
        // Other family.
        assert!(covered_by_block(&blocked, &net("2001:db8:1::/48")));
        // A target that is not truncated is matched by its network.
        assert!(covered_by_block(&blocked, &net("10.1.2.7/24")));
    }
}

#[cfg(test)]
mod issue_decisions_tests {
    use super::*;
    use std::sync::Arc;

    use crate::clock::SystemClock;
    use crate::config::MasterConfig;
    use crate::identity::MasterIdentity;
    use crate::init::{init, open_initialized_store, open_keystore};
    use crate::store::{DecisionStore, SqliteStore, ZoneStore};
    use swarmblock_core::blocklist::ip_prefix_to_net;
    use swarmblock_core::scoring::ZonePolicy;
    use swarmblock_proto::v1::{DecisionSource, IpPrefix};

    /// Removes the temporary data directory when the test ends.
    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Master with zone `z`, set up as in `tests/never_block_adjust.rs`.
    async fn master() -> (TempDir, Arc<MasterState<SqliteStore>>, Arc<SqliteStore>) {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let tmp = TempDir(std::env::temp_dir().join(format!("swb-signals-{hex}")));
        // `for_tests` writes the passphrase file next to the data directory.
        std::fs::create_dir_all(&tmp.0).unwrap();
        let cfg = MasterConfig::for_tests("m1", tmp.0.join("data"));
        init(&cfg).await.unwrap();
        let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
        let identity = Arc::new(
            MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
                .await
                .unwrap(),
        );
        let state = MasterState::new(store.clone(), identity, &cfg, Arc::new(SystemClock)).unwrap();
        store
            .create_zone(
                "z",
                &serde_json::to_string(&ZonePolicy::default()).unwrap(),
                crate::util::now_millis(),
            )
            .await
            .unwrap();
        (tmp, state, store)
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn proposal(targets: &[&str]) -> DecisionProposal {
        DecisionProposal {
            targets: targets.iter().map(|t| net(t)).collect(),
            targets_truncated: false,
            scenarios: vec!["ssh-bruteforce".into()],
            score: 3.0,
            confidence: 1.0,
            ttl_secs: 0,
            strike: 0,
            shareable: true,
            single_source: false,
        }
    }

    /// Target networks of the active block decisions of zone `z`.
    async fn active_blocks(store: &SqliteStore) -> Vec<IpNet> {
        let now = crate::util::now_millis();
        store
            .active_decisions("z", now)
            .await
            .unwrap()
            .iter()
            .filter(|d| d.action == i32::from(Action::Block))
            .filter_map(|d| d.target.as_ref().and_then(|t| ip_prefix_to_net(t).ok()))
            .collect()
    }

    #[tokio::test]
    async fn a_block_created_earlier_in_the_batch_covers_later_targets() {
        let (_tmp, state, store) = master().await;
        let now = crate::util::now_millis();
        state
            .issue_decisions(
                "z",
                vec![
                    // A /24 first, then a /32 inside it.
                    proposal(&["45.67.89.0/24"]),
                    proposal(&["45.67.89.7/32"]),
                    // The same address twice, in one proposal and in another.
                    proposal(&["45.67.90.1/32", "45.67.90.1/32"]),
                    proposal(&["45.67.90.1/32"]),
                ],
                now,
            )
            .await
            .unwrap();
        let mut blocks = active_blocks(&store).await;
        blocks.sort();
        assert_eq!(blocks, vec![net("45.67.89.0/24"), net("45.67.90.1/32")]);
    }

    #[tokio::test]
    async fn an_active_allow_decision_overlapping_a_target_prevents_the_block() {
        let (_tmp, state, store) = master().await;
        let now = crate::util::now_millis();
        // Active allow for 45.67.91.0/24.
        store
            .put_decision(
                "z",
                DecisionBody {
                    decision_id: vec![3u8; 16],
                    zone_id: "z".into(),
                    target: Some(IpPrefix {
                        addr: vec![45, 67, 91, 0],
                        prefix_len: 24,
                    }),
                    action: Action::Allow.into(),
                    source: DecisionSource::Local.into(),
                    created_at_ms: now,
                    expires_at_ms: now + 3_600_000,
                    origin_master_id: "m1".into(),
                    ..DecisionBody::default()
                },
            )
            .await
            .unwrap();
        state
            .issue_decisions(
                "z",
                vec![
                    // Inside the allowed network, and a wider target that contains it.
                    proposal(&["45.67.91.5/32"]),
                    proposal(&["45.67.0.0/16"]),
                ],
                now,
            )
            .await
            .unwrap();
        assert!(active_blocks(&store).await.is_empty());
    }
}
