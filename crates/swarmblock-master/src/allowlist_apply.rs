//! Adjustment of existing active block decisions after an allowlist change or a change of the
//! never-block set.
//!
//! After `PUT /allowlist` (global or zonal), the active block decisions of the
//! changed scope are checked; those that cut a range entered there:
//!
//! - completely inside protected networks: withdrawn (removed),
//! - partially: replaced by the remaining subnetworks (as with manual cutting
//!   with [`swarmblock_core::net::ProtectedSet::cut_gaps_limited`]); source, scenario, TTL,
//!   expiry and `override_class` are kept,
//! - if cutting would yield more than `max_block_parts` parts, or no part at all:
//!   withdrawn. Exception `admin_wide`: such blocks are never withdrawn this way.
//!   `PUT /allowlist` rejects a change that would split or remove such a block
//!   ([`MasterState::admin_block_fragmented_by`]); at startup it remains unchanged.
//!
//! Order per affected decision (fail-closed):
//!
//! 1. The revocation for the peers is persisted first (`revoke_own_decision`). If that
//!    fails, the decision stays unchanged, it is audited (`*.adjust_decision_failed`)
//!    and counted in `decisions_failed`.
//! 2. The original is removed and its parts are stored in ONE store transaction
//!    ([`crate::store::DecisionStore::replace_decision`]). It does nothing if the original is no
//!    longer active, so a block withdrawn or expired in the meantime does not reappear as parts.
//!
//! A failing decision never stops the others. After a crash between 1 and 2 the decision is
//! still active, and the startup pass (`restore_runtime`) plans it again: the second revocation
//! is a no-op (idempotent), and the transaction completes the job. A failed run marks its scope
//! pending; the retry job ([`MasterState::retry_pending_adjustments`], every 10 minutes, each
//! scope with its own exponential backoff up to 6 hours) runs it again with a full pass.
//!
//! Distribution via the existing paths: bus delta to the clients and revocation to
//! the peers (`revoke_own_decision`). Decisions from peer or community sources are
//! withdrawn completely instead of cut, because no replacement entry can be created for
//! their peer entries (uniqueness `zone, origin, remote_decision_id`).
//!
//! Never-block changes use the protected set [`MasterState::adjust_nets_for`]: allowlists,
//! admin networks, literal peer endpoints, own interface addresses and confirmed default gateways
//! ([`crate::own_addresses`]), DNS-resolved peer addresses admitted by the DNS rule,
//! and the CONFIRMED addresses of active clients. Unconfirmed client addresses (an IP change
//! without administrator confirmation) never lift a block. Triggers that add specific networks
//! (client approval, confirmed client address, peer endpoint, resolved peer address) plan only
//! against the added networks, using the indexed query `active_decisions_overlapping`, and cut
//! against the full protected set. Startup and retry run the full scan of the zone. Revocations
//! carry [`NEVER_BLOCK_REASON`]; no peer trust is deducted for them.

use std::net::IpAddr;
use std::time::Instant;

use ipnet::IpNet;
use swarmblock_core::blocklist::{ip_prefix_to_net, net_to_ip_prefix, validate_decision};
use swarmblock_core::net::{normalize_ip, normalize_net, NetError, ProtectedSet};
use swarmblock_proto::v1::{Action, DecisionBody, DecisionSource, OverrideClass};

use crate::allowlist::{overlapping_nets, Allowlists};
use crate::error::MasterError;
use crate::state::{MasterState, MasterStore, TakenRetries, MAX_KEPT_ALARMS};
use crate::store::Millis;
use crate::util::{hex, uuid_v7};

/// Why a run failed (error or failed decisions), `None` if it completed.
fn failed_run_reason(result: &Result<AllowlistAdjustment, MasterError>) -> Option<String> {
    match result {
        Err(e) => Some(e.to_string()),
        Ok(adjustment) if adjustment.decisions_failed > 0 => {
            Some(format!("{} decisions failed", adjustment.decisions_failed))
        }
        Ok(_) => None,
    }
}

/// Reason for revocation and peer bookkeeping in allowlist adjustments.
pub(crate) const ADJUST_REASON: &str = "allowlist_change";
/// Reason for revocation and peer bookkeeping in never-block adjustments.
pub(crate) const NEVER_BLOCK_REASON: &str = "never_block_change";
/// Maximum number of affected decisions in the audit detail (rest: `truncated`).
const MAX_AUDIT_ITEMS: usize = 50;

/// Whether a revocation reason belongs to a master-side adjustment. Such a withdrawal
/// costs no trust, because the peers could not know the new protection.
pub(crate) fn is_adjustment_reason(reason: &str) -> bool {
    reason == ADJUST_REASON || reason == NEVER_BLOCK_REASON
}

/// What triggered an adjustment run; selects the decisions it considers and the audit entries.
#[derive(Debug, Clone, Copy)]
enum Run<'a> {
    /// Allowlist change: decisions that overlap the changed scope.
    Allowlist,
    /// Never-block set changed: `trigger` (e.g. `client_approved`) and `cause` (client id and
    /// address, or peer id and the added networks) for the audit.
    NeverBlock {
        trigger: &'a str,
        cause: &'a serde_json::Value,
    },
}

impl<'a> Run<'a> {
    fn audit_action(self) -> &'static str {
        match self {
            Self::Allowlist => "allowlist.adjust_decisions",
            Self::NeverBlock { .. } => "never_block.adjust_decisions",
        }
    }

    fn result_action(self) -> &'static str {
        match self {
            Self::Allowlist => "allowlist.adjust_result",
            Self::NeverBlock { .. } => "never_block.adjust_result",
        }
    }

    fn failed_action(self) -> &'static str {
        match self {
            Self::Allowlist => "allowlist.adjust_decision_failed",
            Self::NeverBlock { .. } => "never_block.adjust_decision_failed",
        }
    }

    fn trigger(self) -> &'a str {
        match self {
            Self::Allowlist => "allowlist_change",
            Self::NeverBlock { trigger, .. } => trigger,
        }
    }

    fn cause(self) -> Option<&'a serde_json::Value> {
        match self {
            Self::Allowlist => None,
            Self::NeverBlock { cause, .. } => Some(cause),
        }
    }

    fn revoke_reason(self) -> &'static str {
        match self {
            Self::Allowlist => ADJUST_REASON,
            Self::NeverBlock { .. } => NEVER_BLOCK_REASON,
        }
    }
}

/// Set of the given networks as a [`ProtectedSet`].
fn protected_of(nets: &[IpNet]) -> ProtectedSet {
    let mut set = ProtectedSet::default();
    for n in nets {
        set.insert(*n);
    }
    set
}

/// The added networks that the protected set `all_nets` of the run contains (a single protected
/// network contains them). Only these are planned against: a candidate block that overlaps an
/// added network which is not protected is left alone, so nothing is revoked or cut for it.
fn protected_within(all_nets: &[IpNet], added: &[IpNet]) -> Vec<IpNet> {
    added
        .iter()
        .map(|a| normalize_net(*a))
        .filter(|a| all_nets.iter().any(|p| normalize_net(*p).contains(a)))
        .collect()
}

/// A cut whose only part is the original network changes nothing (the network was not
/// protected at all), so it is not planned.
fn is_identity_cut(net: &IpNet, parts: &[IpNet]) -> bool {
    matches!(parts, [only] if normalize_net(*only) == normalize_net(*net))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn added_network_is_planned_only_when_the_protected_set_contains_it() {
        let protected = [net("45.67.89.9/32"), net("45.67.0.0/16")];
        // Exactly protected, and contained in a protected network: planned.
        assert_eq!(
            protected_within(&protected, &[net("45.67.89.9/32")]),
            vec![net("45.67.89.9/32")]
        );
        assert_eq!(
            protected_within(&protected, &[net("45.67.89.0/24")]),
            vec![net("45.67.89.0/24")]
        );
        // Not protected: dropped.
        assert!(protected_within(&protected, &[net("45.68.1.1/32")]).is_empty());
        assert!(protected_within(&[], &[net("45.67.89.9/32")]).is_empty());
    }

    #[test]
    fn peer_block_overlapping_an_unprotected_address_is_not_planned() {
        // The address 45.67.89.9 is added but not protected in this run: no candidate is
        // considered for it, so a peer block over it is neither revoked nor cut.
        let all_nets = [net("45.67.200.5/32")];
        let scope = protected_within(&all_nets, &[net("45.67.89.9/32")]);
        let peer_block = net("45.67.89.0/24");
        assert!(overlapping_nets(&scope, &peer_block).is_empty());
    }

    #[test]
    fn cut_with_the_original_network_as_only_part_is_identity() {
        let block = net("45.67.89.0/24");
        assert!(is_identity_cut(&block, &[block]));
        assert!(!is_identity_cut(
            &block,
            &[net("45.67.89.0/25"), net("45.67.89.128/26")]
        ));
        assert!(!is_identity_cut(&block, &[net("45.67.89.0/25")]));
        assert!(!is_identity_cut(&block, &[]));
    }
}

/// Count of an allowlist adjustment. Only decisions that were actually withdrawn or cut
/// are counted in `revoked` and `cut`; failed ones are in `decisions_failed`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllowlistAdjustment {
    /// Withdrawn decisions (completely protected, peer/community source or
    /// too many parts). Also contains `revoked_too_many_parts`.
    pub revoked: u64,
    /// Decisions replaced by subnetworks.
    pub cut: u64,
    /// Of these, withdrawn because cutting would yield too many parts.
    pub revoked_too_many_parts: u64,
    /// Decisions left unchanged because their revocation could not be persisted or their
    /// replacement could not be stored (audit `allowlist.adjust_decision_failed`).
    pub decisions_failed: u64,
    /// `admin_wide` blocks that remained unchanged when applying because they would
    /// yield too many parts or no part at all (only possible without a pre-check, i.e.
    /// at startup).
    pub kept_admin_wide: u64,
}

/// Planned action for a decision.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Planned {
    /// Remove entirely; `too_many_parts` only for the count.
    Revoke { too_many_parts: bool },
    /// Replace by these subnetworks.
    Cut(Vec<IpNet>),
    /// `admin_wide` block that would yield too many parts or no part: remains unchanged.
    Keep,
}

/// A planned change (read-only accesses until execution).
struct Work {
    zone: String,
    body: DecisionBody,
    plan: Planned,
}

/// The decision is not cut but removed entirely: peer/community sources
/// have peer entries that cannot be transferred to subnetworks.
fn must_revoke_whole(body: &DecisionBody) -> bool {
    body.source == i32::from(DecisionSource::Peer)
        || body.source == i32::from(DecisionSource::Community)
}

/// Admin block (`override_class = admin_wide`).
fn is_admin_wide(body: &DecisionBody) -> bool {
    body.override_class == i32::from(OverrideClass::AdminWide)
}

fn replacement(src: &DecisionBody, part: IpNet, decision_id: [u8; 16]) -> DecisionBody {
    let mut body = src.clone();
    body.decision_id = decision_id.to_vec();
    body.version = 0;
    body.target = Some(net_to_ip_prefix(&part));
    body
}

/// Effective allowlist of a zone (global plus zonal, without the built-in nets), sorted.
fn effective_nets(allow: &Allowlists, zone_id: &str) -> Vec<IpNet> {
    let mut nets = allow.global_effective_nets();
    nets.extend(allow.zone_nets(zone_id));
    nets.sort();
    nets.dedup();
    nets
}

/// Fingerprint (BLAKE3, hex) of an effective allowlist. Stored per zone at each version bump;
/// compared at startup and on every allowlist change.
fn allowlist_hash(nets: &[IpNet]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"swarmblock allowlist v1\n");
    for n in nets {
        hasher.update(n.to_string().as_bytes());
        hasher.update(b"\n");
    }
    hex(hasher.finalize().as_bytes())
}

/// Key of the stored allowlist fingerprint of a zone in `master_state`.
fn allowlist_hash_key(zone_id: &str) -> String {
    format!("allowlist_hash:{zone_id}")
}

impl<S: MasterStore> MasterState<S> {
    /// Adjusts the active block decisions of the scope after an allowlist change
    /// (`zone = None`: global, all zones; otherwise only this zone).
    ///
    /// Procedure: first only planning, then exactly one audit entry with the counts and
    /// the affected decisions is written (fail-closed: if it fails, nothing is changed),
    /// then executed decision by decision (see the module documentation). Without affected
    /// decisions no audit entry is created.
    ///
    /// Callers that store an allowlist change must do so under
    /// `allowlist_lock`.
    pub async fn apply_allowlist_change(
        &self,
        zone: Option<&str>,
        actor: &str,
    ) -> Result<AllowlistAdjustment, MasterError> {
        let allow: Allowlists = (*self.allow()).clone();
        self.adjust_block_decisions(zone, &allow, Run::Allowlist, None, actor)
            .await
    }

    /// Full pass over the active block decisions of `zone` (`None`: all zones) against the
    /// protected set. Used at startup and by the retry job. `trigger` and `cause` go to the
    /// audit. The caller holds `allowlist_lock` (write side).
    ///
    /// # Errors
    /// Database or audit failure; the decisions processed before stay adjusted.
    pub(crate) async fn apply_never_block_locked(
        &self,
        zone: Option<&str>,
        trigger: &str,
        cause: &serde_json::Value,
        actor: &str,
    ) -> Result<AllowlistAdjustment, MasterError> {
        let allow: Allowlists = (*self.allow()).clone();
        self.adjust_block_decisions(
            zone,
            &allow,
            Run::NeverBlock { trigger, cause },
            None,
            actor,
        )
        .await
    }

    /// Adjusts the active block decisions that overlap `nets` (added to the protected set of
    /// `zone`, `None`: all zones). Takes `allowlist_lock` (write side).
    ///
    /// # Errors
    /// Database or audit failure; the decisions processed before stay adjusted.
    pub(crate) async fn apply_never_block_added(
        &self,
        zone: Option<&str>,
        nets: &[IpNet],
        trigger: &str,
        cause: &serde_json::Value,
        actor: &str,
    ) -> Result<AllowlistAdjustment, MasterError> {
        let _allow_guard = self.allowlist_lock.write().await;
        self.apply_never_block_added_locked(zone, nets, trigger, cause, actor)
            .await
    }

    /// As [`Self::apply_never_block_added`]. The caller holds `allowlist_lock` (write side) and
    /// has already changed the protected set (store and memory), so the change and the
    /// adjustment run without a concurrent store of a block in between.
    pub(crate) async fn apply_never_block_added_locked(
        &self,
        zone: Option<&str>,
        nets: &[IpNet],
        trigger: &str,
        cause: &serde_json::Value,
        actor: &str,
    ) -> Result<AllowlistAdjustment, MasterError> {
        let allow: Allowlists = (*self.allow()).clone();
        self.adjust_block_decisions(
            zone,
            &allow,
            Run::NeverBlock { trigger, cause },
            Some(nets),
            actor,
        )
        .await
    }

    /// A peer was added or its endpoint changed. A literal IP endpoint is protected at once
    /// (its network is added to the protected set of all zones). A host name is handled by the
    /// name resolution (see `apply_resolved_peer_addrs`). Failures are reported; the peer
    /// change itself stays in effect.
    pub(crate) async fn on_peer_change(&self, peer_id: &str, endpoint: &str) {
        let Some(net) = literal_endpoint_net(endpoint) else {
            return;
        };
        let cause = serde_json::json!({
            "peer_id": peer_id,
            "added_networks": [net.to_string()],
        });
        if let Err(e) = self
            .apply_never_block_added(None, &[net], "peer_changed", &cause, "system")
            .await
        {
            self.report_never_block_failure("system", "peer_changed", &e.to_string())
                .await;
        }
    }

    /// Reports a never-block adjustment that failed: error log and alarm audit entry. The
    /// triggering change stays in effect; the scope is marked pending and the retry job runs
    /// it again.
    pub(crate) async fn report_never_block_failure(&self, actor: &str, trigger: &str, error: &str) {
        tracing::error!(
            trigger,
            error,
            "ALARM: never-block adjustment failed; existing block decisions may remain unchanged"
        );
        self.audit(
            actor,
            "alarm.never_block_adjust_failed",
            None,
            serde_json::json!({ "trigger": trigger, "error": error }),
        )
        .await;
    }

    /// Runs the adjustments whose retry is due, for each failed scope with a full pass (called
    /// by the 10-minute job, in its own task). A scope that fails again waits for a doubled
    /// backoff (`retry_backoff_ms`, at most `RETRY_BACKOFF_MAX_MS`). A failed retry alarms at
    /// the first failure of the scope, then once per day while it keeps failing, for never-block
    /// and allowlist scopes alike. Scopes that are not due yet stay pending. A taken target whose
    /// pass does not finish (panic, aborted task) is put back (`TakenRetries`).
    ///
    /// # Errors
    /// Never; failures are logged and kept pending (the signature keeps it a job).
    pub async fn retry_pending_adjustments(&self) -> Result<(), MasterError> {
        let now = self.now();
        let (allowlist_due, never_block_due) = {
            let mut pending = self
                .pending_adjust
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                pending.allowlist.take_due(now, false),
                pending.never_block.take_due(now, true),
            )
        };
        // Taken targets are guarded before the lock is awaited: a cancelled wait must put them back.
        let mut taken =
            TakenRetries::new(&self.pending_adjust, now, &allowlist_due, &never_block_due);
        if allowlist_due.is_empty() && never_block_due.is_empty() {
            return Ok(());
        }
        tracing::warn!("re-running due never-block/allowlist adjustments after a failure");
        let _allow_guard = self.allowlist_lock.write().await;
        for (zone, failures) in allowlist_due {
            let result = self.apply_allowlist_change(zone.as_deref(), "system").await;
            match failed_run_reason(&result) {
                Some(reason) => {
                    let failures = failures + 1;
                    tracing::error!(zone = ?zone, failures, reason, "retry of the allowlist adjustment failed");
                    if self.record_retry_failure(false, zone.as_deref(), failures) {
                        self.report_allowlist_retry_alarm(zone.as_deref(), failures, &reason)
                            .await;
                    }
                }
                None => self.forget_retry_alarm(false, zone.as_deref()),
            }
            taken.finish(false, zone.as_deref());
        }
        for (zone, failures) in never_block_due {
            let result = self
                .apply_never_block_locked(
                    zone.as_deref(),
                    "retry",
                    &serde_json::json!({}),
                    "system",
                )
                .await;
            match failed_run_reason(&result) {
                Some(reason) => {
                    let failures = failures + 1;
                    if self.record_retry_failure(true, zone.as_deref(), failures) {
                        self.report_never_block_failure("system", "retry", &reason)
                            .await;
                    }
                }
                None => self.forget_retry_alarm(true, zone.as_deref()),
            }
            taken.finish(true, zone.as_deref());
        }
        Ok(())
    }

    /// Stores the next backoff of a failed retry (`never_block`: never-block scope, otherwise
    /// allowlist scope). Returns whether an alarm is due (see `DirtyScope::record_failure`).
    fn record_retry_failure(&self, never_block: bool, zone: Option<&str>, failures: u32) -> bool {
        let now = self.now();
        let mut pending = self
            .pending_adjust
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if never_block {
            pending.never_block.record_failure(zone, failures, now)
        } else {
            pending.allowlist.record_failure(zone, failures, now)
        }
    }

    /// Clears the alarm state of a scope whose retry succeeded.
    fn forget_retry_alarm(&self, never_block: bool, zone: Option<&str>) {
        let mut pending = self
            .pending_adjust
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if never_block {
            pending.never_block.forget_alarm(zone);
        } else {
            pending.allowlist.forget_alarm(zone);
        }
    }

    /// Alarm for a failing allowlist retry (the never-block one is
    /// [`Self::report_never_block_failure`]).
    async fn report_allowlist_retry_alarm(&self, zone: Option<&str>, failures: u32, error: &str) {
        tracing::error!(
            zone = ?zone,
            failures,
            error,
            "ALARM: allowlist adjustment keeps failing; existing block decisions may remain unchanged"
        );
        self.audit(
            "system",
            "alarm.allowlist_adjust_failed",
            zone.map(str::to_owned),
            serde_json::json!({
                "trigger": "retry",
                "zone": zone,
                "failures": failures,
                "error": error,
            }),
        )
        .await;
    }

    /// Marks the scope of a failed run pending (`zone = None`: global).
    fn mark_pending(&self, run: Run<'_>, zone: Option<&str>) {
        let now = self.now();
        let mut pending = self
            .pending_adjust
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match run {
            Run::Allowlist => pending.allowlist.mark(zone, now),
            Run::NeverBlock { .. } => pending.never_block.mark(zone, now),
        }
    }

    /// Plans and executes the adjustment of the active block decisions for `run` (see the
    /// module documentation). Callers hold `allowlist_lock` (write side). A failed run, or one
    /// with a failed decision, marks its scope pending for the retry job. Logs and metrics
    /// per run: trigger, zone, duration and number of decisions.
    async fn adjust_block_decisions(
        &self,
        zone: Option<&str>,
        allow: &Allowlists,
        run: Run<'_>,
        added: Option<&[IpNet]>,
        actor: &str,
    ) -> Result<AllowlistAdjustment, MasterError> {
        let started = Instant::now();
        let result = self
            .adjust_block_decisions_inner(zone, allow, run, added, actor)
            .await;
        let elapsed = started.elapsed();
        let zone_label = zone.unwrap_or("master");
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        match &result {
            Ok((adjustment, planned)) => {
                crate::metrics::adjustment_run(run.trigger(), elapsed, *planned);
                tracing::info!(
                    trigger = run.trigger(),
                    zone = zone_label,
                    duration_ms = elapsed_ms,
                    decisions = *planned,
                    cut = adjustment.cut,
                    revoked = adjustment.revoked,
                    decisions_failed = adjustment.decisions_failed,
                    "adjustment run finished"
                );
                if adjustment.decisions_failed > 0 {
                    self.mark_pending(run, zone);
                }
            }
            Err(e) => {
                tracing::error!(
                    trigger = run.trigger(),
                    zone = zone_label,
                    duration_ms = elapsed_ms,
                    error = %e,
                    "adjustment run failed; the scope is pending for the retry job"
                );
                self.mark_pending(run, zone);
            }
        }
        result.map(|(adjustment, _)| adjustment)
    }

    /// Plans and executes; returns the counts and the number of planned decisions.
    async fn adjust_block_decisions_inner(
        &self,
        zone: Option<&str>,
        allow: &Allowlists,
        run: Run<'_>,
        added: Option<&[IpNet]>,
        actor: &str,
    ) -> Result<(AllowlistAdjustment, usize), MasterError> {
        let work = self.plan_adjustments(zone, allow, run, added).await?;
        let planned = count(&work);
        let mut adjustment = AllowlistAdjustment {
            kept_admin_wide: planned.kept_admin_wide,
            ..AllowlistAdjustment::default()
        };
        let total = work.len();
        if work.is_empty() {
            return Ok((adjustment, 0));
        }

        let zone_label = zone.map_or_else(|| "master".to_owned(), ToOwned::to_owned);
        let affected: Vec<serde_json::Value> = work
            .iter()
            .take(MAX_AUDIT_ITEMS)
            .map(|w| {
                serde_json::json!({
                    "decision_id": hex(&w.body.decision_id),
                    "target": w.body.target.as_ref().and_then(|t| ip_prefix_to_net(t).ok()).map(|n| n.to_string()),
                    "zone": w.zone,
                    "action": match w.plan {
                        Planned::Revoke { .. } => "revoke",
                        Planned::Cut(_) => "cut",
                        Planned::Keep => "keep",
                    },
                })
            })
            .collect();
        let mut details = serde_json::json!({
            "trigger": run.trigger(),
            "revoked": planned.revoked,
            "cut": planned.cut,
            "revoked_too_many_parts": planned.revoked_too_many_parts,
            "kept_admin_wide": planned.kept_admin_wide,
            "affected": affected,
            "truncated": total > MAX_AUDIT_ITEMS,
            "result": "intended",
        });
        if let (Some(cause), Some(o)) = (run.cause(), details.as_object_mut()) {
            o.insert("cause".into(), cause.clone());
        }
        self.audit_checked(actor, run.audit_action(), Some(zone_label.clone()), details)
            .await?;

        let now = self.now();
        for w in work {
            let decision_id = w.body.decision_id.clone();
            let too_many_parts = match w.plan {
                Planned::Keep => {
                    // At most one alarm per block and trigger cause (in memory, bounded).
                    let cause_key = format!(
                        "{}|{}",
                        run.trigger(),
                        run.cause().map(ToString::to_string).unwrap_or_default()
                    );
                    let first = {
                        let mut kept = self
                            .kept_alarms
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if kept.len() >= MAX_KEPT_ALARMS {
                            kept.clear();
                        }
                        kept.insert((decision_id.clone(), cause_key))
                    };
                    if first {
                        tracing::error!(zone = %w.zone, "admin_wide block would be split into too many parts or removed entirely; left unchanged");
                        self.audit(
                            actor,
                            "alarm.admin_wide_block_kept",
                            Some(hex(&decision_id)),
                            serde_json::json!({
                                "zone": w.zone,
                                "target": w.body.target.as_ref().and_then(|t| ip_prefix_to_net(t).ok()).map(|n| n.to_string()),
                                "trigger": run.trigger(),
                                "cause": run.cause(),
                            }),
                        )
                        .await;
                    }
                    continue;
                }
                Planned::Revoke { too_many_parts } => too_many_parts,
                Planned::Cut(_) => false,
            };
            // Parts are prepared (and validated) before anything is persisted.
            let parts = match &w.plan {
                Planned::Cut(nets) => match self.prepare_parts(&w.body, nets, now) {
                    Ok(parts) => parts,
                    Err(e) => {
                        self.decision_failed(
                            actor,
                            run,
                            &w,
                            "prepare",
                            &e.to_string(),
                            &mut adjustment,
                        )
                        .await;
                        continue;
                    }
                },
                _ => Vec::new(),
            };
            // 1. Revocation first (fail-closed).
            let revoked = match self.revoke_own_decision(&w.body, run.revoke_reason()).await {
                Ok(created) => created,
                Err(e) => {
                    self.decision_failed(
                        actor,
                        run,
                        &w,
                        "revocation",
                        &e.to_string(),
                        &mut adjustment,
                    )
                    .await;
                    continue;
                }
            };
            if revoked {
                self.peers.request_forward();
            }
            // 2. Removal and, for cut decisions, the parts: one transaction.
            let removed = match &w.plan {
                Planned::Cut(_) => match self
                    .store
                    .replace_decision(&w.zone, &decision_id, parts, now)
                    .await
                {
                    Ok(r) => r.map(|r| (r.removed_version, r.stored)),
                    Err(e) => {
                        self.decision_failed(
                            actor,
                            run,
                            &w,
                            "store",
                            &e.to_string(),
                            &mut adjustment,
                        )
                        .await;
                        continue;
                    }
                },
                _ => match self.store.remove_decision(&w.zone, &decision_id, now).await {
                    Ok(version) => version.map(|v| (v, Vec::new())),
                    Err(e) => {
                        self.decision_failed(
                            actor,
                            run,
                            &w,
                            "store",
                            &e.to_string(),
                            &mut adjustment,
                        )
                        .await;
                        continue;
                    }
                },
            };
            // Not (or no longer) active: withdrawn or expired in the meantime, nothing to do.
            let Some((version, stored)) = removed else {
                continue;
            };
            self.publish_remove(&w.zone, decision_id.clone(), version)
                .await;
            self.peer_decision_removed_locally(&w.zone, &decision_id, run.revoke_reason())
                .await;
            for saved in stored {
                self.publish_upsert(&w.zone, saved).await;
            }
            if matches!(w.plan, Planned::Cut(_)) {
                adjustment.cut += 1;
            } else {
                adjustment.revoked += 1;
                if too_many_parts {
                    adjustment.revoked_too_many_parts += 1;
                }
            }
        }

        // Outcome of the run, after the decisions (the intent was written before).
        let mut result = serde_json::json!({
            "trigger": run.trigger(),
            "planned": total,
            "revoked": adjustment.revoked,
            "cut": adjustment.cut,
            "revoked_too_many_parts": adjustment.revoked_too_many_parts,
            "kept_admin_wide": adjustment.kept_admin_wide,
            "decisions_failed": adjustment.decisions_failed,
            "result": if adjustment.decisions_failed > 0 { "partial" } else { "completed" },
        });
        if let (Some(cause), Some(o)) = (run.cause(), result.as_object_mut()) {
            o.insert("cause".into(), cause.clone());
        }
        self.audit(actor, run.result_action(), Some(zone_label), result)
            .await;
        Ok((adjustment, total))
    }

    /// Records a decision that the adjustment left unchanged (audit and count).
    async fn decision_failed(
        &self,
        actor: &str,
        run: Run<'_>,
        w: &Work,
        stage: &str,
        error: &str,
        adjustment: &mut AllowlistAdjustment,
    ) {
        adjustment.decisions_failed += 1;
        tracing::error!(zone = %w.zone, stage, error, "adjustment of a decision failed; the decision is left unchanged");
        self.audit(
            actor,
            run.failed_action(),
            Some(hex(&w.body.decision_id)),
            serde_json::json!({
                "zone": w.zone,
                "stage": stage,
                "target": w.body.target.as_ref().and_then(|t| ip_prefix_to_net(t).ok()).map(|n| n.to_string()),
                "error": error,
            }),
        )
        .await;
    }

    /// Assigns a new version to every zone whose stored allowlist fingerprint differs from the
    /// current effective allowlist, and stores the new fingerprint. `zone = None` covers all
    /// zones. Compared with the stored fingerprint (not with the list before the change), so
    /// a version bump that failed earlier is repaired by the next change. Returns the zones
    /// that got a new version.
    ///
    /// Callers hold `allowlist_lock` (write side) and call this after the new list is
    /// persisted and replaced in memory, before the signal goes to the streams.
    pub async fn bump_allowlist_versions(
        &self,
        zone: Option<&str>,
    ) -> Result<Vec<String>, MasterError> {
        let zones = self.scope_zones(zone).await?;
        self.bump_stale_zones(zones).await
    }

    /// Bumps the version of a zone without a decision and stores the fingerprint of the
    /// currently effective allowlist.
    async fn bump_zone_allowlist(&self, zone_id: &str) -> Result<u64, MasterError> {
        let version = self.store.bump_version(zone_id).await?;
        let hash = allowlist_hash(&effective_nets(&self.allow(), zone_id));
        self.store
            .set_state(&allowlist_hash_key(zone_id), &hash)
            .await?;
        Ok(version)
    }

    /// Bumps each of `zones` whose stored fingerprint differs from the effective allowlist
    /// (or is missing). Returns the zones that got a new version.
    async fn bump_stale_zones(&self, zones: Vec<String>) -> Result<Vec<String>, MasterError> {
        let mut bumped = Vec::new();
        for z in zones {
            let hash = allowlist_hash(&effective_nets(&self.allow(), &z));
            let stored = self.store.get_state(&allowlist_hash_key(&z)).await?;
            if stored.as_deref() != Some(hash.as_str()) {
                self.bump_zone_allowlist(&z).await?;
                bumped.push(z);
            }
        }
        Ok(bumped)
    }

    /// Startup check called from `restore_runtime` (under the write lock): if a zone's
    /// effective allowlist differs from the fingerprint stored at the last start (for
    /// example the config file changed), or no fingerprint exists yet (first start), the
    /// zone's version is bumped. Otherwise it stays unchanged.
    pub(crate) async fn bump_allowlists_changed_since_start(&self) -> Result<(), MasterError> {
        let zones = self.scope_zones(None).await?;
        self.bump_stale_zones(zones).await?;
        Ok(())
    }

    /// Zones of a scope: the given zone, or all zones for a global change.
    async fn scope_zones(&self, zone: Option<&str>) -> Result<Vec<String>, MasterError> {
        Ok(match zone {
            Some(z) => vec![z.to_owned()],
            None => self
                .store
                .list_zones()
                .await?
                .into_iter()
                .map(|z| z.zone_id)
                .collect(),
        })
    }

    /// Plans the adjustment for `zone` (or global) against the given allowlist, without
    /// changing anything. `allow` need not be the installed list. With `added` (never-block
    /// runs of specific networks) only the active block decisions that overlap these networks
    /// are considered, found with the indexed query; the cut is against the full protected set.
    async fn plan_adjustments(
        &self,
        zone: Option<&str>,
        allow: &Allowlists,
        run: Run<'_>,
        added: Option<&[IpNet]>,
    ) -> Result<Vec<Work>, MasterError> {
        let zones = self.scope_zones(zone).await?;
        let now = self.now();
        let mut work = Vec::new();
        for zone_id in &zones {
            // Protected set: allowlists, admin networks, literal peer endpoints, DNS addresses
            // admitted by the DNS rule, confirmed client addresses.
            let all_nets = self.adjust_nets_for(allow, zone_id);
            let scope_nets = match run {
                Run::Allowlist => match zone {
                    Some(_) => allow.zone_nets(zone_id),
                    None => allow.global_effective_nets(),
                },
                Run::NeverBlock { .. } => added.map_or_else(
                    || all_nets.clone(),
                    |nets| protected_within(&all_nets, nets),
                ),
            };
            if scope_nets.is_empty() {
                continue;
            }
            let protected = protected_of(&all_nets);
            let candidates = match added {
                Some(_) => {
                    self.overlapping_candidates(zone_id, now, &scope_nets)
                        .await?
                }
                None => self.store.active_decisions(zone_id, now).await?,
            };
            for body in candidates {
                if body.action != i32::from(Action::Block) {
                    continue;
                }
                let Some(net) = body.target.as_ref().and_then(|t| ip_prefix_to_net(t).ok()) else {
                    continue;
                };
                if overlapping_nets(&scope_nets, &net).is_empty() {
                    continue;
                }
                let plan = plan_for(&body, &net, &protected, self.cfg.max_block_parts)?;
                if let Planned::Cut(parts) = &plan {
                    if is_identity_cut(&net, parts) {
                        continue;
                    }
                }
                work.push(Work {
                    zone: zone_id.clone(),
                    body,
                    plan,
                });
            }
        }
        Ok(work)
    }

    /// Active decisions of `zone_id` that overlap one of `nets` (each decision once).
    async fn overlapping_candidates(
        &self,
        zone_id: &str,
        now: Millis,
        nets: &[IpNet],
    ) -> Result<Vec<DecisionBody>, MasterError> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for net in nets {
            for body in self
                .store
                .active_decisions_overlapping(zone_id, now, net)
                .await?
            {
                if seen.insert(body.decision_id.clone()) {
                    out.push(body);
                }
            }
        }
        Ok(out)
    }

    /// Returns the decision ID of an `admin_wide` block that the allowlist `allow` (for
    /// `zone`, otherwise global) would split too heavily or remove entirely. Changes nothing.
    pub(crate) async fn admin_block_fragmented_by(
        &self,
        zone: Option<&str>,
        allow: &Allowlists,
    ) -> Result<Option<Vec<u8>>, MasterError> {
        let work = self
            .plan_adjustments(zone, allow, Run::Allowlist, None)
            .await?;
        Ok(work
            .into_iter()
            .find(|w| matches!(w.plan, Planned::Keep))
            .map(|w| w.body.decision_id))
    }

    /// Builds the replacement decisions of a cut (validated, not yet stored).
    fn prepare_parts(
        &self,
        src: &DecisionBody,
        nets: &[IpNet],
        now: Millis,
    ) -> Result<Vec<DecisionBody>, MasterError> {
        nets.iter()
            .map(|part| {
                let id = uuid_v7(now)
                    .ok_or_else(|| MasterError::Invalid("random generator failed".into()))?;
                let body = replacement(src, *part, id);
                validate_decision(&body, &self.limits)
                    .map_err(|e| MasterError::Invalid(e.to_string()))?;
                Ok(body)
            })
            .collect()
    }
}

/// Network of a literal IP endpoint (`ip:port`, `[ip]:port`); `None` for host names.
fn literal_endpoint_net(endpoint: &str) -> Option<IpNet> {
    let (host, _) = crate::state::split_host_port(endpoint)?;
    let ip: IpAddr = host.parse().ok()?;
    Some(IpNet::from(normalize_ip(ip)))
}

fn plan_for(
    body: &DecisionBody,
    net: &IpNet,
    protected: &ProtectedSet,
    max_parts: usize,
) -> Result<Planned, MasterError> {
    if must_revoke_whole(body) {
        return Ok(Planned::Revoke {
            too_many_parts: false,
        });
    }
    // `admin_wide` is never withdrawn (neither for too many parts nor because no part
    // remains): it is kept, and the allowlist change is rejected up front.
    let admin = is_admin_wide(body);
    match protected.cut_gaps_limited(net, max_parts) {
        Ok(parts) if parts.is_empty() => Ok(if admin {
            Planned::Keep
        } else {
            Planned::Revoke {
                too_many_parts: false,
            }
        }),
        Ok(parts) => Ok(Planned::Cut(parts)),
        Err(NetError::TooManyParts { .. }) => Ok(if admin {
            Planned::Keep
        } else {
            Planned::Revoke {
                too_many_parts: true,
            }
        }),
        Err(e) => Err(MasterError::Invalid(e.to_string())),
    }
}

fn count(work: &[Work]) -> AllowlistAdjustment {
    let mut out = AllowlistAdjustment::default();
    for w in work {
        match &w.plan {
            Planned::Revoke { too_many_parts } => {
                out.revoked += 1;
                if *too_many_parts {
                    out.revoked_too_many_parts += 1;
                }
            }
            Planned::Cut(_) => out.cut += 1,
            Planned::Keep => out.kept_admin_wide += 1,
        }
    }
    out
}
