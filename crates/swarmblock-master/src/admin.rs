//! Administration functions as library API (later used by REST/CLI).
//!
//! Every action writes an audit entry. Roles: `Operator` and `Admin`;
//! the calling layer checks the zone assignment of the roles.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use swarmblock_core::blocklist::{ip_prefix_to_net, net_to_ip_prefix, validate_decision};
use swarmblock_core::net::{check_prefix, normalize_ip, normalize_net, NetError, PrefixClass};
use swarmblock_proto::v1::{Action, DecisionBody, DecisionSource, OverrideClass};

use crate::allowlist_apply::AllowlistAdjustment;
use crate::error::MasterError;
use crate::state::{DryRunState, MasterState, MasterStore, STATE_DRY_RUN_MASTER};
use crate::store::{ClientKind, ClientStatus, Millis, RevocationKind, StoreError};
use crate::util::{hex, uuid_v7};

/// Score of manual decisions (high, so that they are the last to be dropped when displaced).
pub const MANUAL_SCORE: f32 = 1_000.0;
/// Maximum length of the reason.
const MAX_REASON_LEN: usize = 500;

/// Role of the actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Operator.
    Operator,
    /// Administrator.
    Admin,
}

/// Actor (for role check and audit).
#[derive(Debug, Clone)]
pub struct Actor {
    /// Name/ID in the audit log.
    pub name: String,
    /// Role.
    pub role: Role,
    /// Real client IP of the request (admin API), for the audit log.
    pub source_ip: Option<std::net::IpAddr>,
}

impl Actor {
    /// Operator.
    #[must_use]
    pub fn operator(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            role: Role::Operator,
            source_ip: None,
        }
    }

    /// Administrator.
    #[must_use]
    pub fn admin(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            role: Role::Admin,
            source_ip: None,
        }
    }
}

/// Scope of a dry-run switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DryRunScope {
    /// Master-wide.
    Master,
    /// Zone.
    Zone(String),
    /// Client or bouncer.
    Client {
        /// Zone.
        zone_id: String,
        /// Client or bouncer ID.
        client_id: String,
    },
}

/// Errors of the administration functions.
#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    /// Zone, client or decision unknown.
    #[error("not found")]
    NotFound,
    /// State does not allow the action.
    #[error("invalid state: {0}")]
    InvalidState(&'static str),
    /// Role is insufficient.
    #[error("forbidden: {0}")]
    Forbidden(&'static str),
    /// Invalid input.
    #[error("invalid input: {0}")]
    Invalid(String),
    /// A value is well-formed but out of its allowed range.
    #[error("invalid value: {0}")]
    InvalidValue(String),
    /// Prefix violates the limits.
    #[error("prefix rejected: {0}")]
    Prefix(#[from] NetError),
    /// The target lies completely within protected networks.
    #[error("target is fully covered by protected networks")]
    FullyProtected(Vec<IpNet>),
    /// Cap for broad admin blocks reached.
    #[error("limit of wide admin blocks reached")]
    TooManyWideBlocks,
    /// Internal error.
    #[error(transparent)]
    Internal(#[from] MasterError),
}

impl From<StoreError> for AdminError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => Self::NotFound,
            other => Self::Internal(other.into()),
        }
    }
}

/// Result of [`Admin::add_manual_block`].
#[derive(Debug, Clone)]
pub struct ManualBlock {
    /// Created decisions (more than one if protected ranges were carved out).
    pub decisions: Vec<DecisionBody>,
    /// Carved-out ranges (protected by allowlists).
    pub cut_out: Vec<IpNet>,
    /// ID of the audit entry (`audit_id` of the decisions).
    pub audit_id: i64,
}

/// Result of [`Admin::add_allow`].
#[derive(Debug, Clone)]
pub struct AllowResult {
    /// The allow decision.
    pub decision: DecisionBody,
    /// IDs of the removed block decisions that were completely covered.
    pub removed_blocks: Vec<Vec<u8>>,
    /// ID of the audit entry.
    pub audit_id: i64,
}

/// Administration API.
pub struct Admin<S> {
    state: Arc<MasterState<S>>,
}

impl<S> Clone for Admin<S> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
        }
    }
}

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

impl<S: MasterStore> Admin<S> {
    /// Administration on the shared state.
    #[must_use]
    pub fn new(state: Arc<MasterState<S>>) -> Self {
        Self { state }
    }

    /// Writes the audit entry for an action BEFORE its execution
    /// (`result: "intended"`). If the write fails, the action is not
    /// executed (fail-closed).
    async fn audit_intent(
        &self,
        actor: &Actor,
        action: &str,
        target: String,
        mut details: serde_json::Value,
    ) -> Result<i64, AdminError> {
        if let Some(o) = details.as_object_mut() {
            o.insert("role".into(), format!("{:?}", actor.role).into());
            o.insert(
                "source_ip".into(),
                actor.source_ip.map(|i| i.to_string()).into(),
            );
            o.insert("result".into(), "intended".into());
        }
        Ok(self
            .state
            .audit_checked(&actor.name, action, Some(target), details)
            .await?)
    }

    /// Releases a `pending` participant (`active`) with the zone's default starting trust.
    pub async fn approve_client(
        &self,
        zone_id: &str,
        client_id: &str,
        actor: &Actor,
    ) -> Result<(), AdminError> {
        self.approve_client_with(zone_id, client_id, actor, None)
            .await
    }

    /// Releases a `pending` participant (`active`).
    ///
    /// `trust` is an explicit starting trust. It must be finite, greater than 0 and at
    /// most the zone's `max_trust`, and it only applies to clients (not bouncers). It
    /// replaces any existing trust. Without it, a client with trust `<= 0` starts at
    /// `trust.initial_trust` and a client with positive trust keeps it. Role checks are
    /// done by the caller.
    pub async fn approve_client_with(
        &self,
        zone_id: &str,
        client_id: &str,
        actor: &Actor,
        trust: Option<f64>,
    ) -> Result<(), AdminError> {
        self.approve_client_expecting(zone_id, client_id, actor, trust, None)
            .await
    }

    /// As [`Self::approve_client_with`]. `expected`: the address the approver reviewed. If the
    /// client's address differs (checked under the allowlist lock, before anything is written),
    /// the client stays pending and the call fails with `InvalidState` (409). `None` approves
    /// with whatever address the client has.
    ///
    /// # Errors
    /// `InvalidState` (409) if the client is not pending or its address is not `expected`;
    /// `InvalidValue` for an invalid trust; `NotFound`.
    pub async fn approve_client_expecting(
        &self,
        zone_id: &str,
        client_id: &str,
        actor: &Actor,
        trust: Option<f64>,
        expected: Option<IpAddr>,
    ) -> Result<(), AdminError> {
        const ADDRESS_CHANGED: &str =
            "the client address changed; review the current address and approve again";
        let st = &self.state;
        // Taken first and held to the end: the status is read under the lock, so a concurrent
        // suspension or removal cannot be overwritten by `Active`.
        let _allow_guard = st.allowlist_lock.write().await;
        let rec = st
            .store
            .get_client(zone_id, client_id)
            .await?
            .ok_or(AdminError::NotFound)?;
        if rec.status != ClientStatus::Pending {
            return Err(AdminError::InvalidState("client is not pending"));
        }
        let policy = st.zone_policy(zone_id).await?;
        if let Some(t) = trust {
            if !t.is_finite() || t <= 0.0 || t > policy.max_trust {
                return Err(AdminError::InvalidValue(format!(
                    "trust must be greater than 0 and at most max_trust ({})",
                    policy.max_trust
                )));
            }
            if rec.kind != ClientKind::Client {
                return Err(AdminError::InvalidValue(
                    "trust can only be set for clients, not bouncers".into(),
                ));
            }
        }
        // The value this approval sets; `None` when the trust stays unchanged.
        let start_trust = if rec.kind != ClientKind::Client {
            None
        } else if let Some(t) = trust {
            Some(t)
        } else if rec.trust <= 0.0 {
            Some(policy.trust.initial_trust)
        } else {
            None
        };
        // The approval confirms the address the client is known with, and adds it to the
        // never-block set. The change and the adjustment of the zone's blocks run under the write
        // side of `allowlist_lock`, which is taken before the intent is written, so the audited
        // address is the one that gets confirmed. A client whose address is not known yet has no
        // confirmed address; its first address needs `protect-address`.
        let current = st.client_ip(zone_id, client_id);
        if let Some(expected) = expected {
            if current.map(normalize_ip) != Some(normalize_ip(expected)) {
                return Err(AdminError::InvalidState(ADDRESS_CHANGED));
            }
        }
        self.audit_intent(
            actor,
            "client.approve",
            format!("{zone_id}/{client_id}"),
            serde_json::json!({
                "start_trust": start_trust,
                "start_trust_explicit": trust.is_some(),
                "address": current.map(|ip| normalize_ip(ip).to_string()),
            }),
        )
        .await?;
        if let Some(t) = start_trust {
            st.store.set_client_trust(zone_id, client_id, t).await?;
        }
        st.store
            .set_client_status(zone_id, client_id, ClientStatus::Active)
            .await?;
        st.set_client_active(zone_id, client_id, true);
        st.invalidate_active_clients(zone_id);
        if let Err(e) = st.set_confirmed_address(zone_id, client_id, current).await {
            st.report_never_block_failure(&actor.name, "client_approved", &e.to_string())
                .await;
        }
        // Blocks that cover the confirmed address are cut or withdrawn. A failure is reported;
        // it does not fail the approval.
        if let Some(ip) = current {
            let net = IpNet::from(normalize_ip(ip));
            let cause = serde_json::json!({
                "client_id": client_id,
                "address": normalize_ip(ip).to_string(),
            });
            if let Err(e) = st
                .apply_never_block_added_locked(
                    Some(zone_id),
                    &[net],
                    "client_approved",
                    &cause,
                    &actor.name,
                )
                .await
            {
                st.report_never_block_failure(&actor.name, "client_approved", &e.to_string())
                    .await;
            }
        }
        Ok(())
    }

    /// Confirms the current address of an active client (`protect-address`). Blocks that cover
    /// the address are cut or withdrawn (revocations to the peers), exactly as at approval.
    /// `expected` names the address the administrator reviewed: if the client's current address
    /// differs (checked before and under the lock), the request is refused with a conflict, so
    /// a stale address is never confirmed. The intent is audited before the change.
    ///
    /// # Errors
    /// `InvalidState` (409) if the client is not active or its address changed; `NotFound`.
    pub async fn confirm_client_address(
        &self,
        zone_id: &str,
        client_id: &str,
        expected: IpAddr,
        actor: &Actor,
    ) -> Result<AllowlistAdjustment, AdminError> {
        const CHANGED: &str =
            "the client address changed; review the current address and confirm again";
        let st = &self.state;
        let rec = st
            .store
            .get_client(zone_id, client_id)
            .await?
            .ok_or(AdminError::NotFound)?;
        if rec.status != ClientStatus::Active {
            return Err(AdminError::InvalidState("client is not active"));
        }
        let expected = normalize_ip(expected);
        if st.client_ip(zone_id, client_id).map(normalize_ip) != Some(expected) {
            return Err(AdminError::InvalidState(CHANGED));
        }
        self.audit_intent(
            actor,
            "client.confirm_address",
            format!("{zone_id}/{client_id}"),
            serde_json::json!({ "address": expected.to_string() }),
        )
        .await?;
        let _allow_guard = st.allowlist_lock.write().await;
        // Checked again under the lock: the address may have changed since the check above.
        if st.client_ip(zone_id, client_id).map(normalize_ip) != Some(expected) {
            return Err(AdminError::InvalidState(CHANGED));
        }
        st.set_confirmed_address(zone_id, client_id, Some(expected))
            .await?;
        let cause = serde_json::json!({
            "client_id": client_id,
            "address": expected.to_string(),
        });
        Ok(st
            .apply_never_block_added_locked(
                Some(zone_id),
                &[IpNet::from(expected)],
                "client_address_confirmed",
                &cause,
                &actor.name,
            )
            .await?)
    }

    /// Blocks a participant and ends its running streams.
    pub async fn suspend_client(
        &self,
        zone_id: &str,
        client_id: &str,
        actor: &Actor,
    ) -> Result<(), AdminError> {
        let st = &self.state;
        let _allow_guard = st.allowlist_lock.write().await;
        self.audit_intent(
            actor,
            "client.suspend",
            format!("{zone_id}/{client_id}"),
            serde_json::json!({}),
        )
        .await?;
        st.store
            .set_client_status(zone_id, client_id, ClientStatus::Suspended)
            .await?;
        st.set_client_active(zone_id, client_id, false);
        st.sessions.terminate(zone_id, client_id);
        st.enforcer_reports.forget(zone_id, client_id);
        st.invalidate_active_clients(zone_id);
        Ok(())
    }

    /// Lifts a suspension: the client returns to `pending` and must be approved again (with the
    /// address check). Its key and trust are kept; only from `suspended`. The remembered and the
    /// confirmed address are forgotten.
    pub async fn unsuspend_client(
        &self,
        zone_id: &str,
        client_id: &str,
        actor: &Actor,
    ) -> Result<(), AdminError> {
        let st = &self.state;
        let _allow_guard = st.allowlist_lock.write().await;
        let rec = st
            .store
            .get_client(zone_id, client_id)
            .await?
            .ok_or(AdminError::NotFound)?;
        if rec.status != ClientStatus::Suspended {
            return Err(AdminError::InvalidState("client is not suspended"));
        }
        self.audit_intent(
            actor,
            "client.unsuspend",
            format!("{zone_id}/{client_id}"),
            serde_json::json!({}),
        )
        .await?;
        // The address seen before the suspension and any confirmed address are forgotten, so an
        // approval confirms only an address seen since then, as for a newly enrolled client.
        st.forget_client_address_state(zone_id, client_id).await?;
        st.forget_client_ip(zone_id, client_id);
        st.store
            .set_client_status(zone_id, client_id, ClientStatus::Pending)
            .await?;
        st.invalidate_active_clients(zone_id);
        Ok(())
    }

    /// Removes a participant: serial number and key ID go onto the revocation list,
    /// deletes the record, ends running streams.
    pub async fn remove_client(
        &self,
        zone_id: &str,
        client_id: &str,
        actor: &Actor,
    ) -> Result<(), AdminError> {
        let st = &self.state;
        let _allow_guard = st.allowlist_lock.write().await;
        let rec = st
            .store
            .get_client(zone_id, client_id)
            .await?
            .ok_or(AdminError::NotFound)?;
        self.audit_intent(
            actor,
            "client.remove",
            format!("{zone_id}/{client_id}"),
            serde_json::json!({ "key_id": hex(&rec.key_id) }),
        )
        .await?;
        let now = st.now();
        if let Some(serial) = &rec.cert_serial {
            st.store
                .revoke(RevocationKind::CertSerial, serial, "client removed", now)
                .await?;
        }
        if let Some(serial) = &rec.prev_cert_serial {
            st.store
                .revoke(RevocationKind::CertSerial, serial, "client removed", now)
                .await?;
        }
        st.store
            .revoke(RevocationKind::KeyId, &rec.key_id, "client removed", now)
            .await?;
        st.store.remove_client(zone_id, client_id).await?;
        st.sessions.terminate(zone_id, client_id);
        st.set_client_active(zone_id, client_id, false);
        st.enforcer_reports.forget(zone_id, client_id);
        st.forget_client_ip(zone_id, client_id);
        // Invalidated first: an error below must not leave a stale active-client cache.
        st.invalidate_active_clients(zone_id);
        if let Err(e) = st.forget_client_address_state(zone_id, client_id).await {
            tracing::error!(zone = zone_id, client = client_id, error = %e, "cannot delete the persisted address state of a removed client");
        }
        Ok(())
    }

    /// Sets a dry-run switch and distributes the new control information.
    /// Master and zone only by `Admin`, client/bouncer also by `Operator`.
    pub async fn set_dry_run(
        &self,
        scope: &DryRunScope,
        enabled: bool,
        until: Option<Millis>,
        actor: &Actor,
    ) -> Result<(), AdminError> {
        let st = &self.state;
        if !matches!(scope, DryRunScope::Client { .. }) && actor.role != Role::Admin {
            return Err(AdminError::Forbidden(
                "master and zone dry-run require admin",
            ));
        }
        let now = st.now();
        if enabled && until.is_some_and(|u| u <= now) {
            return Err(AdminError::Invalid("until must be in the future".into()));
        }
        let until = if enabled { until } else { None };
        let target = match scope {
            DryRunScope::Master => "master".to_owned(),
            DryRunScope::Zone(z) => z.clone(),
            DryRunScope::Client { zone_id, client_id } => format!("{zone_id}/{client_id}"),
        };
        self.audit_intent(
            actor,
            "dry_run.set",
            target,
            serde_json::json!({ "enabled": enabled, "until": until }),
        )
        .await?;
        match scope {
            DryRunScope::Master => {
                let text = serde_json::to_string(&DryRunState { enabled, until })
                    .map_err(|e| MasterError::Invalid(e.to_string()))?;
                st.store.set_state(STATE_DRY_RUN_MASTER, &text).await?;
            }
            DryRunScope::Zone(z) => {
                st.store.set_zone_dry_run(z, enabled, until).await?;
            }
            DryRunScope::Client { zone_id, client_id } => {
                st.store
                    .set_client_dry_run(zone_id, client_id, enabled, until)
                    .await?;
            }
        }
        st.bump_control();
        Ok(())
    }

    fn check_reason(reason: &str, wide: bool) -> Result<(), AdminError> {
        if reason.len() > MAX_REASON_LEN {
            return Err(AdminError::Invalid("reason too long".into()));
        }
        if wide && reason.trim().is_empty() {
            return Err(AdminError::Invalid(
                "a reason is required for wide blocks".into(),
            ));
        }
        Ok(())
    }

    /// Checks the width of the target for the role of the actor (5.6).
    fn class_for(&self, target: &IpNet, actor: &Actor) -> Result<PrefixClass, AdminError> {
        let admin = actor.role == Role::Admin;
        Ok(check_prefix(target, &self.state.limits.prefix, admin)?)
    }

    fn check_ttl(&self, ttl: Duration, wide: bool) -> Result<(), AdminError> {
        let cfg = &self.state.cfg;
        if ttl.is_zero() {
            return Err(AdminError::Invalid("ttl is required".into()));
        }
        if ttl > cfg.manual_max_ttl {
            return Err(AdminError::Invalid("ttl exceeds the maximum".into()));
        }
        if wide && ttl > cfg.admin_wide_max_ttl {
            return Err(AdminError::Invalid(
                "ttl exceeds the maximum for wide blocks".into(),
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn manual_body(
        &self,
        zone_id: &str,
        target: &IpNet,
        action: Action,
        wide: bool,
        audit_id: i64,
        now: Millis,
        ttl: Duration,
    ) -> Result<DecisionBody, AdminError> {
        let id =
            uuid_v7(now).ok_or_else(|| MasterError::Invalid("random generator failed".into()))?;
        let body = DecisionBody {
            decision_id: id.to_vec(),
            version: 0,
            zone_id: zone_id.to_owned(),
            // Manual blocks up to /24 or /64 are divisible (TECH_STACK 5.3, 6.2, decision 45);
            // broad admin blocks never leave the master.
            shareable: action == Action::Block && !wide,
            override_class: if wide {
                OverrideClass::AdminWide.into()
            } else {
                OverrideClass::None.into()
            },
            audit_id: audit_id.to_string(),
            single_source: true,
            target: Some(net_to_ip_prefix(target)),
            action: action.into(),
            source: DecisionSource::Manual.into(),
            score: MANUAL_SCORE,
            confidence: 1.0,
            scenarios: Vec::new(),
            created_at_ms: now,
            expires_at_ms: now.saturating_add(ms(ttl)),
            strike: 0,
            origin_master_id: self.state.master_id.clone(),
            access_evidence: None,
        };
        validate_decision(&body, &self.state.limits)
            .map_err(|e| AdminError::Invalid(e.to_string()))?;
        Ok(body)
    }

    async fn require_zone(&self, zone_id: &str) -> Result<(), AdminError> {
        self.state
            .store
            .get_zone(zone_id)
            .await?
            .map(|_| ())
            .ok_or(AdminError::NotFound)
    }

    /// What a caller learns about the protected ranges of a target. Master admins
    /// (`full`) see all networks. All others only see entries of the zone allowlist
    /// (limited to the target); any other overlap (admin networks, peer endpoints,
    /// global allowlist, clients) becomes a generic entry `"protected"`.
    /// The audit log always keeps the full details.
    #[must_use]
    pub fn disclose_protected(
        &self,
        zone_id: &str,
        target: &IpNet,
        nets: &[IpNet],
        full: bool,
    ) -> Vec<String> {
        if full {
            return nets.iter().map(ToString::to_string).collect();
        }
        let target = normalize_net(*target);
        let zone_hits =
            crate::allowlist::overlapping_nets(&self.state.allow().zone_nets(zone_id), &target);
        let mut out: Vec<String> = Vec::new();
        let mut hidden = false;
        for n in nets {
            if zone_hits.contains(&normalize_net(*n)) {
                let s = n.to_string();
                if !out.contains(&s) {
                    out.push(s);
                }
            } else {
                hidden = true;
            }
        }
        if hidden {
            out.push("protected".to_owned());
        }
        out
    }

    /// Manual block (5.6). `Operator`: up to /24 or /64. `Admin`: broader only with
    /// `ADMIN_WIDE` (reason, TTL cap, floor, cap on the number).
    /// Protected ranges (allowlists, admin networks, peer endpoints, addresses of active
    /// clients of the zone) are carved out and returned.
    pub async fn add_manual_block(
        &self,
        zone_id: &str,
        target: IpNet,
        ttl: Duration,
        actor: &Actor,
        reason: &str,
    ) -> Result<ManualBlock, AdminError> {
        let st = &self.state;
        self.require_zone(zone_id).await?;
        let target = normalize_net(target);
        let class = self.class_for(&target, actor)?;
        let wide = class == PrefixClass::Wide;
        Self::check_reason(reason, wide)?;
        self.check_ttl(ttl, wide)?;

        // Carving out, store and publication run under the read side of `allowlist_lock`: a
        // never-block adjustment (write side) cannot plan in between and miss the new blocks.
        let _allow_guard = st.allowlist_lock.read().await;
        let cut_out = st.never_block_overlapping(zone_id, &target);
        let protected = st.never_block_set(zone_id);
        let parts = protected.cut_gaps_limited(&target, st.cfg.max_block_parts)?;
        if parts.is_empty() {
            return Err(AdminError::FullyProtected(cut_out));
        }
        // If the target is broad (admin block), all parts remain broad admin blocks: they
        // never leave the master, even if one part is itself narrow.
        let part_wide: Vec<bool> = parts
            .iter()
            .map(|p| {
                wide || matches!(
                    check_prefix(p, &st.limits.prefix, true),
                    Ok(PrefixClass::Wide)
                )
            })
            .collect();
        if part_wide.iter().any(|w| *w) {
            // Broad admin actions are counted (per audit entry), not the partial decisions
            // created during carving-out.
            let admin_wide = i32::from(OverrideClass::AdminWide);
            let block = i32::from(Action::Block);
            let existing: std::collections::BTreeSet<String> = st
                .store
                .active_decisions(zone_id, st.now())
                .await?
                .into_iter()
                .filter(|d| d.override_class == admin_wide && d.action == block)
                .map(|d| d.audit_id)
                .collect();
            if existing.len() >= st.cfg.max_admin_wide_blocks {
                return Err(AdminError::TooManyWideBlocks);
            }
        }

        let now = st.now();
        let audit_id = st
            .audit_checked(
                &actor.name,
                "decision.manual_block",
                Some(format!("{zone_id}/{target}")),
                serde_json::json!({
                    "role": format!("{:?}", actor.role), "source_ip": actor.source_ip.map(|i| i.to_string()),
                    "reason": reason,
                    "ttl_secs": ttl.as_secs(),
                    "wide": wide,
                    "parts": parts.len(),
                    "cut_out": cut_out.iter().map(ToString::to_string).collect::<Vec<_>>(),
                }),
            )
            .await?;
        let mut decisions = Vec::with_capacity(parts.len());
        for (part, w) in parts.iter().zip(part_wide) {
            let body = self.manual_body(zone_id, part, Action::Block, w, audit_id, now, ttl)?;
            let saved = st.store.put_decision(zone_id, body).await?;
            st.publish_upsert(zone_id, saved.clone()).await;
            decisions.push(saved);
        }
        Ok(ManualBlock {
            decisions,
            cut_out,
            audit_id,
        })
    }

    /// Allow decision with precedence; removes completely covered blocks (broader ones
    /// remain and are carved out on the receiver by the allow precedence).
    /// The same rules apply to the prefix width as for blocks.
    pub async fn add_allow(
        &self,
        zone_id: &str,
        target: IpNet,
        ttl: Duration,
        actor: &Actor,
        reason: &str,
    ) -> Result<AllowResult, AdminError> {
        let st = &self.state;
        self.require_zone(zone_id).await?;
        let target = normalize_net(target);
        let class = self.class_for(&target, actor)?;
        let wide = class == PrefixClass::Wide;
        Self::check_reason(reason, wide)?;
        self.check_ttl(ttl, wide)?;
        let now = st.now();
        let audit_id = st
            .audit_checked(
                &actor.name,
                "decision.allow",
                Some(format!("{zone_id}/{target}")),
                serde_json::json!({
                    "role": format!("{:?}", actor.role), "source_ip": actor.source_ip.map(|i| i.to_string()),
                    "reason": reason,
                    "ttl_secs": ttl.as_secs(),
                    "wide": wide,
                }),
            )
            .await?;
        let body = self.manual_body(zone_id, &target, Action::Allow, wide, audit_id, now, ttl)?;
        let saved = st.store.put_decision(zone_id, body).await?;
        st.publish_upsert(zone_id, saved.clone()).await;

        let block = i32::from(Action::Block);
        let mut removed = Vec::new();
        for d in st.store.active_decisions(zone_id, now).await? {
            if d.action != block {
                continue;
            }
            let Some(net) = d.target.as_ref().and_then(|t| ip_prefix_to_net(t).ok()) else {
                continue;
            };
            if target.contains(&net) {
                // Persist the revocation first (fail-closed), then remove.
                let revoked = st.revoke_own_decision(&d, "allow_override").await?;
                if let Some(version) = st
                    .store
                    .remove_decision(zone_id, &d.decision_id, now)
                    .await?
                {
                    st.publish_remove(zone_id, d.decision_id.clone(), version)
                        .await;
                    st.peer_decision_removed_locally(zone_id, &d.decision_id, "allow_override")
                        .await;
                    if revoked {
                        st.peers.request_forward();
                    }
                    removed.push(d.decision_id);
                }
            }
        }
        Ok(AllowResult {
            decision: saved,
            removed_blocks: removed,
            audit_id,
        })
    }

    /// Removes an active decision. `false` if it is not (or no longer) active.
    pub async fn remove_decision(
        &self,
        zone_id: &str,
        decision_id: &[u8],
        actor: &Actor,
    ) -> Result<bool, AdminError> {
        let st = &self.state;
        self.audit_intent(
            actor,
            "decision.remove",
            zone_id.to_owned(),
            serde_json::json!({ "decision_id": hex(decision_id) }),
        )
        .await?;
        let active = st
            .store
            .active_decisions(zone_id, st.now())
            .await?
            .into_iter()
            .find(|d| d.decision_id == decision_id);
        // Persist the revocation first (fail-closed), then remove.
        let revoked = match &active {
            Some(body) => st.revoke_own_decision(body, "admin_removed").await?,
            None => false,
        };
        let Some(version) = st
            .store
            .remove_decision(zone_id, decision_id, st.now())
            .await?
        else {
            return Ok(false);
        };
        st.publish_remove(zone_id, decision_id.to_vec(), version)
            .await;
        st.peer_decision_removed_locally(zone_id, decision_id, "admin_removed")
            .await;
        if revoked {
            st.peers.request_forward();
        }
        Ok(true)
    }
}

#[cfg(test)]
mod approval_race_tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    use swarmblock_core::crypto::HybridKeyPair;
    use swarmblock_core::scoring::ZonePolicy;

    use crate::clock::SystemClock;
    use crate::config::MasterConfig;
    use crate::identity::MasterIdentity;
    use crate::init::{init, open_initialized_store, open_keystore};
    use crate::store::{ClientStore, NewClient, SqliteStore, ZoneStore};

    /// Removes the temporary data directory when the test ends.
    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Master with zone `z` and one pending client `c1`, set up as in `tests/never_block_adjust.rs`.
    async fn master_with_pending_client(
    ) -> (TempDir, Arc<MasterState<SqliteStore>>, Arc<SqliteStore>) {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let tmp = TempDir(std::env::temp_dir().join(format!("swb-approval-{hex}")));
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
        let now = crate::util::now_millis();
        let state = MasterState::new(store.clone(), identity, &cfg, Arc::new(SystemClock)).unwrap();
        store
            .create_zone(
                "z",
                &serde_json::to_string(&ZonePolicy::default()).unwrap(),
                now,
            )
            .await
            .unwrap();
        store
            .add_client(&NewClient {
                zone_id: "z".into(),
                client_id: "c1".into(),
                kind: ClientKind::Client,
                hybrid_public_key: HybridKeyPair::generate().unwrap().public_key().to_bytes(),
                cert_serial: None,
                enrolled_at: now,
            })
            .await
            .unwrap();
        (tmp, state, store)
    }

    #[tokio::test]
    async fn unsuspended_client_forgets_its_address_before_the_next_approval() {
        let (_tmp, state, _store) = master_with_pending_client().await;
        let admin = Admin::new(state.clone());
        let ip: IpAddr = "45.67.89.9".parse().unwrap();
        state.note_client_ip("z", "c1", ip);
        admin
            .approve_client("z", "c1", &Actor::admin("root"))
            .await
            .unwrap();
        assert_eq!(state.confirmed_address("z", "c1"), Some(ip));
        admin
            .suspend_client("z", "c1", &Actor::admin("root"))
            .await
            .unwrap();
        admin
            .unsuspend_client("z", "c1", &Actor::admin("root"))
            .await
            .unwrap();
        assert_eq!(state.client_ip("z", "c1"), None);
        assert_eq!(state.confirmed_address("z", "c1"), None);
        // The approval after the suspension confirms no address: none was seen since.
        admin
            .approve_client("z", "c1", &Actor::admin("root"))
            .await
            .unwrap();
        assert_eq!(state.confirmed_address("z", "c1"), None);
    }

    #[tokio::test]
    async fn a_suspension_committed_while_an_approval_waits_is_not_overwritten() {
        let (_tmp, state, store) = master_with_pending_client().await;
        // Hold the lock, so that the approval waits before it reads the client's status.
        let held = state.allowlist_lock.write().await;
        let st = state.clone();
        let approval = tokio::spawn(async move {
            Admin::new(st)
                .approve_client("z", "c1", &Actor::admin("root"))
                .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        store
            .set_client_status("z", "c1", ClientStatus::Suspended)
            .await
            .unwrap();
        drop(held);
        let result = approval.await.unwrap();
        assert!(
            matches!(result, Err(AdminError::InvalidState(_))),
            "approval must fail on the suspended client"
        );
        let rec = store.get_client("z", "c1").await.unwrap().unwrap();
        assert_eq!(rec.status, ClientStatus::Suspended);
    }
}
