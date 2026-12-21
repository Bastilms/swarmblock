//! Verwaltungsfunktionen als Bibliotheks-API (spaeter von REST/CLI genutzt).
//!
//! Jede Aktion schreibt einen Audit-Eintrag. Rollen: `Operator` und `Admin`;
//! die Zonenzuordnung der Rollen prueft die aufrufende Schicht.

use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use swarmblock_core::blocklist::{ip_prefix_to_net, net_to_ip_prefix, validate_decision};
use swarmblock_core::net::{check_prefix, normalize_net, NetError, PrefixClass};
use swarmblock_proto::v1::{Action, DecisionBody, DecisionSource, OverrideClass};

use crate::error::MasterError;
use crate::state::{DryRunState, MasterState, MasterStore, STATE_DRY_RUN_MASTER};
use crate::store::{ClientKind, ClientStatus, Millis, RevocationKind, StoreError};
use crate::util::{hex, uuid_v7};

/// Score manueller Decisions (hoch, damit sie bei Verdraengung zuletzt entfallen).
pub const MANUAL_SCORE: f32 = 1_000.0;
/// Maximale Laenge der Begruendung.
const MAX_REASON_LEN: usize = 500;

/// Rolle des Handelnden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Operator.
    Operator,
    /// Administrator.
    Admin,
}

/// Handelnder (fuer Rollenpruefung und Audit).
#[derive(Debug, Clone)]
pub struct Actor {
    /// Name/ID im Audit-Log.
    pub name: String,
    /// Rolle.
    pub role: Role,
    /// Echte Client-IP der Anfrage (Admin-API), fuer das Audit-Log.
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

/// Geltungsbereich eines Dry-Run-Schalters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DryRunScope {
    /// Master-global.
    Master,
    /// Zone.
    Zone(String),
    /// Client oder Bouncer.
    Client {
        /// Zone.
        zone_id: String,
        /// Client- oder Bouncer-ID.
        client_id: String,
    },
}

/// Fehler der Verwaltungsfunktionen.
#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    /// Zone, Client oder Decision unbekannt.
    #[error("not found")]
    NotFound,
    /// Zustand erlaubt die Aktion nicht.
    #[error("invalid state: {0}")]
    InvalidState(&'static str),
    /// Rolle reicht nicht.
    #[error("forbidden: {0}")]
    Forbidden(&'static str),
    /// Ungueltige Eingabe.
    #[error("invalid input: {0}")]
    Invalid(String),
    /// Praefix verletzt die Grenzen.
    #[error("prefix rejected: {0}")]
    Prefix(#[from] NetError),
    /// Das Ziel liegt vollstaendig in geschuetzten Netzen.
    #[error("target is fully covered by protected networks")]
    FullyProtected(Vec<IpNet>),
    /// Obergrenze fuer breite Admin-Blocks erreicht.
    #[error("limit of wide admin blocks reached")]
    TooManyWideBlocks,
    /// Interner Fehler.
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

/// Ergebnis von [`Admin::add_manual_block`].
#[derive(Debug, Clone)]
pub struct ManualBlock {
    /// Angelegte Decisions (mehr als eine, wenn geschuetzte Bereiche ausgeschnitten wurden).
    pub decisions: Vec<DecisionBody>,
    /// Ausgeschnittene (durch Allowlists geschuetzte) Bereiche.
    pub cut_out: Vec<IpNet>,
    /// ID des Audit-Eintrags (`audit_id` der Decisions).
    pub audit_id: i64,
}

/// Ergebnis von [`Admin::add_allow`].
#[derive(Debug, Clone)]
pub struct AllowResult {
    /// Die Allow-Decision.
    pub decision: DecisionBody,
    /// IDs der entfernten Block-Decisions, die vollstaendig ueberdeckt waren.
    pub removed_blocks: Vec<Vec<u8>>,
    /// ID des Audit-Eintrags.
    pub audit_id: i64,
}

/// Verwaltungs-API.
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
    /// Verwaltung auf dem gemeinsamen Zustand.
    #[must_use]
    pub fn new(state: Arc<MasterState<S>>) -> Self {
        Self { state }
    }

    /// Schreibt den Audit-Eintrag fuer eine Aktion VOR ihrer Ausfuehrung
    /// (`result: "intended"`). Scheitert das Schreiben, wird die Aktion nicht
    /// ausgefuehrt (fail-closed).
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

    /// Gibt einen `pending` Teilnehmer frei (`active`).
    pub async fn approve_client(
        &self,
        zone_id: &str,
        client_id: &str,
        actor: &Actor,
    ) -> Result<(), AdminError> {
        let st = &self.state;
        let rec = st
            .store
            .get_client(zone_id, client_id)
            .await?
            .ok_or(AdminError::NotFound)?;
        if rec.status != ClientStatus::Pending {
            return Err(AdminError::InvalidState("client is not pending"));
        }
        self.audit_intent(
            actor,
            "client.approve",
            format!("{zone_id}/{client_id}"),
            serde_json::json!({}),
        )
        .await?;
        if rec.kind == ClientKind::Client && rec.trust <= 0.0 {
            let initial = st.zone_policy(zone_id).await?.trust.initial_trust;
            st.store
                .set_client_trust(zone_id, client_id, initial)
                .await?;
        }
        st.store
            .set_client_status(zone_id, client_id, ClientStatus::Active)
            .await?;
        st.set_client_active(zone_id, client_id, true);
        st.invalidate_active_clients(zone_id);
        Ok(())
    }

    /// Sperrt einen Teilnehmer und beendet seine laufenden Streams.
    pub async fn suspend_client(
        &self,
        zone_id: &str,
        client_id: &str,
        actor: &Actor,
    ) -> Result<(), AdminError> {
        let st = &self.state;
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
        st.invalidate_active_clients(zone_id);
        Ok(())
    }

    /// Entfernt einen Teilnehmer: Seriennummer und Key-ID auf die Sperrliste,
    /// Datensatz loeschen, laufende Streams beenden.
    pub async fn remove_client(
        &self,
        zone_id: &str,
        client_id: &str,
        actor: &Actor,
    ) -> Result<(), AdminError> {
        let st = &self.state;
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
        st.forget_client_ip(zone_id, client_id);
        st.invalidate_active_clients(zone_id);
        Ok(())
    }

    /// Setzt einen Dry-Run-Schalter und verteilt die neue Steuerinformation.
    /// Master und Zone nur durch `Admin`, Client/Bouncer auch durch `Operator`.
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

    /// Breite des Ziels fuer die Rolle des Handelnden pruefen (5.6).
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
            // Manuelle Blocks bis /24 bzw. /64 sind teilbar (TECH_STACK 5.3, 6.2, Entscheidung 45);
            // breite Admin-Blocks verlassen den Master nie.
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

    /// Was ein Aufrufer ueber geschuetzte Bereiche eines Ziels erfaehrt. Master-Admins
    /// (`full`) sehen alle Netze. Alle uebrigen sehen nur Eintraege der Zonen-Allowlist
    /// (auf das Ziel begrenzt); jede andere Ueberschneidung (Admin-Netze, Peer-Endpunkte,
    /// globale Allowlist, Clients) wird zu einem generischen Eintrag `"protected"`.
    /// Das Audit-Log behaelt immer die vollen Angaben.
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

    /// Manueller Block (5.6). `Operator`: bis /24 bzw. /64. `Admin`: breiter nur als
    /// `ADMIN_WIDE` (Begruendung, TTL-Deckel, Untergrenze, Obergrenze der Anzahl).
    /// Geschuetzte Bereiche (Allowlists, Admin-Netze, Peer-Endpunkte, Adressen aktiver
    /// Clients der Zone) werden ausgeschnitten und zurueckgegeben.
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

        let cut_out = st.never_block_overlapping(zone_id, &target);
        let protected = st.never_block_set(zone_id);
        let parts = protected.cut_gaps_limited(&target, st.cfg.max_block_parts)?;
        if parts.is_empty() {
            return Err(AdminError::FullyProtected(cut_out));
        }
        // Ist das Ziel breit (Admin-Block), bleiben alle Teile breite Admin-Blocks: sie
        // verlassen den Master nie, auch wenn ein Teil selbst schmal ist.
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
            // Gezaehlt werden breite Admin-Aktionen (je Audit-Eintrag), nicht die
            // beim Ausschneiden entstehenden Teil-Decisions.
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

    /// Allow-Decision mit Vorrang; entfernt vollstaendig ueberdeckte Blocks (breitere
    /// bleiben bestehen und werden beim Empfaenger durch den Allow-Vorrang ausgeschnitten).
    /// Fuer die Praefixbreite gelten dieselben Regeln wie bei Blocks.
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
                // Revocation zuerst persistieren (fail-closed), dann entfernen.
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

    /// Entfernt eine aktive Decision. `false`, wenn sie nicht (mehr) aktiv ist.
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
        // Revocation zuerst persistieren (fail-closed), dann entfernen.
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
