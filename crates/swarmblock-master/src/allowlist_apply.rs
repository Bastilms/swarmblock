//! Anpassung bestehender aktiver Block-Decisions nach einer Allowlist-Aenderung.
//!
//! Nach `PUT /allowlist` (global oder zonal) werden die aktiven Block-Decisions des
//! geaenderten Geltungsbereichs geprueft, die eine dort eingetragene Range schneiden:
//!
//! - vollstaendig in geschuetzten Netzen: zurueckgezogen (entfernt),
//! - teilweise: durch die verbleibenden Teilnetze ersetzt (wie beim manuellen Ausschneiden
//!   mit [`swarmblock_core::net::ProtectedSet::cut_gaps_limited`]); Quelle, Szenario, TTL,
//!   Ablauf und `override_class` bleiben erhalten,
//! - wuerde das Ausschneiden mehr als `max_block_parts` Teile ergeben: zurueckgezogen.
//!   Ausnahme `admin_wide`: solche Blocks werden nie wegen zu vieler Teile zurueckgezogen.
//!   `PUT /allowlist` lehnt eine Aenderung ab, die so einen Block zerteilen wuerde
//!   ([`MasterState::admin_block_fragmented_by`]); beim Start bleibt er unveraendert.
//!
//! Reihenfolge je geschnittener Decision: zuerst wird das Original entfernt. Nur wenn es
//! dabei noch aktiv war, werden die Teile gespeichert (ein zwischenzeitlich zurueckgezogener
//! oder abgelaufener Block taucht so nicht als Teil wieder auf). Scheitert das Speichern
//! eines Teils, wird es protokolliert, auditiert und im Ergebnis gezaehlt.
//!
//! Verteilt wird ueber die bestehenden Wege: Bus-Delta an die Clients und Revocation an
//! die Peers (`revoke_own_decision`). Decisions aus Peer- oder Community-Quellen werden
//! vollstaendig zurueckgezogen statt geschnitten, weil fuer ihre Peer-Eintraege
//! (Eindeutigkeit `zone, origin, remote_decision_id`) kein Ersatzeintrag angelegt werden kann.

use ipnet::IpNet;
use swarmblock_core::blocklist::{ip_prefix_to_net, net_to_ip_prefix, validate_decision};
use swarmblock_core::net::{NetError, ProtectedSet};
use swarmblock_proto::v1::{Action, DecisionBody, DecisionSource, OverrideClass};

use crate::allowlist::{overlapping_nets, Allowlists};
use crate::error::MasterError;
use crate::state::{MasterState, MasterStore};
use crate::store::Millis;
use crate::util::{hex, uuid_v7};

/// Grund fuer Revocation und Peer-Bookkeeping bei Allowlist-Anpassungen.
pub(crate) const ADJUST_REASON: &str = "allowlist_change";
/// Hoechstzahl betroffener Decisions im Audit-Detail (Rest: `truncated`).
const MAX_AUDIT_ITEMS: usize = 50;

/// Zaehlung einer Allowlist-Anpassung.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllowlistAdjustment {
    /// Zurueckgezogene Decisions (vollstaendig geschuetzt, Peer-/Community-Quelle oder
    /// zu viele Teile). Enthaelt auch `revoked_too_many_parts`.
    pub revoked: u64,
    /// Durch Teilnetze ersetzte Decisions.
    pub cut: u64,
    /// Davon zurueckgezogen, weil das Ausschneiden zu viele Teile ergaebe.
    pub revoked_too_many_parts: u64,
    /// Teile geschnittener Decisions, die nicht gespeichert werden konnten.
    pub parts_failed: u64,
    /// `admin_wide`-Blocks, die beim Anwenden unveraendert blieben, weil sie zu viele Teile
    /// ergaeben (nur ohne Vorabpruefung moeglich, also beim Start).
    pub kept_admin_wide: u64,
}

/// Geplante Aktion fuer eine Decision.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Planned {
    /// Ganz entfernen; `too_many_parts` nur fuer die Zaehlung.
    Revoke { too_many_parts: bool },
    /// Durch diese Teilnetze ersetzen.
    Cut(Vec<IpNet>),
    /// `admin_wide`-Block, der zu viele Teile ergaebe: bleibt unveraendert.
    Keep,
}

/// Eine geplante Aenderung (nur Lesezugriffe bis zur Ausfuehrung).
struct Work {
    zone: String,
    body: DecisionBody,
    plan: Planned,
}

/// Die Decision wird nicht geschnitten, sondern ganz entfernt: Peer-/Community-Quellen
/// haben Peer-Eintraege, die sich nicht auf Teilnetze uebertragen lassen.
fn must_revoke_whole(body: &DecisionBody) -> bool {
    body.source == i32::from(DecisionSource::Peer)
        || body.source == i32::from(DecisionSource::Community)
}

/// Admin-Block (`override_class = admin_wide`).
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
/// Basis for deciding whether a change needs a new version.
fn effective_nets(allow: &Allowlists, zone_id: &str) -> Vec<IpNet> {
    let mut nets = allow.global_nets();
    nets.extend(allow.zone_nets(zone_id));
    nets.sort();
    nets.dedup();
    nets
}

/// Fingerprint (BLAKE3, hex) of an effective allowlist, compared at startup.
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
    /// Passt nach einer Allowlist-Aenderung die aktiven Block-Decisions des Geltungsbereichs
    /// an (`zone = None`: global, alle Zonen; sonst nur diese Zone).
    ///
    /// Ablauf: zuerst wird nur geplant, dann genau ein Audit-Eintrag mit den Zaehlungen und
    /// den betroffenen Decisions geschrieben (fail-closed: schlaegt er fehl, wird nichts
    /// veraendert), dann ausgefuehrt. Ohne betroffene Decisions entsteht kein Audit-Eintrag.
    ///
    /// Aufrufer, die eine Allowlist-Aenderung speichern, muessen dies unter
    /// `allowlist_lock` tun.
    pub async fn apply_allowlist_change(
        &self,
        zone: Option<&str>,
        actor: &str,
    ) -> Result<AllowlistAdjustment, MasterError> {
        let allow: Allowlists = (*self.allow()).clone();
        let work = self.plan_adjustments(zone, &allow).await?;
        let mut adjustment = count(&work);
        if work.is_empty() {
            return Ok(adjustment);
        }

        let total = work.len();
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
        self.audit_checked(
            actor,
            "allowlist.adjust_decisions",
            Some(zone.map_or_else(|| "master".to_owned(), ToOwned::to_owned)),
            serde_json::json!({
                "revoked": adjustment.revoked,
                "cut": adjustment.cut,
                "revoked_too_many_parts": adjustment.revoked_too_many_parts,
                "kept_admin_wide": adjustment.kept_admin_wide,
                "affected": affected,
                "truncated": total > MAX_AUDIT_ITEMS,
                "result": "intended",
            }),
        )
        .await?;

        let now = self.now();
        for w in work {
            match w.plan {
                Planned::Keep => {
                    tracing::error!(zone = %w.zone, "admin_wide block would be split into too many parts; left unchanged");
                }
                Planned::Revoke { .. } => {
                    self.retire_adjusted(&w.zone, &w.body).await?;
                }
                Planned::Cut(parts) => {
                    // Erst das Original entfernen; Teile nur, wenn es noch aktiv war.
                    if !self.retire_adjusted(&w.zone, &w.body).await? {
                        continue;
                    }
                    for part in parts {
                        if let Err(e) = self.store_cut_part(&w.zone, &w.body, part, now).await {
                            adjustment.parts_failed += 1;
                            tracing::error!(error = %e, zone = %w.zone, "storing a part of an adjusted allowlist block failed");
                            self.audit(
                                actor,
                                "allowlist.adjust_part_failed",
                                Some(hex(&w.body.decision_id)),
                                serde_json::json!({
                                    "zone": w.zone,
                                    "target": part.to_string(),
                                    "error": e.to_string(),
                                }),
                            )
                            .await;
                        }
                    }
                }
            }
        }
        Ok(adjustment)
    }

    /// Assigns a new version to every zone whose effective allowlist changed compared to
    /// `before`, and stores that zone's fingerprint. `zone = None` is a global change and
    /// affects all zones. Without a real change nothing happens. Returns the zones that
    /// got a new version.
    ///
    /// Callers hold `allowlist_lock` (write side) and call this after the new list is
    /// persisted and replaced in memory, before the signal goes to the streams.
    pub async fn bump_allowlist_versions(
        &self,
        before: &Allowlists,
        zone: Option<&str>,
    ) -> Result<Vec<String>, MasterError> {
        let after = (*self.allow()).clone();
        let zones: Vec<String> = match zone {
            Some(z) => vec![z.to_owned()],
            None => self
                .store
                .list_zones()
                .await?
                .into_iter()
                .map(|z| z.zone_id)
                .collect(),
        };
        let mut bumped = Vec::new();
        for z in zones {
            if effective_nets(before, &z) != effective_nets(&after, &z) {
                self.bump_zone_allowlist(&z).await?;
                bumped.push(z);
            }
        }
        Ok(bumped)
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

    /// Startup check called from `restore_runtime` (under the write lock): if a zone's
    /// effective allowlist differs from the fingerprint stored at the last start (for
    /// example the config file changed), or no fingerprint exists yet (first start), the
    /// zone's version is bumped. Otherwise it stays unchanged.
    pub(crate) async fn bump_allowlists_changed_since_start(&self) -> Result<(), MasterError> {
        for zone in self.store.list_zones().await? {
            let zone_id = zone.zone_id;
            let hash = allowlist_hash(&effective_nets(&self.allow(), &zone_id));
            let stored = self.store.get_state(&allowlist_hash_key(&zone_id)).await?;
            if stored.as_deref() != Some(hash.as_str()) {
                self.bump_zone_allowlist(&zone_id).await?;
            }
        }
        Ok(())
    }

    /// Plant die Anpassung fuer `zone` (oder global) gegen die angegebene Allowlist, ohne
    /// etwas zu aendern. `allow` muss nicht die installierte Liste sein.
    async fn plan_adjustments(
        &self,
        zone: Option<&str>,
        allow: &Allowlists,
    ) -> Result<Vec<Work>, MasterError> {
        let zones: Vec<String> = match zone {
            Some(z) => vec![z.to_owned()],
            None => self
                .store
                .list_zones()
                .await?
                .into_iter()
                .map(|z| z.zone_id)
                .collect(),
        };
        let now = self.now();
        let mut work = Vec::new();
        for zone_id in &zones {
            let scope_nets = match zone {
                Some(_) => allow.zone_nets(zone_id),
                None => allow.global_nets(),
            };
            if scope_nets.is_empty() {
                continue;
            }
            let protected = allow.protected_set(zone_id);
            for body in self.store.active_decisions(zone_id, now).await? {
                if body.action != i32::from(Action::Block) {
                    continue;
                }
                let Some(net) = body.target.as_ref().and_then(|t| ip_prefix_to_net(t).ok()) else {
                    continue;
                };
                if overlapping_nets(&scope_nets, &net).is_empty() {
                    continue;
                }
                let mut plan = plan_for(&body, &net, &protected, self.cfg.max_block_parts)?;
                // `admin_wide` wird nie wegen zu vieler Teile zurueckgezogen.
                if is_admin_wide(&body)
                    && matches!(
                        plan,
                        Planned::Revoke {
                            too_many_parts: true
                        }
                    )
                {
                    plan = Planned::Keep;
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

    /// Liefert die Decision-ID eines `admin_wide`-Blocks, den die Allowlist `allow` (fuer
    /// `zone`, sonst global) zu stark zerteilen wuerde. Aendert nichts.
    pub(crate) async fn admin_block_fragmented_by(
        &self,
        zone: Option<&str>,
        allow: &Allowlists,
    ) -> Result<Option<Vec<u8>>, MasterError> {
        let work = self.plan_adjustments(zone, allow).await?;
        Ok(work
            .into_iter()
            .find(|w| matches!(w.plan, Planned::Keep))
            .map(|w| w.body.decision_id))
    }

    /// Entfernt eine Decision, die durch die Allowlist-Aenderung ersetzt oder zurueckgezogen
    /// wird, und verteilt die Entfernung und die Revocation. Liefert `false`, wenn sie nicht
    /// (mehr) aktiv war; dann war sie bereits zurueckgezogen oder abgelaufen.
    async fn retire_adjusted(&self, zone: &str, body: &DecisionBody) -> Result<bool, MasterError> {
        let Some(version) = self
            .store
            .remove_decision(zone, &body.decision_id, self.now())
            .await?
        else {
            return Ok(false);
        };
        self.publish_remove(zone, body.decision_id.clone(), version)
            .await;
        self.peer_decision_removed_locally(zone, &body.decision_id, ADJUST_REASON)
            .await;
        if self.revoke_own_decision(body, ADJUST_REASON).await? {
            self.peers.request_forward();
        }
        Ok(true)
    }

    /// Speichert ein Teilnetz als neue Decision.
    async fn store_cut_part(
        &self,
        zone: &str,
        src: &DecisionBody,
        part: IpNet,
        now: Millis,
    ) -> Result<(), MasterError> {
        let id =
            uuid_v7(now).ok_or_else(|| MasterError::Invalid("random generator failed".into()))?;
        let body = replacement(src, part, id);
        validate_decision(&body, &self.limits).map_err(|e| MasterError::Invalid(e.to_string()))?;
        let saved = self.store.put_decision(zone, body).await?;
        self.publish_upsert(zone, saved).await;
        Ok(())
    }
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
    match protected.cut_gaps_limited(net, max_parts) {
        Ok(parts) if parts.is_empty() => Ok(Planned::Revoke {
            too_many_parts: false,
        }),
        Ok(parts) => Ok(Planned::Cut(parts)),
        Err(NetError::TooManyParts { .. }) => Ok(Planned::Revoke {
            too_many_parts: true,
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
