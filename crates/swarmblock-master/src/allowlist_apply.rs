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
//!
//! Verteilt wird ueber die bestehenden Wege: Bus-Delta an die Clients und Revocation an
//! die Peers (`revoke_own_decision`). Decisions aus Peer- oder Community-Quellen werden
//! vollstaendig zurueckgezogen statt geschnitten, weil fuer ihre Peer-Eintraege
//! (Eindeutigkeit `zone, origin, remote_decision_id`) kein Ersatzeintrag angelegt werden kann.

use ipnet::IpNet;
use swarmblock_core::blocklist::{ip_prefix_to_net, net_to_ip_prefix, validate_decision};
use swarmblock_core::net::{NetError, ProtectedSet};
use swarmblock_proto::v1::{Action, DecisionBody, DecisionSource};

use crate::allowlist::overlapping_nets;
use crate::error::MasterError;
use crate::state::{MasterState, MasterStore};
use crate::util::uuid_v7;

/// Grund fuer Revocation und Peer-Bookkeeping bei Allowlist-Anpassungen.
const ADJUST_REASON: &str = "allowlist_change";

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
}

/// Geplante Aktion fuer eine Decision.
enum Planned {
    /// Ganz entfernen; `too_many_parts` nur fuer die Zaehlung.
    Revoke { too_many_parts: bool },
    /// Durch diese Teilnetze ersetzen.
    Cut(Vec<IpNet>),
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

fn replacement(src: &DecisionBody, part: IpNet, decision_id: [u8; 16]) -> DecisionBody {
    let mut body = src.clone();
    body.decision_id = decision_id.to_vec();
    body.version = 0;
    body.target = Some(net_to_ip_prefix(&part));
    body
}

impl<S: MasterStore> MasterState<S> {
    /// Passt nach einer Allowlist-Aenderung die aktiven Block-Decisions des Geltungsbereichs
    /// an (`zone = None`: global, alle Zonen; sonst nur diese Zone).
    ///
    /// Ablauf: zuerst wird nur geplant, dann genau ein Audit-Eintrag mit den Zaehlungen
    /// geschrieben (fail-closed: schlaegt er fehl, wird nichts veraendert), dann
    /// ausgefuehrt. Ohne betroffene Decisions entsteht kein Audit-Eintrag.
    pub async fn apply_allowlist_change(
        &self,
        zone: Option<&str>,
        actor: &str,
    ) -> Result<AllowlistAdjustment, MasterError> {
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
            let (scope_nets, protected) = {
                let allow = self.allow();
                let scope = match zone {
                    Some(_) => allow.zone_nets(zone_id),
                    None => allow.global_nets(),
                };
                (scope, allow.protected_set(zone_id))
            };
            if scope_nets.is_empty() {
                continue;
            }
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
                let plan = plan_for(&body, &net, &protected, self.cfg.max_block_parts)?;
                work.push(Work {
                    zone: zone_id.clone(),
                    body,
                    plan,
                });
            }
        }
        let adjustment = count(&work);
        if work.is_empty() {
            return Ok(adjustment);
        }

        self.audit_checked(
            actor,
            "allowlist.adjust_decisions",
            Some(zone.map_or_else(|| "master".to_owned(), ToOwned::to_owned)),
            serde_json::json!({
                "revoked": adjustment.revoked,
                "cut": adjustment.cut,
                "revoked_too_many_parts": adjustment.revoked_too_many_parts,
                "result": "intended",
            }),
        )
        .await?;

        for w in work {
            match w.plan {
                Planned::Revoke { .. } => {
                    let shared = self.revoke_own_decision(&w.body, ADJUST_REASON).await?;
                    self.remove_adjusted(&w.zone, &w.body, shared).await?;
                }
                Planned::Cut(parts) => {
                    let shared = self.revoke_own_decision(&w.body, ADJUST_REASON).await?;
                    for part in parts {
                        let id = uuid_v7(now).ok_or_else(|| {
                            MasterError::Invalid("random generator failed".into())
                        })?;
                        let body = replacement(&w.body, part, id);
                        validate_decision(&body, &self.limits)
                            .map_err(|e| MasterError::Invalid(e.to_string()))?;
                        let saved = self.store.put_decision(&w.zone, body).await?;
                        self.publish_upsert(&w.zone, saved).await;
                    }
                    self.remove_adjusted(&w.zone, &w.body, shared).await?;
                }
            }
        }
        Ok(adjustment)
    }

    /// Entfernt eine ersetzte oder zurueckgezogene Decision (nach der Revocation).
    async fn remove_adjusted(
        &self,
        zone: &str,
        body: &DecisionBody,
        shared: bool,
    ) -> Result<(), MasterError> {
        let Some(version) = self
            .store
            .remove_decision(zone, &body.decision_id, self.now())
            .await?
        else {
            return Ok(());
        };
        self.publish_remove(zone, body.decision_id.clone(), version)
            .await;
        self.peer_decision_removed_locally(zone, &body.decision_id, ADJUST_REASON)
            .await;
        if shared {
            self.peers.request_forward();
        }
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
        }
    }
    out
}
