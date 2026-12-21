//! Ruecknahme von Decisions an Peers (TECH_STACK 3 "Revocation", 5.6).
//!
//! # Nachricht
//!
//! `DecisionRevocation` (decision_id, version, origin_master_id, Zeitpunkt, Grund),
//! **vom Ursprungs-Master** signiert (`CTX_DECISION_REVOCATION`, ein eigener Kontext;
//! `CTX_REVOCATION` bleibt dem Widerruf von Zertifikaten/Schluesseln vorbehalten) und
//! als `PeerEnvelope.revocation` transportiert. Nur der Ursprung darf widerrufen:
//! Weiterleiter haengen keine Hops an, sondern reichen die `Signed` unveraendert
//! weiter; der Empfaenger loest den Schluessel ueber das Schluesselverzeichnis auf und
//! verlangt `origin_master_id == aufgeloeste Identitaet`.
//!
//! # Ausgang
//!
//! Wird eine eigene, teilbare lokale oder manuelle Block-Decision vorzeitig entfernt (Admin-Remove,
//! Allow-Override, Allowlist-Anpassung), wird die Revocation signiert und in `peer_revocations`
//! persistiert (bis zum urspruenglichen Ablauf der Decision) - **vor** dem Entfernen
//! (fail-closed: scheitert das, bleibt die Decision bestehen und der Admin erhaelt
//! einen Fehler, Audit `peer.revocation_failed`). Der Abgleich sendet sie an alle
//! verbundenen, sendeberechtigten Peers, deren `forward_policy` die Decision
//! zugelassen haette (Score/Szenarien), und wiederholt sie je neuer Session
//! (idempotent). Ob ein Peer die Decision tatsaechlich erhielt, wird nicht
//! persistiert; Empfaenger ignorieren unbekannte Revocations.
//!
//! # Weiterleitung
//!
//! Wurde eine uebernommene (durchgesetzte) fremde Decision widerrufen, wird die
//! Revocation unveraendert an Peers weitergegeben, die `only_local = false` haben und
//! nicht zur Kette der Decision gehoeren (Absender, Beteiligte, Hops, Ursprung).
//!
//! # Eingang
//!
//! Signatur und Identitaet pruefen, dann alle aktiven Peer-Decisions desselben
//! Ursprungs mit gleicher `decision_id` **und** `version` zurueckziehen (Delta-Remove an
//! die Clients, Beitrag aus dem Quorum entfernen, Grund `revoked` verhindert
//! erneute Uebernahme). Unbekannte Decisions werden gezaehlt; die verifizierte
//! Revocation wird dennoch als Tombstone `(origin, decision_id, version)` bis
//! `peer.revocation_tombstone_ttl` (Standard 48 h, je Absender hoechstens 10.000)
//! gemerkt: Trifft die Decision spaeter ein, wird sie mit `revoked` abgelehnt.

use std::collections::BTreeSet;

use prost::Message;
use swarmblock_core::provenance::{sign_revocation, verify_revocation, ProvenanceError};
use swarmblock_proto::v1::{
    Action, Decision, DecisionBody, DecisionRevocation, DecisionSource, HopStatement,
    OverrideClass, Signed,
};

use super::directory::KeyDirectory;
use super::forward::wire_body;
use super::receive::PeerBody;
use super::{ForwardPolicy, SendError};
use crate::error::MasterError;
use crate::state::{MasterState, MasterStore};
use crate::store::{
    NewPeerRevocation, NewRevocationTombstone, PeerDecisionRecord, PeerRevocationRecord,
    ReceiveMode,
};
use crate::util::hex;

/// Hoechstzahl Tombstones je direktem Absender (aelteste werden verdraengt).
const MAX_TOMBSTONES_PER_SOURCE: u64 = 10_000;

fn revoke_key(id: i64) -> String {
    format!("r:{id}")
}

impl<S: MasterStore> MasterState<S> {
    /// Eine eigene Decision wird vorzeitig entfernt (Aufruf **vor** dem Entfernen):
    /// war sie teilbar (also an Peers gesendet worden), wird die Revocation signiert
    /// und persistiert. Liefert `true`, wenn eine neue Revocation angelegt wurde.
    ///
    /// Fail-closed: Scheitern Signatur oder Persistenz, wird `peer.revocation_failed`
    /// auditiert (und als Fehler protokolliert) und der Fehler gemeldet; der Aufrufer
    /// bricht dann das Entfernen ab, statt eine unwiderrufene Decision bei den Peers
    /// zurueckzulassen. Die Persistenz nutzt dieselbe Datenbank wie das Entfernen -
    /// ein Fehler hier waere dort ebenfalls aufgetreten. Scheitert das anschliessende
    /// Entfernen, bleibt die (vom Admin bereits auditierte) Revocation bestehen: Die
    /// Absicht der Ruecknahme gilt, der Admin wiederholt die Aktion.
    ///
    /// Eigene lokale und manuelle Blocks (`shareable`, nicht `admin_wide`) werden in
    /// derselben Form zurueckgezogen, in der sie gesendet wurden (`forward::wire_body`);
    /// alle anderen Decisions sind ein No-op. Der Aufrufer uebergibt die lokal gespeicherte Decision.
    pub(crate) async fn revoke_own_decision(
        &self,
        body: &DecisionBody,
        reason: &str,
    ) -> Result<bool, MasterError> {
        let own = body.source == i32::from(DecisionSource::Local)
            || body.source == i32::from(DecisionSource::Manual);
        if !own
            || body.action != i32::from(Action::Block)
            || body.override_class != i32::from(OverrideClass::None)
            || !body.shareable
            || body.target.is_none()
        {
            return Ok(false);
        }
        let wire = wire_body(body, &self.master_id);
        match self.store_own_revocation(&wire, reason).await {
            Ok(created) => Ok(created),
            Err(e) => {
                tracing::error!(error = %e, "ALARM: creating peer revocation failed");
                self.audit(
                    "system",
                    "peer.revocation_failed",
                    Some(hex(&body.decision_id)),
                    serde_json::json!({ "zone": body.zone_id, "error": e.to_string() }),
                )
                .await;
                Err(e)
            }
        }
    }

    pub(super) async fn store_own_revocation(
        &self,
        body: &DecisionBody,
        reason: &str,
    ) -> Result<bool, MasterError> {
        let now = self.now();
        let mut reason = reason.to_owned();
        reason.truncate(swarmblock_core::provenance::MAX_REVOCATION_REASON_CHARS);
        let rev = DecisionRevocation {
            origin_decision_id: body.decision_id.clone(),
            // An Peers gesendete Origin-Bodies tragen `version = 0`.
            version: 0,
            origin_master_id: self.master_id.clone(),
            revoked_at_ms: now,
            reason,
        };
        let signed = sign_revocation(&self.identity.signing_key, &rev)
            .map_err(|e| MasterError::Invalid(format!("signing revocation failed: {e}")))?;
        let row = NewPeerRevocation {
            origin_master_id: self.master_id.clone(),
            remote_decision_id: body.decision_id.clone(),
            version: 0,
            received_from: None,
            revoked_at: now,
            expires_at: body.expires_at_ms,
            signed: signed.encode_to_vec(),
            body: body.encode_to_vec(),
            exclude: Vec::new(),
        };
        let created = self.store.add_peer_revocation(&row).await?;
        if created {
            self.audit(
                "system",
                "peer.revocation_created",
                Some(hex(&body.decision_id)),
                serde_json::json!({ "zone": body.zone_id }),
            )
            .await;
        }
        Ok(created)
    }

    /// Steht zu `(origin, decision_id, version)` ein Revocation-Tombstone?
    pub(super) async fn is_revoked_tombstone(
        &self,
        origin: &str,
        body: &DecisionBody,
        now: crate::store::Millis,
    ) -> Result<bool, &'static str> {
        self.store
            .has_revocation_tombstone(origin, &body.decision_id, body.version, now)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "revocation tombstone lookup failed");
                "internal"
            })
    }

    /// Bewertet eine eingehende Revocation (Ergebnis-Label: `revoked`, `unknown`
    /// oder Ablehnungsgrund).
    pub async fn handle_peer_revocation(
        &self,
        dir: &dyn KeyDirectory,
        peer_id: &str,
        signed: Signed,
    ) -> &'static str {
        let label = match self.evaluate_peer_revocation(dir, peer_id, signed).await {
            Ok(l) | Err(l) => l,
        };
        self.peers.count_decision(peer_id, label);
        label
    }

    async fn evaluate_peer_revocation(
        &self,
        dir: &dyn KeyDirectory,
        peer_id: &str,
        signed: Signed,
    ) -> Result<&'static str, &'static str> {
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, "peer revocation processing failed");
            "internal"
        };
        let sender = self
            .peers
            .registry
            .get(peer_id)
            .filter(|p| p.enabled)
            .ok_or("peer_removed")?;
        if sender.receive_mode == ReceiveMode::Off {
            return Err("receive_mode_none");
        }
        // Billig vor der Signaturpruefung: Struktur und Schleifenschutz.
        let claimed =
            DecisionRevocation::decode(signed.payload.as_slice()).map_err(|_| "bad_revocation")?;
        if claimed.origin_master_id == self.master_id {
            return Err("loop");
        }
        let rev = verify_revocation(&signed, |kid| {
            dir.resolve(kid).map(|e| (e.public_key, e.master_id))
        })
        .map_err(|e| match e {
            ProvenanceError::UnknownKey(_) => "unknown_origin",
            _ => "bad_revocation",
        });
        let rev = match rev {
            Ok(r) => r,
            Err(label) => {
                if label == "bad_revocation" {
                    self.peers
                        .alarm(
                            self.store.as_ref(),
                            peer_id,
                            "revocation_invalid",
                            serde_json::json!({ "claimed_origin": claimed.origin_master_id }),
                        )
                        .await;
                }
                return Err(label);
            }
        };
        // Vom Access-Master nur Revocations des gepinnten Community-Masters.
        if self
            .access_peer_origin(&sender)?
            .is_some_and(|o| rev.origin_master_id != o)
        {
            return Err("not_community_origin");
        }
        let now = self.now();
        let tolerance =
            i64::try_from(self.peers.cfg.clock_skew_tolerance.as_millis()).unwrap_or(i64::MAX);
        if rev.revoked_at_ms > now.saturating_add(tolerance) {
            return Err("invalid");
        }
        // Tombstone (nur aus verifizierter Revocation): trifft die Decision erst spaeter
        // ein - auch ueber einen anderen Pfad -, wird sie abgelehnt.
        let ttl =
            i64::try_from(self.peers.cfg.revocation_tombstone_ttl.as_millis()).unwrap_or(i64::MAX);
        self.store
            .add_revocation_tombstone(
                &NewRevocationTombstone {
                    origin_master_id: rev.origin_master_id.clone(),
                    remote_decision_id: rev.origin_decision_id.clone(),
                    version: rev.version,
                    source_peer_id: peer_id.to_owned(),
                    revoked_at: rev.revoked_at_ms,
                    expires_at: now.saturating_add(ttl),
                },
                MAX_TOMBSTONES_PER_SOURCE,
            )
            .await
            .map_err(|e| internal(&e))?;
        // Das Lock dient als Barriere gegen eine laufende Uebernahme derselben
        // Decision (sie prueft den Tombstone unter dem Lock); die Suche ist indexiert
        // und das Lock daher nur kurz belegt.
        let _guard = self.decide_lock.lock().await;
        let rows: Vec<PeerDecisionRecord> = self
            .store
            .active_peer_decisions_by_remote(&rev.origin_master_id, &rev.origin_decision_id, now)
            .await
            .map_err(|e| internal(&e))?;
        let quorum_removed = self.peers.quorum().remove_decision(
            &rev.origin_master_id,
            &rev.origin_decision_id,
            rev.version,
        ) + self.peers.community_quorum().remove_decision(
            &rev.origin_master_id,
            &rev.origin_decision_id,
            rev.version,
        );
        let mut revoked = 0usize;
        let mut exclude: BTreeSet<String> = BTreeSet::new();
        let mut forward_body: Option<Vec<u8>> = None;
        let mut expires = 0;
        let mut enforced = false;
        for r in &rows {
            let body = DecisionBody::decode(r.body.as_slice()).ok();
            if !matches!(&body, Some(b) if b.version == rev.version) {
                continue;
            }
            if !self
                .store
                .mark_peer_decision_removed(r.id, now, "revoked")
                .await
                .map_err(|e| internal(&e))?
            {
                continue;
            }
            revoked += 1;
            if let Some(id) = &r.local_decision_id {
                if let Some(version) = self
                    .store
                    .remove_decision(&r.zone_id, id, now)
                    .await
                    .map_err(|e| internal(&e))?
                {
                    self.publish_remove(&r.zone_id, id.clone(), version).await;
                }
            }
            if r.enforced {
                enforced = true;
                exclude.extend(r.contributors.iter().cloned());
                exclude.insert(r.peer_id.clone());
                exclude.insert(r.origin_master_id.clone());
                if let Ok(dec) = Decision::decode(r.foreign_decision.as_slice()) {
                    for h in &dec.provenance {
                        if let Some(st) = h
                            .signature
                            .as_ref()
                            .and_then(|s| HopStatement::decode(s.payload.as_slice()).ok())
                        {
                            exclude.insert(st.master_id);
                        }
                    }
                    if let Some(ob) = dec
                        .origin
                        .as_ref()
                        .and_then(|o| DecisionBody::decode(o.payload.as_slice()).ok())
                    {
                        expires = expires.max(ob.expires_at_ms);
                    }
                }
                expires = expires.max(r.expires_at);
                forward_body.get_or_insert_with(|| r.body.clone());
            }
        }
        if revoked == 0 && quorum_removed == 0 {
            return Ok("unknown");
        }
        if revoked > 0 {
            self.audit(
                "system",
                "peer.decision_revoked",
                Some(hex(&rev.origin_decision_id)),
                serde_json::json!({
                    "origin": rev.origin_master_id,
                    "via": peer_id,
                    "removed": revoked,
                    "reason": rev.reason,
                }),
            )
            .await;
        }
        if enforced {
            // Zur Weitergabe vormerken (unveraenderte Origin-Signatur).
            let row = NewPeerRevocation {
                origin_master_id: rev.origin_master_id.clone(),
                remote_decision_id: rev.origin_decision_id.clone(),
                version: rev.version,
                received_from: Some(peer_id.to_owned()),
                revoked_at: rev.revoked_at_ms,
                expires_at: expires,
                signed: signed.encode_to_vec(),
                body: forward_body.unwrap_or_default(),
                exclude: exclude.into_iter().collect(),
            };
            if self
                .store
                .add_peer_revocation(&row)
                .await
                .map_err(|e| internal(&e))?
            {
                self.peers.request_forward();
            }
        }
        Ok("revoked")
    }

    /// Sendet vorgemerkte Revocations an die verbundenen, sendeberechtigten Peers.
    /// Liefert die Zahl gesendeter Nachrichten.
    pub(super) async fn forward_revocations(
        &self,
        peers: &[std::sync::Arc<crate::store::PeerRecord>],
        now: crate::store::Millis,
    ) -> Result<(usize, Vec<String>), MasterError> {
        let rows = self.store.active_peer_revocations(now).await?;
        let keys: Vec<String> = rows.iter().map(|r| revoke_key(r.id)).collect();
        let mut sent = 0;
        for peer in peers {
            let Ok(policy) = ForwardPolicy::parse(&peer.forward_policy_json) else {
                continue;
            };
            for r in &rows {
                if !self.revocation_goes_to(r, peer, &policy) {
                    continue;
                }
                let key = revoke_key(r.id);
                if !self.peers.mark_sent(&peer.peer_id, key.clone()) {
                    continue;
                }
                let signed = match Signed::decode(r.signed.as_slice()) {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                match self
                    .peers
                    .send(
                        self.store.as_ref(),
                        &peer.peer_id,
                        PeerBody::Revocation(signed),
                    )
                    .await
                {
                    Ok(_) => sent += 1,
                    Err(e) => {
                        if !matches!(e, SendError::TooLarge) {
                            self.peers.unmark_sent(&peer.peer_id, &key);
                        }
                        tracing::warn!(peer = %peer.peer_id, error = %e, "sending revocation failed");
                    }
                }
            }
        }
        Ok((sent, keys))
    }

    fn revocation_goes_to(
        &self,
        r: &PeerRevocationRecord,
        peer: &crate::store::PeerRecord,
        policy: &ForwardPolicy,
    ) -> bool {
        if peer.peer_id == r.origin_master_id
            || r.received_from.as_deref() == Some(peer.peer_id.as_str())
            || r.exclude.iter().any(|e| e == &peer.peer_id)
        {
            return false;
        }
        let own = r.received_from.is_none();
        if !own && policy.only_local {
            return false;
        }
        match DecisionBody::decode(r.body.as_slice()) {
            Ok(b) if !r.body.is_empty() => policy.permits(b.score, &b.scenarios),
            _ => own,
        }
    }
}
