//! Ausgang (TECH_STACK 5.3, 5.7 "Verteilung", 5.10): eigene lokale Decisions und
//! (nach `forward_policy`) uebernommene fremde Decisions werden an Peers mit
//! `send_enabled` gesendet.
//!
//! * `action = block`, `shareable = true`, `override_class = none`: eigene lokale
//!   Decisions sowie manuelle Blocks bis /24 bzw. /64. Breite Admin-Blocks
//!   (`admin_wide`) und `shareable = false` verlassen den Master nie.
//! * Manuelle Blocks gehen als `source = local` mit `single_source = true` hinaus
//!   (TECH_STACK 5.3, Entscheidung 45): sie haben kein Diversitaets-Quorum. Fuer
//!   lokale Decisions stammt `single_source` aus der Quorum-Berechnung.
//! * Datenumfang: nur Ziel, Szenarien, Score/Konfidenz, Zeiten, Flags; Zone,
//!   Version, Strike und Audit-Verweis werden nicht uebertragen.
//! * Weiterleitung: `add_hop`, Hop-Limit, nie an Peers der Kette oder an die
//!   beteiligten Absender.

use std::collections::{HashMap, HashSet};

use prost::Message;
use swarmblock_core::blocklist::net_to_ip_prefix;
use swarmblock_core::provenance::{add_hop, sign_origin};
use swarmblock_proto::v1::{
    Action, Aggregate, AggregateBatch, Decision, DecisionBody, DecisionSource, HopStatement,
    OverrideClass,
};

use super::receive::PeerBody;
use super::{ForwardPolicy, SendError};
use crate::error::MasterError;
use crate::state::{MasterState, MasterStore};
use crate::util::hex;

fn local_key(id: &[u8]) -> String {
    format!("l:{}", hex(id))
}

/// Form, in der eine eigene teilbare Block-Decision an Peers geht. Ausgang und
/// Revocation (`revocation.rs`) verwenden dieselbe Funktion, damit ein Peer die
/// Revocation genau der gesendeten Decision zuordnen kann (`decision_id`, Version 0,
/// Ursprung). Manuelle Blocks haben kein Quorum und gehen immer als `single_source`.
pub(super) fn wire_body(d: &DecisionBody, origin_master_id: &str) -> DecisionBody {
    DecisionBody {
        decision_id: d.decision_id.clone(),
        version: 0,
        zone_id: String::new(),
        shareable: true,
        override_class: OverrideClass::None.into(),
        audit_id: String::new(),
        single_source: d.source == i32::from(DecisionSource::Manual) || d.single_source,
        target: d.target.clone(),
        action: Action::Block.into(),
        source: DecisionSource::Local.into(),
        score: d.score,
        confidence: d.confidence,
        scenarios: d.scenarios.clone(),
        created_at_ms: d.created_at_ms,
        expires_at_ms: d.expires_at_ms,
        strike: 0,
        origin_master_id: origin_master_id.to_owned(),
        access_evidence: d.access_evidence,
    }
}

impl<S: MasterStore> MasterState<S> {
    /// Gleicht die ausgehenden Decisions mit allen verbundenen, sendeberechtigten
    /// Peers ab. Liefert die Zahl gesendeter Nachrichten.
    pub async fn run_peer_forward(&self) -> Result<usize, MasterError> {
        let hub = &self.peers;
        if let Err(e) = self.withdraw_disabled_peers().await {
            tracing::error!(error = %e, "withdrawing decisions of disabled peers failed");
        }
        if let Err(e) = self.community_maintenance().await {
            tracing::error!(error = %e, "community maintenance failed");
        }
        let peers: Vec<_> = hub
            .registry
            .all()
            .into_iter()
            .filter(|p| p.enabled && p.send_enabled && hub.is_connected(&p.peer_id))
            // Kleine Master mit `receive_mode = none` haben den Downstream abbestellt.
            .filter(|p| {
                !(p.role == crate::store::PeerRole::SmallSetup
                    && self.access.downstream_declined(&p.peer_id))
            })
            .collect();
        if peers.is_empty() {
            return Ok(0);
        }
        let now = self.now();
        let mut locals: Vec<DecisionBody> = Vec::new();
        for z in self.store.list_zones().await? {
            for d in self.store.active_decisions(&z.zone_id, now).await? {
                if (d.source == i32::from(DecisionSource::Local)
                    || d.source == i32::from(DecisionSource::Manual))
                    && d.action == i32::from(Action::Block)
                    && d.override_class == i32::from(OverrideClass::None)
                    && d.shareable
                    && d.target.is_some()
                {
                    locals.push(d);
                }
            }
        }
        let foreign = self.store.active_peer_decisions(now, None).await?;
        let mut keep: HashSet<String> = locals.iter().map(|d| local_key(&d.decision_id)).collect();
        keep.extend(
            foreign
                .iter()
                .filter(|r| r.enforced)
                .map(|r| format!("f:{}", r.id)),
        );
        let mut signed: HashMap<Vec<u8>, Decision> = HashMap::new();
        let mut sent = 0;
        for peer in &peers {
            let policy = match ForwardPolicy::parse(&peer.forward_policy_json) {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(peer = %peer.peer_id, error = %e, "forward policy invalid");
                    continue;
                }
            };
            // Kleine Master erhalten nur durchgereichte Community-Vorschlaege, nie die
            // eigenen Decisions des Access-Masters.
            let small = peer.role == crate::store::PeerRole::SmallSetup;
            for d in locals.iter().filter(|_| !small) {
                if !policy.permits(d.score, &d.scenarios) {
                    continue;
                }
                let key = local_key(&d.decision_id);
                if !hub.mark_sent(&peer.peer_id, key.clone()) {
                    continue;
                }
                if !signed.contains_key(&d.decision_id) {
                    let body = wire_body(d, &self.master_id);
                    let origin = sign_origin(&self.identity.signing_key, &body)
                        .map_err(|e| MasterError::Invalid(format!("signing failed: {e}")))?;
                    signed.insert(
                        d.decision_id.clone(),
                        Decision {
                            origin: Some(origin),
                            provenance: Vec::new(),
                        },
                    );
                }
                let msg = signed[&d.decision_id].clone();
                sent += self.send_decision(&peer.peer_id, &key, msg).await;
            }
            if policy.only_local {
                continue;
            }
            for r in foreign.iter().filter(|r| r.enforced) {
                let Ok(dec) = Decision::decode(r.foreign_decision.as_slice()) else {
                    continue;
                };
                let Ok(body) = DecisionBody::decode(r.body.as_slice()) else {
                    continue;
                };
                if dec.provenance.len() + 1 > hub.cfg.hop_limit
                    || !policy.permits(body.score, &body.scenarios)
                {
                    continue;
                }
                // Die signierte Ursprungs-TTL laesst sich nicht kuerzen.
                let origin_body = dec
                    .origin
                    .as_ref()
                    .and_then(|o| DecisionBody::decode(o.payload.as_slice()).ok());
                let Some(ob) = origin_body else { continue };
                if ob.expires_at_ms <= now {
                    continue;
                }
                if small && ob.source != i32::from(DecisionSource::Community) {
                    continue;
                }
                if let Some(max) = policy.max_ttl_secs {
                    let life = ob.expires_at_ms.saturating_sub(ob.created_at_ms);
                    if life > i64::try_from(max).unwrap_or(i64::MAX).saturating_mul(1000) {
                        continue;
                    }
                }
                let mut chain: HashSet<String> = r.contributors.iter().cloned().collect();
                chain.insert(r.peer_id.clone());
                chain.insert(r.origin_master_id.clone());
                for h in &dec.provenance {
                    if let Some(st) = h
                        .signature
                        .as_ref()
                        .and_then(|s| HopStatement::decode(s.payload.as_slice()).ok())
                    {
                        chain.insert(st.master_id);
                    }
                }
                if chain.contains(&peer.peer_id) {
                    continue;
                }
                let key = format!("f:{}", r.id);
                if !hub.mark_sent(&peer.peer_id, key.clone()) {
                    continue;
                }
                let Ok(fwd) = add_hop(&self.identity.signing_key, &self.master_id, &dec) else {
                    continue;
                };
                sent += self.send_decision(&peer.peer_id, &key, fwd).await;
            }
        }
        let (n, revocation_keys) = self.forward_revocations(&peers, now).await?;
        sent += n;
        keep.extend(revocation_keys);
        let (n, directory_key) = self.forward_key_directory(&peers).await?;
        sent += n;
        keep.extend(directory_key);
        let (n, passthrough_keys) = self.forward_community_directory(&peers).await?;
        sent += n;
        keep.extend(passthrough_keys);
        let (n, community_keys) = self.forward_community(&peers, now).await?;
        sent += n;
        keep.extend(community_keys);
        sent += self.forward_aggregates(&peers, now).await?;
        hub.retain_sent(|k| keep.contains(k));
        Ok(sent)
    }

    /// Sendet das (ggf. neu ausgestellte) Schluesselverzeichnis an die verbundenen
    /// Sub-Master (nur bei `[community] enabled`).
    async fn forward_key_directory(
        &self,
        peers: &[std::sync::Arc<crate::store::PeerRecord>],
    ) -> Result<(usize, Option<String>), MasterError> {
        let Some((version, signed)) = self.ensure_key_directory().await? else {
            return Ok((0, None));
        };
        let key = format!("d:{version}");
        let mut sent = 0;
        for peer in peers
            .iter()
            .filter(|p| p.role == crate::store::PeerRole::DownstreamSubmaster)
        {
            if !self.peers.mark_sent(&peer.peer_id, key.clone()) {
                continue;
            }
            match self
                .peers
                .send(
                    self.store.as_ref(),
                    &peer.peer_id,
                    PeerBody::KeyDirectory(signed.clone()),
                )
                .await
            {
                Ok(_) => sent += 1,
                Err(e) => {
                    if !matches!(e, SendError::TooLarge) {
                        self.peers.unmark_sent(&peer.peer_id, &key);
                    }
                    tracing::warn!(peer = %peer.peer_id, error = %e, "sending key directory failed");
                }
            }
        }
        Ok((sent, Some(key)))
    }

    /// Access-Master: reicht das hybrid signierte Schluesselverzeichnis des Community-
    /// Masters unveraendert an die verbundenen kleinen Master durch (2.12).
    async fn forward_community_directory(
        &self,
        peers: &[std::sync::Arc<crate::store::PeerRecord>],
    ) -> Result<(usize, Vec<String>), MasterError> {
        let smalls: Vec<_> = peers
            .iter()
            .filter(|p| p.role == crate::store::PeerRole::SmallSetup)
            .collect();
        if smalls.is_empty() {
            return Ok((0, Vec::new()));
        }
        let mut sent = 0;
        let mut keys = Vec::new();
        for upstream in self
            .peers
            .registry
            .all()
            .into_iter()
            .filter(|p| p.enabled && p.role == crate::store::PeerRole::UpstreamCommunity)
        {
            let Some(stored) = self.store.get_key_directory(&upstream.peer_id).await? else {
                continue;
            };
            if stored.issuer_key_id.as_slice() != upstream.key_id.as_slice() {
                continue;
            }
            let Ok(signed) = swarmblock_proto::v1::Signed::decode(stored.signed.as_slice()) else {
                continue;
            };
            let key = format!("cd:{}:{}", upstream.peer_id, stored.version);
            for peer in &smalls {
                if !self.peers.mark_sent(&peer.peer_id, key.clone()) {
                    continue;
                }
                match self
                    .peers
                    .send(
                        self.store.as_ref(),
                        &peer.peer_id,
                        PeerBody::KeyDirectory(signed.clone()),
                    )
                    .await
                {
                    Ok(_) => sent += 1,
                    Err(e) => {
                        if !matches!(e, SendError::TooLarge) {
                            self.peers.unmark_sent(&peer.peer_id, &key);
                        }
                        tracing::warn!(peer = %peer.peer_id, error = %e, "passing the key directory through failed");
                    }
                }
            }
            keys.push(key);
        }
        Ok((sent, keys))
    }

    /// Sendet periodisch eigene Aggregate (aus den ScoreBoards der Zonen) an Peers
    /// mit `forward_policy.send_aggregates`.
    async fn forward_aggregates(
        &self,
        peers: &[std::sync::Arc<crate::store::PeerRecord>],
        now: crate::store::Millis,
    ) -> Result<usize, MasterError> {
        let hub = &self.peers;
        let mut wanted = Vec::new();
        for peer in peers {
            match ForwardPolicy::parse(&peer.forward_policy_json) {
                Ok(p) if p.send_aggregates => wanted.push((peer.clone(), p)),
                _ => {}
            }
        }
        if wanted.is_empty() {
            return Ok(0);
        }
        let due: Vec<_> = wanted
            .into_iter()
            .filter(|(p, _)| hub.aggregate_send_due(&p.peer_id))
            .collect();
        if due.is_empty() {
            return Ok(0);
        }
        let min_score = due
            .iter()
            .map(|(_, p)| f64::from(p.min_score))
            .fold(f64::INFINITY, f64::min);
        let now_s = now.div_euclid(1000);
        let max = hub.cfg.aggregate_max_batch;
        let mut all: Vec<swarmblock_core::scoring::AggregateSummary> = Vec::new();
        for z in self.store.list_zones().await? {
            let active = self.active_clients(&z.zone_id).await?;
            all.extend(
                self.with_zone(&z.zone_id, |rt| {
                    rt.board.export_aggregates(now_s, active, min_score, max)
                })
                .await?,
            );
        }
        // Gleiches (Ziel, Szenario) aus mehreren Zonen nur einmal: staerkstes zuerst.
        all.sort_by(|a, b| b.score.total_cmp(&a.score));
        let mut seen = std::collections::HashSet::new();
        all.retain(|a| seen.insert((a.key, a.scenario.clone())));
        let mut sent = 0;
        for (peer, policy) in due {
            let aggregates: Vec<Aggregate> = all
                .iter()
                .filter(|a| policy.permits(a.score as f32, std::slice::from_ref(&a.scenario)))
                .take(max)
                .map(|a| Aggregate {
                    target: Some(net_to_ip_prefix(&a.key)),
                    scenario: a.scenario.clone(),
                    first_seen_ms: a.first_seen.saturating_mul(1000),
                    last_seen_ms: a.last_seen.saturating_mul(1000),
                    distinct_clients: a.distinct_clients,
                    count: a.count,
                    single_source: a.single_source,
                })
                .collect();
            if aggregates.is_empty() {
                continue;
            }
            let batch = AggregateBatch {
                origin_master_id: self.master_id.clone(),
                aggregates,
            };
            match hub
                .send(
                    self.store.as_ref(),
                    &peer.peer_id,
                    PeerBody::Aggregates(batch),
                )
                .await
            {
                Ok(_) => sent += 1,
                Err(e) => {
                    tracing::warn!(peer = %peer.peer_id, error = %e, "sending aggregates failed")
                }
            }
        }
        Ok(sent)
    }

    pub(super) async fn send_decision(&self, peer_id: &str, key: &str, d: Decision) -> usize {
        match self
            .peers
            .send(self.store.as_ref(), peer_id, PeerBody::Decision(d))
            .await
        {
            Ok(_) => {
                crate::metrics::peer_decision_sent(peer_id);
                1
            }
            Err(e) => {
                // Wird beim naechsten Abgleich wiederholt (ausser bei dauerhaften Fehlern).
                if !matches!(e, SendError::TooLarge) {
                    self.peers.unmark_sent(peer_id, key);
                }
                tracing::warn!(peer = peer_id, error = %e, "sending decision failed");
                0
            }
        }
    }
}
