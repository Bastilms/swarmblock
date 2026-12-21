//! Bewertung fremder Decisions (Meilenstein 7b, TECH_STACK 5.2, 5.5, 5.7):
//! Herkunftspruefung, Annahme-Policy, Schutz eigener Adressen, Quorum auf
//! Peer-Ebene, Quellen-Limits, Uebernahme (`apply`) bzw. Beobachtung
//! (`observe`), Not-Aus und Trust-Rueckkopplung.

use std::sync::Arc;

use async_trait::async_trait;
use ipnet::IpNet;
use prost::Message;
use swarmblock_core::blocklist::{ip_prefix_to_net, validate_decision};
use swarmblock_core::net::normalize_net;
use swarmblock_core::provenance::{verify_chain, ProvenanceError};
use swarmblock_proto::v1::{Action, Decision, DecisionBody, DecisionSource, OverrideClass};

use super::directory::KeyDirectory;
use super::quorum::{Contribution, QuorumError, QuorumLimits, Verdict};
use super::receive::{InboundMessage, PeerBody, PeerInbox, StoreInbox};
use super::{AcceptPolicy, RateLimitOverrides};
use crate::error::MasterError;
use crate::state::{InfraKind, MasterState, MasterStore};
use crate::store::{
    Millis, NewPeerDecision, PeerDecisionRecord, PeerRecord, PeerRole, ReceiveMode, TrustLevel,
};
use crate::util::{hex, uuid_v7};

/// Hoechstzahl Szenarien einer fremden Decision.
const MAX_SCENARIOS: usize = 16;
/// Laengste Szenario-Bezeichnung.
const MAX_SCENARIO_LEN: usize = 64;

/// Standard-Inbox ab 7b: bewertet Decisions fachlich ([`MasterState::handle_peer_decision`])
/// und legt jede Nachricht als Metadaten (Absender, Art, Groesse, BLAKE3-Hash) in
/// `peer_inbox` ab (Audit; je Peer zeilenbegrenzt). Die volle Payload bleibt nur fuer
/// uebernommene bzw. beobachtete Decisions erhalten.
pub struct FederationInbox<S> {
    state: Arc<MasterState<S>>,
    raw: StoreInbox<S>,
    directory: Arc<dyn KeyDirectory>,
}

impl<S: MasterStore> FederationInbox<S> {
    /// Inbox mit Schluesselaufloesung ueber die Peer-Tabelle und das Verzeichnis
    /// des Upstream-Community-Masters.
    #[must_use]
    pub fn new(state: Arc<MasterState<S>>) -> Self {
        let dir = state.peers.key_directory();
        Self::with_directory(state, dir)
    }

    /// Inbox mit eigenem Schluesselverzeichnis.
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
        let keep_payload = match &msg.body {
            PeerBody::Decision(d) => matches!(
                self.state
                    .handle_peer_decision(self.directory.as_ref(), &msg.peer_id, d.clone())
                    .await,
                "applied" | "observed"
            ),
            PeerBody::Aggregates(a) => {
                self.state
                    .handle_peer_aggregates(&msg.peer_id, a.clone())
                    .await;
                false
            }
            PeerBody::Revocation(r) => {
                self.state
                    .handle_peer_revocation(self.directory.as_ref(), &msg.peer_id, r.clone())
                    .await;
                false
            }
            PeerBody::KeyDirectory(k) => {
                self.state
                    .handle_peer_key_directory(&msg.peer_id, k.clone())
                    .await;
                false
            }
            PeerBody::Dispute(d) => {
                self.state
                    .handle_peer_dispute(self.directory.as_ref(), &msg.peer_id, d.clone())
                    .await;
                false
            }
        };
        self.raw.store(msg, keep_payload).await
    }
}

/// Rang eines Ergebnisses beim Zusammenfuehren ueber mehrere Zielzonen.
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

/// Adress-Einheiten eines Ziels (IPv4 /32 = 1, /24 = 256; je Eintrag hoechstens 256).
#[must_use]
pub fn address_units(net: &IpNet) -> u64 {
    1u64 << (net.max_prefix_len() - net.prefix_len()).min(8)
}

fn ms(secs: u64) -> Millis {
    i64::try_from(secs).unwrap_or(i64::MAX).saturating_mul(1000)
}

pub(super) struct Incoming {
    pub(super) sender: Arc<PeerRecord>,
    pub(super) origin: String,
    pub(super) voter: String,
    /// Identitaetsschluessel fuer die Unabhaengigkeit der Stimme (Ursprung, Absender).
    pub(super) keys: Vec<String>,
    pub(super) body: DecisionBody,
    pub(super) decision: Decision,
    pub(super) net: IpNet,
    pub(super) accept: AcceptPolicy,
    pub(super) base_weight: f64,
    pub(super) now: Millis,
}

impl<S: MasterStore> MasterState<S> {
    /// Bewertet eine eingehende Decision und liefert das Ergebnis-Label
    /// (`applied`, `observed`, `pending`, `duplicate`, `covered` oder Ablehnungsgrund).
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

    /// Wie [`Self::handle_peer_decision`] mit einem bereits gelesenen Absender-Abbild
    /// (Test-Hilfe fuer das Rennen zwischen Bewertung und Deaktivierung/Not-Aus: die
    /// Bewertung muss den Absender unter `decide_lock` erneut pruefen).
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
        // Billige, signaturunabhaengige Vorpruefungen vor `verify_chain` (nur
        // Verwerfen ist sicher; die Werte stammen aus dem noch ungeprueften Body).
        let accept =
            AcceptPolicy::parse(&sender.accept_policy_json).map_err(|_| "policy_invalid")?;
        // Auf einem Community-Master laufen Decisions der Sub-Master in die
        // Kandidatensammlung (5.8), nicht in eine Zone.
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
        // Vom Access-Master nimmt ein kleiner Master nur Community-Vorschlaege an: der
        // Ursprung muss der beim Join gepinnte Community-Master sein (2.12).
        let access_origin = self.access_peer_origin(&sender)?;
        if access_origin
            .as_deref()
            .is_some_and(|o| claimed.origin_master_id != o)
        {
            return Err("not_community_origin");
        }
        self.check_foreign_body(
            &claimed,
            self.now(),
            self.is_community_origin(&claimed.origin_master_id),
        )?;
        if !accept.allows_decision(&claimed.scenarios) {
            return Err("scenario");
        }
        if claimed.score < accept.min_score {
            return Err("min_score");
        }
        // Teuer: Kettensignaturen (im Pruefkosten-Budget des Peers bereits gebucht).
        let verified = verify_chain(
            &decision,
            |kid| dir.resolve(kid).map(|e| (e.public_key, e.master_id)),
            self.peers.cfg.hop_limit,
        )
        .map_err(|e| match e {
            ProvenanceError::HopLimit { .. } => "hop_limit",
            ProvenanceError::UnknownKey(None) => "unknown_origin",
            ProvenanceError::UnknownKey(Some(_)) => "unknown_hop",
            _ => "bad_chain",
        })?;
        let expected_sender = verified
            .hops
            .last()
            .unwrap_or(&verified.origin_master_id)
            .as_str();
        if expected_sender != peer_id {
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
        let net = self.check_foreign_body(&body, now, self.is_community_origin(&origin))?;
        // Bereits (verifiziert) zurueckgenommen? Siehe Tombstones in `revocation.rs`.
        if self.is_revoked_tombstone(&origin, &body, now).await? {
            return Err("revoked");
        }
        // Ursprung: lokaler Peer (Pin, Trust) oder - nicht benachbart - ein ueber das
        // Schluesselverzeichnis des Community-Masters aufgeloester Master; dann
        // bestimmen Absender-Trust und die `operator_id` aus dem Verzeichnis.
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
            // Beitraege ohne `operator_id` zaehlen nie (Pflichtkriterium, 5.8).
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

    /// Fuer Peers mit Rolle `access`: Master-ID des beim Join gepinnten Community-Masters
    /// (nur von ihm duerfen Decisions und Revocations stammen); sonst `None`.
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

    /// Ist `origin` ein lokal gepinnter, aktivierter Community-Master (Rolle
    /// `upstream_community`)? Nur dessen Decisions duerfen `source = community` tragen.
    fn is_community_origin(&self, origin: &str) -> bool {
        self.peers
            .registry
            .get(origin)
            .is_some_and(|p| p.enabled && p.role == PeerRole::UpstreamCommunity)
            || self.peers.pins.is_issuer(origin, &self.peers.registry)
    }

    /// Prueft die signierte Aussage selbst und liefert das normalisierte Ziel.
    /// Community-Decisions (`community_origin`) tragen `source = community` und
    /// `action = block` oder `observe` (Canary, 5.8); alle anderen `source = local`
    /// und `action = block`.
    fn check_foreign_body(
        &self,
        b: &DecisionBody,
        now: Millis,
        community_origin: bool,
    ) -> Result<IpNet, &'static str> {
        let tolerance =
            i64::try_from(self.peers.cfg.clock_skew_tolerance.as_millis()).unwrap_or(i64::MAX);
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
            // Manuelle Blocks tragen keine Szenarien; sie sind immer `single_source`
            // und zaehlen nie auf `k_peer` (TECH_STACK 5.3, 5.7).
            || (b.scenarios.is_empty() && !b.single_source)
            || b.scenarios.len() > MAX_SCENARIOS
            || b.scenarios
                .iter()
                .any(|s| s.is_empty() || s.len() > MAX_SCENARIO_LEN)
            || b.expires_at_ms <= b.created_at_ms
            || b.created_at_ms > now.saturating_add(tolerance)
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
        // Bereits bekannt?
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
        // Schutz eigener Adressen und lokaler Vorrang (5.5).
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
        // Admin-/Management-Netze und Peer-Endpunkte werden nie gesperrt (5.5). Treffer auf
        // konfigurierte Netze wirken wie ein Allowlist-Treffer (Trust-Abzug und Dispute).
        // Adressen aus der Namensaufloesung eines Peer-Endpunkts verwirft der Master ebenso,
        // ohne den Absender zu bestrafen: der DNS-Betreiber kann sie frei setzen.
        if let Some(kind) = self.infra_hit_kind(&inc.net) {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    &inc.sender.peer_id,
                    "decision_never_block",
                    serde_json::json!({ "zone": zone, "target": inc.net.to_string(), "origin": inc.origin }),
                )
                .await;
            if kind == InfraKind::Configured {
                self.peer_trust_penalty_limited(&inc.sender.peer_id, "allowlisted")
                    .await;
                self.auto_dispute(inc, "allowlisted").await;
            }
            return Err("never_block");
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
        // Not-Aus/Deaktivierung koennen seit dem Lesen des Absenders gelaufen sein:
        // unter dem Lock erneut gegen die Registry pruefen, bevor etwas geschrieben wird.
        self.recheck_sources(inc)?;
        // Eine Revocation kann seit der ersten Pruefung eingetroffen sein.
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
            // Unabhaengige lokale Bestaetigung: einmalig vermerken und Trust erhoehen.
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
        // `action = observe` (Canary) wird wie `receive_mode = observe` behandelt:
        // speichern/anzeigen, nie durchsetzen, nie verteilen.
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
        // apply: Quorum auf Peer-Ebene. Das Quellen-Limit gilt schon fuer den Eintritt
        // in die Sammlung (nicht erst bei der Uebernahme).
        self.check_source_limits(inc, now).await?;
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
        // Der Schutz kann seit dem Eintritt des Beitrags entstanden sein (Allowlist, eigener
        // Client, Admin-/Peer-Netz). Kein Trust-Abzug: der Peer konnte das nicht wissen.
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
        // Uebernahme; das Limit gilt fuer den Absender des ausloesenden Beitrags.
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
        validate_decision(&local, &self.limits).map_err(|e| internal(&e))?;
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

    /// Quellen-Limits des Absenders (5.7), auch fuer `observe`.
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

    /// Senkt den Trust der genannten Peers (Untergrenze `peer.trust_floor`).
    pub(crate) async fn peer_trust_penalty(&self, peers: &[String], reason: &str) {
        let cfg = &self.peers.cfg;
        self.adjust_trust(peers, -cfg.trust_penalty, reason).await;
    }

    /// Erhoeht den Trust nach unabhaengiger lokaler Bestaetigung (Deckel `peer.trust_cap`).
    pub(crate) async fn peer_trust_gain(&self, peers: &[String]) {
        let cfg = &self.peers.cfg;
        self.adjust_trust(peers, cfg.trust_gain, "confirmed").await;
    }

    /// Trust-Abzug wegen einer eingehenden, lokal verworfenen Decision: je Peer
    /// hoechstens einmal pro `peer.trust_penalty_interval` (sonst nur die Ablehnung).
    pub(super) async fn peer_trust_penalty_limited(&self, peer: &str, reason: &str) {
        if self.peers.allow_trust_penalty(peer) {
            self.peer_trust_penalty(std::slice::from_ref(&peer.to_owned()), reason)
                .await;
        }
    }

    /// Prueft unter `decide_lock`, dass Absender und Ursprung noch aktiviert sind und
    /// der Empfangsmodus des Absenders unveraendert ist.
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
        // Ursprung: ein lokal gepinnter Peer muss aktiviert sein; nicht benachbarte
        // Urspruenge stammen aus dem Verzeichnis (Pruefung beim Eintritt).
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

    // ------------------------------------------------- Rueckkopplung lokal

    /// Eine lokale Decision wurde erzeugt: bestaetigt sie aktive Peer-Decisions
    /// desselben Ziels, steigt der Trust der Beteiligten (einmal je Decision).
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

    /// Eine lokale Decision wurde durch den Administrator oder eine Allow-Entscheidung
    /// entfernt: war sie von Peers uebernommen, sinkt deren Trust.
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
            // Eine Allowlist-Aenderung trifft Peers ohne Vorwissen ueber die neue Liste: kein Abzug.
            && reason != crate::allowlist_apply::ADJUST_REASON
        {
            self.peer_trust_penalty(&r.contributors, reason).await;
        }
    }

    // ---------------------------------------------------------- Not-Aus

    /// Zieht alle von `peer_id` stammenden oder ueber ihn uebernommenen Decisions
    /// zurueck (Delta an die Clients) und verwirft seine gesammelten Beitraege.
    /// Zurueckgezogene Ursprungs-Decisions werden nicht erneut uebernommen.
    pub async fn withdraw_peer_decisions(
        &self,
        peer_id: &str,
        actor: &str,
    ) -> Result<usize, MasterError> {
        // Reihenfolge: zuerst `community_lock`, dann `decide_lock` (Community-Eintritt
        // haelt nur `community_lock`): ein laufender Eintritt kann nach dem Not-Aus keine
        // Beitraege des Peers mehr ablegen.
        let _community_guard = self.peers.community_lock.lock().await;
        let _guard = self.decide_lock.lock().await;
        let now = self.now();
        let purged = self.peers.quorum().purge_peer(peer_id)
            + self.peers.community_quorum().purge_peer(peer_id);
        let purged_aggregates = self.peers.aggregates().purge_peer(peer_id);
        // Community-Decisions, die ohne die Stimme des Peers das Quorum nicht mehr
        // erfuellen, werden zurueckgezogen.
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

    /// Anzahl aktiver Peer-Decisions je Absender: `(durchgesetzt, beobachtet)`.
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

    /// Beobachtete (nicht durchgesetzte) Decisions der Zone fuer die Anzeige.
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
