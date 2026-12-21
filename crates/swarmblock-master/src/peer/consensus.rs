//! Community-Master-Logik (TECH_STACK 2.4, 5.8, Meilenstein 7c2). Nur aktiv mit
//! `[community] enabled`; die Disputes-Annahme und `auto_dispute` gelten sinngemaess
//! auch auf Sub-Mastern.
//!
//! # Unabhaengigkeits-Quorum `k_c`
//!
//! Decisions von Peers mit Rolle `downstream_submaster` fliessen nicht in eine Zone,
//! sondern in eine eigene Kandidatensammlung (dieselbe Quorum-Logik wie auf
//! Peer-Ebene, `quorum.rs`, mit `k_peer = k_c`, `t_peer = t_c`). Eine Community-
//! Decision entsteht nur, wenn
//!
//! * mindestens `k_c` verschiedene `operator_id` (Pflicht: Beitraege ohne bekannte
//!   `operator_id` des verifizierten Ursprungs werden verworfen) beteiligt sind,
//!   nur verifizierte Origin-Signaturen zaehlen und je `(operator_id, Ziel, Fenster)`
//!   hoechstens eine Stimme zaehlt (Dedup unabhaengig vom Weg; Beitraege, die einen
//!   Betreiber oder Absender teilen, bilden eine Stimme),
//! * mindestens `k_c` Beitraege ohne `single_source` darunter sind (`single_source`
//!   zaehlt nur mit `single_source_weight`, nie allein) und
//! * die Summe der Gewichte `t_c` erreicht. Das Gewicht je Stimme ist der Trust des
//!   Sub-Masters, gedeckelt auf `max_weight_per_vote` (< `t_c`, daher bildet nie ein
//!   Einzelner allein ein Quorum; neue Sub-Master mit niedrigem Trust zaehlen wenig).
//!
//! Nur Sub-Master mit `receive_mode = apply` zaehlen zum Quorum; der Absender wird
//! nach Erwerb des Locks erneut gegen die Registry geprueft. Faellt ein Sub-Master weg
//! (Not-Aus, Entfernen, Deaktivieren, Wechsel weg von `apply`), werden seine
//! Beitraege verworfen und Community-Decisions, die ohne seine Stimme das Quorum
//! nicht mehr erfuellen, zurueckgezogen (Revocation an alle, Grund `submaster_removed`).
//!
//! # Quellen-Limits
//!
//! Community-weit gelten `max_new_per_hour` (neue Decisions je Stunde),
//! `max_covered_addresses` (abgedeckte Adress-Einheiten aller aktiven Decisions) und je
//! beteiligtem Betreiber `max_new_per_operator_per_hour`. Sie werden beim Eintritt
//! eines Beitrags und beim Anlegen der Decision geprueft; eine Ueberschreitung lehnt
//! ab (`community_limit`) und alarmiert (gedrosselt). Score und Szenarien der
//! Decision sind konservativ: Score = Minimum, Szenarien = Schnittmenge der
//! Beitraege ohne `single_source` (leer: `scenario_disagreement`).
//!
//! # Allowlist
//!
//! Ziele, die sich mit der Community-Allowlist oder der API-gepflegten globalen
//! Allowlist des Masters ueberlappen, werden nie gesammelt und nie verteilt (Pruefung
//! beim Eintritt, bei der Hochstufung und beim Senden). Die Community-Allowlist besteht
//! aus der eingebauten Liste und `[community] allowlist`/`allowlist_file`. Eingebaut
//! sind NUR reservierte/private Netze (RFC 1918, CGNAT, Loopback, Link-Local,
//! Dokumentation, Multicast, ULA usw.). Suchmaschinen, CDNs, Rootserver und grosse
//! Resolver sind nicht eingebaut: sie muss der Betreiber ueber `allowlist`/
//! `allowlist_file` pflegen (Vorlage: `examples/community-allowlist.txt`); ohne beides
//! warnt der Master beim Start. Die Datei wird periodisch (5 Minuten) neu gelesen; bei
//! einem Fehler bleibt der alte Stand und es wird alarmiert.
//!
//! **ASN-Gewichtung** ist noch nicht umgesetzt (es gibt keine ASN-Datenbank): der
//! Haken `asn_weight_bonus` liefert derzeit 0. Spaeter darf er das Gewicht einer Stimme
//! nur anheben, wenn die ASN vom Empfaenger selbst aus der Verbindungs-IP abgeleitet
//! wurde (nie aus Selbstauskunft); das Ergebnis bleibt auf `max_weight_per_vote`
//! gedeckelt.
//!
//! # Canary-Stufe
//!
//! Eine neue Community-Decision wird zunaechst als `action = observe` (eigene
//! `decision_id`) nur an Peers mit `canary = true` gesendet; jede Zustellung wird im
//! Versandprotokoll (`community_deliveries`) vermerkt. Nach `canary_period` (mindestens
//! 10 Minuten) ohne laufende Dispute-Pause wird sie mit `action = block` (zweite
//! `decision_id`, gleiche Origin-Signatur des Community-Masters) an alle
//! sendeberechtigten Sub-Master verteilt. Mit `canary_required` (Standard) beginnt die
//! Beobachtungszeit mit der Zustellung an den ersten Canary-Peer; ist keiner
//! verbunden/beliefert, wartet die Decision und es wird alarmiert (`community_no_
//! canary_peers`). Eine Pause (siehe unten) schiebt die Hochstufung auf.
//!
//! # Gegen-Evidenz (`dispute`)
//!
//! Ein Sub-Master sendet einen origin-signierten [`swarmblock_proto::v1::Dispute`]
//! (automatisch bei lokalem Allowlist-/Allow-Treffer einer empfangenen Community-
//! Decision, `auto_dispute`; oder per API). Auf dem Community-Master gilt:
//!
//! * Automatische Disputes (`Dispute.automatic`, nur von `auto_dispute` gesetzt) sind
//!   reine Hinweise: sie werden gespeichert und sichtbar, pausieren nichts, zaehlen
//!   weder in Betreibern noch in der Gewichtssumme des Quorums und kosten keinen Trust.
//! * je `operator_id` hoechstens `dispute_max_per_hour` Disputes (jeder Versuch zaehlt,
//!   ausser Duplikate desselben Betreibers fuer dieselbe Decision),
//! * nur Sub-Master mit Trust >= `dispute_min_trust`, die die Decision (genau diese
//!   Fassung) nachweislich erhalten haben (Versandprotokoll), duerfen disputen,
//! * ein einzelner Dispute markiert die Decision und pausiert Hochstufung und weiteres
//!   Senden fuer `dispute_pause`; die Pause endet spaetestens `dispute_pause_max` nach
//!   dem ersten Dispute,
//! * ein Dispute-Quorum aus manuellen Disputes (mindestens `k_dispute` verschiedene
//!   `operator_id`, Summe der Gewichte >= `t_dispute`, Gewicht je Stimme wie oben
//!   gedeckelt; `2 <= k_dispute <= k_c`) zieht eine unbestaetigte Decision zurueck:
//!   signierte Revocations (Canary- und ggf. Block-Fassung) an alle Peers; fuer
//!   `withdraw_cooldown` werden Kandidaten fuer das Ziel abgelehnt (`cooldown`), und die
//!   Beitragenden erhalten (gedrosselt) einen Trust-Abzug
//!   (`penalize_contributors_on_withdraw`),
//! * ist die Decision bereits bestaetigt (siehe unten), zieht das Quorum sie nicht
//!   zurueck: sie wird als `review_needed` markiert, es gibt einen Alarm und den
//!   Audit-Eintrag `community.dispute_review`; der Admin entscheidet ueber den Rueckzug
//!   (`withdraw_community_by_admin`, ohne Trust-Abzug der Beitragenden),
//! * gehen nach einem Dispute weitere unabhaengige Meldungen (andere `operator_id`,
//!   nicht `single_source`, Gewicht > 0) fuer dasselbe Ziel ein und erreichen `k_dispute`
//!   mit Gewichtssumme >= `t_dispute`, gilt die Decision als bestaetigt und die manuellen
//!   Dispute-Sender erhalten einen Trust-Abzug (falscher Dispute). Automatische
//!   Disputes sind davon nicht betroffen. Berechtigte Disputes erhoehen den Trust nicht.
//!
//! # Verteilungsregel
//!
//! Community-Decisions tragen Konfidenz und TTL und sind nur Vorschlaege: Der
//! Empfaenger entscheidet ueber `accept_policy`, `receive_mode` und das Quorum seiner
//! Zone (`federation.rs`). `action = observe` wird dort nie durchgesetzt oder
//! verteilt. Auf Sub-Mastern leitet `forward.rs` uebernommene Community-Decisions nur
//! mit `forward_policy.only_local = false` weiter.

use std::collections::BTreeSet;

use ipnet::IpNet;
use prost::Message;
use swarmblock_core::blocklist::{ip_prefix_to_net, net_to_ip_prefix};
use swarmblock_core::net::normalize_net;
use swarmblock_core::provenance::{sign_dispute, sign_origin, verify_dispute};
use swarmblock_core::scoring::PeerPolicy;
use swarmblock_proto::v1::{
    Action, Decision, DecisionBody, DecisionSource, Dispute, OverrideClass, Signed,
};

use super::directory::KeyDirectory;
use super::federation::{address_units, Incoming};
use super::quorum::{Contribution, QuorumError, QuorumLimits, Verdict};
use super::receive::PeerBody;
use super::ForwardPolicy;
use crate::admin::AdminError;
use crate::error::MasterError;
use crate::state::{InfraKind, MasterState, MasterStore};
use crate::store::{
    CommunityDecisionRecord, CommunityEventKind, CommunityEventRecord, CommunityState,
    CommunityVote, Millis, NewCommunityDecision, NewCommunityEvent, PeerRecord, PeerRole,
    ReceiveMode,
};
use crate::util::{hex, uuid_v7};

/// Zonenname der Kandidatensammlung im Quorum-Speicher (keine echte Zone).
const COMMUNITY_ZONE: &str = "community";
/// Laengster Dispute-Grund (Zeichen).
const MAX_REASON: usize = swarmblock_core::provenance::MAX_DISPUTE_REASON_CHARS;
/// Abstand des Neuladens der Community-Allowlist.
const ALLOWLIST_RELOAD_MS: Millis = 5 * 60 * 1000;
const HOUR_MS: Millis = 3_600_000;

fn ms(d: std::time::Duration) -> Millis {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// Offener Kandidat (noch kein Quorum).
#[derive(Debug, Clone, PartialEq)]
pub struct CandidateInfo {
    /// Ziel.
    pub target: String,
    /// Zahl unabhaengiger Stimmen.
    pub voters: usize,
    /// Summe der gewichteten Stimmen.
    pub weight: f64,
}

/// Community-Decision samt Gegen-Evidenz (Anzeige).
#[derive(Debug, Clone, PartialEq)]
pub struct CommunityDecisionInfo {
    /// Gespeicherte Decision.
    pub record: CommunityDecisionRecord,
    /// Disputes.
    pub disputes: Vec<CommunityEventRecord>,
    /// Zahl spaeter Bestaetigungen.
    pub confirmations: usize,
}

/// Status der Community-Logik (Anzeige).
#[derive(Debug, Clone, PartialEq)]
pub struct CommunityStatus {
    /// Rolle `community` aktiv?
    pub enabled: bool,
    /// Offene Kandidaten.
    pub candidates: Vec<CandidateInfo>,
    /// Community-Decisions (neueste zuerst).
    pub decisions: Vec<CommunityDecisionInfo>,
}

impl<S: MasterStore> MasterState<S> {
    fn candidate_policy(&self) -> PeerPolicy {
        let c = &self.peers.community;
        PeerPolicy {
            k_peer: c.k_c,
            t_peer: c.t_c,
            single_source_weight: c.single_source_weight,
            window_secs: c.window.as_secs().max(1),
            max_entries: c.max_candidates,
            ..PeerPolicy::default()
        }
    }

    /// Haken fuer die ASN-Gewichtung (5.8): noch ohne ASN-Datenbank, daher 0. Das
    /// Ergebnis wird auf `max_weight_per_vote` gedeckelt.
    #[allow(clippy::unused_self)]
    fn asn_weight_bonus(&self, _inc: &Incoming) -> f64 {
        0.0
    }

    /// Ueberlappt `net` mit der Community-Allowlist (eingebaute Liste, `[community]
    /// allowlist`/`allowlist_file`) oder der API-gepflegten globalen Allowlist?
    pub(super) fn community_protected(&self, net: &IpNet) -> bool {
        self.peers.community_allow_overlaps(net) || self.allow().global_overlaps(net)
    }

    /// Grund, warum der Master ein Community-Ergebnis fuer `net` nie uebernimmt (Community-
    /// und globale Allowlist, eigene aktive Clients, Admin-/Peer-Netze); sonst `None`.
    pub(super) fn community_never_block_reason(&self, net: &IpNet) -> Option<&'static str> {
        if self.community_protected(net) {
            return Some("allowlisted");
        }
        if self.active_client_overlaps_any_zone(net) {
            return Some("own_client");
        }
        if self.infra_overlaps(net) {
            return Some("never_block");
        }
        None
    }

    /// Liest die Community-Allowlist neu (Konfiguration und Datei). Bei einem Fehler
    /// bleibt der bisherige Stand; es wird gedrosselt alarmiert.
    ///
    /// # Errors
    /// Ungueltiger Eintrag oder nicht lesbare Datei.
    pub async fn reload_community_allowlist(&self) -> Result<usize, MasterError> {
        // Das Lesen der Datei läuft im Blocking-Pool, damit ein haengendes Dateisystem
        // (etwa NFS) keinen Runtime-Worker blockiert. Ein Panic des Tasks zaehlt wie ein
        // Ladefehler: der bisherige Stand bleibt.
        let peers = self.peers.clone();
        let loaded = match tokio::task::spawn_blocking(move || peers.reload_community_allow()).await
        {
            Ok(r) => r,
            Err(e) => Err(crate::config::ConfigError::Invalid(format!(
                "community allowlist reload task failed: {e}"
            ))),
        };
        match loaded {
            Ok(n) => Ok(n),
            Err(e) => {
                self.peers
                    .alarm(
                        self.store.as_ref(),
                        &self.master_id,
                        "community_allowlist_reload_failed",
                        serde_json::json!({ "error": e.to_string() }),
                    )
                    .await;
                Err(MasterError::Invalid(e.to_string()))
            }
        }
    }

    /// Community-weite Quellen-Limits (Neue je Stunde, abgedeckte Adressen, neue
    /// Decisions je beteiligtem Betreiber). `peer` ist der Absender fuer den Alarm.
    async fn check_community_limits(
        &self,
        operators: &[String],
        net: &IpNet,
        peer: &str,
        now: Millis,
    ) -> Result<(), &'static str> {
        let cfg = &self.peers.community;
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, "community limit check failed");
            "internal"
        };
        let since = now.saturating_sub(HOUR_MS);
        let usage = self
            .store
            .community_usage(since, now)
            .await
            .map_err(|e| internal(&e))?;
        let mut exceeded = if usage.new_since >= u64::from(cfg.max_new_per_hour) {
            Some(("new_per_hour", String::new()))
        } else if usage.active_units.saturating_add(address_units(net)) > cfg.max_covered_addresses
        {
            Some(("covered_addresses", String::new()))
        } else {
            None
        };
        if exceeded.is_none() {
            for op in operators {
                let n = self
                    .store
                    .community_operator_new_since(op, since)
                    .await
                    .map_err(|e| internal(&e))?;
                if n >= u64::from(cfg.max_new_per_operator_per_hour) {
                    exceeded = Some(("new_per_operator", op.clone()));
                    break;
                }
            }
        }
        if let Some((which, operator)) = exceeded {
            self.peers
                .alarm_for(
                    self.store.as_ref(),
                    peer,
                    "community_limit_exceeded",
                    which,
                    serde_json::json!({
                        "limit": which,
                        "operator": operator,
                        "new_last_hour": usage.new_since,
                        "active_units": usage.active_units,
                    }),
                )
                .await;
            return Err("community_limit");
        }
        Ok(())
    }

    // -------------------------------------------------------- Eintritt

    /// Beitrag eines Sub-Masters zur Kandidatensammlung. Ergebnis-Label: `applied`
    /// (Quorum erreicht, Community-Decision angelegt), `pending`, `covered` oder
    /// Ablehnungsgrund.
    pub(super) async fn community_contribution(
        &self,
        inc: &Incoming,
    ) -> Result<&'static str, &'static str> {
        let cfg = &self.peers.community;
        let now = inc.now;
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, "community contribution failed");
            "internal"
        };
        // Nur Sub-Master mit `receive_mode = apply` zaehlen zum Quorum.
        if inc.sender.receive_mode != ReceiveMode::Apply {
            return Err("receive_mode_observe");
        }
        if self.community_protected(&inc.net) {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    &inc.sender.peer_id,
                    "community_allowlisted",
                    serde_json::json!({ "target": inc.net.to_string(), "origin": inc.origin }),
                )
                .await;
            self.peer_trust_penalty_limited(&inc.sender.peer_id, "allowlisted")
                .await;
            return Err("allowlisted");
        }
        // Eigene aktive Clients (jede Zone dieses Masters) und Admin-/Peer-Netze nie sperren.
        if self.active_client_overlaps_any_zone(&inc.net) {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    &inc.sender.peer_id,
                    "community_own_client",
                    serde_json::json!({ "target": inc.net.to_string(), "origin": inc.origin }),
                )
                .await;
            self.peer_trust_penalty_limited(&inc.sender.peer_id, "own_client")
                .await;
            return Err("own_client");
        }
        // Admin and peer networks are never taken over. A hit on an address resolved from a
        // peer endpoint's DNS name also drops the contribution, but does not penalise the
        // sender: whoever controls the DNS name can set that address freely.
        if let Some(kind) = self.infra_hit_kind(&inc.net) {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    &inc.sender.peer_id,
                    "community_never_block",
                    serde_json::json!({ "target": inc.net.to_string(), "origin": inc.origin }),
                )
                .await;
            if kind == InfraKind::Configured {
                self.peer_trust_penalty_limited(&inc.sender.peer_id, "allowlisted")
                    .await;
            }
            return Err("never_block");
        }
        let _guard = self.peers.community_lock.lock().await;
        // Not-Aus/Entfernen/Deaktivieren koennen seit dem Lesen des Absenders gelaufen
        // sein (sie halten ebenfalls `community_lock`): Absender erneut pruefen.
        self.recheck_sources(inc)?;
        let active = self
            .store
            .active_community_decisions(now)
            .await
            .map_err(|e| internal(&e))?;
        for rec in &active {
            let Ok(rn) = rec.target.parse::<IpNet>() else {
                continue;
            };
            if rn.contains(&inc.net) || inc.net.contains(&rn) {
                return self.community_confirmation(rec, inc).await;
            }
        }
        let cooldown_since = now.saturating_sub(ms(cfg.withdraw_cooldown));
        let cooling = self
            .store
            .withdrawn_community_targets(cooldown_since, "dispute_quorum")
            .await
            .map_err(|e| internal(&e))?;
        if cooling.iter().any(|t| {
            t.parse::<IpNet>()
                .is_ok_and(|n| n.contains(&inc.net) || inc.net.contains(&n))
        }) {
            return Err("cooldown");
        }
        if active.len() >= cfg.max_decisions {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    &inc.sender.peer_id,
                    "community_decisions_full",
                    serde_json::json!({ "limit": cfg.max_decisions }),
                )
                .await;
            return Err("community_full");
        }
        self.check_community_limits(
            std::slice::from_ref(&inc.voter),
            &inc.net,
            &inc.sender.peer_id,
            now,
        )
        .await?;
        let mut weight =
            (inc.base_weight + self.asn_weight_bonus(inc)).min(cfg.max_weight_per_vote);
        if inc.body.single_source {
            weight = weight.min(cfg.single_source_weight);
        }
        let weight = if weight.is_finite() {
            weight.max(0.0)
        } else {
            0.0
        };
        let expires = inc
            .body
            .expires_at_ms
            .min(now.saturating_add(ms(cfg.max_ttl)));
        if expires <= now.saturating_add(1000) {
            return Err("expired");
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
        let policy = self.candidate_policy();
        let limits = QuorumLimits {
            max_per_sender: self.peers.cfg.quorum_max_per_sender,
            max_per_voter: self.peers.cfg.quorum_max_per_voter,
        };
        let added: Result<(Option<String>, Option<Verdict>), QuorumError> = {
            let mut q = self.peers.community_quorum();
            q.add(COMMUNITY_ZONE, inc.net, contribution, &policy, &limits, now)
                .map(|evicted| {
                    let v = q.take_if_satisfied(COMMUNITY_ZONE, &inc.net, &policy, 0.0, now);
                    (evicted, v)
                })
        };
        let (evicted, verdict) = match added {
            Ok(r) => r,
            Err(e) => {
                let label = match e {
                    QuorumError::SenderLimit => "quorum_sender_limit",
                    QuorumError::Full => "quorum_full",
                };
                self.peers
                    .alarm(
                        self.store.as_ref(),
                        &inc.sender.peer_id,
                        label,
                        serde_json::json!({ "zone": COMMUNITY_ZONE }),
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
                    serde_json::json!({ "zone": COMMUNITY_ZONE, "by": inc.sender.peer_id }),
                )
                .await;
        }
        let Some(v) = verdict else {
            return Ok("pending");
        };
        self.create_community_decision(&v, inc.net, &inc.sender.peer_id, now)
            .await?;
        Ok("applied")
    }

    /// Legt nach erreichtem Quorum die Community-Decision (Canary-Fassung) an.
    async fn create_community_decision(
        &self,
        v: &Verdict,
        net: IpNet,
        peer: &str,
        now: Millis,
    ) -> Result<(), &'static str> {
        let cfg = &self.peers.community;
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, "creating community decision failed");
            "internal"
        };
        // Beteiligte Betreiber duerfen ihre Limits nicht ueberschreiten.
        self.check_community_limits(&v.voters, &net, peer, now)
            .await?;
        // Schutz kann seit den Beitraegen entstanden sein: ohne Trust-Abzug verwerfen.
        if let Some(reason) = self.community_never_block_reason(&net) {
            self.audit(
                "system",
                "community.contribution_dropped",
                Some(net.to_string()),
                serde_json::json!({ "reason": reason, "by": peer, "voters": v.voters }),
            )
            .await;
            return Err(reason);
        }
        // Score und Szenarien bestimmt nie ein einzelner Beitrag: Minimum bzw.
        // Schnittmenge der starken Stimmen.
        if v.common_scenarios.is_empty() || !v.min_score.is_finite() {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    peer,
                    "community_scenario_disagreement",
                    serde_json::json!({ "target": net.to_string(), "voters": v.voters }),
                )
                .await;
            return Err("scenario_disagreement");
        }
        let (Some(observe_id), Some(block_id)) = (uuid_v7(now), uuid_v7(now)) else {
            return Err("internal");
        };
        let expires = v.expires_at.min(now.saturating_add(ms(cfg.max_ttl)));
        let canary_until = now.saturating_add(ms(cfg.canary_period));
        // Konfidenz: 0.5 an der Schwelle `t_c`, 1.0 ab dem Doppelten.
        #[allow(clippy::cast_possible_truncation)]
        let confidence = (v.weight_sum / (2.0 * cfg.t_c)).clamp(0.0, 1.0) as f32;
        let score = v.min_score;
        let scenarios = v.common_scenarios.clone();
        let body = community_body(
            &self.master_id,
            observe_id.to_vec(),
            net,
            Action::Observe,
            score,
            confidence,
            &scenarios,
            now,
            // Die Canary-Fassung bleibt gueltig, bis die Decision ablaeuft: ein Canary-
            // Peer, der erst spaeter verbindet, kann sie noch erhalten.
            expires,
        );
        let origin = sign_origin(&self.identity.signing_key, &body).map_err(|e| internal(&e))?;
        let signed = Decision {
            origin: Some(origin),
            provenance: Vec::new(),
        };
        self.store
            .add_community_decision(&NewCommunityDecision {
                observe_id: observe_id.to_vec(),
                block_id: block_id.to_vec(),
                target: net.to_string(),
                created_at: now,
                canary_until,
                expires_at: expires,
                score,
                confidence,
                scenarios,
                contributors: v.voters.clone(),
                votes: v.votes.clone(),
                covered: address_units(&net),
                signed_observe: signed.encode_to_vec(),
            })
            .await
            .map_err(|e| internal(&e))?;
        self.audit(
            "system",
            "community.decision_created",
            Some(net.to_string()),
            serde_json::json!({
                "decision_id": hex(&observe_id),
                "voters": v.voters,
                "confidence": confidence,
                "canary_until": canary_until,
                "expires_at": expires,
            }),
        )
        .await;
        self.peers.request_forward();
        Ok(())
    }

    /// Bestaetigung einer bereits abgedeckten Community-Decision durch eine weitere
    /// unabhaengige Meldung (relevant nur nach einem Dispute).
    async fn community_confirmation(
        &self,
        rec: &CommunityDecisionRecord,
        inc: &Incoming,
    ) -> Result<&'static str, &'static str> {
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, "community confirmation failed");
            "internal"
        };
        let cfg = &self.peers.community;
        let weight = inc.base_weight.min(cfg.max_weight_per_vote);
        // Bestaetiger mit Trust 0 (Gewicht 0) zaehlen nicht.
        if rec.disputed_at.is_none()
            || rec.state == CommunityState::Withdrawn
            || inc.body.single_source
            || !weight.is_finite()
            || weight <= 0.0
            || rec.contributors.contains(&inc.voter)
        {
            return Ok("covered");
        }
        let events = self
            .store
            .community_events(rec.id)
            .await
            .map_err(|e| internal(&e))?;
        if events
            .iter()
            .any(|e| e.kind == "dispute" && !e.automatic && e.operator_id == inc.voter)
        {
            return Ok("covered");
        }
        let added = self
            .store
            .add_community_event(&NewCommunityEvent {
                decision_id: rec.id,
                kind: CommunityEventKind::Confirm,
                operator_id: inc.voter.clone(),
                peer_id: inc.sender.peer_id.clone(),
                at: inc.now,
                reason: String::new(),
                weight,
                automatic: false,
            })
            .await
            .map_err(|e| internal(&e))?;
        if !added {
            return Ok("covered");
        }
        let events = self
            .store
            .community_events(rec.id)
            .await
            .map_err(|e| internal(&e))?;
        let confirms = events.iter().filter(|e| e.kind == "confirm").count();
        let confirm_weight: f64 = events
            .iter()
            .filter(|e| e.kind == "confirm")
            .map(|e| e.weight)
            .sum();
        if confirms >= usize::try_from(cfg.k_dispute).unwrap_or(usize::MAX)
            && confirm_weight >= cfg.t_dispute
            && self
                .store
                .confirm_community_decision(rec.id, inc.now)
                .await
                .map_err(|e| internal(&e))?
        {
            self.audit(
                "system",
                "community.decision_confirmed",
                Some(rec.target.clone()),
                serde_json::json!({ "decision_id": hex(&rec.observe_id), "confirmations": confirms }),
            )
            .await;
            self.penalize_false_disputes(&events).await;
        }
        Ok("covered")
    }

    /// Trust-Abzug fuer Dispute-Sender einer spaeter bestaetigten Decision (einmal je
    /// Dispute).
    async fn penalize_false_disputes(&self, events: &[CommunityEventRecord]) {
        // Automatische Disputes (Hinweise) werden nie bestraft; bestraft werden nur
        // manuelle Disputes.
        for e in events
            .iter()
            .filter(|e| e.kind == "dispute" && !e.automatic && !e.penalized)
        {
            if self
                .store
                .mark_community_event_penalized(e.id)
                .await
                .unwrap_or(false)
            {
                self.peer_trust_penalty(std::slice::from_ref(&e.peer_id), "false_dispute")
                    .await;
            }
        }
    }

    // ---------------------------------------------------------- Dispute

    /// Bewertet einen eingehenden Dispute (Ergebnis-Label: `paused`, `withdrawn`,
    /// `duplicate` oder Ablehnungsgrund).
    pub async fn handle_peer_dispute(
        &self,
        dir: &dyn KeyDirectory,
        peer_id: &str,
        signed: Signed,
    ) -> &'static str {
        let label = match self.evaluate_peer_dispute(dir, peer_id, signed).await {
            Ok(l) | Err(l) => l,
        };
        self.peers.count_decision(peer_id, label);
        label
    }

    async fn evaluate_peer_dispute(
        &self,
        dir: &dyn KeyDirectory,
        peer_id: &str,
        signed: Signed,
    ) -> Result<&'static str, &'static str> {
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, "dispute processing failed");
            "internal"
        };
        let cfg = &self.peers.community;
        let sender = self
            .peers
            .registry
            .get(peer_id)
            .filter(|p| p.enabled)
            .ok_or("peer_removed")?;
        if sender.receive_mode == ReceiveMode::Off {
            return Err("receive_mode_none");
        }
        if !cfg.enabled || sender.role != PeerRole::DownstreamSubmaster {
            return Err("not_submaster");
        }
        if sender.receive_mode != ReceiveMode::Apply {
            return Err("receive_mode_observe");
        }
        let operator = sender.operator_id.clone().ok_or("no_operator")?;
        // Zu wenig Trust: der Dispute darf nichts pausieren (und zaehlt nicht).
        if sender.trust_score < cfg.dispute_min_trust {
            return Err("dispute_low_trust");
        }
        if !self
            .peers
            .dispute_allowed(&operator, cfg.dispute_max_per_hour)
        {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    peer_id,
                    "dispute_rate_limited",
                    serde_json::json!({ "operator": operator }),
                )
                .await;
            return Err("dispute_rate_limited");
        }
        let d = verify_dispute(&signed, |kid| {
            dir.resolve(kid).map(|e| (e.public_key, e.master_id))
        })
        .map_err(|e| match e {
            swarmblock_core::provenance::ProvenanceError::UnknownKey(_) => "unknown_origin",
            _ => "bad_dispute",
        })?;
        if d.origin_master_id != peer_id {
            return Err("wrong_sender");
        }
        let now = self.now();
        let tolerance =
            i64::try_from(self.peers.cfg.clock_skew_tolerance.as_millis()).unwrap_or(i64::MAX);
        if d.observed_at_ms > now.saturating_add(tolerance) {
            return Err("invalid");
        }
        let net = d
            .target
            .as_ref()
            .and_then(|t| ip_prefix_to_net(t).ok())
            .map(normalize_net)
            .ok_or("invalid")?;
        let _guard = self.peers.community_lock.lock().await;
        let rec = self
            .store
            .get_community_decision_by_wire_id(&d.community_decision_id, now)
            .await
            .map_err(|e| internal(&e))?
            .ok_or("unknown_decision")?;
        if rec.state == CommunityState::Withdrawn {
            return Err("withdrawn");
        }
        let rn = rec.target.parse::<IpNet>().map_err(|e| internal(&e))?;
        if !rn.contains(&net) {
            return Err("target_mismatch");
        }
        // Duplikate desselben Betreibers verbrauchen das Rate-Limit nicht erneut.
        let events = self
            .store
            .community_events(rec.id)
            .await
            .map_err(|e| internal(&e))?;
        if events
            .iter()
            .any(|e| e.kind == "dispute" && e.operator_id == operator && e.automatic == d.automatic)
        {
            self.peers.dispute_refund(&operator);
            return Ok("duplicate");
        }
        // Nur wer genau diese Fassung nachweislich erhalten hat, darf disputen.
        let kind = if d.community_decision_id == rec.block_id {
            "block"
        } else {
            "observe"
        };
        let delivered = self
            .store
            .community_deliveries(rec.id)
            .await
            .map_err(|e| internal(&e))?
            .iter()
            .any(|x| x.peer_id == peer_id && x.kind == kind);
        if !delivered {
            return Err("not_delivered");
        }
        let weight = sender.trust_score.max(0.0).min(cfg.max_weight_per_vote);
        let reason: String = d.reason.chars().filter(|c| !c.is_control()).collect();
        let added = self
            .store
            .add_community_event(&NewCommunityEvent {
                decision_id: rec.id,
                kind: CommunityEventKind::Dispute,
                operator_id: operator.clone(),
                peer_id: peer_id.to_owned(),
                at: now,
                reason: reason.clone(),
                weight,
                automatic: d.automatic,
            })
            .await
            .map_err(|e| internal(&e))?;
        if !added {
            self.peers.dispute_refund(&operator);
            return Ok("duplicate");
        }
        if d.automatic {
            // Hinweis: kein Pausieren, kein Quorum, kein Trust-Abzug.
            self.audit(
                "system",
                "community.dispute",
                Some(rec.target.clone()),
                serde_json::json!({
                    "decision_id": hex(&d.community_decision_id),
                    "operator": operator,
                    "peer": peer_id,
                    "reason": reason,
                    "automatic": true,
                }),
            )
            .await;
            return Ok("hint");
        }
        self.store
            .pause_community_decision(
                rec.id,
                now,
                now.saturating_add(ms(cfg.dispute_pause)),
                ms(cfg.dispute_pause_max),
            )
            .await
            .map_err(|e| internal(&e))?;
        self.audit(
            "system",
            "community.dispute",
            Some(rec.target.clone()),
            serde_json::json!({
                "decision_id": hex(&d.community_decision_id),
                "operator": operator,
                "peer": peer_id,
                "reason": reason,
                "automatic": false,
            }),
        )
        .await;
        let events = self
            .store
            .community_events(rec.id)
            .await
            .map_err(|e| internal(&e))?;
        if rec.confirmed_at.is_some() {
            // Bereits durch unabhaengige Meldungen bestaetigt: falscher Dispute.
            self.penalize_false_disputes(&events).await;
        }
        // Zaehlend sind nur manuelle Disputes.
        let ops: BTreeSet<&str> = events
            .iter()
            .filter(|e| e.kind == "dispute" && !e.automatic)
            .map(|e| e.operator_id.as_str())
            .collect();
        let sum: f64 = events
            .iter()
            .filter(|e| e.kind == "dispute" && !e.automatic)
            .map(|e| e.weight)
            .sum();
        if ops.len() >= usize::try_from(cfg.k_dispute).unwrap_or(usize::MAX) && sum >= cfg.t_dispute
        {
            if rec.confirmed_at.is_some() {
                // Bestaetigt: kein automatischer Rueckzug, sondern Admin-Pruefung.
                let marked = self
                    .store
                    .mark_community_review_needed(rec.id)
                    .await
                    .map_err(|e| internal(&e))?;
                if marked {
                    self.peers
                        .alarm(
                            self.store.as_ref(),
                            peer_id,
                            "community_dispute_review",
                            serde_json::json!({
                                "decision_id": hex(&rec.observe_id),
                                "operator": operator,
                            }),
                        )
                        .await;
                    self.audit(
                        "system",
                        "community.dispute_review",
                        Some(rec.target.clone()),
                        serde_json::json!({
                            "decision_id": hex(&rec.observe_id),
                            "disputing_operators": ops.len(),
                        }),
                    )
                    .await;
                }
                return Ok("review_needed");
            }
            self.withdraw_community_locked(&rec, "dispute_quorum")
                .await
                .map_err(|e| internal(&e))?;
            if cfg.penalize_contributors_on_withdraw {
                self.penalize_contributors(&rec).await;
            }
            return Ok("withdrawn");
        }
        Ok("paused")
    }

    /// Admin-Rueckzug einer aktiven Community-Decision (z. B. nach `review_needed`).
    /// Ohne Trust-Abzug der Beitragenden. Liefert `false`, wenn keine aktive Decision
    /// mit dieser ID existiert.
    ///
    /// # Errors
    /// Speicherfehler.
    pub async fn withdraw_community_by_admin(&self, decision_id: i64) -> Result<bool, MasterError> {
        let _guard = self.peers.community_lock.lock().await;
        let now = self.now();
        let Some(rec) = self
            .store
            .active_community_decisions(now)
            .await?
            .into_iter()
            .find(|r| r.id == decision_id)
        else {
            return Ok(false);
        };
        self.withdraw_community_locked(&rec, "admin_withdraw")
            .await?;
        Ok(true)
    }

    /// Whether the community master role (`[community] enabled`) is active on this master.
    #[must_use]
    pub fn community_enabled(&self) -> bool {
        self.peers.community.enabled
    }

    /// Gedrosselter Trust-Abzug fuer die Sub-Master, die zu einer per Dispute-Quorum
    /// zurueckgezogenen Decision beigetragen haben.
    async fn penalize_contributors(&self, rec: &CommunityDecisionRecord) {
        let mut peers: BTreeSet<String> = rec.votes.iter().map(|v| v.sender.clone()).collect();
        if peers.is_empty() {
            // Altbestand ohne gespeicherte Stimmen: Sub-Master der beteiligten Betreiber.
            peers = self
                .peers
                .registry
                .all()
                .iter()
                .filter(|p| {
                    p.role == PeerRole::DownstreamSubmaster
                        && p.operator_id
                            .as_ref()
                            .is_some_and(|o| rec.contributors.contains(o))
                })
                .map(|p| p.peer_id.clone())
                .collect();
        }
        for peer in peers {
            self.peer_trust_penalty_limited(&peer, "withdrawn_decision")
                .await;
        }
    }

    /// Prueft die gespeicherten Stimmen aller aktiven Community-Decisions gegen die
    /// Registry (Absender/Ursprung noch aktiviert, `apply`); erfuellen die verbleibenden
    /// das Quorum (`k_c`, `t_c`) nicht mehr, wird die Decision zurueckgezogen
    /// (`submaster_removed`). Aufrufer halten `community_lock`.
    pub(super) async fn reevaluate_community_votes_locked(&self) -> Result<(), MasterError> {
        let cfg = &self.peers.community;
        let reg = &self.peers.registry;
        let now = self.now();
        for rec in self.store.active_community_decisions(now).await? {
            if rec.votes.is_empty() {
                continue;
            }
            let valid: Vec<&CommunityVote> = rec
                .votes
                .iter()
                .filter(|v| {
                    reg.get(&v.sender).is_some_and(|p| {
                        p.enabled
                            && p.role == PeerRole::DownstreamSubmaster
                            && p.receive_mode == ReceiveMode::Apply
                    }) && !reg.get(&v.origin).is_some_and(|p| !p.enabled)
                })
                .collect();
            let strong = valid.iter().filter(|v| v.strong).count();
            let sum: f64 = valid.iter().map(|v| v.weight).sum();
            if strong < usize::try_from(cfg.k_c).unwrap_or(usize::MAX) || sum < cfg.t_c {
                self.withdraw_community_locked(&rec, "submaster_removed")
                    .await?;
            }
        }
        Ok(())
    }

    /// Zieht eine Community-Decision zurueck und widerruft alle verteilten Fassungen
    /// (signierte Revocations an alle Peers). Aufrufer halten `community_lock`.
    async fn withdraw_community_locked(
        &self,
        rec: &CommunityDecisionRecord,
        reason: &str,
    ) -> Result<(), MasterError> {
        let now = self.now();
        if !self
            .store
            .withdraw_community_decision(rec.id, now, reason)
            .await?
        {
            return Ok(());
        }
        let mut versions = vec![&rec.signed_observe];
        if let Some(b) = &rec.signed_block {
            versions.push(b);
        }
        for raw in versions {
            let body = Decision::decode(raw.as_slice())
                .ok()
                .and_then(|d| d.origin)
                .and_then(|o| DecisionBody::decode(o.payload.as_slice()).ok());
            let Some(body) = body else { continue };
            // Revocation bis zum Ablauf der Decision (Empfaenger ignorieren Unbekanntes).
            let mut body = body;
            body.expires_at_ms = body.expires_at_ms.max(rec.expires_at);
            self.store_own_revocation(&body, reason).await?;
        }
        self.audit(
            "system",
            "community.decision_withdrawn",
            Some(rec.target.clone()),
            serde_json::json!({ "decision_id": hex(&rec.observe_id), "reason": reason }),
        )
        .await;
        self.peers.request_forward();
        Ok(())
    }

    // ------------------------------------------------ Dispute senden

    /// Sendet einen origin-signierten Dispute an einen `upstream_community`-Peer.
    ///
    /// # Errors
    /// Unbekannter Peer, falsche Rolle, ungueltige Eingabe, kein Senden/keine Session.
    pub async fn send_dispute(
        &self,
        peer_id: &str,
        target: IpNet,
        community_decision_id: Vec<u8>,
        reason: &str,
    ) -> Result<(), AdminError> {
        self.send_dispute_inner(peer_id, target, community_decision_id, reason, false)
            .await
    }

    /// Gemeinsamer Versand; `automatic` wird nur von `auto_dispute` gesetzt.
    async fn send_dispute_inner(
        &self,
        peer_id: &str,
        target: IpNet,
        community_decision_id: Vec<u8>,
        reason: &str,
        automatic: bool,
    ) -> Result<(), AdminError> {
        let peer = self
            .peers
            .registry
            .get(peer_id)
            .filter(|p| p.enabled)
            .ok_or(AdminError::NotFound)?;
        if peer.role != PeerRole::UpstreamCommunity {
            return Err(AdminError::Invalid(
                "peer is not an upstream community master".into(),
            ));
        }
        if community_decision_id.len() != 16 {
            return Err(AdminError::Invalid(
                "community_decision_id must be 16 bytes".into(),
            ));
        }
        if reason.chars().count() > MAX_REASON || reason.chars().any(char::is_control) {
            return Err(AdminError::Invalid(
                "reason is too long or contains control characters".into(),
            ));
        }
        let dispute = Dispute {
            target: Some(net_to_ip_prefix(&target)),
            community_decision_id: community_decision_id.clone(),
            reason: reason.to_owned(),
            observed_at_ms: self.now(),
            origin_master_id: self.master_id.clone(),
            automatic,
        };
        let signed = sign_dispute(&self.identity.signing_key, &dispute)
            .map_err(|e| AdminError::Invalid(format!("signing dispute failed: {e}")))?;
        self.peers
            .send(self.store.as_ref(), peer_id, PeerBody::Dispute(signed))
            .await
            .map_err(|e| match e {
                super::SendError::SendDisabled => {
                    AdminError::InvalidState("sending to this peer is disabled")
                }
                super::SendError::NotConnected => AdminError::InvalidState("peer is not connected"),
                other => AdminError::Invalid(other.to_string()),
            })?;
        self.audit(
            "system",
            "peer.dispute_sent",
            Some(peer_id.to_owned()),
            serde_json::json!({
                "target": target.to_string(),
                "decision_id": hex(&community_decision_id),
                "reason": reason,
                "automatic": automatic,
            }),
        )
        .await;
        Ok(())
    }

    /// Automatischer Dispute bei lokalem Allowlist-/Allow-Treffer einer direkt vom
    /// Community-Master empfangenen Community-Decision (`auto_dispute`).
    pub(super) async fn auto_dispute(&self, inc: &Incoming, reason: &str) {
        if !self.peers.community.auto_dispute
            || inc.sender.role != PeerRole::UpstreamCommunity
            || inc.origin != inc.sender.peer_id
            || DecisionSource::try_from(inc.body.source) != Ok(DecisionSource::Community)
        {
            return;
        }
        // Je Decision hoechstens ein automatischer Dispute (nicht je Zone).
        if !self.peers.auto_dispute_once(&inc.body.decision_id) {
            return;
        }
        if let Err(e) = self
            .send_dispute_inner(
                &inc.sender.peer_id,
                inc.net,
                inc.body.decision_id.clone(),
                reason,
                true,
            )
            .await
        {
            tracing::warn!(peer = %inc.sender.peer_id, error = %e, "auto dispute not sent");
        }
    }

    // ------------------------------------------- Hochstufung / Pflege

    /// Stuft Canary-Decisions nach der Beobachtungszeit hoch (sofern nicht pausiert),
    /// zieht Decisions auf der Allowlist zurueck und raeumt auf (nur `[community] enabled`).
    pub async fn community_maintenance(&self) -> Result<(), MasterError> {
        let cfg = &self.peers.community;
        if !cfg.enabled {
            return Ok(());
        }
        if self.peers.community_allow_reload_due(ALLOWLIST_RELOAD_MS) {
            if let Err(e) = self.reload_community_allowlist().await {
                tracing::error!(error = %e, "reloading the community allowlist failed; keeping the old one");
            }
        }
        let _guard = self.peers.community_lock.lock().await;
        let now = self.now();
        self.reevaluate_community_votes_locked().await?;
        for rec in self.store.active_community_decisions(now).await? {
            if rec.state != CommunityState::Canary
                || now < rec.canary_until
                || now < rec.paused_until
            {
                continue;
            }
            let Ok(net) = rec.target.parse::<IpNet>() else {
                continue;
            };
            if let Some(reason) = self.community_never_block_reason(&net) {
                self.withdraw_community_locked(&rec, reason).await?;
                continue;
            }
            if rec.expires_at <= now.saturating_add(1000) {
                continue;
            }
            if cfg.canary_required && !self.canary_observed(&rec, now).await? {
                continue;
            }
            let body = community_body(
                &self.master_id,
                rec.block_id.clone(),
                net,
                Action::Block,
                rec.score,
                rec.confidence,
                &rec.scenarios,
                now,
                rec.expires_at,
            );
            let origin = sign_origin(&self.identity.signing_key, &body)
                .map_err(|e| MasterError::Invalid(format!("signing failed: {e}")))?;
            let signed = Decision {
                origin: Some(origin),
                provenance: Vec::new(),
            };
            if self
                .store
                .promote_community_decision(rec.id, now, &signed.encode_to_vec())
                .await?
            {
                self.audit(
                    "system",
                    "community.decision_promoted",
                    Some(rec.target.clone()),
                    serde_json::json!({ "decision_id": hex(&rec.block_id) }),
                )
                .await;
                self.peers.request_forward();
            }
        }
        // Zurueckgezogene Decisions bleiben mindestens bis zum Ende der Sperrzeit.
        let retention = ms(self.peers.cfg.decision_retention).max(ms(cfg.withdraw_cooldown));
        self.store
            .prune_community(now.saturating_sub(retention))
            .await?;
        let window = ms(cfg.window);
        self.peers.community_quorum().prune(now, |_| window);
        Ok(())
    }

    /// Ist die Beobachtungszeit abgelaufen, gerechnet ab der nachweislichen Zustellung
    /// der Canary-Fassung an den ersten (noch aktivierten) Canary-Peer? Ohne Zustellung
    /// wartet die Decision und es wird alarmiert.
    async fn canary_observed(
        &self,
        rec: &CommunityDecisionRecord,
        now: Millis,
    ) -> Result<bool, MasterError> {
        let cfg = &self.peers.community;
        let first = self
            .store
            .community_deliveries(rec.id)
            .await?
            .into_iter()
            .filter(|d| {
                d.kind == "observe"
                    && self.peers.registry.get(&d.peer_id).is_some_and(|p| {
                        p.enabled && p.canary && p.role == PeerRole::DownstreamSubmaster
                    })
            })
            .map(|d| d.at)
            .min();
        let Some(first) = first else {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    &self.master_id,
                    "community_no_canary_peers",
                    serde_json::json!({
                        "target": rec.target,
                        "decision_id": hex(&rec.observe_id),
                    }),
                )
                .await;
            return Ok(false);
        };
        Ok(now >= first.saturating_add(ms(cfg.canary_period)))
    }

    // ---------------------------------------------------------- Senden

    /// Sendet Community-Decisions an die verbundenen Sub-Master: Canary-Fassung nur an
    /// Canary-Peers, hochgestufte Fassung an alle; pausierte Decisions nicht.
    /// Liefert die Zahl gesendeter Nachrichten und die Marken der aktuellen Decisions.
    pub(super) async fn forward_community(
        &self,
        peers: &[std::sync::Arc<PeerRecord>],
        now: Millis,
    ) -> Result<(usize, Vec<String>), MasterError> {
        if !self.peers.community.enabled {
            return Ok((0, Vec::new()));
        }
        let rows = self.store.active_community_decisions(now).await?;
        let mut keys = Vec::new();
        for r in &rows {
            keys.push(format!("c:o:{}", r.id));
            keys.push(format!("c:b:{}", r.id));
        }
        let mut sent = 0;
        for peer in peers
            .iter()
            .filter(|p| p.role == PeerRole::DownstreamSubmaster)
        {
            let Ok(policy) = ForwardPolicy::parse(&peer.forward_policy_json) else {
                continue;
            };
            for r in &rows {
                if now < r.paused_until || !policy.permits(r.score, &r.scenarios) {
                    continue;
                }
                let Ok(net) = r.target.parse::<IpNet>() else {
                    continue;
                };
                if self.community_protected(&net) {
                    continue;
                }
                let (key, raw, kind) = match r.state {
                    CommunityState::Canary if peer.canary => {
                        (format!("c:o:{}", r.id), Some(&r.signed_observe), "observe")
                    }
                    CommunityState::Distributed => {
                        (format!("c:b:{}", r.id), r.signed_block.as_ref(), "block")
                    }
                    _ => continue,
                };
                let Some(raw) = raw else { continue };
                let Ok(decision) = Decision::decode(raw.as_slice()) else {
                    continue;
                };
                if !self.peers.mark_sent(&peer.peer_id, key.clone()) {
                    continue;
                }
                let n = self.send_decision(&peer.peer_id, &key, decision).await;
                sent += n;
                if n > 0 {
                    // Versandprotokoll: Zustellung dieser Fassung an diesen Sub-Master.
                    if let Err(e) = self
                        .store
                        .record_community_delivery(r.id, &peer.peer_id, kind, now)
                        .await
                    {
                        tracing::error!(error = %e, "recording community delivery failed");
                    }
                }
            }
        }
        Ok((sent, keys))
    }

    // ---------------------------------------------------------- Status

    /// Offene Kandidaten, Community-Decisions und Disputes (Anzeige).
    pub async fn community_status(&self, limit: u32) -> Result<CommunityStatus, MasterError> {
        let cfg = &self.peers.community;
        let now = self.now();
        let candidates = if cfg.enabled {
            self.peers
                .community_quorum()
                .candidates(COMMUNITY_ZONE, now, ms(cfg.window))
                .into_iter()
                .map(|(net, voters, weight)| CandidateInfo {
                    target: net.to_string(),
                    voters,
                    weight,
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut decisions = Vec::new();
        for record in self.store.list_community_decisions(limit).await? {
            let events = self.store.community_events(record.id).await?;
            let confirmations = events.iter().filter(|e| e.kind == "confirm").count();
            let disputes = events.into_iter().filter(|e| e.kind == "dispute").collect();
            decisions.push(CommunityDecisionInfo {
                record,
                disputes,
                confirmations,
            });
        }
        Ok(CommunityStatus {
            enabled: cfg.enabled,
            candidates,
            decisions,
        })
    }
}

/// Origin-Body einer Community-Decision (Datenumfang wie bei lokalen Decisions: nur
/// Ziel, Szenarien, Score/Konfidenz, Zeiten, Flags; keine Zone, Version, Strikes).
#[allow(clippy::too_many_arguments)]
fn community_body(
    master_id: &str,
    decision_id: Vec<u8>,
    net: IpNet,
    action: Action,
    score: f32,
    confidence: f32,
    scenarios: &[String],
    created_at_ms: Millis,
    expires_at_ms: Millis,
) -> DecisionBody {
    DecisionBody {
        decision_id,
        version: 0,
        zone_id: String::new(),
        shareable: true,
        override_class: OverrideClass::None.into(),
        audit_id: String::new(),
        single_source: false,
        target: Some(net_to_ip_prefix(&net)),
        action: action.into(),
        source: DecisionSource::Community.into(),
        score,
        confidence,
        scenarios: scenarios.to_vec(),
        created_at_ms,
        expires_at_ms,
        strike: 0,
        origin_master_id: master_id.to_owned(),
        access_evidence: None,
    }
}
