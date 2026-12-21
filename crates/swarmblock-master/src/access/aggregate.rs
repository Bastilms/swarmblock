//! Aggregation am Access-Master (TECH_STACK 2.12 "Aggregation", 5.3 bis 5.5, 5.8).
//!
//! Die Meldungen (origin-signierte Decisions) der kleinen Master zaehlen je
//! `account_id` wie ein Client einer Zone (`[access] zone_id`): mehrere Master eines
//! Accounts sind eine Stimme, die Zonengroesse ist die Zahl aktiver Accounts.
//!
//! # Bewertung eines Zaehl-Schluessels
//!
//! Gewicht einer Stimme = Trust des Accounts (hoechstens `access.max_trust`); steht der
//! Schluessel noch in der Karenzzeit (`grace_until`), hoechstens `access.grace_weight`
//! (Minimalgewicht). Eine Decision entsteht, wenn die Summe der Gewichte der Stimmen im
//! Zonenfenster `t_local` erreicht und mindestens ein Account ein vertrauenswuerdiger
//! Beitragender ist (`trust >= new_client_trust_threshold`, nie ein neuer Account allein).
//!
//! * **Quorum:** mindestens `access.min_accounts` (>= 2) *unabhaengige* Accounts: nicht
//!   in der Karenzzeit, Gewicht mindestens `new_client_trust_threshold`. Ergebnis: Decision
//!   ohne `single_source`, mit signierter Evidenz (Accounts, Subnetze der
//!   Verbindungs-IPs, ASNs = 0 ohne ASN-Datenbank, `asn_bonus` ist nur ein Haken).
//! * **Unter dem Quorum** (auch ein einzelner Account): `single_source = true`. Das
//!   `single_source`-Flag der kleinen Master schliesst nie aus; abweichend von `k = 1`
//!   bleibt `shareable = true`, der Access-Master ist der Aggregator (5.3).
//! * **Score und Konfidenz** der Decision stammen aus der eigenen Bewertung des
//!   Access-Masters (Summe der Gewichte der zaehlenden Stimmen, Konfidenz 0.5 an der
//!   Schwelle `t_local`, 1.0 ab dem Doppelten), nie aus Werten der kleinen Master.
//! * **Rueckzug:** die Stimmen hinter einer Decision (Account, Gewicht, Rang) werden
//!   gehalten, solange sie lebt. Wird ein Account gesperrt oder entfernt oder verliert
//!   er seinen letzten gueltigen Schluessel, werden die Decisions zurueckgezogen
//!   (signierte Revocation), die ohne ihn das Quorum nicht mehr erfuellen.
//! * **Trust:** niedriger Start, Zuwachs nur durch unabhaengige Bestaetigungen
//!   (`TrustLedger::confirm`: anderes Subnetz der Verbindungs-IP), gedeckelt.
//! * **Limits je Account:** Rate (`account_decisions_per_minute`), neue Ziele je Stunde,
//!   `decision_id`-Deduplikation.
//!
//! Die Decision wird als `source = local` in der Access-Zone abgelegt und geht ueber den
//! normalen Peer-Abgleich (`send_enabled`, `forward_policy`) an die Community.

use std::collections::BTreeSet;
use std::sync::Arc;

use ipnet::IpNet;
use swarmblock_core::blocklist::{ip_prefix_to_net, net_to_ip_prefix, validate_decision};
use swarmblock_core::crypto::HybridPublicKey;
use swarmblock_core::net::normalize_net;
use swarmblock_core::provenance::verify_chain;
use swarmblock_core::scoring::{next_ttl, ClientInfo, ConfirmOutcome, ScoreBoard, ZonePolicy};
use swarmblock_proto::v1::{
    AccessEvidence, Action, AggregateBatch, Decision, DecisionBody, DecisionSource, OverrideClass,
};

use super::{subnet_of, Contrib, Report};
use crate::error::MasterError;
use crate::peer::aggregate::count_factor;
use crate::state::{MasterState, MasterStore};
use crate::store::{
    AccessAccount, AccessDecisionVotes, AccessKey, AccessStatus, AccessVote, Millis, PeerRecord,
    PeerRole, Strike,
};
use crate::util::{hex, uuid_v7};

const MAX_SCENARIOS: usize = 16;
const MAX_SCENARIO_LEN: usize = 64;
/// Hoechstzahl Beitraege je Zaehl-Schluessel (Speicherbegrenzung).
const MAX_REPORTS_PER_KEY: usize = 256;
/// Hoechstzahl Zaehl-Schluessel.
const MAX_KEYS: usize = 100_000;

/// Zonen-Policy der Access-Zone (Standard; per Zonen-API aenderbar).
#[must_use]
pub fn default_zone_policy(cfg: &crate::config::AccessConfig) -> ZonePolicy {
    let mut p = ZonePolicy {
        t_local: 0.3,
        // Die Policy-Invariante `aggregate_max_score + max_trust * per_client_cap < t_local`
        // gilt unveraendert.
        per_client_cap: 0.3,
        new_client_trust_threshold: 0.3,
        max_trust: cfg.max_trust,
        min_span_secs: 0,
        k_tiers: vec![(0, 1)],
        ..ZonePolicy::default()
    };
    p.trust.initial_trust = cfg.initial_trust;
    p.peer.aggregate_max_score = 0.0;
    // Der Access-Master ist ein Relay fuer Community-Vorschlaege: eine Stimme der
    // Community genuegt (die Community hat ihr Quorum bereits gebildet).
    p.peer.k_peer = 1;
    p.peer.t_peer = 0.2;
    p
}

fn ms(secs: u64) -> Millis {
    i64::try_from(secs).unwrap_or(i64::MAX).saturating_mul(1000)
}

/// Prueft die signierte Aussage eines kleinen Masters und liefert das normalisierte Ziel
/// (IPv4 /32, IPv6 /64 oder /128).
fn check_body(b: &DecisionBody, now: Millis, tolerance: Millis) -> Result<IpNet, &'static str> {
    if b.decision_id.len() != 16
        || DecisionSource::try_from(b.source) != Ok(DecisionSource::Local)
        || OverrideClass::try_from(b.override_class) != Ok(OverrideClass::None)
        || Action::try_from(b.action) != Ok(Action::Block)
        || !b.score.is_finite()
        || !b.confidence.is_finite()
        || b.scenarios.is_empty()
        || b.scenarios.len() > MAX_SCENARIOS
        || b.scenarios
            .iter()
            .any(|s| s.is_empty() || s.len() > MAX_SCENARIO_LEN)
        || b.expires_at_ms <= b.created_at_ms
        || b.created_at_ms > now.saturating_add(tolerance)
    {
        return Err("invalid");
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
    let ok = match net {
        IpNet::V4(n) => n.prefix_len() == 32,
        IpNet::V6(n) => n.prefix_len() == 64 || n.prefix_len() == 128,
    };
    if ok {
        Ok(net)
    } else {
        Err("target_not_host")
    }
}

/// Absender einer Meldung (aus Peer-Tabelle und Store).
struct SmallSender {
    record: Arc<PeerRecord>,
    account: AccessAccount,
    key: AccessKey,
}

/// Eine Stimme eines Accounts zu einem Ziel (aus einer Decision oder einem Aggregat).
struct Vote {
    net: IpNet,
    scenarios: BTreeSet<String>,
    /// Faktor 0..=1 auf das Gewicht (Decision: 1, Aggregat: aus der Meldungszahl).
    factor: f64,
}

/// Ergebnis der Bewertung eines Zaehl-Schluessels.
struct Verdict {
    scenarios: Vec<String>,
    /// Eigene Bewertung des Access-Masters (Summe der Gewichte).
    score: f32,
    /// Eigene Konfidenz (0.5 an der Schwelle, 1.0 ab dem Doppelten).
    confidence: f32,
    evidence: AccessEvidence,
    single_source: bool,
    /// Zaehlende Stimmen (zur Neubewertung beim Wegfall eines Accounts).
    votes: Vec<AccessVote>,
}

impl<S: MasterStore> MasterState<S> {
    /// Legt die Access-Zone an, falls sie fehlt.
    pub async fn ensure_access_zone(&self) -> Result<(), MasterError> {
        let zone = &self.access.cfg.zone_id;
        if self.store.get_zone(zone).await?.is_none() {
            let json = serde_json::to_string(&default_zone_policy(&self.access.cfg))
                .map_err(|e| MasterError::Invalid(e.to_string()))?;
            match self.store.create_zone(zone, &json, self.now()).await {
                Ok(()) | Err(crate::store::StoreError::AlreadyExists) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Bewertet eine Meldung (Decision) eines kleinen Masters. Liefert das
    /// Ergebnis-Label (`applied`, `pending`, `duplicate` oder Ablehnungsgrund).
    pub async fn handle_small_decision(&self, peer_id: &str, decision: Decision) -> &'static str {
        let label = match self.evaluate_small_decision(peer_id, decision).await {
            Ok(l) | Err(l) => l,
        };
        if let Some(account) = self
            .peers
            .registry
            .get(peer_id)
            .and_then(|p| p.account_id.clone())
        {
            self.access.count(&account, |s| {
                if matches!(label, "applied" | "pending" | "covered") {
                    s.accepted += 1;
                    s.last_accepted_at = Some(self.now());
                } else if label != "duplicate" {
                    *s.rejected.entry(label.to_owned()).or_default() += 1;
                }
            });
        }
        label
    }

    async fn evaluate_small_decision(
        &self,
        peer_id: &str,
        decision: Decision,
    ) -> Result<&'static str, &'static str> {
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, "access decision processing failed");
            "internal"
        };
        let acfg = &self.access.cfg;
        let sender = self.small_sender(peer_id).await?;
        let account_id = sender.account.account_id.clone();
        let now = self.now();
        if !self.access.rate_ok(&account_id) {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    peer_id,
                    "access_rate_limit",
                    serde_json::json!({ "account": account_id }),
                )
                .await;
            return Err("rate_limited");
        }
        // Herkunft: Origin-Signatur des Senders, keine Kette (kleine Master senden nur
        // eigene Decisions).
        if !decision.provenance.is_empty() {
            return Err("bad_chain");
        }
        let claimed = decision
            .origin
            .as_ref()
            .and_then(DecisionBody::decode_from)
            .ok_or("bad_chain")?;
        let pk = HybridPublicKey::from_bytes(&sender.record.public_key).map_err(|_| "internal")?;
        let origin_name = claimed.origin_master_id.clone();
        let verified = verify_chain(
            &decision,
            |kid| (*kid == pk.key_id()).then(|| (pk.clone(), origin_name.clone())),
            0,
        )
        .map_err(|_| "bad_chain")?;
        let tolerance =
            i64::try_from(self.peers.cfg.clock_skew_tolerance.as_millis()).unwrap_or(i64::MAX);
        let body = verified.body;
        let net = check_body(&body, now, tolerance)?;
        let zone = acfg.zone_id.clone();
        self.ensure_access_zone().await.map_err(|e| internal(&e))?;
        if self.allow().overlaps(&zone, &net) {
            return Err("allowlisted");
        }
        let policy = self.zone_policy(&zone).await.map_err(|e| internal(&e))?;
        let scenarios: BTreeSet<String> = body
            .scenarios
            .iter()
            .filter(|s| policy.scenarios.contains_key(*s))
            .cloned()
            .collect();
        if scenarios.is_empty() {
            return Err("unknown_scenario");
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(&body.decision_id);
        if !self.first_sight_of(&account_id, id, now) {
            return Ok("duplicate");
        }
        // Score und Konfidenz der Meldung gelten nur als Pruefung auf Endlichkeit; die
        // Decision bewertet der Access-Master selbst.
        let vote = Vote {
            net,
            scenarios,
            factor: 1.0,
        };
        let Some(v) = self
            .cast_vote(peer_id, &sender, &zone, &policy, vote, now)
            .await?
        else {
            return Ok("pending");
        };
        self.issue_access_decision(&zone, net, &policy, &v, now)
            .await
            .map_err(|e| internal(&e))
    }

    /// Bewertet ein `AggregateBatch` eines kleinen Masters (TECH_STACK 2.12 "Aggregation",
    /// Z. 78): jedes Aggregat ist eine Stimme seines Accounts (`single_source` schliesst
    /// hier nicht aus), gewichtet mit Account-Trust x Faktor aus der Meldungszahl. Es gibt
    /// keinen Weg in den normalen Peer-Aggregat-Speicher (keine Doppelzaehlung).
    pub async fn handle_small_aggregates(
        &self,
        peer_id: &str,
        batch: AggregateBatch,
    ) -> &'static str {
        let label = match self.evaluate_small_aggregates(peer_id, &batch).await {
            Ok(l) | Err(l) => l,
        };
        if let Some(account) = self
            .peers
            .registry
            .get(peer_id)
            .and_then(|p| p.account_id.clone())
        {
            self.access.count(&account, |s| {
                if matches!(label, "applied" | "pending" | "covered") {
                    s.accepted += 1;
                    s.last_accepted_at = Some(self.now());
                } else if label != "duplicate" {
                    *s.rejected.entry(label.to_owned()).or_default() += 1;
                }
            });
        }
        label
    }

    async fn evaluate_small_aggregates(
        &self,
        peer_id: &str,
        batch: &AggregateBatch,
    ) -> Result<&'static str, &'static str> {
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, "access aggregate processing failed");
            "internal"
        };
        let sender = self.small_sender(peer_id).await?;
        let account_id = sender.account.account_id.clone();
        if batch.aggregates.len() > self.peers.cfg.aggregate_max_batch {
            return Err("too_many_entries");
        }
        let now = self.now();
        let tolerance =
            i64::try_from(self.peers.cfg.clock_skew_tolerance.as_millis()).unwrap_or(i64::MAX);
        let zone = self.access.cfg.zone_id.clone();
        self.ensure_access_zone().await.map_err(|e| internal(&e))?;
        let policy = self.zone_policy(&zone).await.map_err(|e| internal(&e))?;
        let window_ms = ms(policy.window_secs);
        let mut best: Result<&'static str, &'static str> = Err("no_valid_entries");
        let mut rank = |r: Result<&'static str, &'static str>| {
            let score = |r: &Result<&'static str, &'static str>| match r {
                Ok("applied") => 5,
                Ok("pending") => 4,
                Ok("covered") => 3,
                Ok(_) => 2,
                Err("rate_limited" | "source_limit" | "key_limit") => 1,
                Err(_) => 0,
            };
            if score(&r) > score(&best) {
                best = r;
            }
        };
        for a in &batch.aggregates {
            let Some(net) = a
                .target
                .as_ref()
                .and_then(|t| ip_prefix_to_net(t).ok())
                .map(normalize_net)
            else {
                continue;
            };
            // Nur der Zaehl-Schluessel selbst (IPv4 /32, IPv6 /64).
            if net != ScoreBoard::key_for(net.network())
                || a.scenario.is_empty()
                || a.scenario.len() > MAX_SCENARIO_LEN
                || a.count == 0
                || a.distinct_clients == 0
                || a.first_seen_ms > a.last_seen_ms
                || a.last_seen_ms > now.saturating_add(tolerance)
                || now.saturating_sub(a.last_seen_ms) >= window_ms
                || !policy.scenarios.contains_key(&a.scenario)
            {
                continue;
            }
            if self.allow().overlaps(&zone, &net) {
                rank(Err("allowlisted"));
                continue;
            }
            // Dedup: ein unveraendert erneut gesendetes Aggregat kostet weder Rate noch Quote.
            let mut h = blake3::Hasher::new();
            h.update(b"swarmblock access aggregate v1");
            h.update(net.to_string().as_bytes());
            h.update(a.scenario.as_bytes());
            h.update(&a.last_seen_ms.to_be_bytes());
            h.update(&a.count.to_be_bytes());
            let mut id = [0u8; 16];
            id.copy_from_slice(&h.finalize().as_bytes()[..16]);
            if !self.first_sight_of(&account_id, id, now) {
                rank(Ok("duplicate"));
                continue;
            }
            if !self.access.rate_ok(&account_id) {
                self.peers
                    .alarm(
                        self.store.as_ref(),
                        peer_id,
                        "access_rate_limit",
                        serde_json::json!({ "account": account_id }),
                    )
                    .await;
                rank(Err("rate_limited"));
                break;
            }
            let vote = Vote {
                net,
                scenarios: BTreeSet::from([a.scenario.clone()]),
                factor: count_factor(a.count),
            };
            match self
                .cast_vote(peer_id, &sender, &zone, &policy, vote, now)
                .await
            {
                Ok(None) => rank(Ok("pending")),
                Ok(Some(v)) => {
                    let r = self
                        .issue_access_decision(&zone, net, &policy, &v, now)
                        .await
                        .map_err(|e| internal(&e));
                    rank(r);
                }
                Err(e) => rank(Err(e)),
            }
        }
        best
    }

    /// Absender einer Meldung: aktive Peer-Zeile `small_setup`, aktiver Account, nicht
    /// widerrufener Schluessel (nie aus der Nachricht).
    async fn small_sender(&self, peer_id: &str) -> Result<SmallSender, &'static str> {
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, "access sender lookup failed");
            "internal"
        };
        if !self.access.cfg.enabled {
            return Err("access_disabled");
        }
        let record = self
            .peers
            .registry
            .get(peer_id)
            .filter(|p| p.enabled && p.role == PeerRole::SmallSetup)
            .ok_or("peer_removed")?;
        let account_id = record.account_id.clone().ok_or("peer_removed")?;
        let account = self
            .store
            .get_access_account(&account_id)
            .await
            .map_err(|e| internal(&e))?
            .filter(|a| a.status == AccessStatus::Active)
            .ok_or("account_inactive")?;
        let key = self
            .store
            .get_access_key(&record.key_id)
            .await
            .map_err(|e| internal(&e))?
            .filter(|k| k.revoked_at.is_none())
            .ok_or("key_revoked")?;
        Ok(SmallSender {
            record,
            account,
            key,
        })
    }

    /// Dedup je Account (`false`: schon gesehen).
    fn first_sight_of(&self, account_id: &str, id: [u8; 16], now: Millis) -> bool {
        let dedup_ms = i64::try_from(self.cfg.signal_dedup_window.as_millis()).unwrap_or(i64::MAX);
        self.access.first_sight(
            account_id,
            id,
            now,
            dedup_ms,
            self.cfg.signal_dedup_capacity,
        )
    }

    /// Erfasst die Stimme eines Accounts zu einem Ziel (Quellen-Limit, Trust-Ledger,
    /// Gewicht, Beitragstabelle) und bewertet den Zaehl-Schluessel.
    async fn cast_vote(
        &self,
        peer_id: &str,
        sender: &SmallSender,
        zone: &str,
        policy: &ZonePolicy,
        vote: Vote,
        now: Millis,
    ) -> Result<Option<Verdict>, &'static str> {
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, "access vote failed");
            "internal"
        };
        let acfg = &self.access.cfg;
        let account_id = sender.account.account_id.clone();
        let net = vote.net;
        // Ohne bekannte Adresse (Session schon beendet) gibt es kein Subnetz: weder ein
        // gemeinsames noch ein eigenes. Die Meldung zaehlt dann nicht.
        let remote = self.access.addr_of(peer_id).ok_or("no_address")?;
        let new_key = {
            let c = self.access.contrib();
            !c.targets
                .get(&net)
                .is_some_and(|m| m.contains_key(&account_id))
        };
        if new_key && !self.access.new_target_allowed(&account_id, now) {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    peer_id,
                    "access_source_limit",
                    serde_json::json!({ "account": account_id }),
                )
                .await;
            return Err("source_limit");
        }
        let subnet = subnet_of(remote);
        let graced = now < sender.key.grace_until;
        let now_s = now.div_euclid(1000);
        let window_ms = ms(policy.window_secs);
        let account_trust = sender.account.trust;

        // Trust und Bestaetigungen im Zonen-Ledger (gleiche Regeln wie bei Clients).
        let (trust, gains) = self
            .with_zone(zone, |z| {
                if z.seeded.insert(account_id.clone()) {
                    z.ledger.set_trust(&account_id, account_trust, now_s);
                }
                let trust = z.ledger.trust(&account_id);
                let me = ClientInfo {
                    client_id: account_id.clone(),
                    subnet,
                    asn: None,
                    operator_id: account_id.clone(),
                };
                let mut gains: Vec<(String, f64)> = Vec::new();
                let earlier: Vec<(String, IpNet)> = {
                    let c = self.access.contrib();
                    c.targets
                        .get(&net)
                        .map(|m| {
                            m.iter()
                                .filter(|(a, r)| {
                                    **a != account_id
                                        && !r.graced
                                        && now.saturating_sub(r.at) < window_ms
                                })
                                .map(|(a, r)| (a.clone(), r.subnet))
                                .collect()
                        })
                        .unwrap_or_default()
                };
                if !graced {
                    for (prev, prev_subnet) in earlier {
                        let info = ClientInfo {
                            client_id: prev.clone(),
                            subnet: prev_subnet,
                            asn: None,
                            operator_id: prev.clone(),
                        };
                        if let ConfirmOutcome::Gained(_) = z.ledger.confirm(&info, &me, now_s) {
                            gains.push((prev.clone(), z.ledger.trust(&prev)));
                        }
                    }
                }
                (trust, gains)
            })
            .await
            .map_err(|e| internal(&e))?;
        for (a, t) in gains {
            if let Err(e) = self.store.set_access_account_trust(&a, t).await {
                tracing::warn!(error = %e, account = %a, "persisting account trust failed");
            }
        }
        let weight = if graced {
            trust.min(acfg.grace_weight)
        } else {
            trust
        }
        .clamp(0.0, acfg.max_trust)
            * vote.factor;

        // Beitrag erfassen (eine Stimme je Account und Ziel) und Schluessel bewerten.
        let mut c = self.access.contrib();
        let entry = contrib_entry(
            &self.access,
            &mut c,
            net,
            &account_id,
            now,
            window_ms,
            MAX_KEYS,
            MAX_REPORTS_PER_KEY,
        )?;
        let r = entry.entry(account_id.clone()).or_insert_with(|| Report {
            at: now,
            weight,
            graced,
            subnet,
            scenarios: BTreeSet::new(),
        });
        // Mehrere Meldungen eines Accounts (Decision, Aggregat, mehrere Master) bleiben
        // eine Stimme: das staerkste Gewicht gilt.
        r.at = now;
        r.weight = r.weight.max(weight);
        r.graced = r.graced && graced;
        r.subnet = subnet;
        r.scenarios.extend(vote.scenarios.iter().cloned());
        Ok(evaluate(entry, policy, acfg.min_accounts, now, window_ms))
    }

    /// Zieht die Access-Decisions zurueck, die ohne die Stimme des Accounts `account_id`
    /// nicht mehr gelten wuerden (Quorum nicht mehr erfuellt, bei `single_source` keine
    /// unabhaengige Stimme oder zu wenig Gewicht): signierte Revocation (fail-closed, vor
    /// dem Entfernen), Delta an die Clients, Stimmen geloescht. Decisions, die auch ohne
    /// ihn gelten, behalten nur die uebrigen Stimmen. Aufrufer haben den Account vorher
    /// gesperrt ([`super::AccessRuntime::bar_account`]); der Rueckzug laeuft unter
    /// `decide_lock`, wie die Ausstellung. Liefert die Zahl zurueckgezogener Decisions.
    ///
    /// # Errors
    /// Datenbank- oder Signaturfehler; dann bleibt die Decision bestehen und der Aufruf
    /// wird wiederholt (der Account bleibt gesperrt).
    pub async fn withdraw_account_decisions(
        &self,
        account_id: &str,
        reason: &str,
    ) -> Result<usize, MasterError> {
        let _guard = self.decide_lock.lock().await;
        let now = self.now();
        let zone = self.access.cfg.zone_id.clone();
        let affected: Vec<AccessDecisionVotes> = self
            .store
            .list_access_decision_votes(now)
            .await?
            .into_iter()
            .filter(|r| r.zone_id == zone && r.votes.iter().any(|v| v.account == account_id))
            .collect();
        if affected.is_empty() {
            return Ok(0);
        }
        let threshold_sum = self.zone_policy(&zone).await?.t_local;
        let min_accounts = usize::try_from(self.access.cfg.min_accounts).unwrap_or(usize::MAX);
        let mut withdrawn = 0;
        for rec in affected {
            let remaining: Vec<AccessVote> = rec
                .votes
                .iter()
                .filter(|v| v.account != account_id && !self.access.is_barred(&v.account))
                .cloned()
                .collect();
            let strong = remaining.iter().filter(|v| v.strong).count();
            let sum: f64 = remaining.iter().map(|v| v.weight).sum();
            let holds = strong >= 1
                && sum >= threshold_sum
                && (rec.single_source || strong >= min_accounts);
            if holds {
                self.store
                    .put_access_decision_votes(&AccessDecisionVotes {
                        votes: remaining,
                        ..rec
                    })
                    .await?;
                continue;
            }
            let body = self
                .store
                .active_decisions(&zone, now)
                .await?
                .into_iter()
                .find(|d| d.decision_id == rec.decision_id);
            if let Some(body) = body {
                // Revocation zuerst persistieren (fail-closed), dann entfernen.
                let revoked = self.revoke_own_decision(&body, reason).await?;
                if let Some(version) = self
                    .store
                    .remove_decision(&zone, &rec.decision_id, now)
                    .await?
                {
                    self.publish_remove(&zone, rec.decision_id.clone(), version)
                        .await;
                }
                if revoked {
                    self.peers.request_forward();
                }
                withdrawn += 1;
                self.audit(
                    "system",
                    "access.decision_withdrawn",
                    Some(account_id.to_owned()),
                    serde_json::json!({
                        "decision_id": hex(&rec.decision_id),
                        "single_source": rec.single_source,
                        "reason": reason,
                    }),
                )
                .await;
            }
            self.store
                .delete_access_decision_votes(&rec.decision_id)
                .await?;
        }
        Ok(withdrawn)
    }

    /// Legt die Decision an (serialisiert mit den uebrigen Zonen-Entscheidungen); eine
    /// bestehende `single_source`-Decision wird bei erreichtem Quorum durch eine volle
    /// ersetzt (neue ID), sonst gilt ein vorhandener Eintrag als abdeckend.
    async fn issue_access_decision(
        &self,
        zone: &str,
        net: IpNet,
        policy: &ZonePolicy,
        v: &Verdict,
        now: Millis,
    ) -> Result<&'static str, MasterError> {
        let _guard = self.decide_lock.lock().await;
        // Eine Stimme eines inzwischen gesperrten Accounts darf keine Decision mehr
        // tragen (der Rueckzug laeuft unter demselben Lock und sieht nur fertige Decisions).
        if v.votes.iter().any(|x| self.access.is_barred(&x.account)) {
            return Ok("account_inactive");
        }
        let active = self.store.active_decisions(zone, now).await?;
        for d in &active {
            let covers = d
                .target
                .as_ref()
                .and_then(|t| ip_prefix_to_net(t).ok())
                .is_some_and(|dn| dn.contains(&net));
            if !covers {
                continue;
            }
            let allow = d.action == i32::from(Action::Allow);
            if allow || !d.single_source || v.single_source {
                return Ok("covered");
            }
        }
        let prefix = net_to_ip_prefix(&net);
        let ttl_max_ms = ms(policy.ttl_max_secs);
        let prev = self
            .store
            .get_strike(&prefix)
            .await?
            .filter(|s| now < s.last_expires_at.saturating_add(ttl_max_ms))
            .map(|s| u32::from(s.strike));
        let (ttl_secs, strike) = next_ttl(prev, policy);
        let expires = now.saturating_add(ms(ttl_secs));
        let id =
            uuid_v7(now).ok_or_else(|| MasterError::Invalid("random generator failed".into()))?;
        let body = DecisionBody {
            decision_id: id.to_vec(),
            version: 0,
            zone_id: zone.to_owned(),
            shareable: true,
            override_class: OverrideClass::None.into(),
            audit_id: String::new(),
            single_source: v.single_source,
            target: Some(prefix.clone()),
            action: Action::Block.into(),
            source: DecisionSource::Local.into(),
            score: v.score,
            confidence: v.confidence,
            scenarios: v.scenarios.clone(),
            created_at_ms: now,
            expires_at_ms: expires,
            strike,
            origin_master_id: self.master_id.clone(),
            access_evidence: (!v.single_source).then_some(v.evidence),
        };
        if let Err(e) = validate_decision(&body, &self.limits) {
            tracing::warn!(zone, %net, error = %e, "generated access decision invalid; skipped");
            return Ok("invalid");
        }
        // Die Stimmen zuerst: eine Decision ohne gespeicherte Stimmen koennte spaeter nicht
        // zurueckgezogen werden. Ohne Decision raeumt der naechste Wartungslauf sie ab.
        self.store
            .put_access_decision_votes(&AccessDecisionVotes {
                decision_id: id.to_vec(),
                zone_id: zone.to_owned(),
                expires_at: expires,
                single_source: v.single_source,
                votes: v.votes.clone(),
            })
            .await?;
        let saved = self.store.put_decision(zone, body).await?;
        self.store
            .set_strike(
                &prefix,
                Strike {
                    strike: u8::try_from(strike).unwrap_or(u8::MAX),
                    last_expires_at: expires,
                },
            )
            .await?;
        self.audit(
            "system",
            "access.decision_created",
            Some(format!("{zone}/{net}")),
            serde_json::json!({
                "decision_id": hex(&saved.decision_id),
                "single_source": v.single_source,
                "accounts": v.evidence.accounts,
                "subnets": v.evidence.subnets,
                "asns": v.evidence.asns,
                "scenarios": v.scenarios,
                "ttl_secs": ttl_secs,
            }),
        )
        .await;
        self.publish_upsert(zone, saved).await;
        self.peers.request_forward();
        Ok("applied")
    }
}

trait DecodeOrigin {
    fn decode_from(origin: &swarmblock_proto::v1::Signed) -> Option<DecisionBody>;
}

impl DecodeOrigin for DecisionBody {
    fn decode_from(origin: &swarmblock_proto::v1::Signed) -> Option<DecisionBody> {
        use prost::Message;
        DecisionBody::decode(origin.payload.as_slice()).ok()
    }
}

/// Beitragstabelle eines Ziels fuer einen Account unter dem Lock der Tabelle: zuerst die
/// Pruefung, dass die Stimmen des Accounts noch zaehlen duerfen, an der Grenze der Ziele ein
/// (gedrosselter) Aufraeumlauf, dann [`entry_for`]. Es wird nie eine noch gueltige Stimme
/// verdraengt.
#[allow(clippy::too_many_arguments)]
fn contrib_entry<'a>(
    rt: &super::AccessRuntime,
    contrib: &'a mut Contrib,
    net: IpNet,
    account_id: &str,
    now: Millis,
    window_ms: Millis,
    max_keys: usize,
    max_reports: usize,
) -> Result<&'a mut std::collections::HashMap<String, Report>, &'static str> {
    if contrib.is_barred(account_id) {
        return Err("account_inactive");
    }
    if contrib.targets.len() >= max_keys && !contrib.targets.contains_key(&net) {
        rt.sweep_throttled(&mut contrib.targets, now, window_ms);
    }
    entry_for(
        &mut contrib.targets,
        net,
        account_id,
        now,
        window_ms,
        max_keys,
        max_reports,
    )
}

/// Beitragstabelle eines Ziels fuer einen Account (angelegt, abgelaufene Beitraege
/// verworfen); `key_limit`, wenn die Hoechstzahl an Zielen bzw. Beitraegen je Ziel erreicht ist.
fn entry_for<'a>(
    contrib: &'a mut std::collections::HashMap<IpNet, std::collections::HashMap<String, Report>>,
    net: IpNet,
    account_id: &str,
    now: Millis,
    window_ms: Millis,
    max_keys: usize,
    max_reports: usize,
) -> Result<&'a mut std::collections::HashMap<String, Report>, &'static str> {
    if !contrib.contains_key(&net) && contrib.len() >= max_keys {
        return Err("key_limit");
    }
    let entry = contrib.entry(net).or_default();
    entry.retain(|_, r| now.saturating_sub(r.at) < window_ms);
    if !entry.contains_key(account_id) && entry.len() >= max_reports {
        return Err("key_limit");
    }
    Ok(entry)
}

/// Bewertet die Beitraege eines Zaehl-Schluessels (siehe Moduldoku).
fn evaluate(
    reports: &std::collections::HashMap<String, Report>,
    policy: &ZonePolicy,
    min_accounts: u32,
    now: Millis,
    window_ms: Millis,
) -> Option<Verdict> {
    let live: Vec<(&String, &Report)> = reports
        .iter()
        .filter(|(_, r)| now.saturating_sub(r.at) < window_ms)
        .collect();
    let sum: f64 = live.iter().map(|(_, r)| r.weight).sum();
    let threshold = policy.new_client_trust_threshold;
    let trusted = live.iter().any(|(_, r)| !r.graced && r.weight >= threshold);
    if live.is_empty() || !sum.is_finite() || sum < policy.t_local || !trusted {
        return None;
    }
    let independent: Vec<&Report> = live
        .iter()
        .map(|(_, r)| *r)
        .filter(|r| !r.graced && r.weight >= threshold)
        .collect();
    let subnets: BTreeSet<IpNet> = independent.iter().map(|r| r.subnet).collect();
    let accounts = u32::try_from(independent.len()).unwrap_or(u32::MAX);
    let single_source = accounts < min_accounts;
    let scenarios: BTreeSet<String> = live
        .iter()
        .flat_map(|(_, r)| r.scenarios.iter().cloned())
        .collect();
    let mut votes: Vec<AccessVote> = live
        .iter()
        .map(|(a, r)| AccessVote {
            account: (*a).clone(),
            weight: r.weight,
            strong: !r.graced && r.weight >= threshold,
        })
        .collect();
    votes.sort_by(|a, b| a.account.cmp(&b.account));
    // Eigene Bewertung: Summe der Gewichte (mindestens die Schwelle) und Konfidenz 0.5 an der
    // Schwelle, 1.0 ab dem Doppelten. Die Werte der kleinen Master gehen nicht ein.
    #[allow(clippy::cast_possible_truncation)]
    let (score, confidence) = (
        sum.max(policy.t_local) as f32,
        if policy.t_local > 0.0 {
            (sum / (2.0 * policy.t_local)).clamp(0.0, 1.0) as f32
        } else {
            1.0
        },
    );
    Some(Verdict {
        scenarios: scenarios.into_iter().collect(),
        score,
        confidence,
        evidence: AccessEvidence {
            accounts,
            asns: 0,
            subnets: u32::try_from(subnets.len()).unwrap_or(u32::MAX),
        },
        single_source,
        votes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn report(weight: f64, graced: bool, subnet: &str) -> Report {
        Report {
            at: 1_000,
            weight,
            graced,
            subnet: subnet.parse().unwrap(),
            scenarios: BTreeSet::from(["ssh-bruteforce".to_owned()]),
        }
    }

    fn policy() -> ZonePolicy {
        default_zone_policy(&crate::config::AccessConfig::default())
    }

    #[test]
    fn default_zone_policy_is_valid() {
        policy().validate().unwrap();
    }

    #[test]
    fn single_account_is_single_source_two_independent_accounts_a_quorum() {
        let p = policy();
        let mut m = HashMap::new();
        m.insert("a".to_owned(), report(0.5, false, "192.0.2.0/24"));
        let v = evaluate(&m, &p, 2, 2_000, 10_000).unwrap();
        assert!(v.single_source);
        assert_eq!(v.evidence.accounts, 1);
        m.insert("b".to_owned(), report(0.5, false, "198.51.100.0/24"));
        let v = evaluate(&m, &p, 2, 2_000, 10_000).unwrap();
        assert!(!v.single_source);
        assert_eq!((v.evidence.accounts, v.evidence.subnets), (2, 2));
    }

    #[test]
    fn new_accounts_and_grace_keys_never_form_a_quorum() {
        let p = policy();
        let mut m = HashMap::new();
        m.insert("a".to_owned(), report(0.5, false, "192.0.2.0/24"));
        m.insert("b".to_owned(), report(0.02, true, "198.51.100.0/24"));
        m.insert("c".to_owned(), report(0.1, false, "203.0.113.0/24"));
        let v = evaluate(&m, &p, 2, 2_000, 10_000).unwrap();
        assert!(
            v.single_source,
            "grace key and untrusted account do not count"
        );
        assert_eq!(v.evidence.accounts, 1);
        // Nur neue Accounts: keine Decision.
        let mut only_new = HashMap::new();
        only_new.insert("x".to_owned(), report(0.1, false, "192.0.2.0/24"));
        only_new.insert("y".to_owned(), report(0.1, false, "198.51.100.0/24"));
        assert!(evaluate(&only_new, &p, 2, 2_000, 10_000).is_none());
    }

    #[test]
    fn key_and_report_limits_reject_new_entries_but_not_known_ones() {
        let net = |s: &str| -> IpNet { s.parse().unwrap() };
        let mut c = HashMap::new();
        entry_for(&mut c, net("192.0.2.1/32"), "a", 1_000, 10_000, 2, 2)
            .unwrap()
            .insert("a".into(), report(0.5, false, "192.0.2.0/24"));
        entry_for(&mut c, net("192.0.2.2/32"), "a", 1_000, 10_000, 2, 2)
            .unwrap()
            .insert("a".into(), report(0.5, false, "192.0.2.0/24"));
        // Drittes Ziel: Schluessel-Grenze; bekannte Ziele bleiben nutzbar.
        assert_eq!(
            entry_for(&mut c, net("192.0.2.3/32"), "a", 1_000, 10_000, 2, 2).err(),
            Some("key_limit")
        );
        assert!(entry_for(&mut c, net("192.0.2.1/32"), "a", 1_000, 10_000, 2, 2).is_ok());
        // Beitrags-Grenze je Ziel: ein dritter Account passt nicht, ein bekannter schon.
        entry_for(&mut c, net("192.0.2.1/32"), "b", 1_000, 10_000, 2, 2)
            .unwrap()
            .insert("b".into(), report(0.5, false, "198.51.100.0/24"));
        assert_eq!(
            entry_for(&mut c, net("192.0.2.1/32"), "c", 1_000, 10_000, 2, 2).err(),
            Some("key_limit")
        );
        assert!(entry_for(&mut c, net("192.0.2.1/32"), "b", 1_000, 10_000, 2, 2).is_ok());
        // Abgelaufene Beitraege machen Platz.
        assert!(entry_for(&mut c, net("192.0.2.1/32"), "c", 50_000, 10_000, 2, 2).is_ok());
    }

    #[test]
    fn score_and_confidence_come_from_the_own_weights_not_from_the_reports() {
        let p = policy();
        let mut m = HashMap::new();
        m.insert("a".to_owned(), report(0.5, false, "192.0.2.0/24"));
        let v = evaluate(&m, &p, 2, 2_000, 10_000).unwrap();
        // Summe der Gewichte; Konfidenz 0.5 an der Schwelle t_local, 1.0 ab dem Doppelten.
        assert!((f64::from(v.score) - 0.5).abs() < 1e-6, "{}", v.score);
        assert!(
            (f64::from(v.confidence) - 0.5 / (2.0 * p.t_local)).abs() < 1e-6,
            "{}",
            v.confidence
        );
        m.insert("b".to_owned(), report(0.5, false, "198.51.100.0/24"));
        let v = evaluate(&m, &p, 2, 2_000, 10_000).unwrap();
        assert!((f64::from(v.score) - 1.0).abs() < 1e-6);
        assert!((v.confidence - 1.0).abs() < 1e-6);
    }

    #[test]
    fn votes_of_a_verdict_carry_account_weight_and_rank() {
        let p = policy();
        let mut m = HashMap::new();
        m.insert("a".to_owned(), report(0.5, false, "192.0.2.0/24"));
        m.insert("b".to_owned(), report(0.02, true, "198.51.100.0/24"));
        let v = evaluate(&m, &p, 2, 2_000, 10_000).unwrap();
        let vote = |acc: &str| v.votes.iter().find(|x| x.account == acc).unwrap().clone();
        assert!(vote("a").strong && (vote("a").weight - 0.5).abs() < 1e-9);
        assert!(
            !vote("b").strong,
            "a key in the grace period is no strong vote"
        );
        assert_eq!(v.votes.len(), 2);
    }

    fn runtime() -> crate::access::AccessRuntime {
        let dir = std::env::temp_dir().join("swb-aggregate-unit-unused");
        let cfg = crate::config::MasterConfig::for_tests("acc-unit", dir);
        crate::access::AccessRuntime::new(&cfg).unwrap()
    }

    #[test]
    fn at_the_target_limit_expired_targets_are_swept_once_before_rejecting() {
        let net = |s: &str| -> IpNet { s.parse().unwrap() };
        let rt = runtime();
        let mut c = Contrib::default();
        // Zwei Ziele mit abgelaufenen Beitraegen fuellen die Tabelle (Grenze 2).
        for (i, ip) in ["192.0.2.1/32", "192.0.2.2/32"].into_iter().enumerate() {
            contrib_entry(&rt, &mut c, net(ip), "a", 1_000, 10_000, 2, 4)
                .unwrap()
                .insert("a".into(), report(0.5, false, "192.0.2.0/24"));
            assert_eq!(c.targets.len(), i + 1);
        }
        // Noch gueltig (1_000 + 10_000 > 5_000): nichts wird verdraengt, das neue Ziel scheitert.
        assert_eq!(
            contrib_entry(&rt, &mut c, net("192.0.2.3/32"), "a", 5_000, 10_000, 2, 4).err(),
            Some("key_limit")
        );
        assert_eq!(c.targets.len(), 2, "no valid vote is evicted");
        // Abgelaufen: der Aufraeumlauf an der Grenze schafft Platz, das neue Ziel passt.
        assert!(contrib_entry(&rt, &mut c, net("192.0.2.3/32"), "a", 50_000, 10_000, 2, 4).is_ok());
        assert_eq!(
            c.targets.len(),
            1,
            "expired targets are gone, the new one is in"
        );
    }

    #[test]
    fn the_sweep_at_the_limit_is_throttled() {
        let net = |s: &str| -> IpNet { s.parse().unwrap() };
        let rt = runtime();
        let mut c = Contrib::default();
        for ip in ["192.0.2.1/32", "192.0.2.2/32"] {
            contrib_entry(&rt, &mut c, net(ip), "a", 1_000, 10_000, 2, 4)
                .unwrap()
                .insert("a".into(), report(0.5, false, "192.0.2.0/24"));
        }
        // Erster Lauf (abgelaufen): macht Platz. Danach laeuft in der Drosselzeit keiner mehr.
        assert!(contrib_entry(&rt, &mut c, net("192.0.2.3/32"), "a", 50_000, 10_000, 2, 4).is_ok());
        contrib_entry(&rt, &mut c, net("192.0.2.4/32"), "a", 50_000, 10_000, 2, 4)
            .unwrap()
            .insert("a".into(), report(0.5, false, "192.0.2.0/24"));
        assert_eq!(c.targets.len(), 2);
        // Abgelaufen (nach 70_000), aber innerhalb der Drosselzeit nach dem Lauf bei 50_000.
        assert_eq!(
            contrib_entry(&rt, &mut c, net("192.0.2.5/32"), "a", 50_500, 100, 2, 4).err(),
            Some("key_limit"),
            "a second sweep within the throttle window does not run"
        );
        assert!(contrib_entry(&rt, &mut c, net("192.0.2.5/32"), "a", 52_000, 100, 2, 4).is_ok());
    }

    #[test]
    fn barred_accounts_cannot_enter_a_vote_under_the_lock() {
        let net: IpNet = "192.0.2.1/32".parse().unwrap();
        let rt = runtime();
        rt.bar_account("mallory");
        let mut c = rt.contrib();
        assert_eq!(
            contrib_entry(&rt, &mut c, net, "mallory", 1_000, 10_000, 10, 10).err(),
            Some("account_inactive")
        );
        assert!(contrib_entry(&rt, &mut c, net, "alice", 1_000, 10_000, 10, 10).is_ok());
        drop(c);
        rt.unbar_account("mallory");
        let mut c = rt.contrib();
        assert!(contrib_entry(&rt, &mut c, net, "mallory", 1_000, 10_000, 10, 10).is_ok());
    }

    #[test]
    fn expired_reports_do_not_count() {
        let p = policy();
        let mut m = HashMap::new();
        m.insert("a".to_owned(), report(0.5, false, "192.0.2.0/24"));
        assert!(evaluate(&m, &p, 2, 20_000, 10_000).is_none());
    }
}
