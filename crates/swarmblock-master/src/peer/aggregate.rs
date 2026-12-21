//! Aggregate von Peers als Fremdsignal (TECH_STACK 5.7 "Fremdsignale als Eingabe",
//! 5.10 Datenumfang).
//!
//! # Datenumfang
//!
//! Ein [`swarmblock_proto::v1::Aggregate`] enthaelt nur Ziel (Zaehl-Schluessel:
//! IPv4 /32, IPv6 /64), Szenario, Zeitfenster, Zaehler und die Anzahl
//! verschiedener Melder (`distinct_clients`, eine Zahl, keine Identitaeten) sowie
//! `single_source`. Eingehende Aggregate mit anderen Zielbreiten werden verworfen.
//!
//! # Wirkung
//!
//! Aggregate sind **keine** Blockbefehle. Je (Zielzone, Ziel, Peer) wird ein
//! Beitrag `trust(peer) x aggregate_weight x min(count, 10) / 10` gehalten (bei
//! `single_source` hoechstens `single_source_weight`), gueltig bis
//! `last_seen + Zonenfenster`. Die Summe aller Peers wird je Ziel auf
//! `aggregate_max_score` gedeckelt und fliesst nur als Zusatz in den Score
//! ([`swarmblock_core::scoring::ScoreBoard::evaluate_with_external`]). Fuer eine
//! lokale Decision gelten weiter `k` verschiedene lokale Clients, Zeitspanne und
//! vertrauenswuerdiger Beitrag: Aggregate zaehlen nur zum Score, nie zu `k`.
//!
//! # Limits
//!
//! Je Batch hoechstens `peer.aggregate_max_batch` Eintraege (vor der
//! Signaturpruefung), je Peer hoechstens `peer.aggregate_max_entries_per_peer`
//! gehaltene Beitraege, Rate und Pruefbudget wie bei allen Peer-Nachrichten.
//! Der Speicher liegt nur im RAM und wird beim Neustart nicht wiederhergestellt.

use std::collections::HashMap;

use ipnet::IpNet;
use swarmblock_core::blocklist::ip_prefix_to_net;
use swarmblock_core::net::normalize_net;
use swarmblock_core::scoring::ScoreBoard;
use swarmblock_proto::v1::AggregateBatch;

use super::AcceptPolicy;
use crate::state::{MasterState, MasterStore};
use crate::store::{Millis, PeerRole, ReceiveMode};

/// Laengste Szenario-Bezeichnung eines Aggregats.
const MAX_SCENARIO_LEN: usize = 64;

/// Ab dieser Meldungszahl erreicht der Beitrag eines Aggregats den vollen Faktor.
pub(crate) const COUNT_FULL: u32 = 10;

/// Faktor 0..=1 aus der Meldungszahl.
pub(crate) fn count_factor(count: u32) -> f64 {
    f64::from(count.min(COUNT_FULL)) / f64::from(COUNT_FULL)
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    /// Gewichteter Beitrag zum Score.
    contribution: f64,
    expires_at: Millis,
}

/// Gehaltene Fremd-Aggregate aller Zonen (nur im Speicher).
#[derive(Debug, Default)]
pub(crate) struct AggregateStore {
    zones: HashMap<String, HashMap<IpNet, HashMap<String, Entry>>>,
    per_peer: HashMap<String, usize>,
}

impl AggregateStore {
    /// Setzt den Beitrag eines Peers fuer ein Ziel. `Err(())`, wenn das Limit je
    /// Peer erreicht ist (nach Verwerfen abgelaufener Beitraege dieses Peers).
    #[allow(clippy::result_unit_err, clippy::too_many_arguments)]
    pub fn upsert(
        &mut self,
        zone: &str,
        key: IpNet,
        peer: &str,
        contribution: f64,
        expires_at: Millis,
        now: Millis,
        max_per_peer: usize,
    ) -> Result<(), ()> {
        let exists = self
            .zones
            .get(zone)
            .and_then(|z| z.get(&key))
            .is_some_and(|m| m.contains_key(peer));
        if !exists && self.per_peer.get(peer).copied().unwrap_or(0) >= max_per_peer {
            self.prune_peer(peer, now);
            if self.per_peer.get(peer).copied().unwrap_or(0) >= max_per_peer {
                return Err(());
            }
        }
        let prev = self
            .zones
            .entry(zone.to_owned())
            .or_default()
            .entry(key)
            .or_default()
            .insert(
                peer.to_owned(),
                Entry {
                    contribution,
                    expires_at,
                },
            );
        if prev.is_none() {
            *self.per_peer.entry(peer.to_owned()).or_default() += 1;
        }
        Ok(())
    }

    /// Summe der gueltigen Beitraege fuer das Ziel, gedeckelt auf `max_score`.
    pub fn external_score(&self, zone: &str, key: &IpNet, now: Millis, max_score: f64) -> f64 {
        let sum: f64 = self
            .zones
            .get(zone)
            .and_then(|z| z.get(key))
            .map(|m| {
                m.values()
                    .filter(|e| e.expires_at > now)
                    .map(|e| e.contribution)
                    .sum()
            })
            .unwrap_or(0.0);
        if sum.is_finite() {
            sum.clamp(0.0, max_score.max(0.0))
        } else {
            0.0
        }
    }

    fn prune_peer(&mut self, peer: &str, now: Millis) {
        for z in self.zones.values_mut() {
            for m in z.values_mut() {
                if m.get(peer).is_some_and(|e| e.expires_at <= now) {
                    m.remove(peer);
                    if let Some(n) = self.per_peer.get_mut(peer) {
                        *n = n.saturating_sub(1);
                    }
                }
            }
            z.retain(|_, m| !m.is_empty());
        }
        self.zones.retain(|_, z| !z.is_empty());
        if self.per_peer.get(peer) == Some(&0) {
            self.per_peer.remove(peer);
        }
    }

    /// Entfernt alle Beitraege eines Peers (Not-Aus); liefert die Anzahl.
    pub fn purge_peer(&mut self, peer: &str) -> usize {
        let mut removed = 0;
        for z in self.zones.values_mut() {
            for m in z.values_mut() {
                removed += usize::from(m.remove(peer).is_some());
            }
            z.retain(|_, m| !m.is_empty());
        }
        self.zones.retain(|_, z| !z.is_empty());
        self.per_peer.remove(peer);
        removed
    }

    /// Verwirft abgelaufene Beitraege aller Peers.
    pub fn prune(&mut self, now: Millis) {
        let peers: Vec<String> = self.per_peer.keys().cloned().collect();
        for p in peers {
            self.prune_peer(&p, now);
        }
    }

    /// Anzahl gehaltener Beitraege (Tests).
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.per_peer.values().sum()
    }
}

impl<S: MasterStore> MasterState<S> {
    /// Bewertet ein eingehendes `AggregateBatch` (Ergebnis-Label `applied`,
    /// `observed` oder Ablehnungsgrund). Nur mit `accept_policy.accept_aggregates`
    /// und `receive_mode = apply` fliessen Aggregate in den Score; bei `observe`
    /// bleibt es bei der Statistik.
    pub async fn handle_peer_aggregates(
        &self,
        peer_id: &str,
        batch: AggregateBatch,
    ) -> &'static str {
        let label = match self.evaluate_peer_aggregates(peer_id, &batch).await {
            Ok(l) | Err(l) => l,
        };
        self.peers.count_decision(peer_id, label);
        label
    }

    async fn evaluate_peer_aggregates(
        &self,
        peer_id: &str,
        batch: &AggregateBatch,
    ) -> Result<&'static str, &'static str> {
        let sender = self
            .peers
            .registry
            .get(peer_id)
            .filter(|p| p.enabled)
            .ok_or("peer_removed")?;
        if sender.receive_mode == ReceiveMode::Off {
            return Err("receive_mode_none");
        }
        // Der Access-Master reicht nur Community-Vorschlaege durch; Aggregate nimmt ein
        // kleiner Master von ihm nie an.
        if sender.role == PeerRole::Access {
            return Err("not_accepted_from_access");
        }
        let accept =
            AcceptPolicy::parse(&sender.accept_policy_json).map_err(|_| "policy_invalid")?;
        if !accept.accept_aggregates {
            return Err("aggregates_not_accepted");
        }
        if accept.target_zones.is_empty() {
            return Err("no_target_zone");
        }
        if batch.aggregates.len() > self.peers.cfg.aggregate_max_batch {
            return Err("too_many_entries");
        }
        // Aggregate werden nur direkt vom Absender angenommen (keine Kette).
        if !batch.origin_master_id.is_empty() && batch.origin_master_id != peer_id {
            return Err("wrong_sender");
        }
        if let Some(min) = accept.min_trust() {
            if sender.trust_level < min {
                return Err("trust_level");
            }
        }
        let now = self.now();
        let tolerance =
            i64::try_from(self.peers.cfg.clock_skew_tolerance.as_millis()).unwrap_or(i64::MAX);
        let mut stored = 0usize;
        let mut valid = 0usize;
        for zone in &accept.target_zones {
            if self.store.get_zone(zone).await.ok().flatten().is_none() {
                continue;
            }
            let Ok(policy) = self.zone_policy(zone).await else {
                continue;
            };
            let window_ms = i64::try_from(policy.peer.window_secs)
                .unwrap_or(i64::MAX)
                .saturating_mul(1000);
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
                let key = ScoreBoard::key_for(net.network());
                if net != key
                    || a.scenario.is_empty()
                    || a.scenario.len() > MAX_SCENARIO_LEN
                    || !accept.allows_scenario(&a.scenario)
                    || a.count == 0
                    || a.distinct_clients == 0
                    || a.first_seen_ms > a.last_seen_ms
                    || a.last_seen_ms > now.saturating_add(tolerance)
                    || now.saturating_sub(a.last_seen_ms) >= window_ms
                {
                    continue;
                }
                if self.allow().overlaps(zone, &net) {
                    continue;
                }
                valid += 1;
                if sender.receive_mode != ReceiveMode::Apply {
                    continue;
                }
                let mut weight = sender.trust_score.max(0.0)
                    * policy.peer.aggregate_weight
                    * count_factor(a.count);
                if a.single_source {
                    weight = weight.min(policy.peer.single_source_weight);
                }
                if !weight.is_finite() || weight <= 0.0 {
                    continue;
                }
                let stored_ok = self.peers.aggregates().upsert(
                    zone,
                    key,
                    peer_id,
                    weight,
                    a.last_seen_ms.saturating_add(window_ms),
                    now,
                    self.peers.cfg.aggregate_max_entries_per_peer,
                );
                if stored_ok.is_ok() {
                    stored += 1;
                } else {
                    self.peers
                        .alarm(
                            self.store.as_ref(),
                            peer_id,
                            "aggregate_limit",
                            serde_json::json!({ "zone": zone }),
                        )
                        .await;
                    return Err("aggregate_limit");
                }
            }
        }
        if sender.receive_mode == ReceiveMode::Observe {
            return if valid > 0 {
                Ok("observed")
            } else {
                Err("no_valid_entries")
            };
        }
        if stored > 0 {
            Ok("applied")
        } else {
            Err("no_valid_entries")
        }
    }

    /// Fremd-Aggregat-Beitrag zum Score des Ziels (gewichtet, gedeckelt).
    pub(crate) fn external_score(&self, zone: &str, key: &IpNet, max_score: f64) -> f64 {
        self.peers
            .aggregates()
            .external_score(zone, key, self.now(), max_score)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn sums_caps_expires_and_limits() {
        let mut s = AggregateStore::default();
        let k = net("203.0.113.5/32");
        s.upsert("z", k, "a", 0.4, 100, 0, 2).unwrap();
        s.upsert("z", k, "b", 0.4, 100, 0, 2).unwrap();
        assert!((s.external_score("z", &k, 10, 10.0) - 0.8).abs() < 1e-9);
        assert!((s.external_score("z", &k, 10, 0.5) - 0.5).abs() < 1e-9);
        assert_eq!(s.external_score("z", &k, 100, 10.0), 0.0);
        assert_eq!(s.external_score("other", &k, 10, 10.0), 0.0);
        // Ersetzen zaehlt nicht doppelt gegen das Limit.
        s.upsert("z", k, "a", 0.1, 100, 0, 2).unwrap();
        s.upsert("z", net("203.0.113.6/32"), "a", 0.1, 100, 0, 2)
            .unwrap();
        assert!(s
            .upsert("z", net("203.0.113.7/32"), "a", 0.1, 100, 0, 2)
            .is_err());
        // Abgelaufene Beitraege machen wieder Platz.
        s.upsert("z", net("203.0.113.7/32"), "a", 0.1, 300, 150, 2)
            .unwrap();
        assert_eq!(s.purge_peer("a"), 1);
        assert_eq!(s.len(), 1);
        s.prune(1_000);
        assert_eq!(s.len(), 0);
    }

    #[test]
    fn count_factor_is_bounded() {
        assert_eq!(count_factor(0), 0.0);
        assert!((count_factor(5) - 0.5).abs() < 1e-9);
        assert_eq!(count_factor(u32::MAX), 1.0);
    }
}
