//! Aggregates of peers as external signal (TECH_STACK 5.7 "Foreign signals as input",
//! 5.10 data scope).
//!
//! # Data scope
//!
//! An [`swarmblock_proto::v1::Aggregate`] contains only target (counting key:
//! IPv4 /32, IPv6 /64), scenario, time window, counters and the number of
//! distinct reporters (`distinct_clients`, a number, no identities) as well as
//! `single_source`. Incoming aggregates with other target widths are discarded.
//!
//! # Effect
//!
//! Aggregates are **not** block commands. Per (target zone, target, peer) a
//! contribution `trust(peer) x aggregate_weight x min(count, 10) / 10` is held (for
//! `single_source` at most `single_source_weight`), valid until
//! `last_seen + zone window`. The sum of all peers is capped per target at
//! `aggregate_max_score` and flows only as an addition into the score
//! ([`swarmblock_core::scoring::ScoreBoard::evaluate_with_external`]). For a
//! local decision `k` different local clients, time span and a trustworthy contribution
//! still apply: aggregates count only toward the score, never toward `k`.
//!
//! # Limits
//!
//! Per batch at most `peer.aggregate_max_batch` entries (before the
//! signature check), per peer at most `peer.aggregate_max_entries_per_peer`
//! held contributions; rate and check budget as for all peer messages.
//! The storage lies only in RAM and is not restored on restart.

use std::collections::HashMap;

use ipnet::IpNet;
use swarmblock_core::blocklist::ip_prefix_to_net;
use swarmblock_core::net::normalize_net;
use swarmblock_core::scoring::ScoreBoard;
use swarmblock_proto::v1::AggregateBatch;

use super::AcceptPolicy;
use crate::state::{MasterState, MasterStore};
use crate::store::{Millis, PeerRole, ReceiveMode};

/// Longest scenario name of an aggregate.
const MAX_SCENARIO_LEN: usize = 64;

/// From this number of reports on, the contribution of an aggregate reaches the full factor.
pub(crate) const COUNT_FULL: u32 = 10;

/// Factor 0..=1 from the number of reports.
pub(crate) fn count_factor(count: u32) -> f64 {
    f64::from(count.min(COUNT_FULL)) / f64::from(COUNT_FULL)
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    /// Weighted contribution to the score.
    contribution: f64,
    expires_at: Millis,
}

/// Held foreign aggregates of all zones (memory only).
#[derive(Debug, Default)]
pub(crate) struct AggregateStore {
    zones: HashMap<String, HashMap<IpNet, HashMap<String, Entry>>>,
    per_peer: HashMap<String, usize>,
}

impl AggregateStore {
    /// Sets the contribution of a peer for a target. `Err(())` if the limit per
    /// peer is reached (after discarding expired contributions of this peer).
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

    /// Sum of the valid contributions for the target, capped at `max_score`.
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

    /// Removes all contributions of a peer (emergency stop); returns the count.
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

    /// Discards expired contributions of all peers.
    pub fn prune(&mut self, now: Millis) {
        let peers: Vec<String> = self.per_peer.keys().cloned().collect();
        for p in peers {
            self.prune_peer(&p, now);
        }
    }

    /// Number of held contributions (tests).
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.per_peer.values().sum()
    }
}

impl<S: MasterStore> MasterState<S> {
    /// Evaluates an incoming `AggregateBatch` (result label `applied`,
    /// `observed` or rejection reason). Only with `accept_policy.accept_aggregates`
    /// and `receive_mode = apply` do aggregates flow into the score; with `observe`
    /// they remain statistics.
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
        // The access master only forwards community proposals; a small master never
        // accepts aggregates from it.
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
        // Aggregates are accepted only directly from the sender (no chain).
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
                // Only the counting key itself (IPv4 /32, IPv6 /64).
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

    /// Foreign aggregate contribution to the score of the target (weighted, capped).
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
        // Replacing does not count twice against the limit.
        s.upsert("z", k, "a", 0.1, 100, 0, 2).unwrap();
        s.upsert("z", net("203.0.113.6/32"), "a", 0.1, 100, 0, 2)
            .unwrap();
        assert!(s
            .upsert("z", net("203.0.113.7/32"), "a", 0.1, 100, 0, 2)
            .is_err());
        // Expired contributions make room again.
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
