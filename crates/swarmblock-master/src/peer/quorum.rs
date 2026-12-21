//! Quorum auf Peer-Ebene (TECH_STACK 5.7). Beitraege fremder Decisions werden
//! je (Zielzone, Ziel-Praefix) gesammelt; ein Beitrag je Stimme (Dedup-Schluessel
//! `(operator_id bzw. origin_master_id, Ziel, Fenster)` – das Fenster ist hier das
//! gleitende Zeitfenster der Zonen-Policy, ein neuerer Beitrag derselben Stimme
//! ersetzt den aelteren). Beitraege mit `single_source` zaehlen nur mit dem
//! Minimalgewicht und nie auf `k_peer`.
//!
//! # Unabhaengigkeit
//!
//! Jeder Beitrag traegt Identitaetsschluessel: die des Ursprungs und die des direkten
//! Absenders (jeweils `operator_id`, falls bekannt, sonst die Master-ID). Beitraege,
//! die mindestens einen Schluessel teilen (gleicher bekannter Betreiber als Ursprung
//! oder Absender, oder derselbe Absender), zaehlen zusammen als **eine** Stimme (mit
//! dem hoechsten Gewicht der Gruppe). Peers ohne `operator_id` zaehlen deshalb je
//! eine eigene Stimme; nur manuell als vertrauenswuerdig geprueften Peers darf
//! `receive_mode = apply` ohne `operator_id` gegeben werden (5.7).
//!
//! # Speicher
//!
//! Der Speicher ist je Zone hart begrenzt (`max_entries`) und je Absender sowie je
//! Stimme ([`QuorumLimits`]). Ueberschreitet ein Absender sein Limit, wird sein
//! Beitrag abgelehnt; ist die Zone global voll, werden die aeltesten Eintraege des
//! Absenders mit den meisten Eintraegen verdraengt, damit Beitraege anderer Peers
//! weiter durchkommen.

use std::collections::HashMap;

use ipnet::IpNet;
use swarmblock_core::scoring::PeerPolicy;
use swarmblock_proto::v1::{Decision, DecisionBody};

use crate::store::{CommunityVote, Millis};

/// Ein gesammelter Beitrag einer Stimme.
#[derive(Debug, Clone)]
pub(crate) struct Contribution {
    /// Stimme: `operator_id`, sonst `origin_master_id`.
    pub voter: String,
    /// Identitaetsschluessel fuer die Unabhaengigkeit (Ursprung und Absender, je
    /// `operator_id` bzw. Master-ID); gemeinsame Schluessel = dieselbe Stimme.
    pub keys: Vec<String>,
    /// Direkter Absender.
    pub sender: String,
    /// Verifizierter Ursprungs-Master.
    pub origin: String,
    /// Empfangszeitpunkt.
    pub at: Millis,
    /// Gewicht (bei `single_source` bereits auf das Minimalgewicht begrenzt).
    pub weight: f64,
    /// Beitrag ohne volles Quorum beim Ursprung.
    pub single_source: bool,
    /// Wirksamer Ablauf (nach den Grenzen der Peer-Policy und der Zone).
    pub expires_at: Millis,
    /// Verifizierte Decision (fuer Uebernahme und Weiterleitung).
    pub decision: Decision,
    /// Ihre signierte Aussage.
    pub body: DecisionBody,
}

/// Das Quorum ist erfuellt.
#[derive(Debug, Clone)]
pub(crate) struct Verdict {
    /// Beteiligte (Absender und Ursprung aller zaehlenden Beitraege).
    pub contributors: Vec<String>,
    /// Beitrag, dessen Daten uebernommen werden (staerkstes Gewicht, dann neuester).
    pub lead: Contribution,
    /// Ablauf: der `k_peer`-groesste Ablauf der Beitraege ohne `single_source`.
    pub expires_at: Millis,
    /// Stimmen (`operator_id` bzw. Ursprungs-Master) aller zaehlenden Beitraege.
    pub voters: Vec<String>,
    /// Summe der Gruppengewichte (ohne lokalen Score).
    pub weight_sum: f64,
    /// Kleinster Score der Beitraege ohne `single_source` (konservativ; kein
    /// einzelner Beitrag bestimmt ihn nach oben).
    pub min_score: f32,
    /// Schnittmenge der Szenarien aller Beitraege ohne `single_source` (sortiert).
    pub common_scenarios: Vec<String>,
    /// Alle zaehlenden Stimmen (je Stimme ein Beitrag).
    pub votes: Vec<CommunityVote>,
}

/// Warum ein Beitrag nicht aufgenommen wurde.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum QuorumError {
    /// Zu viele gesammelte Beitraege in der Zone (und nichts zu verdraengen).
    Full,
    /// Limit je Absender oder je Stimme erreicht.
    SenderLimit,
}

/// Limits je Absender und je Stimme (je Zone).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct QuorumLimits {
    /// Hoechstzahl Beitraege je direktem Absender.
    pub max_per_sender: usize,
    /// Hoechstzahl Beitraege je Stimme.
    pub max_per_voter: usize,
}

impl Default for QuorumLimits {
    fn default() -> Self {
        Self {
            max_per_sender: 1_000,
            max_per_voter: 1_000,
        }
    }
}

#[derive(Debug, Default)]
struct ZoneQuorum {
    keys: HashMap<IpNet, HashMap<String, Contribution>>,
    entries: usize,
}

/// Gesammelte Beitraege aller Zonen (nur im Speicher).
#[derive(Debug, Default)]
pub(crate) struct Quorum {
    zones: HashMap<String, ZoneQuorum>,
}

fn live(c: &Contribution, now: Millis, window_ms: Millis) -> bool {
    c.expires_at > now && now.saturating_sub(c.at) < window_ms
}

impl Quorum {
    /// Fuegt einen Beitrag hinzu (ersetzt eine fruehere Stimme desselben Ziels, sofern
    /// sie vom gleichen Absender stammt oder das neue Gewicht nicht niedriger ist;
    /// sonst bleibt die bestehende und der neue Beitrag wird verworfen).
    /// Abgelaufene Beitraege der Zone werden vorher verworfen. Liefert den Absender,
    /// dessen aeltester Eintrag bei globalem Ueberlauf verdraengt wurde.
    pub fn add(
        &mut self,
        zone: &str,
        net: IpNet,
        c: Contribution,
        policy: &PeerPolicy,
        limits: &QuorumLimits,
        now: Millis,
    ) -> Result<Option<String>, QuorumError> {
        let window_ms = secs_ms(policy.window_secs);
        let zq = self.zones.entry(zone.to_owned()).or_default();
        // Eine bestehende Stimme ersetzt nur der gleiche Absender oder ein Beitrag mit
        // mindestens gleichem Gewicht: ein Relay darf einen Direktbeitrag nicht
        // verschlechtern (Gewicht senken, Beitrag abschwaechen).
        if let Some(old) = zq.keys.get(&net).and_then(|m| m.get(&c.voter)) {
            if old.sender != c.sender && c.weight < old.weight && live(old, now, window_ms) {
                return Ok(None);
            }
        }
        let replaced = zq
            .keys
            .get(&net)
            .and_then(|m| m.get(&c.voter))
            .map(|o| o.sender.clone());
        let over = |zq: &ZoneQuorum| {
            let (by_sender, by_voter) = zq.counts(&c.sender, &c.voter);
            let by_sender = by_sender - usize::from(replaced.as_deref() == Some(&c.sender));
            let by_voter = by_voter - usize::from(replaced.is_some());
            by_sender >= limits.max_per_sender || by_voter >= limits.max_per_voter
        };
        if over(zq) {
            zq.prune(now, window_ms);
            if over(zq) {
                return Err(QuorumError::SenderLimit);
            }
        }
        let mut evicted = None;
        if replaced.is_none() && zq.entries >= policy.max_entries {
            zq.prune(now, window_ms);
            if zq.entries >= policy.max_entries {
                evicted = Some(zq.evict_from_largest_sender().ok_or(QuorumError::Full)?);
            }
        }
        let map = zq.keys.entry(net).or_default();
        if map.insert(c.voter.clone(), c).is_none() {
            zq.entries += 1;
        }
        Ok(evicted)
    }

    /// Bewertet das Ziel; `local_score` ist der optionale lokale Score desselben Ziels.
    /// Bei Erfolg werden die Beitraege des Ziels entfernt.
    pub fn take_if_satisfied(
        &mut self,
        zone: &str,
        net: &IpNet,
        policy: &PeerPolicy,
        local_score: f64,
        now: Millis,
    ) -> Option<Verdict> {
        let window_ms = secs_ms(policy.window_secs);
        let zq = self.zones.get_mut(zone)?;
        let map = zq.keys.get(net)?;
        let live: Vec<&Contribution> = map.values().filter(|c| live(c, now, window_ms)).collect();
        let groups = independent_groups(&live);
        let strong_groups: Vec<&Group> = groups
            .iter()
            .filter(|g| g.strong_expiry.is_some())
            .collect();
        let strong_count = u32::try_from(strong_groups.len()).unwrap_or(u32::MAX);
        if strong_count < policy.k_peer {
            return None;
        }
        let sum: f64 = groups.iter().map(|g| g.weight).sum::<f64>() + local_score.max(0.0);
        if sum < policy.t_peer {
            return None;
        }
        let mut expiries: Vec<Millis> = strong_groups
            .iter()
            .filter_map(|g| g.strong_expiry)
            .collect();
        expiries.sort_by_key(|e| std::cmp::Reverse(*e));
        let expires_at = *expiries.get(
            usize::try_from(policy.k_peer)
                .unwrap_or(usize::MAX)
                .saturating_sub(1),
        )?;
        let lead = (*live
            .iter()
            .filter(|c| !c.single_source)
            .max_by(|a, b| a.weight.total_cmp(&b.weight).then(a.at.cmp(&b.at)))?)
        .clone();
        let mut contributors: Vec<String> = live
            .iter()
            .flat_map(|c| [c.sender.clone(), c.origin.clone()])
            .collect();
        contributors.sort();
        contributors.dedup();
        let mut voters: Vec<String> = live.iter().map(|c| c.voter.clone()).collect();
        voters.sort();
        voters.dedup();
        let strong: Vec<&&Contribution> = live.iter().filter(|c| !c.single_source).collect();
        let min_score = strong
            .iter()
            .map(|c| c.body.score)
            .fold(f32::INFINITY, f32::min);
        let mut common: Option<std::collections::BTreeSet<&String>> = None;
        for c in &strong {
            let set: std::collections::BTreeSet<&String> = c.body.scenarios.iter().collect();
            common = Some(match common {
                None => set,
                Some(prev) => prev.intersection(&set).copied().collect(),
            });
        }
        let common_scenarios = common.unwrap_or_default().into_iter().cloned().collect();
        let mut votes: Vec<CommunityVote> = live
            .iter()
            .map(|c| CommunityVote {
                operator: c.voter.clone(),
                weight: c.weight,
                strong: !c.single_source,
                sender: c.sender.clone(),
                origin: c.origin.clone(),
            })
            .collect();
        votes.sort_by(|a, b| a.operator.cmp(&b.operator));
        let verdict = Verdict {
            contributors,
            lead,
            expires_at,
            voters,
            weight_sum: groups.iter().map(|g| g.weight).sum(),
            min_score,
            common_scenarios,
            votes,
        };
        self.remove_key(zone, net);
        Some(verdict)
    }

    /// Entfernt alle Beitraege des Ziels.
    pub fn remove_key(&mut self, zone: &str, net: &IpNet) {
        if let Some(zq) = self.zones.get_mut(zone) {
            if let Some(m) = zq.keys.remove(net) {
                zq.entries = zq.entries.saturating_sub(m.len());
            }
        }
    }

    /// Entfernt alle Beitraege der Decision `(origin, decision_id, version)`
    /// (Revocation); liefert die Anzahl.
    pub fn remove_decision(&mut self, origin: &str, decision_id: &[u8], version: u64) -> usize {
        let mut removed = 0;
        for zq in self.zones.values_mut() {
            for m in zq.keys.values_mut() {
                let before = m.len();
                m.retain(|_, c| {
                    !(c.origin == origin
                        && c.body.decision_id == decision_id
                        && c.body.version == version)
                });
                removed += before - m.len();
            }
            zq.keys.retain(|_, m| !m.is_empty());
            zq.entries = zq.keys.values().map(HashMap::len).sum();
        }
        removed
    }

    /// Entfernt alle Beitraege, die ueber `peer_id` kamen oder von ihm stammen.
    pub fn purge_peer(&mut self, peer_id: &str) -> usize {
        let mut removed = 0;
        for zq in self.zones.values_mut() {
            for m in zq.keys.values_mut() {
                let before = m.len();
                m.retain(|_, c| c.sender != peer_id && c.origin != peer_id);
                removed += before - m.len();
            }
            zq.keys.retain(|_, m| !m.is_empty());
            zq.entries = zq.keys.values().map(HashMap::len).sum();
        }
        removed
    }

    /// Verwirft abgelaufene Beitraege; `window_ms` je Zone.
    pub fn prune(&mut self, now: Millis, window_ms: impl Fn(&str) -> Millis) {
        for (zone, zq) in &mut self.zones {
            zq.prune(now, window_ms(zone));
        }
        self.zones.retain(|_, zq| zq.entries > 0);
    }

    /// Offene Kandidaten einer Zone: je Ziel Anzahl Stimmen und Summe der Gewichte
    /// der gueltigen Beitraege (fuer die Anzeige; ohne Identitaeten).
    pub fn candidates(
        &self,
        zone: &str,
        now: Millis,
        window_ms: Millis,
    ) -> Vec<(IpNet, usize, f64)> {
        let Some(zq) = self.zones.get(zone) else {
            return Vec::new();
        };
        let mut out: Vec<(IpNet, usize, f64)> = zq
            .keys
            .iter()
            .filter_map(|(net, m)| {
                let live: Vec<&Contribution> =
                    m.values().filter(|c| live(c, now, window_ms)).collect();
                let groups = independent_groups(&live);
                (!live.is_empty())
                    .then(|| (*net, groups.len(), groups.iter().map(|g| g.weight).sum()))
            })
            .collect();
        out.sort_by_key(|(n, _, _)| *n);
        out
    }

    /// Gesamtzahl gesammelter Beitraege.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.zones.values().map(|z| z.entries).sum()
    }
}

/// Gruppe von Beitraegen, die als eine Stimme zaehlen.
struct Group {
    /// Hoechstes Gewicht der Gruppe.
    weight: f64,
    /// Spaetester Ablauf ihrer Beitraege ohne `single_source` (`None`: nur schwache).
    strong_expiry: Option<Millis>,
}

/// Fasst Beitraege mit gemeinsamem Identitaetsschluessel zu je einer Stimme zusammen.
fn independent_groups(live: &[&Contribution]) -> Vec<Group> {
    fn find(parent: &mut [usize], mut i: usize) -> usize {
        while parent[i] != i {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        i
    }
    let mut parent: Vec<usize> = (0..live.len()).collect();
    for i in 0..live.len() {
        for j in (i + 1)..live.len() {
            if live[i].keys.iter().any(|k| live[j].keys.contains(k)) {
                let (a, b) = (find(&mut parent, i), find(&mut parent, j));
                parent[a] = b;
            }
        }
    }
    let mut groups: HashMap<usize, Group> = HashMap::new();
    for (i, c) in live.iter().enumerate() {
        let root = find(&mut parent, i);
        let g = groups.entry(root).or_insert(Group {
            weight: 0.0,
            strong_expiry: None,
        });
        g.weight = g.weight.max(c.weight);
        if !c.single_source {
            g.strong_expiry = Some(
                g.strong_expiry
                    .map_or(c.expires_at, |e| e.max(c.expires_at)),
            );
        }
    }
    groups.into_values().collect()
}

impl ZoneQuorum {
    /// Anzahl Beitraege des Absenders und der Stimme.
    fn counts(&self, sender: &str, voter: &str) -> (usize, usize) {
        let (mut s, mut v) = (0, 0);
        for c in self.keys.values().flat_map(HashMap::values) {
            s += usize::from(c.sender == sender);
            v += usize::from(c.voter == voter);
        }
        (s, v)
    }

    /// Verdraengt den aeltesten Beitrag des Absenders mit den meisten Beitraegen.
    fn evict_from_largest_sender(&mut self) -> Option<String> {
        let mut per_sender: HashMap<&str, usize> = HashMap::new();
        for c in self.keys.values().flat_map(HashMap::values) {
            *per_sender.entry(c.sender.as_str()).or_default() += 1;
        }
        let top = per_sender
            .into_iter()
            .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(a.0)))?
            .0
            .to_owned();
        let (net, voter, _) = self
            .keys
            .iter()
            .flat_map(|(n, m)| m.iter().map(move |(v, c)| (*n, v.clone(), c)))
            .filter(|(_, _, c)| c.sender == top)
            .min_by_key(|(_, _, c)| c.at)
            .map(|(n, v, c)| (n, v, c.at))?;
        if let Some(m) = self.keys.get_mut(&net) {
            m.remove(&voter);
            if m.is_empty() {
                self.keys.remove(&net);
            }
        }
        self.entries = self.entries.saturating_sub(1);
        Some(top)
    }

    fn prune(&mut self, now: Millis, window_ms: Millis) {
        for m in self.keys.values_mut() {
            m.retain(|_, c| live(c, now, window_ms));
        }
        self.keys.retain(|_, m| !m.is_empty());
        self.entries = self.keys.values().map(HashMap::len).sum();
    }
}

fn secs_ms(secs: u64) -> Millis {
    i64::try_from(secs).unwrap_or(i64::MAX).saturating_mul(1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contrib(voter: &str, weight: f64, single: bool, at: Millis) -> Contribution {
        Contribution {
            voter: voter.into(),
            keys: vec![format!("id:{voter}")],
            sender: voter.into(),
            origin: voter.into(),
            at,
            weight,
            single_source: single,
            expires_at: at + 100_000,
            decision: Decision::default(),
            body: DecisionBody::default(),
        }
    }

    const L: QuorumLimits = QuorumLimits {
        max_per_sender: 1_000,
        max_per_voter: 1_000,
    };

    fn net() -> IpNet {
        "203.0.113.5/32".parse().unwrap()
    }

    fn policy(k: u32, t: f64) -> PeerPolicy {
        PeerPolicy {
            k_peer: k,
            t_peer: t,
            ..PeerPolicy::default()
        }
    }

    #[test]
    fn needs_k_distinct_voters_and_threshold() {
        let mut q = Quorum::default();
        let p = policy(2, 1.0);
        q.add("z", net(), contrib("a", 0.6, false, 1000), &p, &L, 1000)
            .unwrap();
        assert!(q.take_if_satisfied("z", &net(), &p, 0.0, 1000).is_none());
        // Dieselbe Stimme erneut zaehlt nicht doppelt.
        q.add("z", net(), contrib("a", 0.6, false, 1100), &p, &L, 1100)
            .unwrap();
        assert_eq!(q.len(), 1);
        assert!(q.take_if_satisfied("z", &net(), &p, 0.0, 1100).is_none());
        q.add("z", net(), contrib("b", 0.3, false, 1200), &p, &L, 1200)
            .unwrap();
        // k erfuellt, Summe 0.9 < 1.0.
        assert!(q.take_if_satisfied("z", &net(), &p, 0.0, 1200).is_none());
        // Lokaler Score hebt die Summe, ersetzt aber nie k.
        assert!(q.take_if_satisfied("z", &net(), &p, 0.2, 1200).is_some());
        assert_eq!(q.len(), 0);
    }

    #[test]
    fn single_source_never_counts_towards_k() {
        let mut q = Quorum::default();
        let p = policy(2, 0.5);
        for v in ["a", "b", "c"] {
            q.add("z", net(), contrib(v, 5.0, true, 1000), &p, &L, 1000)
                .unwrap();
        }
        assert!(q.take_if_satisfied("z", &net(), &p, 0.0, 1000).is_none());
        q.add("z", net(), contrib("d", 0.5, false, 1000), &p, &L, 1000)
            .unwrap();
        assert!(
            q.take_if_satisfied("z", &net(), &p, 0.0, 1000).is_none(),
            "k = 2 needs two strong"
        );
        q.add("z", net(), contrib("e", 0.5, false, 1000), &p, &L, 1000)
            .unwrap();
        let v = q.take_if_satisfied("z", &net(), &p, 0.0, 1000).unwrap();
        assert_eq!(v.expires_at, 101_000);
    }

    #[test]
    fn window_expiry_purge_and_capacity() {
        let mut q = Quorum::default();
        let mut p = policy(1, 0.1);
        p.window_secs = 1;
        p.max_entries = 2;
        q.add("z", net(), contrib("a", 1.0, false, 0), &p, &L, 0)
            .unwrap();
        assert!(
            q.take_if_satisfied("z", &net(), &p, 0.0, 5_000).is_none(),
            "outside window"
        );
        let n2: IpNet = "203.0.113.6/32".parse().unwrap();
        let n3: IpNet = "203.0.113.7/32".parse().unwrap();
        q.add("z", n2, contrib("b", 1.0, false, 5_000), &p, &L, 5_000)
            .unwrap();
        q.add("z", n3, contrib("c", 1.0, false, 5_000), &p, &L, 5_000)
            .unwrap();
        // Voll: ein Eintrag wird verdraengt, der neue kommt durch.
        assert!(q
            .add("z", net(), contrib("d", 1.0, false, 5_000), &p, &L, 5_000)
            .unwrap()
            .is_some());
        assert_eq!(q.len(), 2);
        assert_eq!(q.purge_peer("d"), 1);
        q.prune(100_000, |_| 1_000);
        assert_eq!(q.len(), 0);
    }

    fn from_sender(voter: &str, sender: &str, at: Millis) -> Contribution {
        let mut c = contrib(voter, 1.0, false, at);
        c.sender = sender.into();
        c.keys = vec![format!("id:{voter}"), format!("id:{sender}")];
        c
    }

    fn nets(n: u8) -> IpNet {
        format!("203.0.113.{n}/32").parse().unwrap()
    }

    #[test]
    fn per_sender_and_per_voter_limits_reject_the_flooder_only() {
        let mut q = Quorum::default();
        let p = policy(1, 0.1);
        let l = QuorumLimits {
            max_per_sender: 3,
            max_per_voter: 100,
        };
        for n in 1..=3 {
            q.add("z", nets(n), from_sender("o1", "evil", 1000), &p, &l, 1000)
                .unwrap();
        }
        assert_eq!(
            q.add("z", nets(4), from_sender("o1", "evil", 1000), &p, &l, 1000),
            Err(QuorumError::SenderLimit)
        );
        // Ersetzen der eigenen Stimme zaehlt nicht doppelt.
        q.add("z", nets(1), from_sender("o1", "evil", 1100), &p, &l, 1100)
            .unwrap();
        // Ein anderer Absender kommt weiter durch.
        q.add("z", nets(4), from_sender("o2", "good", 1000), &p, &l, 1000)
            .unwrap();
        // Limit je Stimme.
        let lv = QuorumLimits {
            max_per_sender: 100,
            max_per_voter: 2,
        };
        let mut q = Quorum::default();
        for n in 1..=2 {
            q.add("z", nets(n), from_sender("o1", "s1", 1000), &p, &lv, 1000)
                .unwrap();
        }
        assert_eq!(
            q.add("z", nets(3), from_sender("o1", "s2", 1000), &p, &lv, 1000),
            Err(QuorumError::SenderLimit)
        );
    }

    #[test]
    fn global_overflow_evicts_the_biggest_sender() {
        let mut q = Quorum::default();
        let mut p = policy(1, 0.1);
        p.max_entries = 4;
        for n in 1..=3 {
            q.add(
                "z",
                nets(n),
                from_sender("o1", "evil", 1000 + i64::from(n)),
                &p,
                &L,
                2000,
            )
            .unwrap();
        }
        q.add("z", nets(4), from_sender("o2", "good", 1000), &p, &L, 2000)
            .unwrap();
        let evicted = q
            .add("z", nets(5), from_sender("o3", "other", 1000), &p, &L, 2000)
            .unwrap();
        assert_eq!(evicted.as_deref(), Some("evil"));
        assert_eq!(q.len(), 4);
        // Der aelteste Eintrag des Flooders ist weg, die der anderen bleiben.
        assert!(q.take_if_satisfied("z", &nets(1), &p, 0.0, 2000).is_none());
        assert!(q.take_if_satisfied("z", &nets(4), &p, 0.0, 2000).is_some());
        assert!(q.take_if_satisfied("z", &nets(5), &p, 0.0, 2000).is_some());
    }

    #[test]
    fn shared_origin_or_sender_operator_counts_as_one_vote() {
        let p = policy(2, 0.1);
        let mk = |voter: &str, sender: &str, keys: &[&str]| {
            let mut c = contrib(voter, 1.0, false, 1000);
            c.sender = sender.into();
            c.keys = keys.iter().map(|k| (*k).to_owned()).collect();
            c
        };
        // Verschiedene Ursprungs-Betreiber, aber derselbe Absender-Betreiber.
        let mut q = Quorum::default();
        q.add(
            "z",
            net(),
            mk("op:x", "s1", &["op:x", "op:relay"]),
            &p,
            &L,
            1000,
        )
        .unwrap();
        q.add(
            "z",
            net(),
            mk("op:y", "s2", &["op:y", "op:relay"]),
            &p,
            &L,
            1000,
        )
        .unwrap();
        assert!(q.take_if_satisfied("z", &net(), &p, 0.0, 1000).is_none());
        // Ursprung des einen ist Absender-Betreiber des anderen.
        let mut q = Quorum::default();
        q.add(
            "z",
            net(),
            mk("op:x", "s1", &["op:x", "id:s1"]),
            &p,
            &L,
            1000,
        )
        .unwrap();
        q.add(
            "z",
            net(),
            mk("id:o2", "s2", &["id:o2", "op:x"]),
            &p,
            &L,
            1000,
        )
        .unwrap();
        assert!(q.take_if_satisfied("z", &net(), &p, 0.0, 1000).is_none());
        // Unabhaengig: nichts gemeinsam.
        q.add(
            "z",
            net(),
            mk("id:o3", "s3", &["id:o3", "id:s3"]),
            &p,
            &L,
            1000,
        )
        .unwrap();
        assert!(q.take_if_satisfied("z", &net(), &p, 0.0, 1000).is_some());
    }

    fn scored(voter: &str, weight: f64, score: f32, scenarios: &[&str]) -> Contribution {
        let mut c = contrib(voter, weight, false, 1000);
        c.body.score = score;
        c.body.scenarios = scenarios.iter().map(|s| (*s).to_owned()).collect();
        c
    }

    #[test]
    fn relay_cannot_downgrade_a_direct_contribution() {
        let mut q = Quorum::default();
        let p = policy(1, 0.1);
        // Direktbeitrag der Stimme `op` mit Gewicht 0.6.
        let mut direct = contrib("op", 0.6, false, 1000);
        direct.sender = "direct".into();
        q.add("z", net(), direct, &p, &L, 1000).unwrap();
        // Ein Relay derselben Stimme mit niedrigerem Gewicht wird verworfen.
        let mut relay = contrib("op", 0.1, false, 1100);
        relay.sender = "relay".into();
        q.add("z", net(), relay, &p, &L, 1100).unwrap();
        let v = q.take_if_satisfied("z", &net(), &p, 0.0, 1100).unwrap();
        assert!((v.weight_sum - 0.6).abs() < 1e-9);
        assert_eq!(v.lead.sender, "direct");
        // Gleiches oder hoeheres Gewicht ersetzt; derselbe Absender ersetzt immer.
        let mut q = Quorum::default();
        let mut direct = contrib("op", 0.3, false, 1000);
        direct.sender = "direct".into();
        q.add("z", net(), direct, &p, &L, 1000).unwrap();
        let mut relay = contrib("op", 0.3, false, 1100);
        relay.sender = "relay".into();
        q.add("z", net(), relay, &p, &L, 1100).unwrap();
        let mut again = contrib("op", 0.1, false, 1200);
        again.sender = "relay".into();
        q.add("z", net(), again, &p, &L, 1200).unwrap();
        assert_eq!(q.len(), 1);
        let v = q.take_if_satisfied("z", &net(), &p, 0.0, 1200).unwrap();
        assert!((v.weight_sum - 0.1).abs() < 1e-9);
    }

    #[test]
    fn verdict_takes_minimum_score_and_scenario_intersection() {
        let mut q = Quorum::default();
        let p = policy(3, 0.5);
        q.add(
            "z",
            net(),
            scored("a", 0.3, 9.0, &["ssh", "http"]),
            &p,
            &L,
            1000,
        )
        .unwrap();
        q.add(
            "z",
            net(),
            scored("b", 0.3, 2.0, &["ssh", "smtp"]),
            &p,
            &L,
            1000,
        )
        .unwrap();
        q.add(
            "z",
            net(),
            scored("c", 0.3, 5.0, &["ssh", "http", "smtp"]),
            &p,
            &L,
            1000,
        )
        .unwrap();
        // Ein single_source-Beitrag mit extremen Werten bestimmt nichts.
        let mut weak = scored("d", 0.1, 100.0, &["x"]);
        weak.single_source = true;
        q.add("z", net(), weak, &p, &L, 1000).unwrap();
        let v = q.take_if_satisfied("z", &net(), &p, 0.0, 1000).unwrap();
        assert!((v.min_score - 2.0).abs() < f32::EPSILON);
        assert_eq!(v.common_scenarios, vec!["ssh".to_owned()]);
        assert_eq!(v.votes.len(), 4);
        // Ohne gemeinsames Szenario ist die Schnittmenge leer.
        let mut q = Quorum::default();
        let p = policy(2, 0.5);
        q.add("z", net(), scored("a", 0.3, 1.0, &["ssh"]), &p, &L, 1000)
            .unwrap();
        q.add("z", net(), scored("b", 0.3, 1.0, &["http"]), &p, &L, 1000)
            .unwrap();
        let v = q.take_if_satisfied("z", &net(), &p, 0.0, 1000).unwrap();
        assert!(v.common_scenarios.is_empty());
    }
}
