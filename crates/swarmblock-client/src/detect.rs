//! Erkennung: Logzeile -> Szenario -> IP -> Leaky-Bucket -> `Detection`.
//!
//! Schutzmechanismen:
//! * IPs stammen ausschließlich aus der benannten Gruppe `ip` eines
//!   verankerten Patterns; Zeilen mit `\n`, `\r` oder NUL und Felder mit
//!   Steuerzeichen werden verworfen (Log-Injection).
//! * Eingebaute Never-Block-Menge (Loopback, RFC 1918, Link-Local, CGNAT,
//!   ULA, Multicast, reserviert) plus lokale Allowlist: betroffene IPs werden
//!   vor der Zählung verworfen. Die Ableitung eigener Interface-/Gateway-/DNS-
//!   Adressen ist Aufgabe des späteren Enforcer-Meilensteins.
//! * `X-Forwarded-For` wird nur ausgewertet, wenn der direkte Peer ein Trusted
//!   Proxy ist, von rechts nach links; maßgeblich ist der erste nicht
//!   vertraute Eintrag. Ist die ganze Kette vertraut oder ein Eintrag nicht
//!   parsebar, wird das Ereignis verworfen.
//! * Nutzernamen/Pfade werden nur als gesalzene BLAKE3-Hashes zum Zählen
//!   gehalten, nicht gespeichert.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use ipnet::IpNet;
use swarmblock_core::net::{aggregation_key, normalize_ip, ProtectedSet};
use swarmblock_proto::v1::{Evidence, Signal};
use uuid::Uuid;

use crate::scenario::{IpFieldTrust, Ipv6Scope, Scenario};
use crate::source::LogLine;

const MAX_LINE_LEN: usize = 16 * 1024;
const MAX_IP_LEN: usize = 45;
const MAX_XFF_ENTRIES: usize = 32;

/// Konfiguration des Detektors.
#[derive(Debug, Clone)]
pub struct DetectorConfig {
    /// Vertraute Reverse-Proxys (für `X-Forwarded-For`).
    pub trusted_proxies: Vec<IpNet>,
    /// Lokale Allowlist (zusätzlich zur eingebauten Never-Block-Menge).
    pub allowlist: Vec<IpNet>,
    /// Höchstzahl gleichzeitiger Buckets (Speicherobergrenze).
    pub max_buckets: usize,
    /// Globales Ereignisbudget über alle Buckets (Speicherobergrenze).
    pub max_events: usize,
    /// Lokale Sofortsperren pro IP/Aggregat und Zeitraum.
    pub immediate_block_limit: u32,
    /// Länge dieses Zeitraums.
    pub immediate_block_period: Duration,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            allowlist: Vec::new(),
            max_buckets: 100_000,
            max_events: 1_000_000,
            immediate_block_limit: 3,
            immediate_block_period: Duration::from_secs(3600),
        }
    }
}

/// Eingebaute Never-Block-Menge.
#[must_use]
pub fn builtin_protected() -> ProtectedSet {
    let mut set = ProtectedSet::new();
    for net in [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ] {
        if let Ok(n) = net.parse::<IpNet>() {
            set.insert(n);
        }
    }
    set
}

/// Ein ausgelöstes Signal des Clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    /// Szenarioname.
    pub scenario: String,
    /// Normalisierte Quell-IP.
    pub ip: IpAddr,
    /// Aggregationsnetz (IPv4 /32, IPv6 /64 oder /128 je Szenario).
    pub aggregate: IpNet,
    /// Basisschwere.
    pub severity: u8,
    /// Evidence (Zähler, Zeitspanne, Protokoll, ...).
    pub evidence: Evidence,
    /// Beobachtungszeit (Unix-ms).
    pub observed_at_ms: i64,
    /// Lokale Sofortsperre zulässig (5.5).
    pub immediate_block_eligible: bool,
}

impl Detection {
    /// Wandelt die Detection in ein Signal mit neuer UUIDv7 als `signal_id`.
    #[must_use]
    pub fn to_signal(&self) -> Signal {
        let source_ip = match self.ip {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        Signal {
            signal_id: Uuid::now_v7().as_bytes().to_vec(),
            source_ip,
            scenario: self.scenario.clone(),
            severity: u32::from(self.severity),
            evidence: Some(self.evidence.clone()),
            observed_at_ms: self.observed_at_ms,
        }
    }
}

struct Event {
    ts: i64,
    user: Option<u64>,
    path: Option<u64>,
}

#[derive(Default)]
struct Bucket {
    events: VecDeque<Event>,
}

/// Erkennungs-Engine (nicht thread-sicher; wird von einer Task betrieben).
pub struct Detector {
    scenarios: Vec<Scenario>,
    protected: ProtectedSet,
    trusted_proxies: Vec<IpNet>,
    buckets: HashMap<(usize, IpNet), Bucket>,
    max_buckets: usize,
    max_events: usize,
    total_events: usize,
    last_prune_ms: i64,
    salt: [u8; 32],
    blocks: HashMap<IpNet, VecDeque<i64>>,
    block_limit: usize,
    block_period_ms: i64,
    dropped_events: u64,
}

fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

fn parse_ip(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    if s.is_empty() || s.len() > MAX_IP_LEN {
        return None;
    }
    IpAddr::from_str(s).ok().map(normalize_ip)
}

fn ms(t: time::OffsetDateTime) -> i64 {
    i64::try_from(t.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

impl Detector {
    /// Erzeugt den Detektor.
    #[must_use]
    pub fn new(scenarios: Vec<Scenario>, config: DetectorConfig) -> Self {
        let mut protected = builtin_protected();
        for net in config.allowlist {
            protected.insert(net);
        }
        let mut salt = [0u8; 32];
        salt[..16].copy_from_slice(Uuid::now_v7().as_bytes());
        salt[16..].copy_from_slice(Uuid::now_v7().as_bytes());
        Self {
            scenarios,
            protected,
            trusted_proxies: config
                .trusted_proxies
                .into_iter()
                .map(swarmblock_core::net::normalize_net)
                .collect(),
            buckets: HashMap::new(),
            max_buckets: config.max_buckets.max(1),
            max_events: config.max_events.max(1),
            total_events: 0,
            last_prune_ms: 0,
            salt,
            blocks: HashMap::new(),
            block_limit: usize::try_from(config.immediate_block_limit).unwrap_or(usize::MAX),
            block_period_ms: i64::try_from(config.immediate_block_period.as_millis())
                .unwrap_or(i64::MAX),
            dropped_events: 0,
        }
    }

    /// Übernimmt bereits protokollierte lokale Sofortsperren (aus dem
    /// `local_blocks`-Zustand) für die Mengenbegrenzung.
    pub fn preload_local_blocks(&mut self, blocks: impl IntoIterator<Item = (IpNet, i64)>) {
        for (net, at) in blocks {
            self.blocks.entry(net).or_default().push_back(at);
        }
    }

    /// Tauscht die Szenarien aus (Reload). Laufende Buckets bleiben für jeden
    /// Szenario-Namen erhalten, der auch im neuen Satz vorkommt (auch wenn sich
    /// Schwelle, Fenster oder Patterns geändert haben; die neuen Werte gelten ab
    /// dem nächsten Ereignis); Buckets entfernter Szenarien werden verworfen.
    /// Lokale Sofortsperren-Zähler und Salt bleiben unverändert.
    pub fn replace_scenarios(&mut self, scenarios: Vec<Scenario>) {
        let remap: HashMap<usize, usize> = self
            .scenarios
            .iter()
            .enumerate()
            .filter_map(|(old, s)| {
                scenarios
                    .iter()
                    .position(|n| n.name == s.name)
                    .map(|new| (old, new))
            })
            .collect();
        self.buckets = std::mem::take(&mut self.buckets)
            .into_iter()
            .filter_map(|((idx, net), b)| remap.get(&idx).map(|new| ((*new, net), b)))
            .collect();
        self.total_events = self.buckets.values().map(|b| b.events.len()).sum();
        self.scenarios = scenarios;
    }

    /// Wegen voller Bucket-Tabelle verworfene Ereignisse.
    #[must_use]
    pub fn dropped_events(&self) -> u64 {
        self.dropped_events
    }

    fn hash(&self, kind: u8, s: &str) -> u64 {
        let mut h = blake3::Hasher::new_keyed(&self.salt);
        h.update(&[kind]);
        h.update(s.as_bytes());
        let out = h.finalize();
        let b = out.as_bytes();
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }

    fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        let net = IpNet::from(ip);
        self.trusted_proxies.iter().any(|p| p.contains(&net))
    }

    fn is_protected(&self, ip: IpAddr, aggregate: &IpNet) -> bool {
        self.protected.overlaps(&IpNet::from(ip)) || self.protected.overlaps(aggregate)
    }

    /// Löst die Client-IP auf. `Some((ip, aus_xff))`, `None`: verwerfen.
    fn resolve_ip(&self, peer: IpAddr, xff: Option<&str>) -> Option<(IpAddr, bool)> {
        let header = xff.map(str::trim).filter(|h| !h.is_empty() && *h != "-");
        let Some(header) = header else {
            return Some((peer, false));
        };
        if !self.is_trusted_proxy(peer) {
            return Some((peer, false));
        }
        let entries: Vec<&str> = header.split(',').collect();
        if entries.len() > MAX_XFF_ENTRIES {
            return None;
        }
        for entry in entries.iter().rev() {
            let ip = parse_ip(entry)?;
            if !self.is_trusted_proxy(ip) {
                return Some((ip, true));
            }
        }
        None
    }

    /// Verarbeitet eine Zeile und liefert ausgelöste Detections.
    pub fn process(&mut self, line: &LogLine) -> Vec<Detection> {
        let mut out = Vec::new();
        if line.text.len() > MAX_LINE_LEN
            || line.text.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0))
        {
            return out;
        }
        let now = ms(line.received_at);
        for idx in 0..self.scenarios.len() {
            if !self.scenarios[idx].matches_source(&line.source_id) {
                continue;
            }
            if let Some(d) = self.handle(idx, line, now) {
                out.push(d);
            }
        }
        out
    }

    fn handle(&mut self, idx: usize, line: &LogLine, now: i64) -> Option<Detection> {
        let sc = &self.scenarios[idx];
        let caps = sc.patterns.iter().find_map(|re| re.captures(&line.text))?;
        let get = |n: &str| caps.name(n).map(|m| m.as_str());
        let (ip_s, user, path, xff) = (get("ip")?, get("user"), get("path"), get("xff"));
        if [Some(ip_s), user, path, xff]
            .into_iter()
            .flatten()
            .any(has_control)
        {
            return None;
        }
        let peer = parse_ip(ip_s)?;
        let (ip, from_xff) = self.resolve_ip(peer, xff)?;
        let key_net = match sc.ipv6_scope {
            Ipv6Scope::Slash64 => aggregation_key(ip),
            Ipv6Scope::Single => IpNet::from(ip),
        };
        if self.is_protected(ip, &key_net) {
            return None;
        }
        let user_hash = user.map(|u| self.hash(1, u));
        let path_hash = path.map(|p| self.hash(2, p.split('?').next().unwrap_or(p)));

        let key = (idx, key_net);
        if !self.buckets.contains_key(&key) && self.buckets.len() >= self.max_buckets {
            self.prune(now);
            if self.buckets.len() >= self.max_buckets {
                self.dropped_events += 1;
                return None;
            }
        }
        if self.total_events >= self.max_events {
            self.prune(now);
            self.evict_oldest(&key);
        }
        let sc = &self.scenarios[idx];
        let window_ms = i64::try_from(sc.window_secs).unwrap_or(i64::MAX / 1000) * 1000;
        let cap = usize::try_from(sc.threshold)
            .unwrap_or(usize::MAX)
            .saturating_mul(2);
        let bucket = self.buckets.entry(key).or_default();
        let before = bucket.events.len();
        while bucket
            .events
            .front()
            .is_some_and(|e| e.ts < now.saturating_sub(window_ms))
        {
            bucket.events.pop_front();
        }
        bucket.events.push_back(Event {
            ts: now,
            user: user_hash,
            path: path_hash,
        });
        while bucket.events.len() > cap {
            bucket.events.pop_front();
        }
        self.total_events = self.total_events - before.min(self.total_events) + bucket.events.len();
        let count = bucket.events.len();
        let distinct = |f: fn(&Event) -> Option<u64>| {
            let mut v: Vec<u64> = bucket.events.iter().filter_map(f).collect();
            v.sort_unstable();
            v.dedup();
            v.len()
        };
        let users = distinct(|e| e.user);
        let paths = distinct(|e| e.path);
        let need = |min: Option<u32>, have: usize| {
            min.is_none_or(|m| have >= usize::try_from(m).unwrap_or(usize::MAX))
        };
        let threshold = usize::try_from(sc.threshold).unwrap_or(usize::MAX);
        if count < threshold || !need(sc.distinct_users, users) || !need(sc.distinct_paths, paths) {
            return None;
        }
        let first_seen = bucket.events.front().map_or(now, |e| e.ts);
        let evidence = Evidence {
            count: u32::try_from(count).unwrap_or(u32::MAX),
            first_seen_ms: first_seen,
            last_seen_ms: now,
            protocol: sc.protocol.clone(),
            tcp_established: sc.tcp_established(),
            distinct_accounts: u32::try_from(users).unwrap_or(u32::MAX),
            distinct_paths: u32::try_from(paths).unwrap_or(u32::MAX),
        };
        let detection_base = (
            sc.name.clone(),
            sc.severity,
            sc.unambiguous && sc.tcp_established() && sc.ip_field_trust == IpFieldTrust::Structured,
        );
        if let Some(b) = self.buckets.remove(&(idx, key_net)) {
            self.total_events = self.total_events.saturating_sub(b.events.len());
        }
        let eligible = detection_base.2
            && !from_xff
            && line.trust.allows_immediate_block()
            && self.take_block_slot(key_net, now);
        Some(Detection {
            scenario: detection_base.0,
            ip,
            aggregate: key_net,
            severity: detection_base.1,
            evidence,
            observed_at_ms: now,
            immediate_block_eligible: eligible,
        })
    }

    /// Reserviert einen Platz im Sofortsperren-Limit pro Aggregat und Zeitraum.
    fn take_block_slot(&mut self, net: IpNet, now: i64) -> bool {
        if self.blocks.len() > self.max_buckets {
            let cutoff = now.saturating_sub(self.block_period_ms);
            self.blocks
                .retain(|_, v| v.back().is_some_and(|t| *t >= cutoff));
        }
        let cutoff = now.saturating_sub(self.block_period_ms);
        let q = self.blocks.entry(net).or_default();
        while q.front().is_some_and(|t| *t < cutoff) {
            q.pop_front();
        }
        if q.len() >= self.block_limit {
            return false;
        }
        q.push_back(now);
        true
    }

    /// Entfernt abgelaufene Buckets (höchstens einmal pro Sekunde).
    fn prune(&mut self, now: i64) {
        if now.saturating_sub(self.last_prune_ms) < 1000 {
            return;
        }
        self.last_prune_ms = now;
        let scenarios = &self.scenarios;
        self.buckets.retain(|(idx, _), b| {
            let window_ms =
                i64::try_from(scenarios[*idx].window_secs).unwrap_or(i64::MAX / 1000) * 1000;
            b.events
                .back()
                .is_some_and(|e| e.ts >= now.saturating_sub(window_ms))
        });
        self.total_events = self.buckets.values().map(|b| b.events.len()).sum();
    }

    /// Verdrängt die Buckets mit dem ältesten letzten Ereignis (außer `keep`),
    /// bis das Ereignisbudget zu 90 % belegt ist (Hysterese gegen
    /// wiederholtes Sortieren).
    fn evict_oldest(&mut self, keep: &(usize, IpNet)) {
        let target = (self.max_events - self.max_events / 10).saturating_sub(1);
        if self.total_events < self.max_events {
            return;
        }
        let mut order: Vec<(i64, (usize, IpNet), usize)> = self
            .buckets
            .iter()
            .filter(|(k, _)| *k != keep)
            .map(|(k, b)| {
                (
                    b.events.back().map_or(i64::MIN, |e| e.ts),
                    *k,
                    b.events.len(),
                )
            })
            .collect();
        order.sort_unstable_by_key(|o| o.0);
        for (_, k, len) in order {
            if self.total_events <= target {
                break;
            }
            self.buckets.remove(&k);
            self.total_events = self.total_events.saturating_sub(len);
            self.dropped_events += len as u64;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenario::ScenarioSet;
    use crate::source::SourceTrust;
    use crate::testutil::SSHD_TOML;
    use time::OffsetDateTime;

    const SSH_SRC: &str = "journald:sshd";
    const NGINX_SRC: &str = "file:/var/log/nginx/access.log";

    fn detector(cfg: DetectorConfig) -> Detector {
        Detector::new(ScenarioSet::parse_toml(SSHD_TOML).unwrap().scenarios, cfg)
    }

    fn line(source: &str, text: &str, trust: SourceTrust, ts_ms: i64) -> LogLine {
        LogLine {
            source_id: source.into(),
            text: text.into(),
            fields: None,
            received_at: OffsetDateTime::from_unix_timestamp_nanos(i128::from(ts_ms) * 1_000_000)
                .unwrap(),
            trust,
        }
    }

    fn ssh(d: &mut Detector, user: &str, ip: &str, ts: i64) -> Vec<Detection> {
        let text = format!("Failed password for invalid user {user} from {ip} port 22 ssh2");
        d.process(&line(SSH_SRC, &text, SourceTrust::Journald, ts))
    }

    fn nginx(path: &str, peer: &str, xff: &str, trust: SourceTrust, ts: i64) -> LogLine {
        let text = format!(
            "{peer} - - [10/Oct/2025:13:55:36 +0000] \"GET {path} HTTP/1.1\" 404 153 \"-\" \"curl\" \"{xff}\""
        );
        line(NGINX_SRC, &text, trust, ts)
    }

    fn run_nginx(d: &mut Detector, peer: &str, xff: &str, trust: SourceTrust) -> Vec<Detection> {
        let mut out = Vec::new();
        for (i, p) in ["/a", "/b", "/c", "/d"].iter().enumerate() {
            out = d.process(&nginx(p, peer, xff, trust, 1000 + i as i64));
        }
        out
    }

    #[test]
    fn sshd_fires_after_threshold() {
        let mut d = detector(DetectorConfig::default());
        for i in 0..4 {
            assert!(ssh(&mut d, &format!("u{i}"), "45.33.32.156", i * 1000).is_empty());
        }
        let det = ssh(&mut d, "u4", "45.33.32.156", 4000);
        assert_eq!(det.len(), 1);
        let det = &det[0];
        assert_eq!(det.scenario, "ssh-bruteforce");
        assert_eq!(det.ip, "45.33.32.156".parse::<IpAddr>().unwrap());
        assert_eq!(det.evidence.count, 5);
        assert_eq!(det.evidence.distinct_accounts, 5);
        assert_eq!(det.evidence.first_seen_ms, 0);
        assert_eq!(det.evidence.last_seen_ms, 4000);
        assert_eq!(det.evidence.protocol, "ssh");
        assert!(det.evidence.tcp_established);
        assert!(!det.immediate_block_eligible);
        let sig = det.to_signal();
        assert_eq!(sig.signal_id.len(), 16);
        assert_eq!(sig.source_ip, vec![45, 33, 32, 156]);
        assert_eq!(sig.severity, 5);
        // Bucket wurde zurückgesetzt: erneut volle Schwelle nötig.
        assert!(ssh(&mut d, "u", "45.33.32.156", 5000).is_empty());
    }

    #[test]
    fn events_outside_window_expire() {
        let mut d = detector(DetectorConfig::default());
        for i in 0..4 {
            ssh(&mut d, "u", "45.33.32.156", i * 1000);
        }
        // Fünftes Ereignis erst nach Ablauf des 600-s-Fensters.
        assert!(ssh(&mut d, "u", "45.33.32.156", 700_000).is_empty());
    }

    #[test]
    fn private_and_protected_ips_never_fire() {
        let mut d = detector(DetectorConfig {
            allowlist: vec!["198.51.100.0/24".parse().unwrap()],
            ..DetectorConfig::default()
        });
        for ip in [
            "10.1.2.3",
            "192.168.0.9",
            "172.16.5.5",
            "127.0.0.1",
            "169.254.1.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "198.51.100.7",
            "::ffff:10.0.0.1",
        ] {
            for i in 0..10 {
                assert!(ssh(&mut d, "u", ip, i).is_empty(), "{ip}");
            }
        }
    }

    #[test]
    fn injection_in_username_uses_only_anchored_group() {
        let mut d = detector(DetectorConfig::default());
        let mut all = Vec::new();
        for i in 0..5 {
            let text = format!(
                "Failed password for invalid user user 1.2.3.4 from 5.6.7.8 from 45.33.32.156 port {} ssh2",
                22 + i
            );
            all.extend(d.process(&line(SSH_SRC, &text, SourceTrust::Journald, i)));
        }
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].ip, "45.33.32.156".parse::<IpAddr>().unwrap());
        // Namens-IP allein darf nichts auslösen, auch nicht ohne Tail.
        let text = "Failed password for invalid user user 1.2.3.4 from 5.6.7.8";
        for i in 0..10 {
            assert!(d
                .process(&line(SSH_SRC, text, SourceTrust::Journald, i))
                .is_empty());
        }
    }

    #[test]
    fn control_characters_and_multiline_are_rejected() {
        let mut d = detector(DetectorConfig::default());
        for i in 0..10 {
            let text = "Failed password for invalid user x from 45.33.32.156 port 22 ssh2\nFailed password for invalid user y from 8.8.8.8 port 22 ssh2";
            assert!(d
                .process(&line(SSH_SRC, text, SourceTrust::Journald, i))
                .is_empty());
            let text =
                "Failed password for invalid user x\u{1b}[31m from 45.33.32.156 port 22 ssh2";
            assert!(d
                .process(&line(SSH_SRC, text, SourceTrust::Journald, i))
                .is_empty());
        }
    }

    #[test]
    fn wrong_source_does_not_match() {
        let mut d = detector(DetectorConfig::default());
        for i in 0..10 {
            let text = "Failed password for invalid user x from 45.33.32.156 port 22 ssh2";
            assert!(d
                .process(&line("journald:evil", text, SourceTrust::Journald, i))
                .is_empty());
        }
    }

    #[test]
    fn xff_trusted_and_untrusted_proxy() {
        let trusted = DetectorConfig {
            trusted_proxies: vec!["10.0.0.0/24".parse().unwrap()],
            ..DetectorConfig::default()
        };
        // Peer ist Trusted Proxy: Rechts-nach-links, linker Eintrag gefälscht.
        let mut d = detector(trusted.clone());
        let r = run_nginx(
            &mut d,
            "10.0.0.5",
            "1.2.3.4, 45.33.32.156, 10.0.0.9",
            SourceTrust::LocalFile,
        );
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].ip, "45.33.32.156".parse::<IpAddr>().unwrap());
        assert!(
            !r[0].immediate_block_eligible,
            "XFF-abgeleitet: keine Sofortsperre"
        );
        // Peer nicht vertraut: Header wird ignoriert, Peer zählt.
        let mut d = detector(trusted.clone());
        let r = run_nginx(
            &mut d,
            "203.0.113.9",
            "45.33.32.156",
            SourceTrust::LocalFile,
        );
        assert_eq!(r[0].ip, "203.0.113.9".parse::<IpAddr>().unwrap());
        // Keine Trusted Proxies konfiguriert: Header wird ignoriert.
        let mut d = detector(DetectorConfig::default());
        let r = run_nginx(
            &mut d,
            "203.0.113.9",
            "45.33.32.156",
            SourceTrust::LocalFile,
        );
        assert_eq!(r[0].ip, "203.0.113.9".parse::<IpAddr>().unwrap());
        // Ganze Kette vertraut / unparsebarer Eintrag: verworfen.
        let mut d = detector(trusted.clone());
        assert!(run_nginx(
            &mut d,
            "10.0.0.5",
            "10.0.0.7, 10.0.0.8",
            SourceTrust::LocalFile
        )
        .is_empty());
        let mut d = detector(trusted.clone());
        assert!(run_nginx(
            &mut d,
            "10.0.0.5",
            "45.33.32.156, garbage",
            SourceTrust::LocalFile
        )
        .is_empty());
        // Trusted Proxy ohne Header: Peer (geschützt) wird verworfen.
        let mut d = detector(trusted);
        assert!(run_nginx(&mut d, "10.0.0.5", "-", SourceTrust::LocalFile).is_empty());
    }

    #[test]
    fn distinct_paths_required() {
        let mut d = detector(DetectorConfig::default());
        for i in 0..10 {
            let l = nginx("/same", "203.0.113.9", "-", SourceTrust::LocalFile, i);
            assert!(d.process(&l).is_empty());
        }
        // Query-String zählt nicht als anderer Pfad.
        let mut d = detector(DetectorConfig::default());
        for (i, q) in ["/x?a=1", "/x?a=2", "/x?a=3", "/x?a=4"].iter().enumerate() {
            let l = nginx(q, "203.0.113.9", "-", SourceTrust::LocalFile, i as i64);
            assert!(d.process(&l).is_empty());
        }
    }

    #[test]
    fn immediate_block_rules() {
        let eligible = |trust| {
            let mut d = detector(DetectorConfig::default());
            run_nginx(&mut d, "203.0.113.9", "-", trust)
        };
        for (trust, expect) in [
            (SourceTrust::LocalFile, true),
            (SourceTrust::Journald, true),
            (SourceTrust::SyslogTls, true),
            (SourceTrust::SyslogPlain, false),
            (SourceTrust::Container, false),
            (SourceTrust::LocalFileUntrusted, false),
        ] {
            let r = eligible(trust);
            assert_eq!(r.len(), 1);
            assert_eq!(r[0].immediate_block_eligible, expect, "{trust:?}");
            assert!(r[0].evidence.tcp_established);
            assert_eq!(r[0].evidence.distinct_paths, 4);
        }
        // Nicht eindeutiges Szenario (sshd) nie.
        let mut d = detector(DetectorConfig::default());
        let mut last = Vec::new();
        for i in 0..5 {
            last = ssh(&mut d, "u", "45.33.32.156", i);
        }
        assert!(!last[0].immediate_block_eligible);
    }

    #[test]
    fn immediate_block_requires_structured_and_tcp() {
        let t = SSHD_TOML.replace(
            "ip_field_trust = \"structured\"",
            "ip_field_trust = \"free_text\"",
        );
        let sc = ScenarioSet::parse_toml(&t).unwrap().scenarios;
        let mut d = Detector::new(sc, DetectorConfig::default());
        let r = run_nginx(&mut d, "203.0.113.9", "-", SourceTrust::LocalFile);
        assert!(!r[0].immediate_block_eligible);
        let t = SSHD_TOML.replacen(
            "requires_tcp_handshake = true",
            "requires_tcp_handshake = false",
            2,
        );
        let sc = ScenarioSet::parse_toml(&t).unwrap().scenarios;
        let mut d = Detector::new(sc, DetectorConfig::default());
        let r = run_nginx(&mut d, "203.0.113.9", "-", SourceTrust::LocalFile);
        assert!(!r[0].immediate_block_eligible);
        assert!(!r[0].evidence.tcp_established);
    }

    #[test]
    fn immediate_block_limit_per_period() {
        let mut d = detector(DetectorConfig {
            immediate_block_limit: 1,
            immediate_block_period: Duration::from_secs(60),
            ..DetectorConfig::default()
        });
        let go = |d: &mut Detector, base: i64| {
            let mut out = Vec::new();
            for (i, p) in ["/a", "/b", "/c", "/d"].iter().enumerate() {
                out = d.process(&nginx(
                    p,
                    "203.0.113.9",
                    "-",
                    SourceTrust::LocalFile,
                    base + i as i64,
                ));
            }
            out
        };
        assert!(go(&mut d, 0)[0].immediate_block_eligible);
        assert!(!go(&mut d, 10_000)[0].immediate_block_eligible);
        // Nach Ablauf des Zeitraums wieder erlaubt.
        assert!(go(&mut d, 200_000)[0].immediate_block_eligible);
        // Vorgeladene Sperren zählen mit.
        let mut d2 = detector(DetectorConfig {
            immediate_block_limit: 1,
            ..DetectorConfig::default()
        });
        d2.preload_local_blocks([("203.0.113.9/32".parse().unwrap(), 500)]);
        assert!(!go(&mut d2, 1000)[0].immediate_block_eligible);
    }

    #[test]
    fn global_event_budget_evicts_oldest_buckets() {
        let mut d = detector(DetectorConfig {
            max_events: 10,
            ..DetectorConfig::default()
        });
        for i in 0..40i64 {
            let ip = format!("45.33.32.{}", i + 1);
            ssh(&mut d, "u", &ip, i * 10);
            assert!(d.total_events <= 10, "budget exceeded: {}", d.total_events);
        }
        assert!(d.dropped_events() > 0);
        // Älteste Buckets sind weg, der neueste lebt weiter und löst aus.
        assert!(!d
            .buckets
            .keys()
            .any(|(_, n)| n.to_string() == "45.33.32.1/32"));
        let mut out = Vec::new();
        for k in 0..4i64 {
            out = ssh(&mut d, "u", "45.33.32.40", 1000 + k);
        }
        assert_eq!(out.len(), 1);
        assert_eq!(
            d.total_events,
            d.buckets.values().map(|b| b.events.len()).sum::<usize>()
        );
    }

    #[test]
    fn ipv6_counts_per_slash64() {
        let mut d = detector(DetectorConfig::default());
        let mut out = Vec::new();
        for i in 0..5u32 {
            out = ssh(
                &mut d,
                "u",
                &format!("2a01:4f8:1:2::{:x}", i + 1),
                i64::from(i),
            );
        }
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].aggregate,
            "2a01:4f8:1:2::/64".parse::<IpNet>().unwrap()
        );
        // Mit ipv6_scope = single zählt jede Adresse für sich.
        let t = SSHD_TOML.replace("severity = 5", "severity = 5\nipv6_scope = \"single\"");
        let sc = ScenarioSet::parse_toml(&t).unwrap().scenarios;
        let mut d = Detector::new(sc, DetectorConfig::default());
        for i in 0..5u32 {
            assert!(ssh(
                &mut d,
                "u",
                &format!("2a01:4f8:1:2::{:x}", i + 1),
                i64::from(i)
            )
            .is_empty());
        }
    }

    #[test]
    fn bucket_table_is_bounded() {
        let mut d = detector(DetectorConfig {
            max_buckets: 3,
            ..DetectorConfig::default()
        });
        for i in 1..=10 {
            ssh(&mut d, "u", &format!("45.33.32.{i}"), 0);
        }
        assert!(d.buckets.len() <= 3);
        assert_eq!(d.dropped_events(), 7);
        // Nach Ablauf der Fenster wird Platz frei.
        ssh(&mut d, "u", "45.33.32.200", 2_000_000);
        assert!(d.buckets.len() <= 3);
        assert_eq!(d.dropped_events(), 7);
    }

    #[test]
    fn replace_scenarios_keeps_buckets_by_name_and_drops_removed() {
        let mut d = detector(DetectorConfig::default());
        for i in 0..3 {
            assert!(ssh(&mut d, "u", "45.33.32.200", 1000 + i).is_empty());
        }
        // Gleiche Szenarien in anderer Reihenfolge: Zähler bleiben.
        let mut reordered = ScenarioSet::parse_toml(SSHD_TOML).unwrap().scenarios;
        reordered.reverse();
        d.replace_scenarios(reordered);
        assert!(ssh(&mut d, "u", "45.33.32.200", 1003).is_empty());
        assert!(!ssh(&mut d, "u", "45.33.32.200", 1004).is_empty());

        // ssh-bruteforce entfernt: Bucket verworfen, neues Szenario zählt neu.
        let mut d = detector(DetectorConfig::default());
        for i in 0..4 {
            ssh(&mut d, "u", "45.33.32.200", 1000 + i);
        }
        let mut only_http = ScenarioSet::parse_toml(SSHD_TOML).unwrap().scenarios;
        only_http.retain(|s| s.name == "http-probe");
        d.replace_scenarios(only_http);
        assert!(d.buckets.is_empty());
        assert_eq!(d.total_events, 0);
        assert!(ssh(&mut d, "u", "45.33.32.200", 1004).is_empty());
        d.replace_scenarios(ScenarioSet::parse_toml(SSHD_TOML).unwrap().scenarios);
        assert!(ssh(&mut d, "u", "45.33.32.200", 1005).is_empty());
    }
}
