//! Core of the agent: checking of the master messages (hybrid signature against the
//! pinned key, zone, rollback protection, `valid_until`), computing the target set
//! (allowlist/never-block, cutting out gaps, limits).
//!
//! The checks are performed by `swarmblock_core::blocklist`; this module adds the
//! persisted rollback counter (file `version` in the state directory, with marker
//! `rollback-armed`) and the caps.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;

use ipnet::IpNet;
use prost::Message;
use swarmblock_core::blocklist::{BlocklistError, BlocklistReceiver, DecisionLimits, ListStatus};
use swarmblock_core::crypto::HybridPublicKey;
use swarmblock_core::net::{check_prefix, PrefixClass, PrefixLimits, ProtectedSet};
use swarmblock_proto::v1::{Action, BlocklistDelta, BlocklistSnapshot, Signed};

use crate::error::{AgentError, Result};
use crate::fsutil::read_state_file;
use swarmblock_core::fsutil::write_atomic;

/// Maximum number of entries that the receiver holds.
const RECEIVER_MAX_ENTRIES: usize = 1_000_000;

/// Kind of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgKind {
    /// Snapshot.
    Snapshot,
    /// Delta.
    Delta,
}

/// Result of processing a message.
#[derive(Debug)]
pub enum Handled {
    /// Accepted.
    Applied(MsgKind),
    /// Delta does not fit: a new snapshot is needed.
    NeedSnapshot,
    /// Discarded; the last valid state remains.
    Rejected {
        /// Kind.
        kind: MsgKind,
        /// Short reason.
        reason: &'static str,
        /// Detailed reason (log only).
        detail: String,
    },
}

fn reason_of(e: &BlocklistError) -> &'static str {
    match e {
        BlocklistError::KeyIdMismatch => "key_id",
        BlocklistError::PayloadTooLarge { .. } => "too_large",
        BlocklistError::Signature(_) => "signature",
        BlocklistError::Decode(_) => "decode",
        BlocklistError::ZoneMismatch { .. } => "zone",
        BlocklistError::Rollback { .. } => "rollback",
        BlocklistError::Expired { .. } => "expired",
        BlocklistError::InvalidDeltaVersions { .. } => "invalid_versions",
        _ => "other",
    }
}

/// Configuration of the core.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Zone.
    pub zone_id: String,
    /// Pinned master key.
    pub master_key: HybridPublicKey,
    /// Local allowlist.
    pub allowlist: Vec<IpNet>,
    /// Never-block set (configured, incl. the pull endpoint literal).
    pub never_block: Vec<IpNet>,
    /// Budget for partial prefixes.
    pub max_parts: usize,
    /// Maximum number of broad admin blocks.
    pub max_wide_blocks: usize,
    /// File for the persisted rollback counter.
    pub version_file: Option<PathBuf>,
    /// Deliberately reset the rollback protection.
    pub reset_rollback_state: bool,
}

/// An entry to enforce.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// Network.
    pub net: IpNet,
    /// Expiry (ms).
    pub expires_ms: i64,
    /// Score (for eviction).
    pub score: f32,
}

/// Computed target set.
#[derive(Debug, Clone)]
pub struct DesiredView {
    /// State of the list.
    pub status: ListStatus,
    /// Entries (merged, sorted by network).
    pub entries: Vec<Entry>,
    /// Trimmed entries.
    pub cut: u64,
    /// Entries rejected because of the partial-prefix budget.
    pub rejected: u64,
    /// Entries rejected because of the cap on broad blocks.
    pub wide_rejected: u64,
    /// Version of the current state.
    pub version: Option<u64>,
}

/// Core.
pub struct Engine {
    receiver: BlocklistReceiver,
    base_protected: ProtectedSet,
    protected: ProtectedSet,
    /// Automatically derived protection addresses (interfaces, gateway, resolver).
    derived: Vec<IpNet>,
    /// Addresses of the pull endpoint reported by the unprivileged process.
    resolved: Vec<IpNet>,
    cfg: EngineConfig,
    persisted_version: u64,
    /// An accepted state could not be persisted: the list does not count
    /// as applied until persisting succeeds.
    unpersisted: bool,
}

/// File that records that a version has once been accepted.
fn marker_path(version_file: &std::path::Path) -> PathBuf {
    version_file.with_file_name("rollback-armed")
}

/// Built-in protection set: loopback, private, link-local, CGNAT, multicast,
/// reserved and documentation networks. The agent never blocks them.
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
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "2001:db8::/32",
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

enum VersionFile {
    Missing,
    Corrupt,
    Version(u64),
}

fn read_version(path: &std::path::Path) -> VersionFile {
    match read_state_file(path, 4096) {
        Ok(Some(b)) => String::from_utf8_lossy(&b)
            .lines()
            .find_map(|l| {
                l.strip_prefix("version=")
                    .and_then(|v| v.trim().parse().ok())
            })
            .map_or(VersionFile::Corrupt, VersionFile::Version),
        Ok(None) => VersionFile::Missing,
        Err(e) => {
            tracing::error!("cannot read the rollback state {}: {e}", path.display());
            VersionFile::Corrupt
        }
    }
}

/// Loads the rollback counter. If the file is missing or defective although a
/// version was accepted earlier (marker), this is a startup error:
/// otherwise the rollback protection would be silently off.
fn load_version(cfg: &EngineConfig) -> Result<u64> {
    let Some(path) = cfg.version_file.as_deref() else {
        return Ok(0);
    };
    let marker = marker_path(path);
    if cfg.reset_rollback_state {
        for p in [path, marker.as_path()] {
            match std::fs::remove_file(p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(AgentError::Config(format!(
                        "cannot reset the rollback state, cannot remove {}: {e}",
                        p.display()
                    )))
                }
            }
        }
        tracing::warn!("rollback state reset on request (--reset-rollback-state)");
        return Ok(0);
    }
    let armed = read_state_file(&marker, 4096)?.is_some();
    let fail = |what: &str| {
        AgentError::Config(format!(
            "rollback state {} is {what} although a list version was accepted before; \
             refusing to start because the rollback protection would be off. \
             If the master was reset or the file was removed on purpose, start once with --reset-rollback-state",
            path.display()
        ))
    };
    match read_version(path) {
        VersionFile::Version(v) => {
            if !armed {
                write_atomic(&marker, b"armed\n", 0o600)?;
            }
            Ok(v)
        }
        VersionFile::Corrupt => Err(fail("unreadable or corrupt")),
        VersionFile::Missing if armed => Err(fail("missing")),
        VersionFile::Missing => Ok(0),
    }
}

/// Truncated selection: at most `max` entries; eviction by lowest score,
/// then shortest remaining TTL (TECH_STACK 5.5).
#[must_use]
pub fn cap_entries(entries: &[Entry], max: usize) -> Vec<Entry> {
    if entries.len() <= max {
        return entries.to_vec();
    }
    let mut order: Vec<&Entry> = entries.iter().collect();
    order.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then(b.expires_ms.cmp(&a.expires_ms))
            .then(a.net.cmp(&b.net))
    });
    order.into_iter().take(max).cloned().collect()
}

impl Engine {
    /// New core; reads the persisted rollback counter.
    pub fn new(cfg: EngineConfig) -> Result<Self> {
        let mut base_protected = builtin_protected();
        for n in cfg.allowlist.iter().chain(&cfg.never_block) {
            base_protected.insert(*n);
        }
        let persisted_version = load_version(&cfg)?;
        Ok(Self {
            receiver: BlocklistReceiver::new(
                cfg.master_key.clone(),
                cfg.zone_id.clone(),
                DecisionLimits::default(),
                RECEIVER_MAX_ENTRIES,
            ),
            protected: base_protected.clone(),
            base_protected,
            derived: Vec::new(),
            resolved: Vec::new(),
            cfg,
            persisted_version,
            unpersisted: false,
        })
    }

    /// Sets the resolved addresses of the pull endpoint. They supplement the
    /// static protection set and can only protect.
    pub fn set_resolved_protected(&mut self, nets: &[IpNet]) {
        // The report comes from the unprivileged process and is unchecked
        // (only additional exceptions, at most `MAX_ENDPOINT_ADDRS` addresses);
        // every change is therefore logged.
        if self.resolved != nets {
            let list = |v: &[IpNet]| {
                v.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            tracing::info!(
                "protected endpoint addresses reported by the unprivileged process changed: [{}] -> [{}]",
                list(&self.resolved),
                list(nets)
            );
        }
        self.resolved = nets.to_vec();
        self.rebuild_protected();
    }

    /// Sets the protection addresses automatically derived from the system
    /// (own interface IPs, default gateway, DNS resolvers).
    pub fn set_derived_protected(&mut self, nets: &[IpNet]) {
        self.derived = nets.to_vec();
        self.rebuild_protected();
    }

    fn rebuild_protected(&mut self) {
        let mut p = self.base_protected.clone();
        for n in self.derived.iter().chain(&self.resolved) {
            p.insert(*n);
        }
        self.protected = p;
    }

    /// Subjects a persisted set again to the checks of a list: prefix limits
    /// (incl. the admin floor), never-block/allowlist, `max_wide_blocks` (if
    /// exceeded, the entries with the longest remaining lifetime remain).
    #[must_use]
    pub fn vet_persisted(&self, loaded: Vec<(IpNet, i64)>) -> Vec<Entry> {
        let limits = PrefixLimits::default();
        let mut standard = Vec::new();
        let mut wide = Vec::new();
        for (net, expires_ms) in loaded {
            if self.overlaps_protected(&net) {
                continue;
            }
            let entry = Entry {
                net,
                expires_ms,
                score: 0.0,
            };
            match check_prefix(&net, &limits, true) {
                Ok(PrefixClass::Standard) => standard.push(entry),
                Ok(PrefixClass::Wide) => wide.push(entry),
                Err(_) => {}
            }
        }
        wide.sort_by(|a, b| b.expires_ms.cmp(&a.expires_ms).then(a.net.cmp(&b.net)));
        wide.truncate(self.cfg.max_wide_blocks);
        standard.extend(wide);
        standard.sort_by_key(|a| a.net);
        standard
    }

    /// Does `net` overlap the protection set (never-block, allowlist, built-in,
    /// derived)?
    #[must_use]
    pub fn overlaps_protected(&self, net: &IpNet) -> bool {
        self.protected.overlaps(net)
    }

    /// `valid_until` of the current state (Unix milliseconds).
    #[must_use]
    pub fn valid_until_ms(&self) -> Option<i64> {
        self.receiver.valid_until_ms()
    }

    /// Version of the current state (starting point for deltas).
    #[must_use]
    pub fn current_version(&self) -> Option<u64> {
        self.receiver.current_version()
    }

    /// Persisted rollback counter.
    #[must_use]
    pub fn persisted_version(&self) -> u64 {
        self.persisted_version
    }

    /// State of the list at time `now_ms`.
    #[must_use]
    pub fn status(&self, now_ms: i64) -> ListStatus {
        if self.unpersisted {
            ListStatus::Empty
        } else {
            self.receiver.status(now_ms)
        }
    }

    /// Pre-filter: version below the persisted counter (a filter only;
    /// only what the check confirms is accepted).
    fn below_persisted(&self, kind: MsgKind, signed: &Signed) -> Option<u64> {
        if self.persisted_version == 0 || signed.payload.len() > self.receiver.max_payload_bytes {
            return None;
        }
        let v = match kind {
            MsgKind::Snapshot => {
                BlocklistSnapshot::decode(signed.payload.as_slice())
                    .ok()?
                    .version
            }
            MsgKind::Delta => {
                BlocklistDelta::decode(signed.payload.as_slice())
                    .ok()?
                    .to_version
            }
        };
        (v < self.persisted_version).then_some(v)
    }

    /// Persists the last accepted version.
    fn note_version(&mut self) -> std::result::Result<(), String> {
        let v = self.receiver.last_accepted_version();
        if v <= self.persisted_version {
            return Ok(());
        }
        if let Some(p) = &self.cfg.version_file {
            let marker = marker_path(p);
            let written = if marker.exists() {
                Ok(())
            } else {
                write_atomic(&marker, b"armed\n", 0o600)
            }
            .and_then(|()| write_atomic(p, format!("version={v}\n").as_bytes(), 0o600));
            if let Err(e) = written {
                tracing::error!("cannot persist accepted list version {v}: {e}");
                return Err(e.to_string());
            }
        }
        self.persisted_version = v;
        Ok(())
    }

    /// Processes a signed snapshot or a signed delta.
    pub fn handle(&mut self, kind: MsgKind, signed: &Signed, now_ms: i64) -> Handled {
        if let Some(v) = self.below_persisted(kind, signed) {
            return Handled::Rejected {
                kind,
                reason: "rollback",
                detail: format!(
                    "version {v} is older than the persisted version {} (use --reset-rollback-state only if the master was reset)",
                    self.persisted_version
                ),
            };
        }
        let result = match kind {
            MsgKind::Snapshot => self.receiver.apply_snapshot(signed, now_ms),
            MsgKind::Delta => self.receiver.apply_delta(signed, now_ms),
        };
        match result {
            Ok(()) => {
                // Only once the version is persisted does the message count as applied.
                if let Err(detail) = self.note_version() {
                    self.unpersisted = true;
                    return Handled::Rejected {
                        kind,
                        reason: "state_write",
                        detail: format!("cannot persist the accepted version: {detail}"),
                    };
                }
                self.unpersisted = false;
                Handled::Applied(kind)
            }
            Err(BlocklistError::NeedSnapshot { .. }) => Handled::NeedSnapshot,
            Err(e) => Handled::Rejected {
                kind,
                reason: reason_of(&e),
                detail: e.to_string(),
            },
        }
    }

    /// Computes the target set. Without a list it is empty; an expired list keeps its
    /// entries until their own expiry (ADR-0025).
    #[must_use]
    pub fn desired(&self, now_ms: i64) -> DesiredView {
        let status = self.status(now_ms);
        let mut view = DesiredView {
            status,
            entries: Vec::new(),
            cut: 0,
            rejected: 0,
            wide_rejected: 0,
            version: self.receiver.current_version(),
        };
        if status == ListStatus::Empty {
            return view;
        }
        let ds = self
            .receiver
            .desired_blocks(now_ms, &self.protected, self.cfg.max_parts);
        view.cut = ds.cut.len() as u64;
        view.rejected = ds.rejected.len() as u64;
        let current = self.receiver.current_entries();
        let meta: BTreeMap<&[u8], _> = current
            .iter()
            .map(|d| (d.decision_id.as_slice(), *d))
            .collect();
        let block_ids: HashSet<&[u8]> = ds.blocks.iter().map(|(_, _, id)| id.as_slice()).collect();
        let mut wide: Vec<_> = current
            .iter()
            .filter(|d| {
                d.action == Action::Block
                    && d.class == PrefixClass::Wide
                    && block_ids.contains(d.decision_id.as_slice())
            })
            .collect();
        let mut dropped: HashSet<Vec<u8>> = HashSet::new();
        if wide.len() > self.cfg.max_wide_blocks {
            wide.sort_by(|a, b| {
                a.score
                    .total_cmp(&b.score)
                    .then(a.expires_at_ms.cmp(&b.expires_at_ms))
                    .then_with(|| a.decision_id.cmp(&b.decision_id))
            });
            let excess = wide.len() - self.cfg.max_wide_blocks;
            dropped.extend(wide.iter().take(excess).map(|d| d.decision_id.clone()));
            view.wide_rejected = excess as u64;
        }
        let mut merged: BTreeMap<IpNet, (i64, f32)> = BTreeMap::new();
        for (net, exp, id) in &ds.blocks {
            if dropped.contains(id) {
                continue;
            }
            let score = meta.get(id.as_slice()).map_or(0.0, |d| d.score);
            let e = merged.entry(*net).or_insert((*exp, score));
            e.0 = e.0.max(*exp);
            e.1 = e.1.max(score);
        }
        view.entries = merged
            .into_iter()
            .map(|(net, (expires_ms, score))| Entry {
                net,
                expires_ms,
                score,
            })
            .collect();
        view
    }
}

/// Networks of the entries as a set.
#[must_use]
pub fn nets(entries: &[Entry]) -> BTreeSet<IpNet> {
    entries.iter().map(|e| e.net).collect()
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;
    use swarmblock_core::blocklist::{net_to_ip_prefix, sign_delta, sign_snapshot};
    use swarmblock_core::crypto::HybridKeyPair;
    use swarmblock_proto::v1::{delta_op, DecisionBody, DecisionSource, DeltaOp};

    pub const ZONE: &str = "z";

    pub fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    pub fn body(id: u8, target: &str, action: Action, now: i64) -> DecisionBody {
        DecisionBody {
            decision_id: vec![id; 16],
            version: 1,
            zone_id: ZONE.into(),
            target: Some(net_to_ip_prefix(&net(target))),
            action: action as i32,
            source: DecisionSource::Local as i32,
            score: f32::from(id),
            confidence: 0.9,
            created_at_ms: now - 1000,
            expires_at_ms: now + 100_000,
            ..Default::default()
        }
    }

    pub fn snap(
        key: &HybridKeyPair,
        zone: &str,
        version: u64,
        valid_until_ms: i64,
        ds: Vec<DecisionBody>,
    ) -> Signed {
        sign_snapshot(
            key,
            &BlocklistSnapshot {
                zone_id: zone.into(),
                version,
                valid_until_ms,
                master_time_ms: valid_until_ms - 60_000,
                decisions: ds,
                allowlist: Vec::new(),
            },
        )
        .unwrap()
    }

    pub fn delta(
        key: &HybridKeyPair,
        from: u64,
        to: u64,
        valid_until_ms: i64,
        upserts: Vec<DecisionBody>,
        removes: Vec<u8>,
    ) -> Signed {
        let mut ops: Vec<DeltaOp> = upserts
            .into_iter()
            .map(|b| DeltaOp {
                op: Some(delta_op::Op::Upsert(b)),
            })
            .collect();
        for id in removes {
            ops.push(DeltaOp {
                op: Some(delta_op::Op::Remove(swarmblock_proto::v1::Remove {
                    decision_id: vec![id; 16],
                })),
            });
        }
        sign_delta(
            key,
            &BlocklistDelta {
                zone_id: ZONE.into(),
                from_version: from,
                to_version: to,
                valid_until_ms,
                master_time_ms: valid_until_ms - 60_000,
                ops,
                allowlist: Vec::new(),
            },
        )
        .unwrap()
    }

    pub fn config(key: &HybridKeyPair, dir: Option<PathBuf>) -> EngineConfig {
        EngineConfig {
            zone_id: ZONE.into(),
            master_key: key.public_key().clone(),
            allowlist: vec![net("203.0.113.0/24")],
            never_block: vec![net("198.51.100.7/32")],
            max_parts: 100,
            max_wide_blocks: 2,
            version_file: dir.map(|d| d.join("version")),
            reset_rollback_state: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;
    use crate::fsutil::TempDir;
    use swarmblock_core::crypto::HybridKeyPair;

    const NOW: i64 = 1_000_000;

    fn engine(key: &HybridKeyPair, dir: Option<PathBuf>) -> Engine {
        Engine::new(config(key, dir)).unwrap()
    }

    #[test]
    fn persisted_entries_are_vetted_like_a_list() {
        let key = HybridKeyPair::generate().unwrap();
        let e = engine(&key, None);
        let loaded = vec![
            (net("0.0.0.0/0"), 1),
            (net("10.0.0.0/8"), 2),      // wider than the admin floor
            (net("198.51.100.7/32"), 3), // never-block
            (net("203.0.113.5/32"), 4),  // allowlist
            (net("45.0.0.0/16"), 5),     // wide, surplus (max 2)
            (net("45.1.0.0/16"), 9),     // wide, longest remaining lifetime
            (net("45.2.0.0/16"), 7),     // wide
            (net("45.3.3.3/32"), 6),
        ];
        let got: Vec<IpNet> = e.vet_persisted(loaded).into_iter().map(|x| x.net).collect();
        assert_eq!(
            got,
            vec![net("45.1.0.0/16"), net("45.2.0.0/16"), net("45.3.3.3/32")]
        );
    }

    fn applied(h: &Handled) -> bool {
        matches!(h, Handled::Applied(_))
    }

    fn rejected(h: &Handled) -> &'static str {
        match h {
            Handled::Rejected { reason, .. } => reason,
            other => panic!("expected rejection, got {other:?}"),
        }
    }

    #[test]
    fn snapshot_and_delta_flow_and_protection() {
        let key = HybridKeyPair::generate().unwrap();
        let mut e = engine(&key, None);
        let s = snap(
            &key,
            ZONE,
            1,
            NOW + 60_000,
            vec![
                body(1, "1.2.3.4/32", Action::Block, NOW),
                body(2, "203.0.113.9/32", Action::Block, NOW), // allowlist
                body(3, "198.51.100.7/32", Action::Block, NOW), // never-block
                body(4, "10.1.1.1/32", Action::Block, NOW),    // built-in
                body(5, "5.6.7.0/24", Action::Block, NOW),
            ],
        );
        assert!(applied(&e.handle(MsgKind::Snapshot, &s, NOW)));
        let v = e.desired(NOW);
        assert_eq!(v.status, ListStatus::Valid);
        assert_eq!(
            nets(&v.entries),
            [net("1.2.3.4/32"), net("5.6.7.0/24")].into_iter().collect()
        );
        let d = delta(
            &key,
            1,
            2,
            NOW + 60_000,
            vec![body(6, "9.9.9.9/32", Action::Block, NOW)],
            vec![1],
        );
        assert!(applied(&e.handle(MsgKind::Delta, &d, NOW)));
        assert_eq!(
            nets(&e.desired(NOW).entries),
            [net("5.6.7.0/24"), net("9.9.9.9/32")].into_iter().collect()
        );
        assert_eq!(e.current_version(), Some(2));
        // Gap: delta from version 5 does not fit
        let gap = delta(&key, 5, 6, NOW + 60_000, vec![], vec![]);
        assert!(matches!(
            e.handle(MsgKind::Delta, &gap, NOW),
            Handled::NeedSnapshot
        ));
    }

    #[test]
    fn invalid_messages_are_rejected_and_last_state_stays() {
        let key = HybridKeyPair::generate().unwrap();
        let other = HybridKeyPair::generate().unwrap();
        let mut e = engine(&key, None);
        let good = snap(
            &key,
            ZONE,
            5,
            NOW + 60_000,
            vec![body(1, "1.2.3.4/32", Action::Block, NOW)],
        );
        assert!(applied(&e.handle(MsgKind::Snapshot, &good, NOW)));
        let want = nets(&e.desired(NOW).entries);

        // manipulated payload
        let mut tampered = snap(&key, ZONE, 6, NOW + 60_000, vec![]);
        tampered.payload[0] ^= 1;
        assert_eq!(
            rejected(&e.handle(MsgKind::Snapshot, &tampered, NOW)),
            "signature"
        );
        // foreign key
        let foreign = snap(&other, ZONE, 6, NOW + 60_000, vec![]);
        assert_eq!(
            rejected(&e.handle(MsgKind::Snapshot, &foreign, NOW)),
            "key_id"
        );
        // wrong zone
        let zone = snap(&key, "other-zone", 6, NOW + 60_000, vec![]);
        assert_eq!(rejected(&e.handle(MsgKind::Snapshot, &zone, NOW)), "zone");
        // Rollback
        let old = snap(&key, ZONE, 4, NOW + 60_000, vec![]);
        assert_eq!(
            rejected(&e.handle(MsgKind::Snapshot, &old, NOW)),
            "rollback"
        );
        // expired
        let expired = snap(&key, ZONE, 7, NOW - 1, vec![]);
        assert_eq!(
            rejected(&e.handle(MsgKind::Snapshot, &expired, NOW)),
            "expired"
        );
        // signature of the wrong kind (delta as snapshot)
        let as_delta = delta(&key, 5, 6, NOW + 60_000, vec![], vec![]);
        assert_eq!(
            rejected(&e.handle(MsgKind::Snapshot, &as_delta, NOW)),
            "signature"
        );

        assert_eq!(nets(&e.desired(NOW).entries), want);
        assert_eq!(e.current_version(), Some(5));
    }

    #[test]
    fn expired_list_keeps_entries_until_their_own_expiry() {
        let key = HybridKeyPair::generate().unwrap();
        let mut e = engine(&key, None);
        assert_eq!(e.desired(NOW).status, ListStatus::Empty);
        let s = snap(
            &key,
            ZONE,
            1,
            NOW + 60_000,
            vec![body(1, "1.2.3.4/32", Action::Block, NOW)],
        );
        e.handle(MsgKind::Snapshot, &s, NOW);
        assert_eq!(e.desired(NOW + 59_999).entries.len(), 1);
        // valid_until has passed: the entry still ends at its own expires_at (ADR-0025)
        let v = e.desired(NOW + 60_000);
        assert_eq!(v.status, ListStatus::Expired);
        assert_eq!(v.entries.len(), 1);
        assert!(e.desired(NOW + 100_000).entries.is_empty());
        // a lifted block disappears as soon as a new valid list arrives
        let s2 = snap(&key, ZONE, 2, NOW + 200_000, vec![]);
        e.handle(MsgKind::Snapshot, &s2, NOW + 60_000);
        let v = e.desired(NOW + 60_000);
        assert_eq!(v.status, ListStatus::Valid);
        assert!(v.entries.is_empty());
    }

    #[test]
    fn rollback_protection_survives_restart() {
        let key = HybridKeyPair::generate().unwrap();
        let t = TempDir::new();
        {
            let mut e = engine(&key, Some(t.path().to_owned()));
            let s = snap(&key, ZONE, 10, NOW + 60_000, vec![]);
            assert!(applied(&e.handle(MsgKind::Snapshot, &s, NOW)));
            assert_eq!(e.persisted_version(), 10);
        }
        let mut e = engine(&key, Some(t.path().to_owned()));
        assert_eq!(e.persisted_version(), 10);
        let old = snap(&key, ZONE, 9, NOW + 60_000, vec![]);
        assert_eq!(
            rejected(&e.handle(MsgKind::Snapshot, &old, NOW)),
            "rollback"
        );
        assert_eq!(e.status(NOW), ListStatus::Empty);
        let same = snap(&key, ZONE, 10, NOW + 60_000, vec![]);
        assert!(applied(&e.handle(MsgKind::Snapshot, &same, NOW)));
    }

    #[test]
    fn missing_or_corrupt_version_file_after_acceptance_is_a_start_error() {
        let key = HybridKeyPair::generate().unwrap();
        let t = TempDir::new();
        {
            let mut e = engine(&key, Some(t.path().to_owned()));
            let s = snap(&key, ZONE, 3, NOW + 60_000, vec![]);
            e.handle(MsgKind::Snapshot, &s, NOW);
        }
        let vf = t.path().join("version");
        std::fs::remove_file(&vf).unwrap();
        let err = Engine::new(config(&key, Some(t.path().to_owned())))
            .err()
            .unwrap();
        assert!(err.to_string().contains("--reset-rollback-state"));
        std::fs::write(&vf, "garbage").unwrap();
        assert!(Engine::new(config(&key, Some(t.path().to_owned()))).is_err());
        // reset flag allows the start and resets the counter
        let mut cfg = config(&key, Some(t.path().to_owned()));
        cfg.reset_rollback_state = true;
        let mut e = Engine::new(cfg).unwrap();
        assert_eq!(e.persisted_version(), 0);
        let s = snap(&key, ZONE, 1, NOW + 60_000, vec![]);
        assert!(applied(&e.handle(MsgKind::Snapshot, &s, NOW)));
        // first start without marker: no error
        let t2 = TempDir::new();
        assert!(Engine::new(config(&key, Some(t2.path().to_owned()))).is_ok());
    }

    #[test]
    fn unwritable_state_means_the_list_is_not_applied() {
        let key = HybridKeyPair::generate().unwrap();
        let t = TempDir::new();
        let mut cfg = config(&key, Some(t.path().join("missing-dir")));
        cfg.reset_rollback_state = false;
        let mut e = Engine::new(cfg).unwrap();
        let s = snap(
            &key,
            ZONE,
            1,
            NOW + 60_000,
            vec![body(1, "1.2.3.4/32", Action::Block, NOW)],
        );
        assert_eq!(
            rejected(&e.handle(MsgKind::Snapshot, &s, NOW)),
            "state_write"
        );
        assert_eq!(e.status(NOW), ListStatus::Empty);
        assert!(e.desired(NOW).entries.is_empty());
    }

    #[test]
    fn resolved_endpoint_addresses_are_protected() {
        let key = HybridKeyPair::generate().unwrap();
        let mut e = engine(&key, None);
        e.set_resolved_protected(&[net("8.8.8.8/32")]);
        let s = snap(
            &key,
            ZONE,
            1,
            NOW + 60_000,
            vec![
                body(1, "8.8.8.8/32", Action::Block, NOW),
                body(2, "1.2.3.4/32", Action::Block, NOW),
            ],
        );
        e.handle(MsgKind::Snapshot, &s, NOW);
        assert_eq!(
            nets(&e.desired(NOW).entries),
            [net("1.2.3.4/32")].into_iter().collect()
        );
    }

    #[test]
    fn cap_evicts_lowest_score_first() {
        let mk = |s: &str, score: f32, exp: i64| Entry {
            net: net(s),
            expires_ms: exp,
            score,
        };
        let v = vec![
            mk("1.1.1.1/32", 1.0, 10),
            mk("2.2.2.2/32", 9.0, 10),
            mk("3.3.3.3/32", 5.0, 10),
        ];
        let c = cap_entries(&v, 2);
        assert_eq!(
            c.iter().map(|e| e.net).collect::<Vec<_>>(),
            vec![net("2.2.2.2/32"), net("3.3.3.3/32")]
        );
        assert_eq!(cap_entries(&v, 5).len(), 3);
    }
}
