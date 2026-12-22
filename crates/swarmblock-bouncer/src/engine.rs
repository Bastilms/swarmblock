//! Core of the bouncer: checking of the master messages (hybrid signature against
//! the pinned key, zone, rollback protection, `valid_until`), computing the
//! target set (allowlist/never-block, cutting out gaps, limits) and
//! effective dry run.
//!
//! The checks are performed by `swarmblock_core::blocklist`; this module adds the
//! persisted rollback counter (file `version` in the state directory) and
//! the caps for broad blocks.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::path::PathBuf;
use std::time::Instant;

use ipnet::IpNet;
use prost::Message;
use swarmblock_core::blocklist::{
    BlocklistError, BlocklistReceiver, ControlReceiver, DecisionLimits, DryRunStatus, ListStatus,
    LocalDryRun, TargetRef,
};
use swarmblock_core::crypto::HybridPublicKey;
use swarmblock_core::net::{PrefixClass, ProtectedSet};
use swarmblock_proto::v1::{
    sync_message, Action, BlocklistDelta, BlocklistSnapshot, Signed, SyncMessage,
};

use crate::error::{BouncerError, Result};
use swarmblock_core::fsutil::write_atomic;

/// Maximum number of entries that the receiver holds.
const RECEIVER_MAX_ENTRIES: usize = 1_000_000;
/// Maximum number of remembered deltas for the pull endpoint.
const MAX_PUBLISHED_DELTAS: usize = 512;

/// Kind of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgKind {
    /// Snapshot.
    Snapshot,
    /// Delta.
    Delta,
    /// Control information.
    Control,
}

impl MsgKind {
    /// Label for metrics.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Snapshot => "snapshot",
            Self::Delta => "delta",
            Self::Control => "control",
        }
    }
}

/// Result of processing a message.
#[derive(Debug)]
pub enum Handled {
    /// Accepted.
    Applied(MsgKind),
    /// Delta does not fit: a new snapshot is needed (subscribe again with version 0).
    NeedSnapshot,
    /// Discarded.
    Rejected {
        /// Kind.
        kind: MsgKind,
        /// Short reason (metric label).
        reason: &'static str,
        /// Detailed reason (log only).
        detail: String,
    },
    /// Empty message.
    Empty,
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
    /// Own bouncer ID.
    pub bouncer_id: String,
    /// Pinned master key.
    pub master_key: HybridPublicKey,
    /// Local allowlist.
    pub allowlist: Vec<IpNet>,
    /// Never-block set.
    pub never_block: Vec<IpNet>,
    /// Budget for partial prefixes.
    pub max_parts: usize,
    /// Maximum number of broad admin blocks.
    pub max_wide_blocks: usize,
    /// Local dry run.
    pub local_dry_run: bool,
    /// File for the persisted rollback counter.
    pub version_file: Option<PathBuf>,
    /// Deliberately resets the rollback protection state
    /// (`--reset-rollback-state`).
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

/// Last accepted, unchanged master messages (for the pull endpoint).
#[derive(Debug, Clone, Default)]
pub struct Published {
    /// Last snapshot (version, message).
    pub snapshot: Option<(u64, Signed)>,
    /// Deltas since this snapshot (`from_version`, `to_version`, message).
    pub deltas: VecDeque<(u64, u64, Signed)>,
}

/// Core.
pub struct Engine {
    receiver: BlocklistReceiver,
    control: ControlReceiver,
    /// Static protection: built-in, allowlist, never-block.
    base_protected: ProtectedSet,
    /// Effective protection: static plus resolved host names.
    protected: ProtectedSet,
    cfg: EngineConfig,
    persisted_version: u64,
    /// An accepted state could not be persisted: the list does not count
    /// as applied until persisting succeeds.
    unpersisted: bool,
    published: Published,
}

/// File that records that a version has once been accepted.
fn marker_path(version_file: &std::path::Path) -> PathBuf {
    version_file.with_file_name("rollback-armed")
}

/// Built-in protection set: loopback, private, link-local, CGNAT, multicast,
/// reserved and documentation networks. The bouncer never blocks them.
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
    match std::fs::read_to_string(path) {
        Ok(t) => t
            .lines()
            .find_map(|l| {
                l.strip_prefix("version=")
                    .and_then(|v| v.trim().parse().ok())
            })
            .map_or(VersionFile::Corrupt, VersionFile::Version),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => VersionFile::Missing,
        Err(_) => VersionFile::Corrupt,
    }
}

/// Loads the rollback counter. If the file is missing or defective although a
/// version was accepted earlier (marker), this is a startup error: otherwise the
/// rollback protection would be silently off.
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
                    return Err(BouncerError::Config(format!(
                        "cannot reset the rollback state, cannot remove {}: {e}",
                        p.display()
                    )))
                }
            }
        }
        tracing::warn!("rollback state reset on request (--reset-rollback-state)");
        return Ok(0);
    }
    let armed = marker.exists();
    let fail = |what: &str| {
        BouncerError::Config(format!(
            "rollback state {} is {what} although a list version was accepted before; \
             refusing to start because the rollback protection would be off. \
             If the master was reset or the file was removed on purpose, start once with --reset-rollback-state",
            path.display()
        ))
    };
    match read_version(path) {
        VersionFile::Version(v) => {
            if !armed {
                // Existing state from earlier versions: bring the marker up to date.
                if let Err(e) = write_atomic(&marker, b"armed\n", 0o600) {
                    tracing::error!("cannot write {}: {e}", marker.display());
                }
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
            control: ControlReceiver::new(
                cfg.master_key.clone(),
                cfg.zone_id.clone(),
                TargetRef::Bouncer(cfg.bouncer_id.clone()),
            ),
            protected: base_protected.clone(),
            base_protected,
            cfg,
            persisted_version,
            unpersisted: false,
            published: Published::default(),
        })
    }

    /// Sets the resolved addresses of the target API endpoints and of the master.
    /// They supplement the static protection set and can only protect.
    pub fn set_resolved_protected(&mut self, nets: &[IpNet]) {
        let mut p = self.base_protected.clone();
        for n in nets {
            p.insert(*n);
        }
        self.protected = p;
    }

    /// Version from which subscribing takes place (current state, otherwise 0).
    #[must_use]
    pub fn subscribe_from(&self) -> u64 {
        self.receiver.current_version().unwrap_or(0)
    }

    /// Persisted rollback counter.
    #[must_use]
    pub fn persisted_version(&self) -> u64 {
        self.persisted_version
    }

    /// Last accepted messages.
    #[must_use]
    pub fn published(&self) -> &Published {
        &self.published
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
            MsgKind::Control => return None,
        };
        (v < self.persisted_version).then_some(v)
    }

    /// Persists the last accepted version. `false` if the
    /// writing failed.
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

    /// Processes a message of the master.
    pub fn handle(&mut self, msg: SyncMessage, now_ms: i64, mono: Instant) -> Handled {
        let Some(m) = msg.message else {
            return Handled::Empty;
        };
        let (kind, signed) = match m {
            sync_message::Message::Snapshot(s) => (MsgKind::Snapshot, s),
            sync_message::Message::Delta(s) => (MsgKind::Delta, s),
            sync_message::Message::Control(s) => (MsgKind::Control, s),
        };
        if let Some(v) = self.below_persisted(kind, &signed) {
            return Handled::Rejected {
                kind,
                reason: "rollback",
                detail: format!(
                    "version {v} is older than the persisted version {} (delete the version file only if the master was reset)",
                    self.persisted_version
                ),
            };
        }
        let result = match kind {
            MsgKind::Snapshot => self.receiver.apply_snapshot(&signed, now_ms),
            MsgKind::Delta => self.receiver.apply_delta(&signed, now_ms),
            MsgKind::Control => self.control.apply_control(&signed, now_ms, mono),
        };
        match result {
            Ok(()) => {
                if kind != MsgKind::Control {
                    // Only once the version is persisted does the message count
                    // as applied.
                    if let Err(detail) = self.note_version() {
                        self.unpersisted = true;
                        return Handled::Rejected {
                            kind,
                            reason: "state_write",
                            detail: format!("cannot persist the accepted version: {detail}"),
                        };
                    }
                    self.unpersisted = false;
                }
                match kind {
                    MsgKind::Snapshot => {
                        let v = self.receiver.current_version().unwrap_or(0);
                        self.published = Published {
                            snapshot: Some((v, signed)),
                            deltas: VecDeque::new(),
                        };
                    }
                    MsgKind::Delta => {
                        if let Ok(d) = BlocklistDelta::decode(signed.payload.as_slice()) {
                            self.published
                                .deltas
                                .push_back((d.from_version, d.to_version, signed));
                            if self.published.deltas.len() > MAX_PUBLISHED_DELTAS {
                                // Chain incomplete: the next snapshot replaces it.
                                self.published.deltas.clear();
                                self.published.snapshot = None;
                            }
                        }
                    }
                    MsgKind::Control => {}
                }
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

    /// Effective dry run (local, master, zone, bouncer; OR combination).
    #[must_use]
    pub fn dry_status(&self, mono: Instant, master_reachable: bool) -> DryRunStatus {
        self.control.effective_dry_run(
            LocalDryRun {
                enabled: self.cfg.local_dry_run,
                until: None,
            },
            mono,
            master_reachable,
        )
    }

    /// Computes the target set. Without a list it is empty; an expired list keeps its
    /// entries until their own expiry (ADR-0025).
    #[must_use]
    pub fn desired(&self, now_ms: i64) -> DesiredView {
        let status = if self.unpersisted {
            ListStatus::Empty
        } else {
            self.receiver.status(now_ms)
        };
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
mod tests {
    use super::*;
    use swarmblock_core::blocklist::{net_to_ip_prefix, sign_control, sign_delta, sign_snapshot};
    use swarmblock_core::crypto::HybridKeyPair;
    use swarmblock_proto::v1::{
        delta_op, target_dry_run, ControlInfo, DecisionBody, DecisionSource, DeltaOp,
        DryRunSetting, TargetDryRun,
    };

    const ZONE: &str = "z";
    const NOW: i64 = 1_000_000;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn body(id: u8, target: &str, action: Action) -> DecisionBody {
        DecisionBody {
            decision_id: vec![id; 16],
            version: 1,
            zone_id: ZONE.into(),
            target: Some(net_to_ip_prefix(&net(target))),
            action: action as i32,
            source: DecisionSource::Local as i32,
            score: f32::from(id),
            confidence: 0.9,
            created_at_ms: NOW - 1000,
            expires_at_ms: NOW + 100_000,
            ..Default::default()
        }
    }

    fn snap(key: &HybridKeyPair, version: u64, ds: Vec<DecisionBody>) -> SyncMessage {
        let s = BlocklistSnapshot {
            zone_id: ZONE.into(),
            version,
            valid_until_ms: NOW + 60_000,
            master_time_ms: NOW,
            decisions: ds,
            allowlist: Vec::new(),
        };
        SyncMessage {
            message: Some(sync_message::Message::Snapshot(
                sign_snapshot(key, &s).unwrap(),
            )),
        }
    }

    fn engine(key: &HybridKeyPair, dir: Option<PathBuf>) -> Engine {
        try_engine(key, dir, false).unwrap()
    }

    fn try_engine(key: &HybridKeyPair, dir: Option<PathBuf>, reset: bool) -> Result<Engine> {
        Engine::new(EngineConfig {
            zone_id: ZONE.into(),
            bouncer_id: "b-1".into(),
            master_key: key.public_key().clone(),
            allowlist: vec![net("203.0.113.0/24")],
            never_block: vec![net("198.51.100.7/32")],
            max_parts: 100,
            max_wide_blocks: 4,
            local_dry_run: false,
            version_file: dir.map(|d| d.join("version")),
            reset_rollback_state: reset,
        })
    }

    #[test]
    fn applies_snapshot_and_excludes_protected_addresses() {
        let key = HybridKeyPair::generate().unwrap();
        let mut e = engine(&key, None);
        let m = snap(
            &key,
            5,
            vec![
                body(1, "45.33.32.156/32", Action::Block),
                body(2, "198.51.100.7/32", Action::Block),
                body(3, "203.0.113.0/24", Action::Block),
                body(4, "45.33.32.200/32", Action::Block),
                body(5, "45.33.32.200/32", Action::Allow),
            ],
        );
        assert!(matches!(
            e.handle(m, NOW, Instant::now()),
            Handled::Applied(MsgKind::Snapshot)
        ));
        let v = e.desired(NOW);
        let got = nets(&v.entries);
        assert_eq!(got, [net("45.33.32.156/32")].into_iter().collect());
        assert_eq!(e.subscribe_from(), 5);
        assert!(e.published().snapshot.is_some());
    }

    #[test]
    fn master_allowlist_from_signed_snapshot_is_cut_out() {
        let key = HybridKeyPair::generate().unwrap();
        let mut e = engine(&key, None);
        let s = BlocklistSnapshot {
            zone_id: ZONE.into(),
            version: 5,
            valid_until_ms: NOW + 60_000,
            master_time_ms: NOW,
            decisions: vec![
                body(1, "45.33.32.0/24", Action::Block),
                body(2, "45.33.33.9/32", Action::Block),
            ],
            // Master allowlist: cuts out a gap (/25) and removes a block entirely.
            allowlist: vec![
                net_to_ip_prefix(&net("45.33.32.128/25")),
                net_to_ip_prefix(&net("45.33.33.0/24")),
            ],
        };
        let msg = SyncMessage {
            message: Some(sync_message::Message::Snapshot(
                sign_snapshot(&key, &s).unwrap(),
            )),
        };
        assert!(matches!(
            e.handle(msg, NOW, Instant::now()),
            Handled::Applied(MsgKind::Snapshot)
        ));
        let got = nets(&e.desired(NOW).entries);
        assert_eq!(got, [net("45.33.32.0/25")].into_iter().collect());
    }

    #[test]
    fn rejects_tampered_foreign_key_wrong_zone_and_rollback() {
        let key = HybridKeyPair::generate().unwrap();
        let other = HybridKeyPair::generate().unwrap();
        let mut e = engine(&key, None);
        let mono = Instant::now();
        // Foreign key
        let m = snap(&other, 1, vec![body(1, "45.33.32.156/32", Action::Block)]);
        assert!(matches!(
            e.handle(m, NOW, mono),
            Handled::Rejected {
                reason: "key_id",
                ..
            }
        ));
        // Manipulated payload
        let mut m = snap(&key, 1, vec![body(1, "45.33.32.156/32", Action::Block)]);
        if let Some(sync_message::Message::Snapshot(s)) = &mut m.message {
            let last = s.payload.len() - 1;
            s.payload[last] ^= 0x01;
        }
        assert!(matches!(
            e.handle(m, NOW, mono),
            Handled::Rejected {
                reason: "signature",
                ..
            }
        ));
        // Foreign zone
        let s = BlocklistSnapshot {
            zone_id: "other".into(),
            version: 1,
            valid_until_ms: NOW + 1000,
            ..Default::default()
        };
        let m = SyncMessage {
            message: Some(sync_message::Message::Snapshot(
                sign_snapshot(&key, &s).unwrap(),
            )),
        };
        assert!(matches!(
            e.handle(m, NOW, mono),
            Handled::Rejected { reason: "zone", .. }
        ));
        assert!(e.desired(NOW).entries.is_empty());
        // Valid, then rollback
        assert!(matches!(
            e.handle(snap(&key, 7, vec![]), NOW, mono),
            Handled::Applied(_)
        ));
        assert!(matches!(
            e.handle(snap(&key, 6, vec![]), NOW, mono),
            Handled::Rejected {
                reason: "rollback",
                ..
            }
        ));
        // Expired
        let late = NOW + 70_000;
        assert!(matches!(
            e.handle(snap(&key, 8, vec![]), late, mono),
            Handled::Rejected {
                reason: "expired",
                ..
            }
        ));
    }

    #[test]
    fn expired_list_keeps_entries_until_their_own_expiry() {
        let key = HybridKeyPair::generate().unwrap();
        let mut e = engine(&key, None);
        let mono = Instant::now();
        assert!(matches!(
            e.handle(
                snap(&key, 1, vec![body(1, "45.33.32.156/32", Action::Block)]),
                NOW,
                mono
            ),
            Handled::Applied(_)
        ));
        assert_eq!(e.desired(NOW + 59_999).entries.len(), 1);
        // valid_until has passed: the entry still ends at its own expires_at (ADR-0025)
        let v = e.desired(NOW + 60_000);
        assert_eq!(v.status, ListStatus::Expired);
        assert_eq!(v.entries.len(), 1);
        assert!(e.desired(NOW + 100_000).entries.is_empty());
        // a lifted block disappears as soon as a new valid list arrives
        let s2 = BlocklistSnapshot {
            zone_id: ZONE.into(),
            version: 2,
            valid_until_ms: NOW + 200_000,
            master_time_ms: NOW + 60_000,
            decisions: vec![],
            allowlist: Vec::new(),
        };
        let m2 = SyncMessage {
            message: Some(sync_message::Message::Snapshot(
                sign_snapshot(&key, &s2).unwrap(),
            )),
        };
        assert!(matches!(
            e.handle(m2, NOW + 60_000, mono),
            Handled::Applied(_)
        ));
        let v = e.desired(NOW + 60_000);
        assert_eq!(v.status, ListStatus::Valid);
        assert!(v.entries.is_empty());
    }

    #[test]
    fn persisted_version_survives_restart() {
        let key = HybridKeyPair::generate().unwrap();
        let dir = crate::fsutil::TempDir::new();
        {
            let mut e = engine(&key, Some(dir.path().to_path_buf()));
            assert!(matches!(
                e.handle(snap(&key, 9, vec![]), NOW, Instant::now()),
                Handled::Applied(_)
            ));
        }
        let mut e = engine(&key, Some(dir.path().to_path_buf()));
        assert_eq!(e.persisted_version(), 9);
        // validly signed, but older: rejected after a restart
        assert!(matches!(
            e.handle(snap(&key, 4, vec![]), NOW, Instant::now()),
            Handled::Rejected {
                reason: "rollback",
                ..
            }
        ));
        assert!(matches!(
            e.handle(snap(&key, 9, vec![]), NOW, Instant::now()),
            Handled::Applied(_)
        ));
    }

    #[test]
    fn delta_needs_matching_base_and_is_published() {
        let key = HybridKeyPair::generate().unwrap();
        let mut e = engine(&key, None);
        let mono = Instant::now();
        let delta = |from, to| {
            let d = BlocklistDelta {
                zone_id: ZONE.into(),
                from_version: from,
                to_version: to,
                valid_until_ms: NOW + 60_000,
                master_time_ms: NOW,
                ops: vec![DeltaOp {
                    op: Some(delta_op::Op::Upsert(body(
                        1,
                        "45.33.32.156/32",
                        Action::Block,
                    ))),
                }],
                allowlist: Vec::new(),
            };
            SyncMessage {
                message: Some(sync_message::Message::Delta(sign_delta(&key, &d).unwrap())),
            }
        };
        assert!(matches!(
            e.handle(delta(1, 2), NOW, mono),
            Handled::NeedSnapshot
        ));
        e.handle(snap(&key, 1, vec![]), NOW, mono);
        assert!(matches!(
            e.handle(delta(1, 2), NOW, mono),
            Handled::Applied(MsgKind::Delta)
        ));
        assert_eq!(e.desired(NOW).entries.len(), 1);
        assert_eq!(e.published().deltas.len(), 1);
    }

    #[test]
    fn dry_run_from_local_and_signed_bouncer_switch() {
        let key = HybridKeyPair::generate().unwrap();
        let mut e = engine(&key, None);
        let mono = Instant::now();
        // fail-safe: without a control frame, dry run applies
        assert!(e.dry_status(mono, true).active);
        let ctl = |id: &str, enabled: bool| {
            let c = ControlInfo {
                zone_id: ZONE.into(),
                version: 1,
                valid_until_ms: NOW + 60_000,
                master_time_ms: NOW,
                target_dry_run: Some(TargetDryRun {
                    target: Some(target_dry_run::Target::BouncerId(id.into())),
                    setting: Some(DryRunSetting {
                        enabled,
                        until_ms: None,
                    }),
                }),
                ..Default::default()
            };
            SyncMessage {
                message: Some(sync_message::Message::Control(
                    sign_control(&key, &c).unwrap(),
                )),
            }
        };
        // switch for another bouncer has no effect
        e.handle(ctl("b-other", true), NOW, mono);
        assert!(!e.dry_status(mono, true).active);
        e.handle(ctl("b-1", true), NOW, mono);
        assert!(e.dry_status(mono, true).active);
        // local switch
        let mut e2 = engine(&key, None);
        e2.cfg.local_dry_run = true;
        assert!(e2.dry_status(mono, true).active);
    }

    #[test]
    fn cap_evicts_lowest_score_then_shortest_ttl() {
        let e = |n: &str, exp, score| Entry {
            net: net(n),
            expires_ms: exp,
            score,
        };
        let all = vec![
            e("1.1.1.1/32", 100, 5.0),
            e("2.2.2.2/32", 100, 1.0),
            e("3.3.3.3/32", 50, 1.0),
            e("4.4.4.4/32", 100, 9.0),
        ];
        let kept = nets(&cap_entries(&all, 2));
        assert_eq!(
            kept,
            [net("1.1.1.1/32"), net("4.4.4.4/32")].into_iter().collect()
        );
        let kept = nets(&cap_entries(&all, 3));
        assert!(kept.contains(&net("2.2.2.2/32")) && !kept.contains(&net("3.3.3.3/32")));
    }

    fn control_msg(key: &HybridKeyPair, version: u64, bouncer_dry: bool) -> SyncMessage {
        let c = ControlInfo {
            zone_id: ZONE.into(),
            version,
            valid_until_ms: NOW + 60_000,
            master_time_ms: NOW,
            target_dry_run: bouncer_dry.then(|| TargetDryRun {
                target: Some(target_dry_run::Target::BouncerId("b-1".into())),
                setting: Some(DryRunSetting {
                    enabled: true,
                    until_ms: None,
                }),
            }),
            ..Default::default()
        };
        SyncMessage {
            message: Some(sync_message::Message::Control(
                sign_control(key, &c).unwrap(),
            )),
        }
    }

    #[test]
    fn snapshot_without_control_frame_is_fail_safe_dry_run() {
        let key = HybridKeyPair::generate().unwrap();
        let mut e = engine(&key, None);
        let mono = Instant::now();
        e.handle(
            snap(&key, 1, vec![body(1, "45.33.32.156/32", Action::Block)]),
            NOW,
            mono,
        );
        // List valid, but never a control frame: no blocking.
        assert_eq!(e.desired(NOW).entries.len(), 1);
        let st = e.dry_status(mono, true);
        assert!(st.active);
        assert_eq!(
            st.sources,
            vec![swarmblock_core::blocklist::DryRunSource::AwaitingControl]
        );
        // Control without dry run: live.
        e.handle(control_msg(&key, 1, false), NOW, mono);
        assert!(!e.dry_status(mono, true).active);
        // Control with dry run for this bouncer: remains dry run.
        let mut e2 = engine(&key, None);
        e2.handle(control_msg(&key, 1, true), NOW, mono);
        assert!(e2.dry_status(mono, true).active);
    }

    #[test]
    fn builtin_ranges_and_resolved_hosts_are_never_blocked() {
        let key = HybridKeyPair::generate().unwrap();
        let mut e = engine(&key, None);
        let mono = Instant::now();
        let m = snap(
            &key,
            1,
            vec![
                body(1, "45.33.32.156/32", Action::Block),
                body(2, "10.1.2.3/32", Action::Block),
                body(3, "127.0.0.1/32", Action::Block),
                body(4, "169.254.1.1/32", Action::Block),
                body(5, "192.0.2.9/32", Action::Block),
                body(6, "fe80::1/128", Action::Block),
                body(7, "2001:db8::5/128", Action::Block),
                body(8, "224.0.0.5/32", Action::Block),
                body(9, "93.184.216.34/32", Action::Block),
            ],
        );
        e.handle(m, NOW, mono);
        let got = nets(&e.desired(NOW).entries);
        assert_eq!(
            got,
            [net("45.33.32.156/32"), net("93.184.216.34/32")]
                .into_iter()
                .collect()
        );
        // Resolved address (e.g. target API) additionally protects ...
        e.set_resolved_protected(&[net("93.184.216.34/32")]);
        assert_eq!(
            nets(&e.desired(NOW).entries),
            [net("45.33.32.156/32")].into_iter().collect()
        );
        // ... and is replaced again on a new resolution.
        e.set_resolved_protected(&[net("45.33.32.156/32")]);
        assert_eq!(
            nets(&e.desired(NOW).entries),
            [net("93.184.216.34/32")].into_iter().collect()
        );
    }

    #[test]
    fn missing_or_corrupt_version_file_after_acceptance_fails_the_start() {
        let key = HybridKeyPair::generate().unwrap();
        let dir = crate::fsutil::TempDir::new();
        let d = || Some(dir.path().to_path_buf());
        // Fresh: start without file is fine.
        let mut e = try_engine(&key, d(), false).unwrap();
        assert_eq!(e.persisted_version(), 0);
        assert!(matches!(
            e.handle(snap(&key, 7, vec![]), NOW, Instant::now()),
            Handled::Applied(_)
        ));
        drop(e);
        // File deleted, marker remains: startup error with a note.
        std::fs::remove_file(dir.path().join("version")).unwrap();
        let err = try_engine(&key, d(), false).err().unwrap().to_string();
        assert!(err.contains("--reset-rollback-state"), "{err}");
        // Defective file: likewise an error.
        std::fs::write(dir.path().join("version"), "garbage").unwrap();
        assert!(try_engine(&key, d(), false).is_err());
        // Deliberate reset: start with 0, afterwards fresh again.
        let e = try_engine(&key, d(), true).unwrap();
        assert_eq!(e.persisted_version(), 0);
        assert!(!dir.path().join("rollback-armed").exists());
        assert!(try_engine(&key, d(), false).is_ok());
    }

    #[test]
    fn existing_version_file_arms_the_marker() {
        let key = HybridKeyPair::generate().unwrap();
        let dir = crate::fsutil::TempDir::new();
        std::fs::write(dir.path().join("version"), "version=3\n").unwrap();
        let e = try_engine(&key, Some(dir.path().to_path_buf()), false).unwrap();
        assert_eq!(e.persisted_version(), 3);
        assert!(dir.path().join("rollback-armed").exists());
    }

    #[test]
    fn failed_persist_rejects_the_message_and_deactivates_the_list() {
        let key = HybridKeyPair::generate().unwrap();
        let dir = crate::fsutil::TempDir::new();
        // State directory does not exist: writing fails.
        let missing = dir.path().join("gone");
        let mut e = engine(&key, Some(missing.clone()));
        let mono = Instant::now();
        let r = e.handle(
            snap(&key, 3, vec![body(1, "45.33.32.156/32", Action::Block)]),
            NOW,
            mono,
        );
        assert!(
            matches!(
                r,
                Handled::Rejected {
                    reason: "state_write",
                    ..
                }
            ),
            "{r:?}"
        );
        assert_eq!(e.persisted_version(), 0);
        assert!(e.published().snapshot.is_none());
        assert_eq!(e.desired(NOW).status, ListStatus::Empty);
        // Disk is back: the same message is now applied.
        std::fs::create_dir_all(&missing).unwrap();
        let r = e.handle(
            snap(&key, 3, vec![body(1, "45.33.32.156/32", Action::Block)]),
            NOW,
            mono,
        );
        assert!(matches!(r, Handled::Applied(MsgKind::Snapshot)), "{r:?}");
        assert_eq!(e.persisted_version(), 3);
        assert_eq!(e.desired(NOW).entries.len(), 1);
        assert!(e.published().snapshot.is_some());
    }
}
