//! Backend-independent enforcer core logic (TECH_STACK.md 2.2, 5.5).
//!
//! The core runs in the privileged process. It checks the signed messages
//! passed through unchanged by the parser **itself** (pinned
//! master key, [`BlocklistReceiver`], [`ControlReceiver`]), computes
//! the block set with its **own** never-block set and allowlist, and
//! enforces it via an [`Enforcer`] backend. Local immediate blocks
//! arrive as a typed single address; there is no flag that
//! weakens checks.
//!
//! # Entscheidungen
//!
//! * The core holds the **complete** target set (master blocks plus local
//!   immediate blocks) and reconciles it idempotently ([`Enforcer::sync`]);
//!   immediate blocks are additionally set right away with
//!   [`Enforcer::add_temporary`].
//! * Upper limits: eviction at `max_set_entries` by lowest score,
//!   then shortest remaining TTL (local immediate blocks last); limit for broad
//!   admin blocks by the same principle; sub-prefix budget `max_parts` in the
//!   receiver.
//! * Dry run: no new entries (no immediate blocks either), removals
//!   continue, existing entries expire per TTL (no
//!   extension). On leaving, the target set is applied as the initial reconciliation
//!   (without rate limiting).
//! * If the list has expired at the end of the dry run, the most recently valid
//!   computed state (only entries with their own TTL) is enforced until a
//!   new valid snapshot arrives (alarm in log/status).
//! * "Master reachable" (only for the alarm about the expired control information)
//!   is derived by the enforcer itself: a validly signed message within
//!   `master_silence`.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use prost::Message;
use serde::{Deserialize, Serialize};
use swarmblock_core::blocklist::{
    BlocklistError, BlocklistReceiver, ControlReceiver, DecisionLimits, DryRunAlarm, DryRunSource,
    ListStatus, LocalDryRun, TargetRef,
};
use swarmblock_core::crypto::HybridPublicKey;
use swarmblock_core::net::{check_prefix, normalize_ip, PrefixClass, ProtectedSet};
use swarmblock_proto::v1::{Action, BlocklistDelta, BlocklistSnapshot, Signed};

use crate::detect::builtin_protected;
use crate::enforcer::{Desired, Enforcer};
use crate::error::{ClientError, Result};
use crate::ipc::{
    request, BlockScope, CaseKind, Counters, DryRunSourceKind, ExtraProtected, ForwardKind,
    ForwardSigned, Handler, ImmediateBlock, ListState, Outcome, ProtectedAddr, Request, Response,
    StatusInfo,
};
use swarmblock_core::fsutil::write_atomic;

pub mod cases;
pub mod config;
pub mod daemon;
pub mod netindex;
pub mod protect;

use cases::CaseRing;
use netindex::NetIndex;

/// Key of a case derived from a reconciliation: kind, target and decision.
type CaseKey = (CaseKind, IpNet, Vec<u8>);

/// Maximum number of master addresses reported by the daemon.
pub const MAX_EXTRA_PROTECTED: usize = 64;

/// File next to the version state file: the last valid list's blocks, for a restart.
const ENTRIES_FILE: &str = "blocklist-entries.json";

/// Minimum time between two writes of [`ENTRIES_FILE`].
const STORE_INTERVAL: Duration = Duration::from_secs(60);

/// On-disk form of the last valid list (see [`EnforcerCore::set_state_file`]).
#[derive(Serialize, Deserialize)]
struct StoredValid {
    zone: String,
    valid_until_ms: i64,
    entries: Vec<StoredEntry>,
}

#[derive(Serialize, Deserialize)]
struct StoredEntry {
    net: String,
    expires_ms: i64,
    score: f32,
}

/// Single address from a [`ProtectedAddr`]; `None` for a wrong length or
/// a prefix that does not correspond to exactly one host (/32 or /128).
fn host_net(a: &ProtectedAddr) -> Option<IpNet> {
    let ip = match (a.ip.len(), a.prefix_len) {
        (4, 32) => IpAddr::V4(<[u8; 4]>::try_from(a.ip.as_slice()).ok()?.into()),
        (16, 128) => IpAddr::V6(<[u8; 16]>::try_from(a.ip.as_slice()).ok()?.into()),
        _ => return None,
    };
    Some(IpNet::from(normalize_ip(ip)))
}

/// Addresses added and removed when the extra protected set changes from `old` to `new`
/// (both sorted host networks).
fn extra_change(old: &[IpNet], new: &[IpNet]) -> (Vec<IpAddr>, Vec<IpAddr>) {
    let added = new
        .iter()
        .filter(|n| !old.contains(n))
        .map(IpNet::addr)
        .collect();
    let removed = old
        .iter()
        .filter(|n| !new.contains(n))
        .map(IpNet::addr)
        .collect();
    (added, removed)
}

/// Point in time (wall clock for signature validity periods, monotonic for dry-run deadlines).
#[derive(Debug, Clone, Copy)]
pub struct Now {
    /// Unix-Millisekunden.
    pub wall_ms: i64,
    /// Monotonic time.
    pub mono: Instant,
}

impl Now {
    /// Current time.
    #[must_use]
    pub fn current() -> Self {
        let wall_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        Self {
            wall_ms,
            mono: Instant::now(),
        }
    }

    /// Time after `d` (for tests).
    #[must_use]
    pub fn after(self, d: Duration) -> Self {
        Self {
            wall_ms: self
                .wall_ms
                .saturating_add(i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
            mono: self.mono + d,
        }
    }
}

/// Limits for local immediate blocks.
#[derive(Debug, Clone, Copy)]
pub struct ImmediateConfig {
    /// TTL-Deckel.
    pub max_ttl: Duration,
    /// New immediate blocks per `rate_period`.
    pub rate_limit: u32,
    /// Length of the period.
    pub rate_period: Duration,
    /// Maximum number of immediate blocks active at the same time.
    pub max_active: usize,
}

/// Configuration of the core.
#[derive(Debug, Clone)]
pub struct CoreConfig {
    /// Zone.
    pub zone_id: String,
    /// Own client ID.
    pub client_id: String,
    /// Validation limits for decisions.
    pub decision_limits: DecisionLimits,
    /// Maximum number of decisions held.
    pub max_decisions: usize,
    /// Maximum entries in the backend set.
    pub max_set_entries: usize,
    /// Budget for sub-prefixes when cutting.
    pub max_parts: usize,
    /// Maximum number of broad admin blocks.
    pub max_wide_blocks: usize,
    /// Size limit of signed payloads.
    pub max_payload_bytes: usize,
    /// Lokale Allowlist.
    pub allowlist: Vec<IpNet>,
    /// Local dry-run switch.
    pub local_dry_run: bool,
    /// Maximum duration of the dry run without extension.
    pub dry_run_max: Option<Duration>,
    /// Interval of the alarm log in dry run.
    pub dry_run_alarm_interval: Duration,
    /// Time without a master message after which it counts as unreachable.
    pub master_silence: Duration,
    /// At the latest after this time, reconciliation happens again.
    pub resync_interval: Duration,
    /// Sofortsperren.
    pub immediate: ImmediateConfig,
}

#[derive(Debug, Clone, PartialEq)]
struct Cand {
    net: IpNet,
    expires_ms: i64,
    score: f32,
}

#[derive(Debug, Default)]
struct DryState {
    raw: bool,
    latched: bool,
    since: Option<Instant>,
    last_alarm: Option<Instant>,
    control_expired: bool,
    sources: Vec<DryRunSource>,
}

/// Core logic of the enforcer.
pub struct EnforcerCore<B: Enforcer> {
    backend: B,
    cfg: CoreConfig,
    receiver: BlocklistReceiver,
    control: ControlReceiver,
    builtin: ProtectedSet,
    derived: Vec<IpNet>,
    /// Master addresses reported by the daemon (additional protection only).
    extra: Vec<IpNet>,
    protected: ProtectedSet,
    local: BTreeMap<IpNet, i64>,
    rate: VecDeque<Instant>,
    counters: Counters,
    peers_rejected: Option<Arc<AtomicU64>>,
    dry: DryState,
    last_valid: Vec<Cand>,
    /// `valid_until` of the list that produced `last_valid`.
    last_valid_until: i64,
    /// `last_valid` was restored from the file and no valid list has replaced it yet;
    /// it then yields no blocks once `last_valid_until` has passed.
    restored: bool,
    /// Where `last_valid` is persisted (next to the version state file).
    entries_file: Option<PathBuf>,
    /// Time of the last write of `entries_file`.
    last_store: Option<Instant>,
    /// `last_valid` differs from the file and waits for the next write slot.
    store_pending: bool,
    fallback: bool,
    last_master_msg: Option<Instant>,
    applied: Option<Vec<Desired>>,
    last_sync: Option<Instant>,
    would_seen: BTreeSet<IpNet>,
    /// State file with the most recently accepted list version (rollback protection
    /// across restarts).
    state_file: Option<PathBuf>,
    /// Most recently accepted (persisted) list version.
    persisted_version: u64,
    /// Most recent cases (bounded ring buffer, reported with the status).
    cases: CaseRing,
    /// Cases derived from the last reconciliation; only new ones are recorded.
    reconcile_cases: BTreeSet<CaseKey>,
}

fn same_nets(a: &[Desired], b: &[Desired]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.0 == y.0)
}

fn outcome_for(e: &BlocklistError) -> Outcome {
    match e {
        BlocklistError::KeyIdMismatch | BlocklistError::Signature(_) => Outcome::RejectedSignature,
        BlocklistError::NeedSnapshot { .. } => Outcome::NeedSnapshot,
        _ => Outcome::RejectedInvalid,
    }
}

/// Parses `zone=<id>\nversion=<n>\n`.
fn parse_state(text: &str) -> Option<(String, u64)> {
    let mut lines = text.lines();
    let zone = lines.next()?.strip_prefix("zone=")?.to_owned();
    let version = lines.next()?.strip_prefix("version=")?.parse().ok()?;
    (lines.next().is_none() && !zone.is_empty()).then_some((zone, version))
}

fn valid_scenario(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control)
}

impl<B: Enforcer> EnforcerCore<B> {
    /// New core; `master_key` is the pinned hybrid master key.
    #[must_use]
    pub fn new(backend: B, cfg: CoreConfig, master_key: HybridPublicKey) -> Self {
        let mut receiver = BlocklistReceiver::new(
            master_key.clone(),
            cfg.zone_id.clone(),
            cfg.decision_limits,
            cfg.max_decisions,
        );
        receiver.max_payload_bytes = cfg.max_payload_bytes;
        let mut control = ControlReceiver::new(
            master_key,
            cfg.zone_id.clone(),
            TargetRef::Client(cfg.client_id.clone()),
        );
        control.max_payload_bytes = cfg.max_payload_bytes;
        let mut core = Self {
            backend,
            cfg,
            receiver,
            control,
            builtin: builtin_protected(),
            derived: Vec::new(),
            extra: Vec::new(),
            protected: ProtectedSet::new(),
            local: BTreeMap::new(),
            rate: VecDeque::new(),
            counters: Counters::default(),
            peers_rejected: None,
            dry: DryState::default(),
            last_valid: Vec::new(),
            last_valid_until: 0,
            restored: false,
            entries_file: None,
            last_store: None,
            store_pending: false,
            fallback: false,
            last_master_msg: None,
            applied: None,
            last_sync: None,
            would_seen: BTreeSet::new(),
            state_file: None,
            persisted_version: 0,
            cases: CaseRing::new(),
            reconcile_cases: BTreeSet::new(),
        };
        core.rebuild_protected();
        core
    }

    /// Enables persistence of the rollback protection: loads the most recently
    /// accepted list version from `path` (if present and for the same zone)
    /// and writes future versions atomically (0600) there.
    /// `swarmblock-core` offers no way to pre-populate the receiver;
    /// instead, snapshots/deltas with a version below the
    /// persisted one are rejected before they reach the receiver.
    pub fn set_state_file(&mut self, path: PathBuf) -> Result<()> {
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let (zone, version) = parse_state(&text).ok_or_else(|| {
                    ClientError::Config(format!("corrupt enforcer state file {}", path.display()))
                })?;
                if zone == self.cfg.zone_id {
                    self.persisted_version = version;
                } else {
                    tracing::warn!(
                        "enforcer state file is for zone {zone}, not {}; ignoring it",
                        self.cfg.zone_id
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(ClientError::Config(format!(
                    "cannot read enforcer state file {}: {e}",
                    path.display()
                )))
            }
        }
        let entries = path.with_file_name(ENTRIES_FILE);
        self.load_last_valid(&entries, Now::current().wall_ms);
        self.entries_file = Some(entries);
        self.state_file = Some(path);
        Ok(())
    }

    /// Restores the last valid list's blocks for the fallback path, as long as its
    /// `valid_until` has not passed. Any problem starts empty with a warning.
    fn load_last_valid(&mut self, path: &Path, now_ms: i64) {
        let limit = self.cfg.max_payload_bytes as u64;
        let data = match std::fs::metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Ok(m) if m.len() > limit => {
                tracing::warn!(
                    "{} is larger than {limit} bytes; not restoring it",
                    path.display()
                );
                return;
            }
            _ => match std::fs::read(path) {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("cannot read {}: {e}; not restoring it", path.display());
                    return;
                }
            },
        };
        let stored: StoredValid = match serde_json::from_slice(&data) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("{} is invalid ({e}); not restoring it", path.display());
                return;
            }
        };
        if stored.zone != self.cfg.zone_id {
            tracing::warn!("{} is for another zone; not restoring it", path.display());
            return;
        }
        if stored.valid_until_ms <= now_ms {
            tracing::info!("persisted blocklist has expired; starting without it");
            return;
        }
        let parsed: std::result::Result<Vec<Cand>, ipnet::AddrParseError> = stored
            .entries
            .iter()
            .map(|e| {
                e.net.parse().map(|net| Cand {
                    net,
                    expires_ms: e.expires_ms,
                    score: e.score,
                })
            })
            .collect();
        match parsed {
            Ok(cands) if cands.len() <= self.cfg.max_set_entries => {
                if !cands.is_empty() {
                    tracing::info!("restored {} blocks of the last valid list", cands.len());
                    self.fallback = true;
                    self.restored = true;
                }
                self.last_valid = cands;
                self.last_valid_until = stored.valid_until_ms;
            }
            Ok(cands) => tracing::warn!(
                "{} has {} entries, more than the limit of {}; not restoring it",
                path.display(),
                cands.len(),
                self.cfg.max_set_entries
            ),
            Err(e) => tracing::warn!(
                "{} has an invalid entry ({e}); not restoring it",
                path.display()
            ),
        }
    }

    /// Keeps the blocks of an accepted list for a restart. A change is written at most
    /// once per [`STORE_INTERVAL`]; otherwise it stays pending until a later call (the
    /// periodic reconcile) finds the interval passed. An older file is removed if the
    /// write fails.
    // shortcut: a crash loses up to 60 s of new blocks from the file, store deltas if that matters
    fn store_last_valid(&mut self, cands: &[Cand], valid_until_ms: i64, mono: Instant) {
        if cands != self.last_valid.as_slice() || valid_until_ms != self.last_valid_until {
            self.last_valid = cands.to_vec();
            self.last_valid_until = valid_until_ms;
            self.store_pending = true;
        }
        if !self.store_pending {
            return;
        }
        let Some(path) = self.entries_file.clone() else {
            return;
        };
        if self
            .last_store
            .is_some_and(|t| mono.saturating_duration_since(t) < STORE_INTERVAL)
        {
            return;
        }
        self.last_store = Some(mono);
        // Same order as the eviction at the set limit: the file must stay loadable.
        let mut keep = cands.to_vec();
        keep.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then(b.expires_ms.cmp(&a.expires_ms))
        });
        keep.truncate(self.cfg.max_set_entries);
        let stored = StoredValid {
            zone: self.cfg.zone_id.clone(),
            valid_until_ms,
            entries: keep
                .iter()
                .map(|c| StoredEntry {
                    net: c.net.to_string(),
                    expires_ms: c.expires_ms,
                    score: c.score,
                })
                .collect(),
        };
        let written = serde_json::to_vec(&stored)
            .map_err(|e| ClientError::Malformed(e.to_string()))
            .and_then(|data| write_atomic(&path, &data, 0o600).map_err(ClientError::from));
        match written {
            Ok(()) => self.store_pending = false,
            Err(e) => {
                tracing::error!("cannot persist the blocks of the last valid list: {e}");
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    /// Persisted (most recently accepted) list version.
    #[must_use]
    pub fn persisted_version(&self) -> u64 {
        self.persisted_version
    }

    /// Version of a (still unchecked) snapshot/delta message, if it is
    /// below the persisted one. Only a pre-filter: only what the receiver accepts
    /// after the signature check is accepted.
    fn below_persisted(&self, kind: ForwardKind, signed: &Signed) -> Option<u64> {
        if self.persisted_version == 0 || signed.payload.len() > self.cfg.max_payload_bytes {
            return None;
        }
        let version = match kind {
            ForwardKind::Snapshot => {
                BlocklistSnapshot::decode(signed.payload.as_slice())
                    .ok()?
                    .version
            }
            ForwardKind::Delta => {
                BlocklistDelta::decode(signed.payload.as_slice())
                    .ok()?
                    .to_version
            }
            _ => return None,
        };
        (version < self.persisted_version).then_some(version)
    }

    fn note_accepted_version(&mut self) {
        let v = self.receiver.last_accepted_version();
        if v <= self.persisted_version {
            return;
        }
        self.persisted_version = v;
        if let Some(path) = &self.state_file {
            let text = format!("zone={}\nversion={v}\n", self.cfg.zone_id);
            if let Err(e) = write_atomic(path, text.as_bytes(), 0o600) {
                tracing::error!("cannot persist accepted list version {v}: {e}");
            }
        }
    }

    /// Include the counter of the peers rejected by the IPC.
    pub fn set_peer_counter(&mut self, c: Arc<AtomicU64>) {
        self.peers_rejected = Some(c);
    }

    /// The backend (e.g. for tests/status).
    #[must_use]
    pub fn backend(&self) -> &B {
        &self.backend
    }

    fn rebuild_protected(&mut self) {
        let mut p = self.builtin.clone();
        for n in &self.cfg.allowlist {
            p.insert(*n);
        }
        for n in &self.derived {
            p.insert(*n);
        }
        for n in &self.extra {
            p.insert(*n);
        }
        self.protected = p;
    }

    /// Sets the never-block set derived from the system; reconciles again
    /// if it has changed.
    pub async fn set_derived_protected(&mut self, nets: Vec<IpNet>, now: Now) {
        if nets == self.derived {
            return;
        }
        self.derived = nets;
        self.rebuild_protected();
        self.reconcile(now).await;
    }

    /// Replaces the master addresses reported by the daemon. They are only added to the
    /// protected set (never removed from it, never turned into blocks).
    /// Invalid or too large sets are rejected entirely.
    async fn set_extra_protected(&mut self, e: ExtraProtected, now: Now) -> Response {
        if e.addrs.len() > MAX_EXTRA_PROTECTED {
            return Response::simple(
                Outcome::RejectedLimit,
                format!("more than {MAX_EXTRA_PROTECTED} extra protected addresses"),
            );
        }
        let mut nets = Vec::with_capacity(e.addrs.len());
        for a in &e.addrs {
            match host_net(a) {
                Some(n) => nets.push(n),
                None => {
                    return Response::simple(
                        Outcome::RejectedInvalid,
                        "extra protected entry is not a single IPv4 or IPv6 host",
                    )
                }
            }
        }
        nets.sort();
        nets.dedup();
        if nets == self.extra {
            return Response::simple(Outcome::Applied, "extra protected unchanged");
        }
        let count = nets.len();
        let (added, removed) = extra_change(&self.extra, &nets);
        // Every change is logged: the set exempts addresses from blocking.
        tracing::info!(
            added = ?added,
            removed = ?removed,
            total = count,
            "extra protected addresses changed (master addresses reported by the daemon)"
        );
        self.extra = nets;
        self.rebuild_protected();
        self.reconcile(now).await;
        Response::simple(
            Outcome::Applied,
            format!("{count} extra protected addresses"),
        )
    }

    /// Dispatcher for IPC requests.
    pub async fn handle(&mut self, req: Request, now: Now) -> Response {
        let mut resp = match req.body {
            Some(request::Body::Forward(f)) => self.forward(f, now).await,
            Some(request::Body::ImmediateBlock(b)) => self.immediate_block(&b, now).await,
            Some(request::Body::ExtraProtected(e)) => self.set_extra_protected(e, now).await,
            Some(request::Body::Status(_)) => {
                let mut r = Response::simple(Outcome::Applied, "status");
                r.status = Some(self.status(now));
                r
            }
            None => Response::simple(Outcome::RejectedInvalid, "empty request"),
        };
        resp.counters = Some(self.counters());
        resp
    }

    /// Counters (incl. receiver statistics).
    #[must_use]
    pub fn counters(&self) -> Counters {
        let mut c = self.counters.clone();
        let s = self.receiver.stats();
        c.discarded_entries = s.discarded_entries;
        c.receiver_evicted = s.evicted_entries;
        c.peers_rejected = self
            .peers_rejected
            .as_ref()
            .map_or(0, |a| a.load(Ordering::Relaxed));
        c
    }

    /// Status (dry-run source, state of the list, sets).
    #[must_use]
    pub fn status(&self, now: Now) -> StatusInfo {
        let sources = self
            .dry
            .sources
            .iter()
            .map(|s| match s {
                DryRunSource::Local => DryRunSourceKind::Local,
                DryRunSource::MasterGlobal => DryRunSourceKind::MasterGlobal,
                DryRunSource::Zone => DryRunSourceKind::Zone,
                DryRunSource::Target => DryRunSourceKind::Target,
                DryRunSource::AwaitingControl => DryRunSourceKind::AwaitingControl,
            } as i32)
            .collect();
        StatusInfo {
            backend: self.backend.name().to_owned(),
            dry_run_active: self.dry.raw && !self.dry.latched,
            dry_run_sources: sources,
            dry_run_control_expired: self.dry.control_expired,
            dry_run_max_duration_reached: self.dry.latched,
            list_state: match self.receiver.status(now.wall_ms) {
                ListStatus::Empty => ListState::Empty,
                ListStatus::Valid => ListState::Valid,
                ListStatus::Expired => ListState::Expired,
            } as i32,
            list_version: self.receiver.current_version().unwrap_or(0),
            local_entries: self.local.len() as u64,
            protected_entries: self.protected.len() as u64,
            fallback_active: self.fallback,
            extra_protected: self.extra.iter().map(|n| n.addr().to_string()).collect(),
            recent_cases: self.cases.snapshot(),
        }
    }

    fn master_reachable(&self, mono: Instant) -> bool {
        self.last_master_msg
            .is_some_and(|t| mono.saturating_duration_since(t) < self.cfg.master_silence)
    }

    // ------------------------------------------------------------ forward

    async fn forward(&mut self, f: ForwardSigned, now: Now) -> Response {
        let Some(signed) = f.signed else {
            return Response::simple(Outcome::RejectedInvalid, "missing signed message");
        };
        if let Ok(kind @ (ForwardKind::Snapshot | ForwardKind::Delta)) =
            ForwardKind::try_from(f.kind)
        {
            if let Some(v) = self.below_persisted(kind, &signed) {
                self.counters.forwards_rejected += 1;
                let msg = format!(
                    "list version {v} is older than the persisted {}",
                    self.persisted_version
                );
                tracing::warn!("signed message rejected: {msg}");
                return Response::simple(Outcome::RejectedInvalid, msg);
            }
        }
        let res = match ForwardKind::try_from(f.kind) {
            Ok(ForwardKind::Snapshot) => self.receiver.apply_snapshot(&signed, now.wall_ms),
            Ok(ForwardKind::Delta) => self.receiver.apply_delta(&signed, now.wall_ms),
            Ok(ForwardKind::Control) => self.control.apply_control(&signed, now.wall_ms, now.mono),
            _ => return Response::simple(Outcome::RejectedInvalid, "unknown message kind"),
        };
        match res {
            Ok(()) => {
                self.counters.forwards_accepted += 1;
                self.note_accepted_version();
                self.last_master_msg = Some(now.mono);
                self.reconcile(now).await;
                Response::simple(Outcome::Applied, "accepted")
            }
            Err(e) => {
                self.counters.forwards_rejected += 1;
                tracing::warn!("signed message rejected: {e}");
                Response::simple(outcome_for(&e), e.to_string())
            }
        }
    }

    // ----------------------------------------------------- Sofortsperre

    fn master_allow_shield(&self, now: Now) -> ProtectedSet {
        let mut shield = self.receiver.protected_with_allowlist(&self.protected);
        for d in self.receiver.current_entries(now.wall_ms) {
            if d.action == Action::Allow && d.expires_at_ms > now.wall_ms {
                shield.insert(d.net);
            }
        }
        shield
    }

    /// Local immediate block (only single address, or /64 per scenario).
    pub async fn immediate_block(&mut self, req: &ImmediateBlock, now: Now) -> Response {
        let dry = self.dry.raw && !self.dry.latched;
        macro_rules! reject {
            ($counter:ident, $outcome:expr, $msg:expr) => {{
                self.counters.$counter += 1;
                if dry {
                    self.counters.would_reject_total += 1;
                    tracing::info!("dry-run: würde abgelehnt (lokale Sofortsperre): {}", $msg);
                }
                return Response::simple($outcome, $msg);
            }};
        }
        let ip = match req.ip.len() {
            4 => <[u8; 4]>::try_from(req.ip.as_slice())
                .map(IpAddr::from)
                .ok(),
            16 => <[u8; 16]>::try_from(req.ip.as_slice())
                .map(IpAddr::from)
                .ok(),
            _ => None,
        };
        let Some(ip) = ip else {
            reject!(
                immediate_rejected_invalid,
                Outcome::RejectedInvalid,
                "address must be 4 or 16 bytes"
            );
        };
        if !valid_scenario(&req.scenario) {
            reject!(
                immediate_rejected_invalid,
                Outcome::RejectedInvalid,
                "invalid scenario name"
            );
        }
        let ip = normalize_ip(ip);
        let net = match (BlockScope::try_from(req.scope), ip) {
            (Ok(BlockScope::Address), ip) => IpNet::from(ip),
            (Ok(BlockScope::V6Slash64), IpAddr::V6(v6)) => match IpNet::new(IpAddr::V6(v6), 64) {
                Ok(n) => n.trunc(),
                Err(_) => {
                    reject!(
                        immediate_rejected_invalid,
                        Outcome::RejectedInvalid,
                        "invalid prefix"
                    );
                }
            },
            _ => {
                reject!(
                    immediate_rejected_invalid,
                    Outcome::RejectedInvalid,
                    "invalid scope for address family"
                );
            }
        };
        if let Err(e) = check_prefix(&net, &self.cfg.decision_limits.prefix, false) {
            reject!(
                immediate_rejected_invalid,
                Outcome::RejectedTooWide,
                e.to_string()
            );
        }
        if req.ttl_secs == 0 {
            reject!(
                immediate_rejected_invalid,
                Outcome::RejectedInvalid,
                "ttl_secs must be > 0"
            );
        }
        if self.master_allow_shield(now).overlaps(&net) {
            self.cases
                .push(CaseKind::ImmediateRejectedProtected, net, None, now.wall_ms);
            reject!(
                immediate_rejected_protected,
                Outcome::RejectedProtected,
                format!("{net} is protected")
            );
        }
        if dry {
            self.counters.would_block_total += 1;
            self.cases
                .push(CaseKind::WouldBlock, net, None, now.wall_ms);
            tracing::info!(
                "dry-run: würde sperren {net} (lokale Sofortsperre, Szenario {})",
                req.scenario
            );
            return Response::simple(Outcome::WouldBlock, format!("would block {net}"));
        }
        let ttl = Duration::from_secs(u64::from(req.ttl_secs)).min(self.cfg.immediate.max_ttl);
        let ttl_ms = i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX);
        let expires = now.wall_ms.saturating_add(ttl_ms);
        self.local.retain(|_, e| *e > now.wall_ms);
        if self.local.get(&net).is_some_and(|e| *e >= expires) {
            return Response::simple(Outcome::AlreadyBlocked, format!("{net} already blocked"));
        }
        let is_refresh = self.local.contains_key(&net);
        if !is_refresh && self.local.len() >= self.cfg.immediate.max_active {
            self.cases
                .push(CaseKind::ImmediateRejectedLimit, net, None, now.wall_ms);
            reject!(
                immediate_rejected_limit,
                Outcome::RejectedLimit,
                "too many active local blocks"
            );
        }
        let period = self.cfg.immediate.rate_period;
        while self
            .rate
            .front()
            .is_some_and(|t| now.mono.saturating_duration_since(*t) >= period)
        {
            self.rate.pop_front();
        }
        if self.rate.len() >= self.cfg.immediate.rate_limit as usize {
            self.cases
                .push(CaseKind::ImmediateRejectedLimit, net, None, now.wall_ms);
            reject!(
                immediate_rejected_limit,
                Outcome::RejectedLimit,
                "rate limit for local blocks reached"
            );
        }
        if let Err(e) = self.backend.add_temporary(net, ttl).await {
            tracing::error!("add_temporary failed: {e}");
            return Response::simple(Outcome::Error, "backend error");
        }
        self.rate.push_back(now.mono);
        self.local.insert(net, expires);
        // The backend's inventory now differs from the last reconciled one.
        self.applied = None;
        self.counters.immediate_blocked += 1;
        tracing::info!(
            "local immediate block {net} for {}s (scenario {})",
            ttl.as_secs(),
            req.scenario
        );
        Response::simple(Outcome::Blocked, format!("blocked {net}"))
    }

    // ------------------------------------------------------------ Dry-Run

    fn update_dry_run(&mut self, now: Now) {
        let local = LocalDryRun {
            enabled: self.cfg.local_dry_run,
            until: None,
        };
        let status =
            self.control
                .effective_dry_run(local, now.mono, self.master_reachable(now.mono));
        let list_valid = self.receiver.status(now.wall_ms) == ListStatus::Valid;
        self.dry.sources = status.sources.clone();
        self.dry.control_expired = status.alarm == Some(DryRunAlarm::ControlExpired);
        let raw = status.active;
        if raw && !self.dry.raw {
            self.dry.since = Some(now.mono);
            self.dry.latched = false;
            self.dry.last_alarm = Some(now.mono);
            self.applied = None;
            tracing::warn!(
                "dry-run entered (sources: {:?}); no new blocks will be set",
                status.sources
            );
        } else if !raw && self.dry.raw {
            let was_latched = self.dry.latched;
            self.dry.since = None;
            self.dry.latched = false;
            self.applied = None;
            if !list_valid && !was_latched {
                self.enter_fallback();
            }
            tracing::warn!("dry-run left; initial reconciliation with the signed blocklist");
        }
        self.dry.raw = raw;
        if raw && !self.dry.latched {
            if let (Some(max), Some(since)) = (self.cfg.dry_run_max, self.dry.since) {
                if now.mono.saturating_duration_since(since) >= max {
                    self.dry.latched = true;
                    self.applied = None;
                    if !list_valid {
                        self.enter_fallback();
                    }
                    tracing::error!(
                        "ALARM: dry-run ended by the configured maximum duration of {}s",
                        max.as_secs()
                    );
                }
            }
        }
        if self.dry.control_expired {
            tracing::error!("ALARM: signed dry-run control information expired and the master is unreachable; staying in the last valid state");
        }
    }

    fn enter_fallback(&mut self) {
        if !self.last_valid.is_empty() {
            self.fallback = true;
            tracing::error!(
                "ALARM: no valid blocklist after leaving dry-run; enforcing the last validly signed state until a new snapshot arrives"
            );
        }
    }

    // ----------------------------------------------------------- Abgleich

    /// Periodic tick: expiry, renewed reconciliation, dry-run alarm.
    pub async fn tick(&mut self, now: Now) {
        self.reconcile(now).await;
        if self.dry.raw && !self.dry.latched {
            let due = self.dry.last_alarm.is_none_or(|t| {
                now.mono.saturating_duration_since(t) >= self.cfg.dry_run_alarm_interval
            });
            if due {
                self.dry.last_alarm = Some(now.mono);
                tracing::warn!(
                    "ALARM: dry-run still active (würde sperren: {} Einträge, kumulativ {})",
                    self.counters.would_block_current,
                    self.counters.would_block_total
                );
            }
        }
    }

    /// Computes the target set and reconciles the backend.
    pub async fn reconcile(&mut self, now: Now) {
        self.update_dry_run(now);
        let dry = self.dry.raw && !self.dry.latched;
        let list_valid = self.receiver.status(now.wall_ms) == ListStatus::Valid;
        if list_valid {
            self.fallback = false;
            self.restored = false;
        }
        let mut cands: Vec<Cand> = Vec::new();
        let mut shield = self.receiver.protected_with_allowlist(&self.protected);
        let (mut cut, mut rejected, mut wide_rejected) = (0u64, 0u64, 0u64);
        let mut current_cases: BTreeSet<CaseKey> = BTreeSet::new();
        if list_valid {
            let entries = self.receiver.current_entries(now.wall_ms);
            for d in &entries {
                if d.action == Action::Allow && d.expires_at_ms > now.wall_ms {
                    shield.insert(d.net);
                }
            }
            let ds = self
                .receiver
                .desired_blocks(now.wall_ms, &self.protected, self.cfg.max_parts);
            cut = ds.cut.len() as u64;
            rejected = ds.rejected.len() as u64;
            for c in &ds.cut {
                current_cases.insert((CaseKind::Cut, c.original, c.decision_id.clone()));
            }
            for r in &ds.rejected {
                current_cases.insert((CaseKind::RejectedBudget, r.target, r.decision_id.clone()));
            }
            let meta: BTreeMap<&[u8], _> = entries
                .iter()
                .map(|d| (d.decision_id.as_slice(), *d))
                .collect();
            let block_ids: HashSet<&[u8]> =
                ds.blocks.iter().map(|(_, _, id)| id.as_slice()).collect();
            let mut wide: Vec<_> = entries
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
                for d in wide.iter().take(excess) {
                    dropped.insert(d.decision_id.clone());
                    current_cases.insert((
                        CaseKind::RejectedWideLimit,
                        d.net,
                        d.decision_id.clone(),
                    ));
                }
                wide_rejected = excess as u64;
            }
            for (net, exp, id) in &ds.blocks {
                if dropped.contains(id) {
                    continue;
                }
                let score = meta.get(id.as_slice()).map_or(0.0, |d| d.score);
                cands.push(Cand {
                    net: *net,
                    expires_ms: *exp,
                    score,
                });
            }
            let valid_until = self.receiver.valid_until_ms().unwrap_or(0);
            self.store_last_valid(&cands, valid_until, now.mono);
        } else if self.fallback && !(self.restored && now.wall_ms >= self.last_valid_until) {
            // A restored set ends with its list's valid_until, like an expired list.
            let protected = self.receiver.protected_with_allowlist(&self.protected);
            cands = self
                .last_valid
                .iter()
                .filter(|c| c.expires_ms > now.wall_ms && !protected.overlaps(&c.net))
                .cloned()
                .collect();
        }
        self.record_reconcile_cases(current_cases, now.wall_ms);
        self.local
            .retain(|net, exp| *exp > now.wall_ms && !shield.overlaps(net));
        for (net, exp) in &self.local {
            cands.push(Cand {
                net: *net,
                expires_ms: *exp,
                score: f32::MAX,
            });
        }
        let mut merged: BTreeMap<IpNet, (i64, f32)> = BTreeMap::new();
        for c in cands {
            let e = merged.entry(c.net).or_insert((c.expires_ms, c.score));
            e.0 = e.0.max(c.expires_ms);
            e.1 = e.1.max(c.score);
        }
        let mut evicted = 0u64;
        if merged.len() > self.cfg.max_set_entries {
            let excess = merged.len() - self.cfg.max_set_entries;
            let mut order: Vec<(IpNet, i64, f32)> =
                merged.iter().map(|(n, (e, s))| (*n, *e, *s)).collect();
            order.sort_by(|a, b| {
                a.2.total_cmp(&b.2)
                    .then(a.1.cmp(&b.1))
                    .then_with(|| a.0.cmp(&b.0))
            });
            for (n, _, _) in order.into_iter().take(excess) {
                merged.remove(&n);
            }
            evicted = excess as u64;
            tracing::error!("ALARM: set limit reached, {evicted} entries evicted");
        }
        let target: Vec<Desired> = merged.iter().map(|(n, (e, _))| (*n, *e)).collect();
        self.counters.cut_entries = cut;
        self.counters.rejected_entries = rejected;
        self.counters.rejected_wide_blocks = wide_rejected;
        self.counters.evicted_set_entries = evicted;
        if rejected + wide_rejected > 0 {
            tracing::warn!(
                "{} entries rejected ({rejected} part budget, {wide_rejected} wide-block limit){}",
                rejected + wide_rejected,
                if dry {
                    " (dry-run: würde abgelehnt)"
                } else {
                    ""
                }
            );
        }
        if dry {
            self.reconcile_dry(&target, now).await;
        } else {
            self.would_seen.clear();
            self.counters.would_block_current = 0;
            self.apply(target, false, now).await;
        }
    }

    /// Records the cases of this reconciliation that were not part of the previous one, so
    /// that a long-standing cut appears once and not at every reconciliation.
    fn record_reconcile_cases(&mut self, current: BTreeSet<CaseKey>, now_ms: i64) {
        for (kind, net, id) in &current {
            if !self.reconcile_cases.contains(&(*kind, *net, id.clone())) {
                self.cases.push(
                    *kind,
                    *net,
                    (!id.is_empty()).then_some(id.as_slice()),
                    now_ms,
                );
            }
        }
        self.reconcile_cases = current;
    }

    async fn reconcile_dry(&mut self, target: &[Desired], now: Now) {
        let current = match self.backend.list().await {
            Ok(c) => c,
            Err(e) => {
                self.counters.sync_errors += 1;
                tracing::error!("backend list failed: {e}");
                return;
            }
        };
        let cur_idx = NetIndex::new(current.iter().map(|(n, _)| n));
        let want_idx = NetIndex::new(target.iter().map(|(n, _)| n));
        let would: BTreeSet<IpNet> = target
            .iter()
            .map(|(n, _)| *n)
            .filter(|n| !cur_idx.covers(n))
            .collect();
        let fmap: BTreeMap<IpNet, i64> = target.iter().copied().collect();
        let mut effective: Vec<Desired> = current
            .iter()
            .filter(|(c, _)| want_idx.covers(c))
            .map(|(c, e)| {
                (
                    *c,
                    e.unwrap_or_else(|| fmap.get(c).copied().unwrap_or(now.wall_ms + 60_000)),
                )
            })
            .collect();
        effective.sort();
        let mut newly = 0u64;
        for n in would.iter().filter(|n| !self.would_seen.contains(*n)) {
            newly += 1;
            self.cases.push(CaseKind::WouldBlock, *n, None, now.wall_ms);
            if newly <= 20 {
                tracing::info!("dry-run: würde sperren {n}");
            }
        }
        if newly > 20 {
            tracing::info!("dry-run: würde sperren: {} weitere Einträge", newly - 20);
        }
        self.counters.would_block_total += newly;
        self.counters.would_block_current = would.len() as u64;
        self.would_seen = would;
        self.apply(effective, true, now).await;
    }

    async fn apply(&mut self, target: Vec<Desired>, nets_only: bool, now: Now) {
        let unchanged = self.applied.as_ref().is_some_and(|a| {
            if nets_only {
                same_nets(a, &target)
            } else {
                a == &target
            }
        });
        let fresh = self
            .last_sync
            .is_some_and(|t| now.mono.saturating_duration_since(t) < self.cfg.resync_interval);
        if unchanged && fresh {
            return;
        }
        match self.backend.sync(&target).await {
            Ok(()) => {
                self.counters.set_entries = target.len() as u64;
                self.applied = Some(target);
                self.last_sync = Some(now.mono);
            }
            Err(e) => {
                self.counters.sync_errors += 1;
                self.applied = None;
                tracing::error!("backend sync failed: {e}");
            }
        }
    }
}

/// IPC handler around a core (serializes access via a mutex).
pub struct CoreHandler<B: Enforcer + 'static> {
    /// The core.
    pub core: tokio::sync::Mutex<EnforcerCore<B>>,
}

impl<B: Enforcer + 'static> Handler for CoreHandler<B> {
    async fn handle(&self, req: Request) -> Response {
        self.core.lock().await.handle(req, Now::current()).await
    }
}

#[cfg(test)]
mod tests;
