//! Backend-unabhängige Enforcer-Kernlogik (TECH_STACK.md 2.2, 5.5).
//!
//! Der Kern läuft im privilegierten Prozess. Er prüft die vom Parser
//! unverändert durchgereichten signierten Nachrichten **selbst** (gepinnter
//! Master-Schlüssel, [`BlocklistReceiver`], [`ControlReceiver`]), berechnet
//! die Sperrmenge mit seiner **eigenen** Never-Block-Menge und Allowlist und
//! setzt sie über ein [`Enforcer`]-Backend durch. Lokale Sofortsperren
//! kommen als typisierte Einzeladresse; es gibt kein Flag, das Prüfungen
//! abschwächt.
//!
//! # Entscheidungen
//!
//! * Der Kern hält die **vollständige** Sollmenge (Master-Sperren plus lokale
//!   Sofortsperren) und gleicht sie idempotent ab ([`Enforcer::sync`]);
//!   Sofortsperren werden zusätzlich sofort per [`Enforcer::add_temporary`]
//!   gesetzt.
//! * Obergrenzen: Verdrängung bei `max_set_entries` nach niedrigstem Score,
//!   dann kürzester Rest-TTL (lokale Sofortsperren zuletzt); Grenze für breite
//!   Admin-Blocks nach demselben Prinzip; Teilpräfix-Budget `max_parts` im
//!   Empfänger.
//! * Dry-Run: keine neuen Einträge (auch keine Sofortsperren), Entfernungen
//!   laufen weiter, bestehende Einträge laufen per TTL aus (keine
//!   Verlängerung). Beim Verlassen wird die Sollmenge als Initial-Abgleich
//!   gesetzt (ohne Ratenbegrenzung).
//! * Ist die Liste beim Ende des Dry-Runs abgelaufen, wird der zuletzt gültig
//!   berechnete Stand (nur Einträge mit eigener TTL) durchgesetzt, bis ein
//!   neuer gültiger Snapshot eintrifft (Alarm im Log/Status).
//! * "Master erreichbar" (nur für den Alarm der abgelaufenen Steuerinformation)
//!   leitet der Enforcer selbst ab: eine gültig signierte Nachricht innerhalb
//!   von `master_silence`.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use prost::Message;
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
use crate::fsutil::write_atomic;
use crate::ipc::{
    request, BlockScope, Counters, DryRunSourceKind, ExtraProtected, ForwardKind, ForwardSigned,
    Handler, ImmediateBlock, ListState, Outcome, ProtectedAddr, Request, Response, StatusInfo,
};

pub mod config;
pub mod daemon;
pub mod netindex;
pub mod protect;

use netindex::NetIndex;

/// Höchstzahl vom Daemon gemeldeter Master-Adressen.
pub const MAX_EXTRA_PROTECTED: usize = 64;

/// Einzeladresse aus einem [`ProtectedAddr`]; `None` bei falscher Länge oder
/// einem Präfix, das nicht genau einem Host entspricht (/32 bzw. /128).
fn host_net(a: &ProtectedAddr) -> Option<IpNet> {
    let ip = match (a.ip.len(), a.prefix_len) {
        (4, 32) => IpAddr::V4(<[u8; 4]>::try_from(a.ip.as_slice()).ok()?.into()),
        (16, 128) => IpAddr::V6(<[u8; 16]>::try_from(a.ip.as_slice()).ok()?.into()),
        _ => return None,
    };
    Some(IpNet::from(normalize_ip(ip)))
}

/// Zeitpunkt (Wanduhr für Signaturfristen, monoton für Dry-Run-Fristen).
#[derive(Debug, Clone, Copy)]
pub struct Now {
    /// Unix-Millisekunden.
    pub wall_ms: i64,
    /// Monotone Zeit.
    pub mono: Instant,
}

impl Now {
    /// Aktuelle Zeit.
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

    /// Zeit nach `d` (für Tests).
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

/// Grenzen für lokale Sofortsperren.
#[derive(Debug, Clone, Copy)]
pub struct ImmediateConfig {
    /// TTL-Deckel.
    pub max_ttl: Duration,
    /// Neue Sofortsperren pro `rate_period`.
    pub rate_limit: u32,
    /// Länge des Zeitraums.
    pub rate_period: Duration,
    /// Maximal gleichzeitig aktive Sofortsperren.
    pub max_active: usize,
}

/// Konfiguration des Kerns.
#[derive(Debug, Clone)]
pub struct CoreConfig {
    /// Zone.
    pub zone_id: String,
    /// Eigene Client-ID.
    pub client_id: String,
    /// Validierungsgrenzen für Decisions.
    pub decision_limits: DecisionLimits,
    /// Maximale Zahl gehaltener Entscheidungen.
    pub max_decisions: usize,
    /// Maximale Einträge im Backend-Set.
    pub max_set_entries: usize,
    /// Budget für Teilpräfixe beim Ausschneiden.
    pub max_parts: usize,
    /// Maximale Zahl breiter Admin-Blocks.
    pub max_wide_blocks: usize,
    /// Größenlimit signierter Payloads.
    pub max_payload_bytes: usize,
    /// Lokale Allowlist.
    pub allowlist: Vec<IpNet>,
    /// Lokaler Dry-Run-Schalter.
    pub local_dry_run: bool,
    /// Höchstdauer des Dry-Runs ohne Verlängerung.
    pub dry_run_max: Option<Duration>,
    /// Intervall des Alarm-Logs im Dry-Run.
    pub dry_run_alarm_interval: Duration,
    /// Zeit ohne Master-Nachricht, nach der er als unerreichbar gilt.
    pub master_silence: Duration,
    /// Spätestens nach dieser Zeit wird erneut abgeglichen.
    pub resync_interval: Duration,
    /// Sofortsperren.
    pub immediate: ImmediateConfig,
}

#[derive(Debug, Clone)]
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

/// Kernlogik des Enforcers.
pub struct EnforcerCore<B: Enforcer> {
    backend: B,
    cfg: CoreConfig,
    receiver: BlocklistReceiver,
    control: ControlReceiver,
    builtin: ProtectedSet,
    derived: Vec<IpNet>,
    /// Vom Daemon gemeldete Master-Adressen (nur zusätzlicher Schutz).
    extra: Vec<IpNet>,
    protected: ProtectedSet,
    local: BTreeMap<IpNet, i64>,
    rate: VecDeque<Instant>,
    counters: Counters,
    peers_rejected: Option<Arc<AtomicU64>>,
    dry: DryState,
    last_valid: Vec<Cand>,
    fallback: bool,
    last_master_msg: Option<Instant>,
    applied: Option<Vec<Desired>>,
    last_sync: Option<Instant>,
    would_seen: BTreeSet<IpNet>,
    /// Zustandsdatei mit der zuletzt akzeptierten Listenversion (Rollback-Schutz
    /// über Neustarts hinweg).
    state_file: Option<PathBuf>,
    /// Zuletzt akzeptierte (persistierte) Listenversion.
    persisted_version: u64,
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

/// Parst `zone=<id>\nversion=<n>\n`.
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
    /// Neuer Kern; `master_key` ist der gepinnte hybride Master-Schlüssel.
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
            fallback: false,
            last_master_msg: None,
            applied: None,
            last_sync: None,
            would_seen: BTreeSet::new(),
            state_file: None,
            persisted_version: 0,
        };
        core.rebuild_protected();
        core
    }

    /// Aktiviert die Persistenz des Rollback-Schutzes: lädt die zuletzt
    /// akzeptierte Listenversion aus `path` (falls vorhanden und für dieselbe
    /// Zone) und schreibt künftige Versionen atomar (0600) dorthin.
    /// `swarmblock-core` bietet keinen Weg, den Empfänger vorzubelegen;
    /// stattdessen werden Snapshots/Deltas mit einer Version unterhalb der
    /// persistierten schon vor dem Empfänger abgelehnt.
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
        self.state_file = Some(path);
        Ok(())
    }

    /// Persistierte (zuletzt akzeptierte) Listenversion.
    #[must_use]
    pub fn persisted_version(&self) -> u64 {
        self.persisted_version
    }

    /// Version einer (noch ungeprüften) Snapshot-/Delta-Nachricht, falls sie
    /// unter der persistierten liegt. Nur ein Vorabfilter: akzeptiert wird
    /// ausschließlich, was der Empfänger nach der Signaturprüfung annimmt.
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

    /// Zähler der von der IPC abgewiesenen Peers einbinden.
    pub fn set_peer_counter(&mut self, c: Arc<AtomicU64>) {
        self.peers_rejected = Some(c);
    }

    /// Das Backend (z. B. für Tests/Status).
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

    /// Setzt die aus dem System abgeleitete Never-Block-Menge; gleicht neu ab,
    /// wenn sie sich geändert hat.
    pub async fn set_derived_protected(&mut self, nets: Vec<IpNet>, now: Now) {
        if nets == self.derived {
            return;
        }
        self.derived = nets;
        self.rebuild_protected();
        self.reconcile(now).await;
    }

    /// Ersetzt die vom Daemon gemeldeten Master-Adressen. Sie werden nur zur
    /// geschützten Menge hinzugefügt (nie aus ihr entfernt, nie zu Sperren).
    /// Ungültige oder zu große Mengen werden ganz abgelehnt.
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
        self.extra = nets;
        self.rebuild_protected();
        self.reconcile(now).await;
        Response::simple(
            Outcome::Applied,
            format!("{count} extra protected addresses"),
        )
    }

    /// Dispatcher für IPC-Anfragen.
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

    /// Zähler (inkl. Empfängerstatistik).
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

    /// Status (Dry-Run-Quelle, Zustand der Liste, Mengen).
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

    /// Lokale Sofortsperre (nur Einzeladresse bzw. /64 laut Szenario).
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
            reject!(
                immediate_rejected_protected,
                Outcome::RejectedProtected,
                format!("{net} is protected")
            );
        }
        if dry {
            self.counters.would_block_total += 1;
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
        // Der Backend-Bestand weicht nun vom zuletzt abgeglichenen ab.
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

    /// Periodischer Takt: Ablauf, erneuter Abgleich, Dry-Run-Alarm.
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

    /// Berechnet die Sollmenge und gleicht das Backend ab.
    pub async fn reconcile(&mut self, now: Now) {
        self.update_dry_run(now);
        let dry = self.dry.raw && !self.dry.latched;
        let list_valid = self.receiver.status(now.wall_ms) == ListStatus::Valid;
        if list_valid {
            self.fallback = false;
        }
        let mut cands: Vec<Cand> = Vec::new();
        let mut shield = self.receiver.protected_with_allowlist(&self.protected);
        let (mut cut, mut rejected, mut wide_rejected) = (0u64, 0u64, 0u64);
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
            self.last_valid = cands.clone();
        } else if self.fallback {
            let protected = self.receiver.protected_with_allowlist(&self.protected);
            cands = self
                .last_valid
                .iter()
                .filter(|c| c.expires_ms > now.wall_ms && !protected.overlaps(&c.net))
                .cloned()
                .collect();
        }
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

/// IPC-Handler um einen Kern (serialisiert Zugriffe über einen Mutex).
pub struct CoreHandler<B: Enforcer + 'static> {
    /// Der Kern.
    pub core: tokio::sync::Mutex<EnforcerCore<B>>,
}

impl<B: Enforcer + 'static> Handler for CoreHandler<B> {
    async fn handle(&self, req: Request) -> Response {
        self.core.lock().await.handle(req, Now::current()).await
    }
}

#[cfg(test)]
mod tests;
