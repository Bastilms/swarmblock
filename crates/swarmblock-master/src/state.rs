//! Gemeinsamer Laufzeitzustand des Masters: Store, Identitaet, Bus, Sessions,
//! Allowlists, Limiter und die Bewertungszustaende je Zone.
//!
//! Die fachlichen Teile liegen in `signals` (Signalverarbeitung/Decisions),
//! `service` (gRPC), `admin` (Verwaltungsfunktionen) und `jobs`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard};

use governor::clock::DefaultClock;
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use swarmblock_core::blocklist::{DecisionLimits, DEFAULT_MAX_PAYLOAD_BYTES};
use swarmblock_core::net::{normalize_ip, normalize_net, PrefixLimits, ProtectedSet};
use swarmblock_core::scoring::{ClientInfo, ScoreBoard, TrustLedger, ZonePolicy};
use swarmblock_proto::v1::{
    target_dry_run, BlocklistSnapshot, ControlInfo, DecisionBody, DryRunSetting, TargetDryRun,
};
use tokio::sync::{watch, Mutex as AsyncMutex, RwLock as AsyncRwLock};

use crate::allowlist::{overlapping_nets, Allowlists};
use crate::bus::{BroadcastBus, DecisionBus, DeltaEvent};
use crate::clock::Clock;
use crate::config::{MasterConfig, ServiceConfig};
use crate::error::MasterError;
use crate::identity::MasterIdentity;
use crate::peer::PeerHub;
use crate::sessions::SessionRegistry;
use crate::store::{
    AccessStore, AllowlistStore, ApiTokenStore, AuditLog, Change, ClientKind, ClientStatus,
    ClientStore, CommunityStore, DecisionStore, Millis, NewAuditEvent, PeerDecisionStore,
    PeerStore, ReplayStore, RevocationStore, StateStore, StrikeStore, TokenStore, UserStore,
    ZoneStore,
};

/// State-Schluessel: Master-globaler Dry-Run (JSON).
pub const STATE_DRY_RUN_MASTER: &str = "dry_run_master";

/// Alle Store-Faehigkeiten, die der Master braucht.
pub trait MasterStore:
    ZoneStore
    + ClientStore
    + RevocationStore
    + DecisionStore
    + StrikeStore
    + ReplayStore
    + AuditLog
    + StateStore
    + ApiTokenStore
    + UserStore
    + AllowlistStore
    + PeerStore
    + PeerDecisionStore
    + CommunityStore
    + AccessStore
    + TokenStore
    + Send
    + Sync
    + 'static
{
}

impl<T> MasterStore for T where
    T: ZoneStore
        + ClientStore
        + RevocationStore
        + DecisionStore
        + StrikeStore
        + ReplayStore
        + AuditLog
        + StateStore
        + ApiTokenStore
        + UserStore
        + AllowlistStore
        + PeerStore
        + PeerDecisionStore
        + CommunityStore
        + AccessStore
        + TokenStore
        + Send
        + Sync
        + 'static
{
}

type KeyedLimiter = RateLimiter<String, DefaultKeyedStateStore<String>, DefaultClock>;

/// Ab dieser Zahl getrackter Schluessel werden die Limiter aufgeraeumt.
const LIMITER_CLEANUP_THRESHOLD: usize = 10_000;
/// Hoechstzahl getrackter Melder je Zaehl-Schluessel.
pub(crate) const MAX_REPORTERS_PER_KEY: usize = 32;
/// Gueltigkeit der gecachten Zahl aktiver Clients.
const ACTIVE_CLIENTS_TTL_MS: Millis = 10_000;
/// Hoechstzahl gemerkter Client-Adressen.
const MAX_CLIENT_IPS: usize = 100_000;
/// Mindestabstand zwischen zwei Meldungen wegen verworfener Client-Adressen.
const CLIENT_IP_OVERFLOW_THROTTLE_MS: Millis = 60 * 1000;
/// Breite eines Statistik-Buckets fuer Signalzaehler.
const STATS_BUCKET_MS: Millis = 10 * 60 * 1000;
/// Aufbewahrung der Signalzaehler im Speicher.
pub const STATS_RETENTION_MS: Millis = 24 * 60 * 60 * 1000;
/// Hoechstzahl verschiedener Zaehl-Schluessel (Zone, Client, Szenario).
const MAX_STATS_KEYS: usize = 50_000;

/// Signalzaehler je (Zone, Client, Szenario): Buckets `(Beginn, Anzahl)`.
type SignalStats = HashMap<(String, String, String), VecDeque<(Millis, u32)>>;

/// Persistierter Master-Dry-Run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunState {
    /// Eingeschaltet.
    pub enabled: bool,
    /// Ablaufzeitpunkt (Unix-Millisekunden).
    pub until: Option<Millis>,
}

impl From<DryRunState> for DryRunSetting {
    fn from(s: DryRunState) -> Self {
        Self {
            enabled: s.enabled,
            until_ms: if s.enabled { s.until } else { None },
        }
    }
}

/// Fruehere Meldung eines Clients zu einem Zaehl-Schluessel (fuer Trust-Bestaetigungen).
#[derive(Debug, Clone)]
pub(crate) struct Reporter {
    pub info: ClientInfo,
    pub at: i64,
}

/// Begrenztes Fenster gesehener `signal_id`s eines Clients (Zeit und Anzahl).
#[derive(Debug, Default)]
pub(crate) struct SeenSignals {
    ids: HashSet<[u8; 16]>,
    order: std::collections::VecDeque<([u8; 16], Millis)>,
}

impl SeenSignals {
    /// Merkt die ID; `false`, wenn sie im Fenster schon gesehen wurde (Duplikat).
    pub(crate) fn insert(
        &mut self,
        id: [u8; 16],
        now: Millis,
        window_ms: Millis,
        capacity: usize,
    ) -> bool {
        self.expire(now, window_ms);
        if self.ids.contains(&id) {
            return false;
        }
        while self.order.len() >= capacity {
            if let Some((old, _)) = self.order.pop_front() {
                self.ids.remove(&old);
            } else {
                break;
            }
        }
        self.ids.insert(id);
        self.order.push_back((id, now));
        true
    }

    /// Entfernt Eintraege, die aelter als das Fenster sind.
    pub(crate) fn expire(&mut self, now: Millis, window_ms: Millis) {
        while let Some((id, at)) = self.order.front().copied() {
            if now.saturating_sub(at) < window_ms {
                break;
            }
            self.order.pop_front();
            self.ids.remove(&id);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

/// Bewertungszustand einer Zone.
pub(crate) struct ZoneRuntime {
    pub policy: ZonePolicy,
    pub board: ScoreBoard,
    pub ledger: TrustLedger,
    pub seeded: HashSet<String>,
    pub dirty: HashSet<String>,
    pub reporters: HashMap<IpNet, BTreeMap<String, Reporter>>,
    /// Gesehene `signal_id`s je Client (Dedup).
    pub seen_signals: HashMap<String, SeenSignals>,
    pub active_clients: Option<(u32, Millis)>,
}

/// Ergebnis des Merkens einer Client-Adresse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientIpInsert {
    /// Neu gemerkt oder geaendert.
    Changed,
    /// Unveraendert.
    Unchanged,
    /// Tabelle voll: die Adresse wurde verworfen.
    Dropped,
}

/// Merkt `ip` unter `key`, solange die Tabelle `cap` Eintraege nicht erreicht hat.
pub(crate) fn insert_client_ip(
    map: &mut HashMap<(String, String), IpAddr>,
    cap: usize,
    key: (String, String),
    ip: IpAddr,
) -> ClientIpInsert {
    if map.len() >= cap && !map.contains_key(&key) {
        return ClientIpInsert::Dropped;
    }
    let ip = normalize_ip(ip);
    if map.insert(key, ip) == Some(ip) {
        ClientIpInsert::Unchanged
    } else {
        ClientIpInsert::Changed
    }
}

/// Zaehler verworfener Client-Adressen seit der letzten Meldung.
#[derive(Debug, Default)]
pub(crate) struct ClientIpOverflow {
    dropped: u64,
    last_report: Option<Millis>,
}

impl ClientIpOverflow {
    /// Ist jetzt eine Meldung faellig (mindestens eine Verwerfung und Drosselfrist abgelaufen)?
    pub(crate) fn report_due(&self, now: Millis) -> bool {
        if self.dropped == 0 {
            return false;
        }
        match self.last_report {
            None => true,
            Some(at) => now.saturating_sub(at) >= CLIENT_IP_OVERFLOW_THROTTLE_MS,
        }
    }
}

/// Zerlegt `host:port` (IPv6-Literale in eckigen Klammern); `None` bei anderer Form.
pub(crate) fn split_host_port(endpoint: &str) -> Option<(&str, u16)> {
    let (host, port) = endpoint.rsplit_once(':')?;
    let port = port.parse().ok()?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    (!host.is_empty()).then_some((host, port))
}

/// Admin- und Management-Netze (`admin_networks` und `admin_source_nets`), dedupliziert.
/// Ein Netz mit Praefixlaenge 0 (Wildcard) wird NICHT uebernommen: sonst waere alles
/// geschuetzt. Netze breiter als die absolute Admin-Grenze (IPv4 /16, IPv6 /32) werden
/// ebenfalls nicht uebernommen (sonst schuetzt z. B. `0.0.0.0/1` die halbe Welt vor
/// Sperren). Der Standard ist leer (kein Wildcard-Default), Loopback ist ohnehin
/// eingebaut. Die Liste dient nur dem Schutz vor Sperren (Never-Block).
pub(crate) fn admin_protected_nets(cfg: &MasterConfig) -> Result<Vec<IpNet>, MasterError> {
    let conv = |e: crate::config::ConfigError| MasterError::Invalid(e.to_string());
    let mut nets = cfg.admin_networks().map_err(conv)?;
    nets.extend(cfg.admin_source_nets().map_err(conv)?);
    let mut out = Vec::new();
    for n in nets {
        let n = normalize_net(n);
        if n.prefix_len() == 0 {
            tracing::warn!(net = %n, "wildcard admin network is not treated as protected");
            continue;
        }
        let floor = match n {
            IpNet::V4(_) => PrefixLimits::ABS_FLOOR_V4,
            IpNet::V6(_) => PrefixLimits::ABS_FLOOR_V6,
        };
        if n.prefix_len() < floor {
            tracing::warn!(
                net = %n,
                floor,
                "admin network wider than the absolute admin floor is not treated as protected"
            );
            continue;
        }
        if !out.contains(&n) {
            out.push(n);
        }
    }
    Ok(out)
}

/// Obergrenze aufgeloester Adressen je Peer-Endpunkt (Schutz vor aufgeblaehten Antworten).
pub(crate) const MAX_PEER_ADDRS_PER_ENDPOINT: usize = 16;

/// Zeitlimit je Namensaufloesung eines Peer-Endpunkts.
pub(crate) const PEER_LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Herkunft eines Treffers in der Infrastruktur-Menge (never-block ohne Allowlist).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InfraKind {
    /// Admin-/Management-Netz oder IP-Literal eines Peer-Endpunkts: vom Master selbst konfiguriert.
    Configured,
    /// Adresse aus der Namensaufloesung eines Peer-Endpunkts: vom Betreiber des DNS beeinflussbar.
    Resolved,
}

/// Ordnet einen Treffer der Infrastruktur zu. Konfigurierte Netze gehen vor, damit ein
/// Treffer auf ein eigenes Netz nie als aufgeloester Endpunkt gilt.
pub(crate) fn classify_infra_hit(
    net: &IpNet,
    configured: &[IpNet],
    resolved: &[IpNet],
) -> Option<InfraKind> {
    let hits = |list: &[IpNet]| list.iter().any(|n| n.contains(net) || net.contains(n));
    if hits(configured) {
        Some(InfraKind::Configured)
    } else if hits(resolved) {
        Some(InfraKind::Resolved)
    } else {
        None
    }
}

/// Ergebnis von [`filter_peer_addrs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct FilteredPeerAddrs {
    /// Verbleibende Adressen (ohne Duplikate, hoechstens [`MAX_PEER_ADDRS_PER_ENDPOINT`]).
    pub ips: Vec<IpAddr>,
    /// Verworfene, nicht geeignete Adressen (Loopback, Unspecified, Multicast, Link-Local, Broadcast).
    pub rejected: usize,
    /// Abgeschnittene Adressen ueber der Obergrenze.
    pub truncated: usize,
}

/// Ist die Adresse als Schutzziel fuer Peer-Endpunkte ungeeignet?
fn unsuitable_peer_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Link-Local fe80::/10 (Rust-Stable hat dafuer keine Methode).
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Filtert die von der Namensaufloesung gelieferten Adressen eines Peer-Endpunkts:
/// ungeeignete Adressen werden verworfen, Duplikate entfernt (Reihenfolge bleibt
/// erhalten) und die Liste auf [`MAX_PEER_ADDRS_PER_ENDPOINT`] begrenzt.
pub(crate) fn filter_peer_addrs(addrs: impl IntoIterator<Item = IpAddr>) -> FilteredPeerAddrs {
    let mut out = FilteredPeerAddrs::default();
    for raw in addrs {
        let ip = normalize_ip(raw);
        if unsuitable_peer_addr(ip) {
            out.rejected += 1;
        } else if !out.ips.contains(&ip) {
            out.ips.push(ip);
        }
    }
    if out.ips.len() > MAX_PEER_ADDRS_PER_ENDPOINT {
        out.truncated = out.ips.len() - MAX_PEER_ADDRS_PER_ENDPOINT;
        out.ips.truncate(MAX_PEER_ADDRS_PER_ENDPOINT);
    }
    out
}

/// Haelt das Flag eines laufenden Namensaufloesungs-Laufs; gibt es beim Drop frei.
pub(crate) struct PeerRefreshGuard(Arc<AtomicBool>);

/// Setzt das Flag, wenn kein Lauf aktiv ist. `None`, wenn schon ein Lauf laeuft.
pub(crate) fn begin_peer_refresh(flag: &Arc<AtomicBool>) -> Option<PeerRefreshGuard> {
    flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|_| PeerRefreshGuard(Arc::clone(flag)))
}

impl Drop for PeerRefreshGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Gemeinsamer Zustand (hinter `Arc` geteilt).
pub struct MasterState<S> {
    /// Persistenz.
    pub store: Arc<S>,
    /// Kryptografische Identitaet.
    pub identity: Arc<MasterIdentity>,
    /// Master-ID.
    pub master_id: String,
    /// Dienstkonfiguration.
    pub cfg: ServiceConfig,
    allow_lists: RwLock<Allowlists>,
    /// Uhr.
    pub clock: Arc<dyn Clock>,
    /// Decision-Bus.
    pub bus: Arc<dyn DecisionBus>,
    /// Laufende Streams/Aufrufe.
    pub sessions: SessionRegistry,
    /// Peering (Master-zu-Master): Peer-Abbild, Sessions, Zaehler.
    pub peers: Arc<PeerHub>,
    /// Access-Master-Rolle (Accounts, Aggregation).
    pub access: crate::access::AccessRuntime,
    /// Validierungsgrenzen fuer Decisions.
    pub limits: DecisionLimits,
    pub(crate) zones: Mutex<HashMap<String, ZoneRuntime>>,
    pub(crate) decide_lock: AsyncMutex<()>,
    /// Serialisiert `PUT /allowlist` (Speichern, Anwenden, Signal) und die Start-Anpassung.
    /// Write side: every effective allowlist change (persist, apply, version bump, signal).
    /// Read side: snapshot building and catch-up deltas. This way the version and the
    /// allowlist of a sent message always belong to the same state.
    pub(crate) allowlist_lock: AsyncRwLock<()>,
    pub(crate) client_ips: Mutex<HashMap<(String, String), IpAddr>>,
    /// Admin-/Management-Netze (nie sperren).
    admin_nets: Vec<IpNet>,
    /// Aufgeloeste Adressen der Peer-Endpunkte mit Hostnamen (Schluessel: `host:port`).
    peer_addrs: Mutex<HashMap<String, Vec<IpAddr>>>,
    /// Laeuft gerade eine Namensaufloesung der Peer-Endpunkte (kein Ueberlappen).
    peer_addr_busy: Arc<AtomicBool>,
    /// Clients im Status `active` (Zone, Client).
    active_client_keys: Mutex<HashSet<(String, String)>>,
    /// Verworfene Client-Adressen (fuer die gedrosselte Meldung).
    client_ip_overflow: Mutex<ClientIpOverflow>,
    signal_stats: Mutex<SignalStats>,
    pub(crate) push_limiter: KeyedLimiter,
    pub(crate) verify_limiter: KeyedLimiter,
    pub(crate) abuse_limiter: KeyedLimiter,
    /// Gueltigkeit neu ausgestellter Client-/Bouncer-Zertifikate (auch bei Erneuerung).
    pub client_cert_validity: std::time::Duration,
    /// Zum Neuausstellen des Serverzertifikats (Job).
    pub server_cert_issuer: crate::identity::ServerCertIssuer,
    control_tx: watch::Sender<u64>,
    shutdown_tx: watch::Sender<bool>,
}

impl<S> std::fmt::Debug for MasterState<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterState")
            .field("master_id", &self.master_id)
            .finish_non_exhaustive()
    }
}

fn per_minute_limiter(per_minute: u32, burst: u32) -> Result<KeyedLimiter, MasterError> {
    let rate = NonZeroU32::new(per_minute)
        .ok_or_else(|| MasterError::Invalid("rate limit is 0".into()))?;
    let burst =
        NonZeroU32::new(burst).ok_or_else(|| MasterError::Invalid("burst limit is 0".into()))?;
    Ok(RateLimiter::keyed(
        Quota::per_minute(rate).allow_burst(burst),
    ))
}

impl<S: MasterStore> MasterState<S> {
    /// Erzeugt den Zustand mit eigenem In-Prozess-Bus.
    pub fn new(
        store: Arc<S>,
        identity: Arc<MasterIdentity>,
        cfg: &MasterConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Arc<Self>, MasterError> {
        let bus: Arc<dyn DecisionBus> = Arc::new(BroadcastBus::new(cfg.service.bus_capacity));
        Self::with_bus(store, identity, cfg, clock, bus)
    }

    /// Erzeugt den Zustand mit vorgegebenem Bus.
    pub fn with_bus(
        store: Arc<S>,
        identity: Arc<MasterIdentity>,
        cfg: &MasterConfig,
        clock: Arc<dyn Clock>,
        bus: Arc<dyn DecisionBus>,
    ) -> Result<Arc<Self>, MasterError> {
        let svc = cfg.service.clone();
        let admin_nets = admin_protected_nets(cfg)?;
        let allow = Allowlists::from_config(&cfg.allowlist).map_err(MasterError::Invalid)?;
        let limits = DecisionLimits {
            prefix: svc.prefix_limits()?,
            admin_wide_max_ttl_ms: i64::try_from(svc.admin_wide_max_ttl.as_millis())
                .unwrap_or(i64::MAX),
        };
        let push_limiter = per_minute_limiter(svc.push_per_minute, svc.push_burst)?;
        let verify_limiter = per_minute_limiter(svc.verify_per_minute, svc.verify_burst)?;
        let abuse_limiter: KeyedLimiter = RateLimiter::keyed(
            Quota::with_period(svc.abuse_report_interval)
                .ok_or_else(|| MasterError::Invalid("abuse_report_interval is 0".into()))?,
        );
        let hub = PeerHub::new(cfg, identity.signing_key.clone(), clock.clone());
        hub.reload_community_allow()
            .map_err(|e| MasterError::Invalid(e.to_string()))?;
        if cfg.community.enabled && cfg.community.allowlist_unconfigured() {
            tracing::warn!(
                "community is enabled but neither [community] allowlist nor allowlist_file is \
                 set: only the built-in list of reserved/private networks protects against \
                 cutting off search engines, CDNs, root servers and large resolvers"
            );
        }
        Ok(Arc::new(Self {
            store,
            master_id: cfg.master_id.clone(),
            cfg: svc,
            allow_lists: RwLock::new(allow),
            peers: Arc::new(hub),
            access: crate::access::AccessRuntime::new(cfg)?,
            identity,
            clock,
            bus,
            sessions: SessionRegistry::new(),
            limits,
            zones: Mutex::new(HashMap::new()),
            decide_lock: AsyncMutex::new(()),
            allowlist_lock: AsyncRwLock::new(()),
            client_ips: Mutex::new(HashMap::new()),
            admin_nets,
            peer_addrs: Mutex::new(HashMap::new()),
            peer_addr_busy: Arc::new(AtomicBool::new(false)),
            active_client_keys: Mutex::new(HashSet::new()),
            client_ip_overflow: Mutex::new(ClientIpOverflow::default()),
            signal_stats: Mutex::new(HashMap::new()),
            push_limiter,
            verify_limiter,
            abuse_limiter,
            client_cert_validity: cfg.cert_validity_client,
            server_cert_issuer: crate::identity::ServerCertIssuer::from_config(cfg),
            control_tx: watch::channel(0).0,
            shutdown_tx: watch::channel(false).0,
        }))
    }

    /// Aktuelle Zeit der Master-Uhr.
    #[must_use]
    pub fn now(&self) -> Millis {
        self.clock.now_millis()
    }

    /// `valid_until` fuer Nachrichten, die jetzt ausgestellt werden.
    #[must_use]
    pub fn valid_until(&self, now: Millis) -> Millis {
        now.saturating_add(i64::try_from(self.cfg.blocklist_valid_for.as_millis()).unwrap_or(0))
    }

    pub(crate) fn zones(&self) -> MutexGuard<'_, HashMap<String, ZoneRuntime>> {
        self.zones
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn client_ips(&self) -> MutexGuard<'_, HashMap<(String, String), IpAddr>> {
        self.client_ips
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Haengt ein Audit-Ereignis an (Fehler werden nur geloggt). Nur fuer
    /// Systemereignisse; sicherheitsrelevante Schreiboperationen nutzen
    /// [`Self::audit_checked`].
    pub async fn audit(
        &self,
        actor: &str,
        action: &str,
        target: Option<String>,
        details: serde_json::Value,
    ) -> Option<i64> {
        self.audit_checked(actor, action, target, details)
            .await
            .ok()
    }

    /// Haengt ein Audit-Ereignis an; ein Fehler wird zurueckgegeben (fail-closed:
    /// die auditpflichtige Aktion darf dann nicht ausgefuehrt werden).
    pub async fn audit_checked(
        &self,
        actor: &str,
        action: &str,
        target: Option<String>,
        details: serde_json::Value,
    ) -> Result<i64, crate::error::MasterError> {
        let ev = NewAuditEvent {
            at: self.now(),
            actor: actor.to_owned(),
            action: action.to_owned(),
            target,
            details,
        };
        self.store.append(&ev).await.map_err(|e| {
            tracing::error!(error = %e, action, "audit write failed");
            crate::error::MasterError::from(e)
        })
    }

    /// Veroeffentlicht eine neue/geaenderte Decision auf dem Bus.
    pub async fn publish_upsert(&self, zone_id: &str, body: DecisionBody) {
        let ev = DeltaEvent {
            zone_id: zone_id.to_owned(),
            change: Change::Upsert(body),
        };
        if let Err(e) = self.bus.publish(zone_id, ev).await {
            tracing::error!(error = %e, "bus publish failed");
        }
    }

    /// Veroeffentlicht die Entfernung einer Decision auf dem Bus.
    pub async fn publish_remove(&self, zone_id: &str, decision_id: Vec<u8>, version: u64) {
        let ev = DeltaEvent {
            zone_id: zone_id.to_owned(),
            change: Change::Remove {
                decision_id,
                version,
            },
        };
        if let Err(e) = self.bus.publish(zone_id, ev).await {
            tracing::error!(error = %e, "bus publish failed");
        }
    }

    /// Signalisiert allen Streams, die Steuerinformation neu zu pruefen.
    pub fn bump_control(&self) {
        self.control_tx.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// Beobachter fuer Aenderungen der Steuerinformation.
    #[must_use]
    pub fn control_watch(&self) -> watch::Receiver<u64> {
        self.control_tx.subscribe()
    }

    /// Beginnt das Herunterfahren: beendet alle Streams.
    pub fn begin_shutdown(&self) {
        self.shutdown_tx.send_replace(true);
    }

    /// Beobachter fuer das Herunterfahren.
    #[must_use]
    pub fn shutdown_watch(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    /// Merkt die zuletzt gesehene Adresse eines Clients (Schutz eigener IPs).
    /// Liefert `true`, wenn sich die gemerkte Adresse geaendert hat (der Aufrufer
    /// persistiert sie dann).
    ///
    /// Ist die Tabelle voll (`MAX_CLIENT_IPS`), wird die Adresse verworfen. Dann ist
    /// dieser Client NICHT gegen Sperren geschuetzt (eigene-Client-Schutz fehlt), bis
    /// wieder Platz ist. Der Aufrufer ruft danach [`Self::report_client_ip_overflow`].
    pub fn note_client_ip(&self, zone_id: &str, client_id: &str, ip: IpAddr) -> bool {
        let key = (zone_id.to_owned(), client_id.to_owned());
        let outcome = insert_client_ip(&mut self.client_ips(), MAX_CLIENT_IPS, key, ip);
        match outcome {
            ClientIpInsert::Changed => true,
            ClientIpInsert::Unchanged => false,
            ClientIpInsert::Dropped => {
                self.client_ip_overflow
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .dropped += 1;
                false
            }
        }
    }

    /// Meldet verworfene Client-Adressen: Alarm, Audit und Metrik, hoechstens einmal je
    /// Minute. Ohne neue Verwerfung geschieht nichts.
    pub async fn report_client_ip_overflow(&self) {
        let now = self.now();
        let dropped = {
            let mut st = self
                .client_ip_overflow
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !st.report_due(now) {
                return;
            }
            let n = st.dropped;
            st.dropped = 0;
            st.last_report = Some(now);
            n
        };
        tracing::error!(
            dropped,
            cap = MAX_CLIENT_IPS,
            "ALARM: client address table is full; addresses of further clients are not protected"
        );
        crate::metrics::client_ip_overflow(dropped);
        self.audit(
            "system",
            "alarm.client_ip_overflow",
            None,
            serde_json::json!({ "dropped": dropped, "cap": MAX_CLIENT_IPS }),
        )
        .await;
    }

    /// Merkt, dass ein Client im Status `active` ist (oder nicht mehr).
    pub(crate) fn set_client_active(&self, zone_id: &str, client_id: &str, active: bool) {
        let mut keys = self
            .active_client_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (zone_id.to_owned(), client_id.to_owned());
        if active {
            keys.insert(key);
        } else {
            keys.remove(&key);
        }
    }

    /// Netze, die der Master nie sperrt, ausser den Allowlists: Admin-/Management-Netze
    /// sowie die Adressen der Peer-Endpunkte (IP-Literale direkt, Hostnamen aus dem
    /// Cache der Namensaufloesung).
    pub(crate) fn infra_nets(&self) -> Vec<IpNet> {
        let (mut out, resolved) = self.infra_parts();
        out.extend(resolved);
        out
    }

    /// Infrastruktur-Netze aufgeteilt: (vom Master konfiguriert = Admin-Netze und
    /// IP-Literale der Peer-Endpunkte, aus Namensaufloesung).
    fn infra_parts(&self) -> (Vec<IpNet>, Vec<IpNet>) {
        let mut configured = self.admin_nets.clone();
        let mut resolved_nets = Vec::new();
        let resolved = self
            .peer_addrs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for p in self.peers.registry.all() {
            let Some((host, _)) = split_host_port(&p.endpoint) else {
                continue;
            };
            match host.parse::<IpAddr>() {
                Ok(ip) => configured.push(IpNet::from(normalize_ip(ip))),
                Err(_) => {
                    if let Some(ips) = resolved.get(&p.endpoint) {
                        resolved_nets.extend(ips.iter().map(|ip| IpNet::from(*ip)));
                    }
                }
            }
        }
        (configured, resolved_nets)
    }

    /// Woher stammt ein Treffer der Infrastruktur-Menge? `None`: kein Treffer.
    pub(crate) fn infra_hit_kind(&self, net: &IpNet) -> Option<InfraKind> {
        let (configured, resolved) = self.infra_parts();
        classify_infra_hit(net, &configured, &resolved)
    }

    /// Grund, warum der Master `net` in `zone` nie sperrt (Allowlists, Admin-/Peer-Netze,
    /// aktive Clients der Zone); `None`, wenn keiner greift. Die Labels entsprechen den
    /// Ablehnungsgruenden beim Eingang.
    pub(crate) fn never_block_reason(&self, zone_id: &str, net: &IpNet) -> Option<&'static str> {
        if self.allow().overlaps(zone_id, net) {
            return Some("allowlisted");
        }
        if self.infra_overlaps(net) {
            return Some("never_block");
        }
        let own = self
            .active_client_nets_where(|z| z == zone_id)
            .iter()
            .any(|n| n.contains(net) || net.contains(n));
        own.then_some("own_client")
    }

    /// Adressen aktiver Clients, deren Zone `keep` zulaesst.
    fn active_client_nets_where(&self, keep: impl Fn(&str) -> bool) -> Vec<IpNet> {
        let keys = self
            .active_client_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ips = self.client_ips();
        keys.iter()
            .filter(|(z, _)| keep(z))
            .filter_map(|k| ips.get(k))
            .map(|ip| IpNet::from(*ip))
            .collect()
    }

    /// Ueberlappt das Netz einen Admin-Netz oder Peer-Endpunkt?
    pub(crate) fn infra_overlaps(&self, net: &IpNet) -> bool {
        self.infra_nets()
            .iter()
            .any(|n| n.contains(net) || net.contains(n))
    }

    /// Ueberlappt das Netz die Adresse eines aktiven Clients (irgendeiner Zone)?
    pub(crate) fn active_client_overlaps_any_zone(&self, net: &IpNet) -> bool {
        self.active_client_nets_where(|_| true)
            .iter()
            .any(|n| n.contains(net) || net.contains(n))
    }

    /// Alles, was der Master zusaetzlich zu den Allowlists nie sperrt, fuer eine Zone:
    /// Admin-/Management-Netze, Peer-Endpunkte und Adressen aktiver Clients der Zone.
    pub(crate) fn never_block_extra(&self, zone_id: &str) -> Vec<IpNet> {
        let mut out = self.infra_nets();
        out.extend(self.active_client_nets_where(|z| z == zone_id));
        out
    }

    /// Menge, die der Master nie sperrt (Allowlists der Zone plus [`Self::never_block_extra`]).
    /// Grundlage des Ausschneidens manueller Blocks.
    #[must_use]
    pub fn never_block_set(&self, zone_id: &str) -> ProtectedSet {
        let mut set = self.allow().protected_set(zone_id);
        for n in self.never_block_extra(zone_id) {
            set.insert(n);
        }
        set
    }

    /// Die eingetragenen Netze aus [`Self::never_block_set`], die `net` schneiden
    /// (fuer die Meldung ausgeschnittener Bereiche).
    #[must_use]
    pub fn never_block_overlapping(&self, zone_id: &str, net: &IpNet) -> Vec<IpNet> {
        let mut all = self.allow().protected_nets(zone_id);
        all.extend(self.never_block_extra(zone_id));
        overlapping_nets(&all, net)
    }

    /// Startet die Namensaufloesung der Peer-Endpunkte, sofern kein Lauf aktiv ist.
    /// Der Guard gibt das Flag beim Drop frei (auch bei Panic).
    pub(crate) fn try_begin_peer_refresh(&self) -> Option<PeerRefreshGuard> {
        begin_peer_refresh(&self.peer_addr_busy)
    }

    /// Erneuert den Cache der aufgeloesten Peer-Hostnamen. Ein fehlgeschlagener
    /// Aufloesungsversuch (auch ein Timeout) behaelt die letzten bekannten Adressen
    /// (Warnung im Log). Je Endpunkt gilt [`PEER_LOOKUP_TIMEOUT`], die Adressen werden
    /// durch [`filter_peer_addrs`] gefiltert und begrenzt.
    /// Liefert die Zahl der Hostnamen, die aufgeloest wurden.
    pub async fn refresh_peer_addresses(&self) -> Result<usize, MasterError> {
        let endpoints: Vec<String> = self
            .peers
            .registry
            .all()
            .iter()
            .map(|p| p.endpoint.clone())
            .collect();
        let mut resolved: Vec<(String, Vec<IpAddr>)> = Vec::new();
        let mut seen = HashSet::new();
        for ep in &endpoints {
            let Some((host, port)) = split_host_port(ep) else {
                continue;
            };
            if host.parse::<IpAddr>().is_ok() || !seen.insert(ep.clone()) {
                continue;
            }
            let lookup =
                tokio::time::timeout(PEER_LOOKUP_TIMEOUT, tokio::net::lookup_host((host, port)))
                    .await;
            match lookup {
                Ok(Ok(addrs)) => {
                    let filtered = filter_peer_addrs(addrs.map(|a| a.ip()));
                    if filtered.rejected > 0 {
                        tracing::warn!(endpoint = %ep, rejected = filtered.rejected, "ignored unsuitable peer addresses (loopback, unspecified, multicast, link-local, broadcast)");
                    }
                    if filtered.truncated > 0 {
                        tracing::warn!(endpoint = %ep, max = MAX_PEER_ADDRS_PER_ENDPOINT, truncated = filtered.truncated, "peer endpoint resolved to too many addresses; cache truncated");
                    }
                    if filtered.ips.is_empty() {
                        tracing::warn!(endpoint = %ep, "peer endpoint resolved to no usable address; keeping last known");
                    } else {
                        resolved.push((ep.clone(), filtered.ips));
                    }
                }
                Ok(Err(e)) => {
                    tracing::warn!(endpoint = %ep, error = %e, "cannot resolve peer endpoint; keeping last known addresses");
                }
                Err(_) => {
                    tracing::warn!(endpoint = %ep, timeout_secs = PEER_LOOKUP_TIMEOUT.as_secs(), "peer endpoint resolution timed out; keeping last known addresses");
                }
            }
        }
        let count = resolved.len();
        let mut cache = self
            .peer_addrs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.retain(|ep, _| endpoints.contains(ep));
        for (ep, ips) in resolved {
            cache.insert(ep, ips);
        }
        Ok(count)
    }

    /// Lesezugriff auf die Allowlists (nicht ueber ein `await` halten).
    pub fn allow(&self) -> RwLockReadGuard<'_, Allowlists> {
        self.allow_lists
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Ersetzt die globale (`zone_id = None`) oder zonale Allowlist zur Laufzeit.
    pub fn replace_allowlist(&self, zone_id: Option<&str>, nets: Vec<IpNet>) {
        let mut guard = self
            .allow_lists
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match zone_id {
            None => guard.set_global(nets),
            Some(z) => guard.set_zone(z, nets),
        }
    }

    /// Laedt persistierten Laufzeitzustand: per API gepflegte Allowlists (ersetzen die
    /// Konfiguration ihres Geltungsbereichs) und die zuletzt gesehenen Client-Adressen.
    pub async fn restore_runtime(&self) -> Result<(), MasterError> {
        for (scope, entries) in self.store.list_allowlists().await? {
            if entries.len() > swarmblock_core::blocklist::MAX_SIGNED_ALLOWLIST_ENTRIES {
                // Alarm statt nur Warnung: Der Stand wird unveraendert geladen, verteilt
                // werden aber nur die ersten Eintraege bis zur signierten Grenze.
                crate::service::alarm_allowlist_over_cap(&scope, entries.len());
            } else if entries.len() > crate::allowlist::MAX_ALLOWLIST_ENTRIES {
                tracing::warn!(
                    scope = %scope,
                    entries = entries.len(),
                    max = crate::allowlist::MAX_ALLOWLIST_ENTRIES,
                    "stored allowlist exceeds the API cap; loaded unchanged"
                );
            }
            let nets =
                crate::allowlist::parse_entries_uncapped(&entries).map_err(MasterError::Invalid)?;
            match scope.strip_prefix("zone:") {
                Some(zone) => self.replace_allowlist(Some(zone), nets),
                None if scope == "global" => self.replace_allowlist(None, nets),
                None => {
                    return Err(MasterError::Invalid(format!(
                        "stored allowlist scope '{scope}' is unknown"
                    )))
                }
            }
        }
        let mut loaded = Vec::new();
        for zone in self.store.list_zones().await? {
            for c in self.store.list_clients(&zone.zone_id).await? {
                if c.status == ClientStatus::Active {
                    self.set_client_active(&c.zone_id, &c.client_id, true);
                }
                if let Some(ip) = c
                    .last_addr
                    .as_deref()
                    .and_then(|a| a.parse::<IpAddr>().ok())
                {
                    loaded.push((c.zone_id, c.client_id, ip));
                }
            }
        }
        for (z, c, ip) in loaded {
            self.note_client_ip(&z, &c, ip);
        }
        self.report_client_ip_overflow().await;
        // Ein Absturz zwischen Speichern und Anwenden einer Allowlist-Aenderung wird hier
        // repariert: Bestandsdecisions global und je Zone einmal gegen die geladenen Listen pruefen.
        let _allow_guard = self.allowlist_lock.write().await;
        self.apply_allowlist_change(None, "system").await?;
        for zone in self.store.list_zones().await? {
            self.apply_allowlist_change(Some(&zone.zone_id), "system")
                .await?;
        }
        // Allowlist changed since the last start: bump each zone's version (under the same lock).
        self.bump_allowlists_changed_since_start().await?;
        Ok(())
    }

    /// Zaehlt angenommene Signale je Zone, Client und Szenario (im Speicher,
    /// Aufloesung 10 Minuten, Aufbewahrung 24 Stunden, geht beim Neustart verloren).
    pub(crate) fn record_signals<'a>(
        &self,
        zone_id: &str,
        client_id: &str,
        scenarios: impl Iterator<Item = &'a str>,
        now: Millis,
    ) {
        let bucket = now - now.rem_euclid(STATS_BUCKET_MS);
        let mut stats = self
            .signal_stats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for sc in scenarios {
            let key = (zone_id.to_owned(), client_id.to_owned(), sc.to_owned());
            if stats.len() >= MAX_STATS_KEYS && !stats.contains_key(&key) {
                continue;
            }
            let q = stats.entry(key).or_default();
            match q.back_mut() {
                Some((b, n)) if *b == bucket => *n = n.saturating_add(1),
                _ => q.push_back((bucket, 1)),
            }
        }
    }

    /// Signalzaehler der Zone seit `since` (Bucket-genau: ein Bucket zaehlt, wenn er
    /// nicht vor dem Bucket von `since` beginnt): `(client, szenario, anzahl)`.
    #[must_use]
    pub fn signal_counts(&self, zone_id: &str, since: Millis) -> Vec<(String, String, u64)> {
        let from = since - since.rem_euclid(STATS_BUCKET_MS);
        let stats = self
            .signal_stats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out: Vec<(String, String, u64)> = stats
            .iter()
            .filter(|((z, _, _), _)| z == zone_id)
            .filter_map(|((_, c, s), q)| {
                let n: u64 = q
                    .iter()
                    .filter(|(b, _)| *b >= from)
                    .map(|(_, n)| u64::from(*n))
                    .sum();
                (n > 0).then(|| (c.clone(), s.clone(), n))
            })
            .collect();
        out.sort();
        out
    }

    /// Verwirft Signalzaehler, die aelter als die Aufbewahrung sind.
    pub(crate) fn prune_signal_stats(&self, now: Millis) {
        let oldest = now.saturating_sub(STATS_RETENTION_MS);
        let mut stats = self
            .signal_stats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        stats.retain(|_, q| {
            while q.front().is_some_and(|(b, _)| *b < oldest) {
                q.pop_front();
            }
            !q.is_empty()
        });
    }

    /// Setzt die Policy einer Zone: validiert, persistiert und tauscht sie zur Laufzeit.
    /// Der Bewertungszustand der Zone (ScoreBoard, Trust-Konto) wird neu aufgebaut; offene
    /// Trust-Aenderungen werden vorher in die Datenbank geschrieben und beim naechsten
    /// Signal des Clients aus ihr neu geladen. Beobachtungen im Fenster, Sperrfristen und
    /// Bestaetigungszaehler gehen dabei verloren.
    pub async fn set_zone_policy(
        &self,
        zone_id: &str,
        policy: ZonePolicy,
    ) -> Result<(), MasterError> {
        policy
            .validate()
            .map_err(|e| MasterError::Invalid(format!("policy invalid: {e}")))?;
        let board = ScoreBoard::new(policy.clone())
            .map_err(|e| MasterError::Invalid(format!("policy invalid: {e}")))?;
        let ledger = TrustLedger::new(&policy)
            .map_err(|e| MasterError::Invalid(format!("policy invalid: {e}")))?;
        let json = serde_json::to_string(&policy)
            .map_err(|e| MasterError::Invalid(format!("policy invalid: {e}")))?;
        let _guard = self.decide_lock.lock().await;
        self.store.set_zone_policy(zone_id, &json).await?;
        self.run_trust_flush().await?;
        if let Some(z) = self.zones().get_mut(zone_id) {
            z.policy = policy;
            z.board = board;
            z.ledger = ledger;
            z.seeded.clear();
            z.dirty.clear();
            z.reporters.clear();
        }
        Ok(())
    }

    /// Bekannte Adressen von Clients (Zone, Client, Adresse).
    pub(crate) fn known_client_ips(&self) -> Vec<(String, String, IpAddr)> {
        self.client_ips()
            .iter()
            .map(|((z, c), ip)| (z.clone(), c.clone(), *ip))
            .collect()
    }

    /// Entfernt die Adresse eines Clients (nach Entfernen).
    pub(crate) fn forget_client_ip(&self, zone_id: &str, client_id: &str) {
        self.client_ips()
            .remove(&(zone_id.to_owned(), client_id.to_owned()));
    }

    /// Raeumt die Limiter auf.
    pub(crate) fn cleanup_limiters(&self) {
        for l in [
            &self.push_limiter,
            &self.verify_limiter,
            &self.abuse_limiter,
        ] {
            if l.len() > LIMITER_CLEANUP_THRESHOLD / 10 {
                l.retain_recent();
                l.shrink_to_fit();
            }
        }
    }

    /// Laedt die Laufzeitdaten einer Zone, falls noch nicht geschehen.
    pub(crate) async fn ensure_zone(&self, zone_id: &str) -> Result<(), MasterError> {
        if self.zones().contains_key(zone_id) {
            return Ok(());
        }
        let zone = self
            .store
            .get_zone(zone_id)
            .await?
            .ok_or_else(|| MasterError::Invalid(format!("zone '{zone_id}' does not exist")))?;
        let policy: ZonePolicy = serde_json::from_str(&zone.policy_json)
            .map_err(|e| MasterError::Invalid(format!("zone '{zone_id}' policy invalid: {e}")))?;
        let board = ScoreBoard::new(policy.clone())
            .map_err(|e| MasterError::Invalid(format!("zone '{zone_id}' policy invalid: {e}")))?;
        let ledger = TrustLedger::new(&policy)
            .map_err(|e| MasterError::Invalid(format!("zone '{zone_id}' policy invalid: {e}")))?;
        self.zones()
            .entry(zone_id.to_owned())
            .or_insert(ZoneRuntime {
                policy,
                board,
                ledger,
                seeded: HashSet::new(),
                dirty: HashSet::new(),
                reporters: HashMap::new(),
                seen_signals: HashMap::new(),
                active_clients: None,
            });
        Ok(())
    }

    /// Fuehrt `f` mit dem Laufzeitzustand der Zone aus (Zone wird bei Bedarf geladen).
    pub(crate) async fn with_zone<R>(
        &self,
        zone_id: &str,
        f: impl FnOnce(&mut ZoneRuntime) -> R,
    ) -> Result<R, MasterError> {
        self.ensure_zone(zone_id).await?;
        let mut zones = self.zones();
        let rt = zones
            .get_mut(zone_id)
            .ok_or_else(|| MasterError::Invalid("zone runtime missing".into()))?;
        Ok(f(rt))
    }

    /// Policy der Zone.
    pub async fn zone_policy(&self, zone_id: &str) -> Result<ZonePolicy, MasterError> {
        self.with_zone(zone_id, |z| z.policy.clone()).await
    }

    /// Zahl der Clients (Art `client`) im Status `active` (kurz gecacht).
    pub(crate) async fn active_clients(&self, zone_id: &str) -> Result<u32, MasterError> {
        let now = self.now();
        let cached = self
            .with_zone(zone_id, |z| z.active_clients)
            .await?
            .filter(|(_, at)| now >= *at && now - *at < ACTIVE_CLIENTS_TTL_MS);
        if let Some((n, _)) = cached {
            return Ok(n);
        }
        let n = self
            .store
            .list_clients(zone_id)
            .await?
            .iter()
            .filter(|c| c.kind == ClientKind::Client && c.status == ClientStatus::Active)
            .count();
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        self.with_zone(zone_id, |z| z.active_clients = Some((n, now)))
            .await?;
        Ok(n)
    }

    /// Verwirft den Cache der aktiven Clients (nach Statusaenderungen).
    pub fn invalidate_active_clients(&self, zone_id: &str) {
        if let Some(z) = self.zones().get_mut(zone_id) {
            z.active_clients = None;
        }
    }

    /// Master-globaler Dry-Run.
    pub async fn master_dry_run(&self) -> Result<DryRunState, MasterError> {
        Ok(match self.store.get_state(STATE_DRY_RUN_MASTER).await? {
            Some(text) => serde_json::from_str(&text)
                .map_err(|_| MasterError::Invalid("stored master dry-run corrupt".into()))?,
            None => DryRunState::default(),
        })
    }

    /// Baut die (unsignierte) Steuerinformation fuer einen Teilnehmer.
    pub async fn build_control(
        &self,
        zone_id: &str,
        kind: ClientKind,
        client_id: &str,
    ) -> Result<ControlInfo, MasterError> {
        let now = self.now();
        let zone = self
            .store
            .get_zone(zone_id)
            .await?
            .ok_or_else(|| MasterError::Invalid("zone missing".into()))?;
        let client = self
            .store
            .get_client(zone_id, client_id)
            .await?
            .ok_or_else(|| MasterError::Invalid("client missing".into()))?;
        let master = self.master_dry_run().await?;
        let setting = |enabled: bool, until: Option<Millis>| DryRunSetting {
            enabled,
            until_ms: if enabled { until } else { None },
        };
        let target = match kind {
            ClientKind::Client => target_dry_run::Target::ClientId(client_id.to_owned()),
            ClientKind::Bouncer => target_dry_run::Target::BouncerId(client_id.to_owned()),
        };
        Ok(ControlInfo {
            zone_id: zone_id.to_owned(),
            // Monoton, solange die Uhr nicht rueckwaerts springt.
            version: u64::try_from(now).unwrap_or(0),
            valid_until_ms: self.valid_until(now),
            master_time_ms: now,
            master_dry_run: Some(master.into()),
            zone_dry_run: Some(setting(zone.dry_run, zone.dry_run_until)),
            target_dry_run: Some(TargetDryRun {
                target: Some(target),
                setting: Some(setting(client.dry_run, client.dry_run_until)),
            }),
        })
    }

    /// Baut den Snapshot der Zone. Liefert zusaetzlich die Zahl weggelassener Eintraege.
    pub async fn build_snapshot(
        &self,
        zone_id: &str,
    ) -> Result<(BlocklistSnapshot, usize), MasterError> {
        let now = self.now();
        // Read version and allowlist under the same read lock: a change completes entirely
        // before or after this read, never in between.
        let _allow_guard = self.allowlist_lock.read().await;
        let snap = self.store.snapshot(zone_id, now).await?;
        let allowlist = crate::service::zone_allowlist(&self.allow(), zone_id);
        let mut decisions = snap.decisions;
        let total = decisions.len();
        let max_len = DEFAULT_MAX_PAYLOAD_BYTES - 1024;
        // Obere Schaetzung der kodierten Groesse (Feld-Header + Laenge je Eintrag).
        let oversized = |d: &[DecisionBody]| {
            d.iter()
                .map(|x| prost::Message::encoded_len(x) + 6)
                .sum::<usize>()
                + 256
                > max_len
        };
        if decisions.len() > self.cfg.snapshot_max_entries || oversized(&decisions) {
            // Allow-Eintraege zuerst (sie schuetzen), dann hoechste Scores.
            let allow = i32::from(swarmblock_proto::v1::Action::Allow);
            decisions.sort_by(|a, b| {
                (b.action == allow)
                    .cmp(&(a.action == allow))
                    .then(b.score.total_cmp(&a.score))
                    .then(b.expires_at_ms.cmp(&a.expires_at_ms))
                    .then_with(|| a.decision_id.cmp(&b.decision_id))
            });
            decisions.truncate(self.cfg.snapshot_max_entries);
            while !decisions.is_empty() && oversized(&decisions) {
                decisions.truncate(decisions.len() - decisions.len() / 10 - 1);
            }
            decisions.sort_by_key(|d| d.version);
        }
        let omitted = total - decisions.len();
        Ok((
            BlocklistSnapshot {
                zone_id: zone_id.to_owned(),
                version: snap.version,
                valid_until_ms: self.valid_until(now),
                master_time_ms: now,
                decisions,
                allowlist,
            },
            omitted,
        ))
    }

    /// Standard-Grenze fuer eingehende Nachrichten (Payload) in Bytes.
    #[must_use]
    pub fn max_message_len(&self) -> usize {
        self.cfg.max_push_bytes.saturating_add(16 * 1024)
    }
}

#[cfg(test)]
mod infra_hit_tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn configured_and_resolved_hits_are_told_apart() {
        let configured = [net("46.44.0.0/16"), net("203.0.113.7/32")];
        let resolved = [net("198.51.100.4/32")];
        let kind = |n: &str| classify_infra_hit(&net(n), &configured, &resolved);
        // Adresse eines DNS-aufgeloesten Peer-Endpunkts: verwerfen, aber kein Trust-Abzug.
        assert_eq!(kind("198.51.100.4/32"), Some(InfraKind::Resolved));
        // Admin-Netz und IP-Literal: wie bisher bestrafen.
        assert_eq!(kind("46.44.1.1/32"), Some(InfraKind::Configured));
        assert_eq!(kind("203.0.113.0/24"), Some(InfraKind::Configured));
        assert_eq!(kind("192.0.2.1/32"), None);
    }

    #[test]
    fn configured_wins_when_both_sets_overlap() {
        let configured = [net("198.51.100.0/24")];
        let resolved = [net("198.51.100.4/32")];
        assert_eq!(
            classify_infra_hit(&net("198.51.100.4/32"), &configured, &resolved),
            Some(InfraKind::Configured)
        );
    }
}

#[cfg(test)]
mod never_block_tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn default_config_adds_no_wildcard_admin_network() {
        let cfg = MasterConfig::for_tests("m1", std::env::temp_dir().join("swb-unit-default"));
        let nets = admin_protected_nets(&cfg).unwrap();
        assert!(!nets.is_empty(), "loopback is kept");
        assert!(nets.iter().all(|n| n.prefix_len() > 0));
        let public = ip("8.8.8.8");
        assert!(!nets.iter().any(|n| n.contains(&public)));
    }

    #[test]
    fn explicit_wildcard_is_skipped_but_explicit_network_counts() {
        let mut cfg = MasterConfig::for_tests("m1", std::env::temp_dir().join("swb-unit-wild"));
        cfg.admin_allowed_networks = vec!["0.0.0.0/0".into(), "::/0".into(), "46.44.0.0/16".into()];
        let nets = admin_protected_nets(&cfg).unwrap();
        assert!(nets.iter().all(|n| n.prefix_len() > 0));
        assert!(nets.contains(&"46.44.0.0/16".parse().unwrap()));
        assert!(!nets.iter().any(|n| n.contains(&ip("8.8.8.8"))));
    }

    #[test]
    fn admin_network_wider_than_floor_is_skipped() {
        let mut cfg = MasterConfig::for_tests("m1", std::env::temp_dir().join("swb-unit-floor"));
        cfg.admin_allowed_networks = vec![
            "10.0.0.0/8".into(),
            "0.0.0.0/1".into(),
            "46.44.0.0/16".into(),
            "2001:db8::/16".into(),
            "2001:db8:1::/48".into(),
        ];
        let nets = admin_protected_nets(&cfg).unwrap();
        assert!(!nets.contains(&"10.0.0.0/8".parse().unwrap()));
        assert!(!nets.iter().any(|n| n.contains(&ip("8.8.8.8"))));
        assert!(!nets.iter().any(|n| n.contains(&ip("10.1.2.3"))));
        assert!(nets.contains(&"46.44.0.0/16".parse().unwrap()));
        // IPv6: alles breiter als /32 wird verworfen, /48 bleibt.
        assert!(!nets
            .iter()
            .any(|n| matches!(n, IpNet::V6(_)) && n.prefix_len() < 32));
        assert!(nets.contains(&"2001:db8:1::/48".parse().unwrap()));
    }

    #[test]
    fn peer_addr_filter_drops_unsuitable_and_dedups() {
        let input = [
            "46.1.1.1",
            "127.0.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "169.254.1.1",
            "255.255.255.255",
            "::1",
            "::",
            "ff02::1",
            "fe80::1",
            "::ffff:46.1.1.1",
            "2001:db8::1",
        ]
        .map(ip);
        let f = filter_peer_addrs(input);
        assert_eq!(f.ips, vec![ip("46.1.1.1"), ip("2001:db8::1")]);
        assert_eq!(f.rejected, 9);
        assert_eq!(f.truncated, 0);
    }

    #[test]
    fn peer_addr_filter_caps_the_list() {
        let input = (1..=20u8).map(|i| IpAddr::from([46, 1, 1, i]));
        let f = filter_peer_addrs(input);
        assert_eq!(f.ips.len(), MAX_PEER_ADDRS_PER_ENDPOINT);
        assert_eq!(f.truncated, 20 - MAX_PEER_ADDRS_PER_ENDPOINT);
        assert_eq!(f.ips[0], ip("46.1.1.1"));
        assert_eq!(f.rejected, 0);
    }

    #[test]
    fn peer_refresh_runs_do_not_overlap() {
        let flag = Arc::new(AtomicBool::new(false));
        let first = begin_peer_refresh(&flag);
        assert!(first.is_some());
        assert!(begin_peer_refresh(&flag).is_none());
        drop(first);
        assert!(begin_peer_refresh(&flag).is_some());
    }

    #[test]
    fn overflow_drops_new_keys_but_keeps_known_ones() {
        let mut map = HashMap::new();
        let key = |c: &str| ("z".to_owned(), c.to_owned());
        assert_eq!(
            insert_client_ip(&mut map, 2, key("a"), ip("46.1.1.1")),
            ClientIpInsert::Changed
        );
        assert_eq!(
            insert_client_ip(&mut map, 2, key("b"), ip("46.1.1.2")),
            ClientIpInsert::Changed
        );
        assert_eq!(
            insert_client_ip(&mut map, 2, key("c"), ip("46.1.1.3")),
            ClientIpInsert::Dropped
        );
        assert!(!map.contains_key(&key("c")));
        // Bekannter Client bleibt aktualisierbar.
        assert_eq!(
            insert_client_ip(&mut map, 2, key("a"), ip("46.1.1.1")),
            ClientIpInsert::Unchanged
        );
        assert_eq!(
            insert_client_ip(&mut map, 2, key("a"), ip("46.1.1.9")),
            ClientIpInsert::Changed
        );
    }

    #[test]
    fn overflow_report_is_due_once_per_minute_and_only_with_drops() {
        let mut st = ClientIpOverflow::default();
        assert!(!st.report_due(0), "nothing dropped");
        st.dropped = 1;
        assert!(st.report_due(0), "first report is due");
        st.dropped = 0;
        st.last_report = Some(0);
        st.dropped = 1;
        assert!(!st.report_due(30_000), "throttled within a minute");
        assert!(st.report_due(60_000), "due after a minute");
    }

    #[test]
    fn endpoints_split_into_host_and_port() {
        assert_eq!(
            split_host_port("peer.example.com:7445"),
            Some(("peer.example.com", 7445))
        );
        assert_eq!(
            split_host_port("[2001:db8::1]:7445"),
            Some(("2001:db8::1", 7445))
        );
        assert_eq!(split_host_port("192.0.2.1:7445"), Some(("192.0.2.1", 7445)));
        assert_eq!(split_host_port("nohostport"), None);
        assert_eq!(split_host_port(":7445"), None);
    }
}
