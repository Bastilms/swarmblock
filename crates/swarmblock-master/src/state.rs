//! Gemeinsamer Laufzeitzustand des Masters: Store, Identitaet, Bus, Sessions,
//! Allowlists, Limiter und die Bewertungszustaende je Zone.
//!
//! Die fachlichen Teile liegen in `signals` (Signalverarbeitung/Decisions),
//! `service` (gRPC), `admin` (Verwaltungsfunktionen) und `jobs`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard};

use governor::clock::DefaultClock;
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use swarmblock_core::blocklist::{DecisionLimits, DEFAULT_MAX_PAYLOAD_BYTES};
use swarmblock_core::scoring::{ClientInfo, ScoreBoard, TrustLedger, ZonePolicy};
use swarmblock_proto::v1::{
    target_dry_run, BlocklistSnapshot, ControlInfo, DecisionBody, DryRunSetting, TargetDryRun,
};
use tokio::sync::{watch, Mutex as AsyncMutex};

use crate::allowlist::Allowlists;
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
    pub(crate) client_ips: Mutex<HashMap<(String, String), IpAddr>>,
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
            client_ips: Mutex::new(HashMap::new()),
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
    pub fn note_client_ip(&self, zone_id: &str, client_id: &str, ip: IpAddr) -> bool {
        let mut map = self.client_ips();
        let key = (zone_id.to_owned(), client_id.to_owned());
        if map.len() >= MAX_CLIENT_IPS && !map.contains_key(&key) {
            return false;
        }
        let ip = swarmblock_core::net::normalize_ip(ip);
        map.insert(key, ip) != Some(ip)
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
            let nets = crate::allowlist::parse_entries(&entries).map_err(MasterError::Invalid)?;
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
        let snap = self.store.snapshot(zone_id, now).await?;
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
