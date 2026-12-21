//! Laufzeitzustand des Peerings: Peer-Abbild, Sessions (je Peer genau eine,
//! die neueste gewinnt), ausgehende Kanaele, Zaehler und Audit-Drosselung.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use swarmblock_core::crypto::{HybridKeyPair, HybridPublicKey};
use swarmblock_proto::v1::Signed;
use tokio::sync::{mpsc, Mutex as AsyncMutex, Notify};

use super::abuse::AbuseCounter;
use super::aggregate::AggregateStore;
use super::community::{CommunityDirectory, DirectoryCache};
use super::directory::{CompositeDirectory, DirectoryEntry, KeyDirectory, PeerTableDirectory};
use super::quorum::Quorum;
use super::registry::PeerRegistry;
use crate::clock::Clock;
use crate::config::{CommunityConfig, ConfigError, MasterConfig, PeerConfig};
use crate::sessions::{SessionGuard, SessionRegistry};
use crate::store::{AuditLog, Millis, NewAuditEvent};

/// Gemerkte `decision_id`s automatischer Disputes (Menge und Reihenfolge).
type AutoDisputed = (HashSet<Vec<u8>>, VecDeque<Vec<u8>>);

/// Puffer der ausgehenden Nachrichten je Session.
const OUTBOUND_BUFFER: usize = 16;
/// Hoechstzahl getrackter Audit-Drosselschluessel.
const MAX_AUDIT_KEYS: usize = 10_000;

/// Zaehler eines Peers (zusaetzlich zu den Prometheus-Metriken; fuer Tests und Anzeige).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerStats {
    /// Akzeptierte (geprueft und abgelegte) Nachrichten.
    pub received: u64,
    /// Gesendete Nachrichten.
    pub sent: u64,
    /// Verworfene Nachrichten nach Grund.
    pub dropped: BTreeMap<&'static str, u64>,
    /// Sequenz-/Fensterfehler (Replay, abgelaufen, zu frueh).
    pub sequence_errors: u64,
    /// Bewertete eingehende Decisions nach Ergebnis (`applied`, `observed`,
    /// `pending`, `duplicate` oder Ablehnungsgrund).
    pub decisions: BTreeMap<&'static str, u64>,
}

impl PeerStats {
    /// Summe aller verworfenen Nachrichten.
    #[must_use]
    pub fn dropped_total(&self) -> u64 {
        self.dropped.values().sum()
    }
}

/// Gepinnter Community-Schluessel einer Verbindung zu einem Access-Master (Verzeichnis-Pin,
/// aus der Tabelle `access_links`).
#[derive(Debug, Clone)]
pub struct CommunityPin {
    /// Master-ID des Community-Masters (Aussteller des Verzeichnisses).
    pub master_id: String,
    /// Gepinnter hybrider Public Key.
    pub key: HybridPublicKey,
}

/// Verzeichnis-Pins je Access-Peer (Schluessel: Peer-ID des Access-Masters).
#[derive(Debug, Default)]
pub struct CommunityPins {
    inner: RwLock<HashMap<String, CommunityPin>>,
}

impl CommunityPins {
    /// Ersetzt alle Pins.
    pub fn replace(&self, pins: HashMap<String, CommunityPin>) {
        *self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = pins;
    }

    /// Pin der Verbindung zum Access-Peer `peer_id`.
    #[must_use]
    pub fn get(&self, peer_id: &str) -> Option<CommunityPin> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer_id)
            .cloned()
    }

    /// Alle Pins `(Access-Peer-ID, Pin)`, nach Peer-ID sortiert.
    #[must_use]
    pub fn all(&self) -> Vec<(String, CommunityPin)> {
        let mut v: Vec<_> = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }

    /// Ist `master_id` ein ueber einen aktivierten Access-Peer gepinnter Community-Master?
    #[must_use]
    pub fn is_issuer(&self, master_id: &str, registry: &PeerRegistry) -> bool {
        self.all().iter().any(|(peer, pin)| {
            pin.master_id == master_id
                && registry
                    .get(peer)
                    .is_some_and(|p| p.enabled && p.role == crate::store::PeerRole::Access)
        })
    }
}

/// Aufloesung des gepinnten Community-Schluessels selbst (Ursprung durchgereichter
/// Community-Vorschlaege am kleinen Master).
pub struct PinDirectory {
    pins: Arc<CommunityPins>,
    registry: Arc<PeerRegistry>,
}

impl KeyDirectory for PinDirectory {
    fn resolve(&self, key_id: &swarmblock_core::crypto::KeyId) -> Option<DirectoryEntry> {
        self.pins
            .all()
            .into_iter()
            .find(|(peer, pin)| {
                pin.key.key_id() == *key_id
                    && self
                        .registry
                        .get(peer)
                        .is_some_and(|p| p.enabled && p.role == crate::store::PeerRole::Access)
            })
            .map(|(_, pin)| DirectoryEntry {
                public_key: pin.key,
                master_id: pin.master_id,
                operator_id: None,
            })
    }

    fn operator_of(&self, _master_id: &str) -> Option<String> {
        None
    }
}

pub(super) struct OutboundEntry {
    pub id: u64,
    pub tx: Arc<AsyncMutex<mpsc::Sender<Signed>>>,
}

/// Gemeinsamer Zustand des Peerings (Teil von `MasterState`).
pub struct PeerHub {
    /// Einstellungen.
    pub cfg: PeerConfig,
    /// Eigene Master-ID.
    pub master_id: String,
    /// Community-Rolle (`[community]`).
    pub community: CommunityConfig,
    /// Peer-Tabelle im Speicher.
    pub registry: Arc<PeerRegistry>,
    /// Aktive Sessions (Schluessel: leere Zone, Peer-ID).
    pub sessions: SessionRegistry,
    pub(super) signing_key: Arc<HybridKeyPair>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) outbound: Mutex<HashMap<String, OutboundEntry>>,
    stats: Mutex<HashMap<String, PeerStats>>,
    audit_last: Mutex<HashMap<(String, String), Millis>>,
    penalty_last: Mutex<HashMap<String, Millis>>,
    /// Missbrauchszaehler je Peer (ungueltige Nachrichten, Trennung, Sperrzeit).
    pub(super) abuse: Mutex<HashMap<String, AbuseCounter>>,
    next_session: AtomicU64,
    quorum: Mutex<Quorum>,
    sent: Mutex<HashMap<String, HashSet<String>>>,
    aggregates: Mutex<AggregateStore>,
    aggregate_sent: Mutex<HashMap<String, Millis>>,
    pub(crate) directories: Arc<DirectoryCache>,
    /// Verzeichnis-Pins der Verbindungen zu Access-Mastern (kleiner Master).
    pub pins: Arc<CommunityPins>,
    /// Kandidaten-Beitraege der Community (Unabhaengigkeits-Quorum `k_c`).
    community_quorum: Mutex<Quorum>,
    /// Zeitpunkte der Disputes je `operator_id` (Rate-Limit).
    dispute_times: Mutex<HashMap<String, VecDeque<Millis>>>,
    /// Serialisiert Entstehung, Hochstufung, Dispute und Zurueckziehen von
    /// Community-Decisions.
    pub(crate) community_lock: AsyncMutex<()>,
    /// Community-Allowlist: eingebaute Liste reservierter/privater Netze plus
    /// `[community] allowlist` und `allowlist_file` (periodisch neu geladen). Adressen
    /// daraus werden nie zu Community-Decisions. Die API-gepflegte globale Allowlist
    /// des Masters gilt zusaetzlich (siehe `MasterState::community_protected`).
    community_allow: RwLock<crate::allowlist::AllowSet>,
    /// Zeitpunkt des letzten (Versuchs eines) Neuladens der Community-Allowlist.
    community_allow_loaded: AtomicI64,
    /// `decision_id`s, fuer die schon ein automatischer Dispute gesendet wurde.
    auto_disputed: Mutex<AutoDisputed>,
    forward_wakeup: Notify,
}

impl std::fmt::Debug for PeerHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerHub")
            .field("master_id", &self.master_id)
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Eine laufende Peer-Session. Beim Drop wird sie abgemeldet.
pub struct PeerSession {
    hub: Arc<PeerHub>,
    /// Peer-ID.
    pub peer_id: String,
    id: u64,
    /// Abbruchsignal.
    pub guard: SessionGuard,
}

impl PeerSession {
    /// Laufende Nummer der Session (je Hub eindeutig); erlaubt, nur Eigenes aufzuraeumen,
    /// wenn eine neuere Session desselben Peers schon registriert ist.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for PeerSession {
    fn drop(&mut self) {
        let mut map = lock(&self.hub.outbound);
        if map.get(&self.peer_id).is_some_and(|e| e.id == self.id) {
            map.remove(&self.peer_id);
            crate::metrics::peer_connected(&self.peer_id, false);
        }
    }
}

impl PeerHub {
    /// Neuer Zustand.
    #[must_use]
    pub fn new(cfg: &MasterConfig, signing_key: Arc<HybridKeyPair>, clock: Arc<dyn Clock>) -> Self {
        Self {
            cfg: cfg.peer.clone(),
            master_id: cfg.master_id.clone(),
            community: cfg.community.clone(),
            registry: Arc::new(PeerRegistry::default()),
            sessions: SessionRegistry::new(),
            signing_key,
            clock,
            outbound: Mutex::new(HashMap::new()),
            stats: Mutex::new(HashMap::new()),
            audit_last: Mutex::new(HashMap::new()),
            penalty_last: Mutex::new(HashMap::new()),
            abuse: Mutex::new(HashMap::new()),
            next_session: AtomicU64::new(1),
            quorum: Mutex::new(Quorum::default()),
            sent: Mutex::new(HashMap::new()),
            aggregates: Mutex::new(AggregateStore::default()),
            aggregate_sent: Mutex::new(HashMap::new()),
            directories: Arc::new(DirectoryCache::default()),
            pins: Arc::new(CommunityPins::default()),
            community_quorum: Mutex::new(Quorum::default()),
            dispute_times: Mutex::new(HashMap::new()),
            community_lock: AsyncMutex::new(()),
            community_allow: RwLock::new(crate::allowlist::builtin()),
            community_allow_loaded: AtomicI64::new(0),
            auto_disputed: Mutex::new((HashSet::new(), VecDeque::new())),
            forward_wakeup: Notify::new(),
        }
    }

    /// Schluesselverzeichnis fuer die Herkunftspruefung: lokale Pins zuerst, danach
    /// das Verzeichnis des Upstream-Community-Masters.
    #[must_use]
    pub fn key_directory(&self) -> Arc<dyn KeyDirectory> {
        Arc::new(CompositeDirectory::new(vec![
            Arc::new(PeerTableDirectory::new(self.registry.clone())),
            Arc::new(CommunityDirectory::new(
                self.registry.clone(),
                self.directories.clone(),
                self.pins.clone(),
                self.clock.clone(),
                self.master_id.clone(),
            )),
            Arc::new(PinDirectory {
                pins: self.pins.clone(),
                registry: self.registry.clone(),
            }),
        ]))
    }

    /// Aktuelle Zeit.
    #[must_use]
    pub fn now(&self) -> Millis {
        self.clock.now_millis()
    }

    /// Baut die Community-Allowlist neu aus der eingebauten Liste, `[community]
    /// allowlist` und `allowlist_file`. Bei einem Fehler (z. B. nicht lesbare Datei)
    /// bleibt der bisherige Stand erhalten. Liefert die Zahl der Eintraege.
    ///
    /// # Errors
    /// Ungueltiger Eintrag oder nicht lesbare Datei.
    pub fn reload_community_allow(&self) -> Result<usize, ConfigError> {
        self.community_allow_loaded
            .store(self.now(), Ordering::Relaxed);
        let mut set = crate::allowlist::builtin();
        for net in self.community.allowlist_nets()? {
            set.insert(net);
        }
        let count = set.nets().len();
        *self
            .community_allow
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = set;
        Ok(count)
    }

    /// Ist das Neuladen der Community-Allowlist faellig (Abstand `interval_ms`)?
    pub(crate) fn community_allow_reload_due(&self, interval_ms: Millis) -> bool {
        self.now()
            .saturating_sub(self.community_allow_loaded.load(Ordering::Relaxed))
            >= interval_ms
    }

    /// Ueberlappt `net` mit der Community-Allowlist dieses Hubs (ohne die globale
    /// Master-Allowlist)?
    pub(crate) fn community_allow_overlaps(&self, net: &ipnet::IpNet) -> bool {
        self.community_allow
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .overlaps(net)
    }

    /// Merkt, dass fuer `decision_id` ein automatischer Dispute gesendet wird; `false`,
    /// wenn das schon geschehen ist (je Decision hoechstens einmal, nicht je Zone).
    pub(crate) fn auto_dispute_once(&self, decision_id: &[u8]) -> bool {
        let mut guard = lock(&self.auto_disputed);
        let (set, order) = &mut *guard;
        if set.contains(decision_id) {
            return false;
        }
        while order.len() >= MAX_AUDIT_KEYS {
            if let Some(old) = order.pop_front() {
                set.remove(&old);
            }
        }
        set.insert(decision_id.to_vec());
        order.push_back(decision_id.to_vec());
        true
    }

    /// Nimmt den zuletzt gezaehlten Dispute-Versuch des Betreibers zurueck (ein
    /// Duplikat verbraucht das Rate-Limit nicht).
    pub(crate) fn dispute_refund(&self, operator: &str) {
        if let Some(q) = lock(&self.dispute_times).get_mut(operator) {
            q.pop_back();
        }
    }

    /// Meldet eine Session an. Eine bereits bestehende Session desselben Peers
    /// wird beendet (die neueste gewinnt; je Peer gibt es hoechstens einen Stream).
    /// Liefert die Session und den Empfaenger der ausgehenden Nachrichten.
    pub fn open_session(self: &Arc<Self>, peer_id: &str) -> (PeerSession, mpsc::Receiver<Signed>) {
        self.sessions.terminate("", peer_id);
        let guard = self.sessions.register("", peer_id);
        let id = self.next_session.fetch_add(1, Ordering::Relaxed);
        // Neue Session: Der Peer hat moeglicherweise Nachrichten verpasst; die
        // ausgehenden Decisions werden beim naechsten Abgleich erneut gesendet.
        lock(&self.sent).remove(peer_id);
        self.forward_wakeup.notify_one();
        let (tx, rx) = mpsc::channel(OUTBOUND_BUFFER);
        lock(&self.outbound).insert(
            peer_id.to_owned(),
            OutboundEntry {
                id,
                tx: Arc::new(AsyncMutex::new(tx)),
            },
        );
        crate::metrics::peer_connected(peer_id, true);
        (
            PeerSession {
                hub: self.clone(),
                peer_id: peer_id.to_owned(),
                id,
                guard,
            },
            rx,
        )
    }

    /// Beendet alle Sessions eines Peers (Deaktivierung, Entfernung, Aenderung).
    pub fn terminate(&self, peer_id: &str) -> usize {
        self.sessions.terminate("", peer_id)
    }

    /// Ist eine Session des Peers aktiv?
    #[must_use]
    pub fn is_connected(&self, peer_id: &str) -> bool {
        lock(&self.outbound).contains_key(peer_id)
    }

    /// Anzahl aktiver Streams des Peers (soll 0 oder 1 sein).
    #[must_use]
    pub fn session_count(&self, peer_id: &str) -> usize {
        self.sessions.active("", peer_id)
    }

    /// Zaehler eines Peers.
    #[must_use]
    pub fn stats(&self, peer_id: &str) -> PeerStats {
        lock(&self.stats).get(peer_id).cloned().unwrap_or_default()
    }

    fn with_stats(&self, peer_id: &str, f: impl FnOnce(&mut PeerStats)) {
        let mut map = lock(&self.stats);
        if map.len() >= MAX_AUDIT_KEYS && !map.contains_key(peer_id) {
            return;
        }
        f(map.entry(peer_id.to_owned()).or_default());
    }

    pub(super) fn count_received(&self, peer_id: &str) {
        self.with_stats(peer_id, |s| s.received += 1);
        crate::metrics::peer_message_received(peer_id);
    }

    pub(super) fn count_sent(&self, peer_id: &str) {
        self.with_stats(peer_id, |s| s.sent += 1);
        crate::metrics::peer_message_sent(peer_id);
    }

    pub(super) fn count_sequence_error(&self, peer_id: &str) {
        self.with_stats(peer_id, |s| s.sequence_errors += 1);
        crate::metrics::peer_sequence_error(peer_id);
    }

    /// Zaehlt das Ergebnis der Bewertung einer eingehenden Decision.
    pub(crate) fn count_decision(&self, peer_id: &str, result: &'static str) {
        self.with_stats(peer_id, |s| *s.decisions.entry(result).or_default() += 1);
        crate::metrics::peer_decision_received(peer_id, result);
        if result == "invalid" {
            self.count_invalid(peer_id);
        }
    }

    pub(crate) fn quorum(&self) -> MutexGuard<'_, Quorum> {
        lock(&self.quorum)
    }

    pub(crate) fn community_quorum(&self) -> MutexGuard<'_, Quorum> {
        lock(&self.community_quorum)
    }

    /// Erlaubt hoechstens `max_per_hour` Disputes je `operator_id` und Stunde
    /// (jeder Versuch zaehlt). `true`, wenn der Versuch zulaessig ist.
    pub(crate) fn dispute_allowed(&self, operator: &str, max_per_hour: u32) -> bool {
        const HOUR_MS: Millis = 3_600_000;
        let now = self.now();
        let mut map = lock(&self.dispute_times);
        if map.len() >= MAX_AUDIT_KEYS && !map.contains_key(operator) {
            map.retain(|_, q| q.back().is_some_and(|at| now.saturating_sub(*at) < HOUR_MS));
            if map.len() >= MAX_AUDIT_KEYS {
                return false;
            }
        }
        let q = map.entry(operator.to_owned()).or_default();
        while q
            .front()
            .is_some_and(|at| now.saturating_sub(*at) >= HOUR_MS)
        {
            q.pop_front();
        }
        if q.len() >= usize::try_from(max_per_hour).unwrap_or(usize::MAX) {
            return false;
        }
        q.push_back(now);
        true
    }

    pub(crate) fn aggregates(&self) -> MutexGuard<'_, AggregateStore> {
        lock(&self.aggregates)
    }

    /// Darf an `peer_id` jetzt ein Aggregat-Batch gesendet werden (Abstand
    /// `aggregate_send_interval`)? Merkt den Zeitpunkt bei `true`.
    pub(crate) fn aggregate_send_due(&self, peer_id: &str) -> bool {
        let now = self.now();
        let interval =
            i64::try_from(self.cfg.aggregate_send_interval.as_millis()).unwrap_or(i64::MAX);
        let mut map = lock(&self.aggregate_sent);
        if map.len() >= MAX_AUDIT_KEYS && !map.contains_key(peer_id) {
            return false;
        }
        if map
            .get(peer_id)
            .is_some_and(|at| now.saturating_sub(*at) < interval)
        {
            return false;
        }
        map.insert(peer_id.to_owned(), now);
        true
    }

    /// Merkt, dass `key` an `peer_id` gesendet wurde; `false`, wenn schon geschehen.
    pub(crate) fn mark_sent(&self, peer_id: &str, key: String) -> bool {
        let mut map = lock(&self.sent);
        if map.len() >= MAX_AUDIT_KEYS && !map.contains_key(peer_id) {
            return true;
        }
        map.entry(peer_id.to_owned()).or_default().insert(key)
    }

    /// Vergisst eine fehlgeschlagene Sendung (wird beim naechsten Abgleich wiederholt).
    pub(crate) fn unmark_sent(&self, peer_id: &str, key: &str) {
        if let Some(set) = lock(&self.sent).get_mut(peer_id) {
            set.remove(key);
        }
    }

    /// Behaelt nur die gesendet-Marken, die `keep` zulaesst.
    pub(crate) fn retain_sent(&self, keep: impl Fn(&str) -> bool) {
        for set in lock(&self.sent).values_mut() {
            set.retain(|k| keep(k));
        }
    }

    /// Weckt den Abgleich ausgehender Decisions.
    pub fn request_forward(&self) {
        self.forward_wakeup.notify_one();
    }

    /// Wartet auf eine Weckanforderung des Abgleichs ausgehender Decisions.
    pub async fn forward_requested(&self) {
        self.forward_wakeup.notified().await;
    }

    /// Schreibt einen gedrosselten Alarm-Audit-Eintrag (`action` = `key`).
    pub(crate) async fn alarm<A: AuditLog + ?Sized>(
        &self,
        store: &A,
        peer_id: &str,
        key: &'static str,
        details: serde_json::Value,
    ) {
        self.alarm_for(store, peer_id, key, "", details).await;
    }

    /// Wie [`Self::alarm`], die Drosselung gilt aber je Peer, Schluessel und `reason`.
    pub(crate) async fn alarm_for<A: AuditLog + ?Sized>(
        &self,
        store: &A,
        peer_id: &str,
        key: &'static str,
        reason: &str,
        details: serde_json::Value,
    ) {
        let now = self.now();
        let throttle = i64::try_from(self.cfg.audit_throttle.as_millis()).unwrap_or(i64::MAX);
        {
            let mut last = lock(&self.audit_last);
            if last.len() >= MAX_AUDIT_KEYS {
                last.retain(|_, at| now.saturating_sub(*at) < throttle);
            }
            let k = (peer_id.to_owned(), format!("{key}/{reason}"));
            if last
                .get(&k)
                .is_some_and(|at| now.saturating_sub(*at) < throttle)
                || last.len() >= MAX_AUDIT_KEYS
            {
                return;
            }
            last.insert(k, now);
        }
        if key == "trust_adjusted" {
            tracing::info!(peer = peer_id, reason, "peer trust adjusted");
        } else {
            tracing::error!(
                peer = peer_id,
                alarm = key,
                reason,
                "ALARM: peer decision source"
            );
        }
        let ev = NewAuditEvent {
            at: now,
            actor: "system".into(),
            action: format!("peer.{key}"),
            target: Some(peer_id.to_owned()),
            details,
        };
        if let Err(e) = store.append(&ev).await {
            tracing::error!(error = %e, "audit write failed");
        }
    }

    /// Erlaubt hoechstens einen Trust-Abzug je Peer und `peer.trust_penalty_interval`
    /// (fuer Abzuege wegen eingehender, lokal verworfener Decisions). `true`, wenn
    /// der Abzug jetzt erfolgen darf.
    pub(crate) fn allow_trust_penalty(&self, peer_id: &str) -> bool {
        let now = self.now();
        let interval =
            i64::try_from(self.cfg.trust_penalty_interval.as_millis()).unwrap_or(i64::MAX);
        let mut last = lock(&self.penalty_last);
        if last.len() >= MAX_AUDIT_KEYS {
            last.retain(|_, at| now.saturating_sub(*at) < interval);
        }
        if last
            .get(peer_id)
            .is_some_and(|at| now.saturating_sub(*at) < interval)
        {
            return false;
        }
        if last.len() >= MAX_AUDIT_KEYS {
            return false;
        }
        last.insert(peer_id.to_owned(), now);
        true
    }

    /// Zaehlt eine verworfene Nachricht und schreibt (gedrosselt) einen Audit-Eintrag.
    pub(super) async fn dropped<A: AuditLog + ?Sized>(
        &self,
        store: &A,
        peer_id: &str,
        reason: &'static str,
    ) {
        self.with_stats(peer_id, |s| *s.dropped.entry(reason).or_default() += 1);
        crate::metrics::peer_message_dropped(peer_id, reason);
        let now = self.now();
        let throttle = i64::try_from(self.cfg.audit_throttle.as_millis()).unwrap_or(i64::MAX);
        {
            let mut last = lock(&self.audit_last);
            if last.len() >= MAX_AUDIT_KEYS {
                last.retain(|_, at| now.saturating_sub(*at) < throttle);
            }
            let key = (peer_id.to_owned(), reason.to_owned());
            if last
                .get(&key)
                .is_some_and(|at| now.saturating_sub(*at) < throttle)
            {
                return;
            }
            if last.len() >= MAX_AUDIT_KEYS {
                return;
            }
            last.insert(key, now);
        }
        let dropped_total = self
            .stats(peer_id)
            .dropped
            .get(reason)
            .copied()
            .unwrap_or(0);
        let ev = NewAuditEvent {
            at: now,
            actor: "system".into(),
            action: "peer.message_dropped".into(),
            target: Some(peer_id.to_owned()),
            details: serde_json::json!({ "reason": reason, "dropped_total": dropped_total }),
        };
        if let Err(e) = store.append(&ev).await {
            tracing::error!(error = %e, "audit write failed");
        }
    }
}
