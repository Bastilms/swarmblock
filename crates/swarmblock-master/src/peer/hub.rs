//! Runtime state of the peering: peer image, sessions (exactly one per peer;
//! the newest wins), outgoing channels, counters and audit throttling.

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
use crate::config::{CommunityConfig, MasterConfig, PeerConfig};
use crate::sessions::{SessionGuard, SessionRegistry};
use crate::store::{AuditLog, Millis, NewAuditEvent};

/// Remembered `decision_id`s of automatic disputes (set and order).
type AutoDisputed = (HashSet<Vec<u8>>, VecDeque<Vec<u8>>);

/// Buffer of outgoing messages per session.
const OUTBOUND_BUFFER: usize = 16;
/// Maximum number of tracked audit throttle keys.
const MAX_AUDIT_KEYS: usize = 10_000;

/// Counters of a peer (in addition to the Prometheus metrics; for tests and display).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerStats {
    /// Accepted (checked and stored) messages.
    pub received: u64,
    /// Sent messages.
    pub sent: u64,
    /// Discarded messages by reason.
    pub dropped: BTreeMap<&'static str, u64>,
    /// Sequence/window errors (replay, expired, too early).
    pub sequence_errors: u64,
    /// Evaluated incoming decisions by result (`applied`, `observed`,
    /// `pending`, `duplicate` or rejection reason).
    pub decisions: BTreeMap<&'static str, u64>,
}

impl PeerStats {
    /// Sum of all discarded messages.
    #[must_use]
    pub fn dropped_total(&self) -> u64 {
        self.dropped.values().sum()
    }
}

/// Pinned community key of a connection to an access master (directory pin,
/// from the table `access_links`).
#[derive(Debug, Clone)]
pub struct CommunityPin {
    /// Master ID of the community master (issuer of the directory).
    pub master_id: String,
    /// Pinned hybrid public key.
    pub key: HybridPublicKey,
}

/// Directory pins per access peer (key: peer ID of the access master).
#[derive(Debug, Default)]
pub struct CommunityPins {
    inner: RwLock<HashMap<String, CommunityPin>>,
}

impl CommunityPins {
    /// Replaces all pins.
    pub fn replace(&self, pins: HashMap<String, CommunityPin>) {
        *self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = pins;
    }

    /// Pin of the connection to the access peer `peer_id`.
    #[must_use]
    pub fn get(&self, peer_id: &str) -> Option<CommunityPin> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer_id)
            .cloned()
    }

    /// All pins `(access peer ID, pin)`, sorted by peer ID.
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

    /// Is `master_id` a community master pinned via an enabled access peer?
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

/// Resolution of the pinned community key itself (origin of passed-on
/// community proposals at the small master).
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

/// Shared state of the peering (part of `MasterState`).
pub struct PeerHub {
    /// Settings.
    pub cfg: PeerConfig,
    /// Own master ID.
    pub master_id: String,
    /// Community role (`[community]`).
    pub community: CommunityConfig,
    /// Peer table in memory.
    pub registry: Arc<PeerRegistry>,
    /// Active sessions (key: empty zone, peer ID).
    pub sessions: SessionRegistry,
    pub(super) signing_key: Arc<HybridKeyPair>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) outbound: Mutex<HashMap<String, OutboundEntry>>,
    stats: Mutex<HashMap<String, PeerStats>>,
    audit_last: Mutex<HashMap<(String, String), Millis>>,
    penalty_last: Mutex<HashMap<String, Millis>>,
    /// Abuse counters per peer (invalid messages, disconnect, block time).
    pub(super) abuse: Mutex<HashMap<String, AbuseCounter>>,
    next_session: AtomicU64,
    quorum: Mutex<Quorum>,
    sent: Mutex<HashMap<String, HashSet<String>>>,
    aggregates: Mutex<AggregateStore>,
    aggregate_sent: Mutex<HashMap<String, Millis>>,
    pub(crate) directories: Arc<DirectoryCache>,
    /// Directory pins of the connections to access masters (small master).
    pub pins: Arc<CommunityPins>,
    /// Candidate contributions of the community (independence quorum `k_c`).
    community_quorum: Mutex<Quorum>,
    /// Times of the manual disputes per `operator_id` (rate limit).
    dispute_times: Mutex<HashMap<String, VecDeque<Millis>>>,
    /// Times of the automatic disputes (hints) per `operator_id`. Own budget with the same
    /// limit: hints never use up the budget of manual disputes, and vice versa.
    hint_times: Mutex<HashMap<String, VecDeque<Millis>>>,
    /// Serializes creation, promotion, dispute and withdrawal of
    /// community decisions.
    pub(crate) community_lock: AsyncMutex<()>,
    /// Community allowlist: built-in list of reserved/private networks plus
    /// `[community] allowlist` and `allowlist_file` (reloaded periodically). Addresses
    /// from it never become community decisions. The API-maintained global allowlist
    /// of the master additionally applies (see `MasterState::community_protected`).
    community_allow: RwLock<crate::allowlist::AllowSet>,
    /// Time of the last (attempt at a) reload of the community allowlist.
    community_allow_loaded: AtomicI64,
    /// `decision_id`s for which an automatic dispute was already sent.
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

/// A running peer session. It is deregistered on drop.
pub struct PeerSession {
    hub: Arc<PeerHub>,
    /// Peer ID.
    pub peer_id: String,
    id: u64,
    /// Abort signal.
    pub guard: SessionGuard,
}

impl PeerSession {
    /// Running number of the session (unique per hub); allows cleaning up only
    /// one's own session when a newer session of the same peer is already registered.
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
    /// New state.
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
            hint_times: Mutex::new(HashMap::new()),
            community_lock: AsyncMutex::new(()),
            community_allow: RwLock::new(crate::allowlist::builtin()),
            community_allow_loaded: AtomicI64::new(0),
            auto_disputed: Mutex::new((HashSet::new(), VecDeque::new())),
            forward_wakeup: Notify::new(),
        }
    }

    /// Key directory for the origin check: local pins first, then
    /// the directory of the upstream community master.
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

    /// Current time.
    #[must_use]
    pub fn now(&self) -> Millis {
        self.clock.now_millis()
    }

    /// Rebuilds the community allowlist from the built-in list, `[community]
    /// allowlist`, `allowlist_file` and the adopted known services with `scope = "community"`
    /// (`services`). On an error (e.g. unreadable file) the previous state remains. Returns the
    /// number of entries.
    ///
    /// # Errors
    /// Invalid entry or unreadable file.
    pub fn reload_community_allow(
        &self,
        file: &[ipnet::IpNet],
        services: &[ipnet::IpNet],
    ) -> usize {
        self.community_allow_loaded
            .store(self.now(), Ordering::Relaxed);
        let mut set = crate::allowlist::builtin();
        for net in file.iter().chain(services) {
            set.insert(*net);
        }
        let count = set.nets().len();
        *self
            .community_allow
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = set;
        count
    }

    /// Is the reload of the community allowlist due (interval `interval_ms`)?
    pub(crate) fn community_allow_reload_due(&self, interval_ms: Millis) -> bool {
        self.now()
            .saturating_sub(self.community_allow_loaded.load(Ordering::Relaxed))
            >= interval_ms
    }

    /// Does `net` overlap the community allowlist of this hub (without the global
    /// master allowlist)?
    pub(crate) fn community_allow_overlaps(&self, net: &ipnet::IpNet) -> bool {
        self.community_allow
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .overlaps(net)
    }

    /// Records that an automatic dispute is being sent for `decision_id`; `false`
    /// if that already happened (at most once per decision, not per zone). A mark that is
    /// not released by [`Self::auto_dispute_release`] stays: call it when the send fails.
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

    /// Releases the mark of an automatic dispute whose send failed, so that a later
    /// hit for the same decision retries it.
    pub(crate) fn auto_dispute_release(&self, decision_id: &[u8]) {
        let mut guard = lock(&self.auto_disputed);
        let (set, order) = &mut *guard;
        if set.remove(decision_id) {
            order.retain(|id| id.as_slice() != decision_id);
        }
    }

    /// Takes back the most recently counted dispute attempt of the operator (a
    /// duplicate does not consume the rate limit). `automatic` selects the budget.
    pub(crate) fn dispute_refund(&self, operator: &str, automatic: bool) {
        let times = if automatic {
            &self.hint_times
        } else {
            &self.dispute_times
        };
        if let Some(q) = lock(times).get_mut(operator) {
            q.pop_back();
        }
    }

    /// Registers a session. An existing session of the same peer
    /// is ended (the newest wins; there is at most one stream per peer).
    /// Returns the session and the receiver of the outgoing messages.
    pub fn open_session(self: &Arc<Self>, peer_id: &str) -> (PeerSession, mpsc::Receiver<Signed>) {
        self.sessions.terminate("", peer_id);
        let guard = self.sessions.register("", peer_id);
        let id = self.next_session.fetch_add(1, Ordering::Relaxed);
        // New session: the peer may have missed messages; the outgoing decisions
        // are sent again at the next reconciliation.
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

    /// Ends all sessions of a peer (disabling, removal, change).
    pub fn terminate(&self, peer_id: &str) -> usize {
        self.sessions.terminate("", peer_id)
    }

    /// Is a session of the peer active?
    #[must_use]
    pub fn is_connected(&self, peer_id: &str) -> bool {
        lock(&self.outbound).contains_key(peer_id)
    }

    /// Number of active streams of the peer (should be 0 or 1).
    #[must_use]
    pub fn session_count(&self, peer_id: &str) -> usize {
        self.sessions.active("", peer_id)
    }

    /// Counters of a peer.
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

    /// Counts the result of the evaluation of an incoming decision.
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

    /// Allows at most `max_per_hour` disputes per `operator_id` and hour (every attempt
    /// counts), separately for manual disputes and for automatic ones (hints). `true` if the
    /// attempt is permitted.
    pub(crate) fn dispute_allowed(
        &self,
        operator: &str,
        max_per_hour: u32,
        automatic: bool,
    ) -> bool {
        let times = if automatic {
            &self.hint_times
        } else {
            &self.dispute_times
        };
        self.budget_allowed(times, operator, max_per_hour)
    }

    fn budget_allowed(
        &self,
        times: &Mutex<HashMap<String, VecDeque<Millis>>>,
        operator: &str,
        max_per_hour: u32,
    ) -> bool {
        const HOUR_MS: Millis = 3_600_000;
        let now = self.now();
        let mut map = lock(times);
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

    /// May an aggregate batch now be sent to `peer_id` (interval
    /// `aggregate_send_interval`)? Records the time on `true`.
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

    /// Records that `key` was sent to `peer_id`; `false` if that already happened.
    pub(crate) fn mark_sent(&self, peer_id: &str, key: String) -> bool {
        let mut map = lock(&self.sent);
        if map.len() >= MAX_AUDIT_KEYS && !map.contains_key(peer_id) {
            return true;
        }
        map.entry(peer_id.to_owned()).or_default().insert(key)
    }

    /// Forgets a failed transmission (it is repeated at the next reconciliation).
    pub(crate) fn unmark_sent(&self, peer_id: &str, key: &str) {
        if let Some(set) = lock(&self.sent).get_mut(peer_id) {
            set.remove(key);
        }
    }

    /// Keeps only the sent marks that `keep` permits.
    pub(crate) fn retain_sent(&self, keep: impl Fn(&str) -> bool) {
        for set in lock(&self.sent).values_mut() {
            set.retain(|k| keep(k));
        }
    }

    /// Wakes the reconciliation of outgoing decisions.
    pub fn request_forward(&self) {
        self.forward_wakeup.notify_one();
    }

    /// Waits for a wake request of the reconciliation of outgoing decisions.
    pub async fn forward_requested(&self) {
        self.forward_wakeup.notified().await;
    }

    /// Writes a throttled alarm audit entry (`action` = `key`).
    pub(crate) async fn alarm<A: AuditLog + ?Sized>(
        &self,
        store: &A,
        peer_id: &str,
        key: &'static str,
        details: serde_json::Value,
    ) {
        self.alarm_for(store, peer_id, key, "", details).await;
    }

    /// As [`Self::alarm`], but the throttling applies per peer, key and `reason`.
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

    /// Allows at most one trust deduction per peer and `peer.trust_penalty_interval`
    /// (for deductions because of incoming decisions discarded locally). `true` if
    /// the deduction may happen now.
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

    /// Counts a discarded message and writes (throttled) an audit entry.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::SystemClock;
    use swarmblock_core::crypto::HybridKeyPair;

    fn hub() -> PeerHub {
        let dir = std::env::temp_dir().join(format!("swb-hub-unit-{}", crate::util::now_millis()));
        let cfg = MasterConfig::for_tests("unit", dir.clone());
        // `for_tests` writes a passphrase file next to the data directory; not needed here.
        let _ = std::fs::remove_file(format!("{}.passphrase", dir.display()));
        let key = Arc::new(HybridKeyPair::generate().unwrap());
        PeerHub::new(&cfg, key, Arc::new(SystemClock))
    }

    #[test]
    fn hint_budget_is_separate_from_the_manual_budget() {
        let hub = hub();
        assert!(hub.dispute_allowed("op", 2, false));
        assert!(hub.dispute_allowed("op", 2, false));
        assert!(
            !hub.dispute_allowed("op", 2, false),
            "manual budget exhausted"
        );
        // Exhausted manual budget: hints are still accepted, with their own budget.
        assert!(hub.dispute_allowed("op", 2, true));
        assert!(hub.dispute_allowed("op", 2, true));
        assert!(!hub.dispute_allowed("op", 2, true), "hint budget exhausted");
        // The budgets are per operator.
        assert!(hub.dispute_allowed("other", 2, false));
        assert!(hub.dispute_allowed("other", 2, true));
    }

    #[test]
    fn exhausted_hint_budget_leaves_manual_disputes_accepted() {
        let hub = hub();
        assert!(hub.dispute_allowed("op", 1, true));
        assert!(!hub.dispute_allowed("op", 1, true));
        assert!(hub.dispute_allowed("op", 1, false));
    }

    #[test]
    fn refund_gives_the_attempt_back_to_the_matching_budget_only() {
        let hub = hub();
        assert!(hub.dispute_allowed("op", 1, true));
        assert!(!hub.dispute_allowed("op", 1, true));
        hub.dispute_refund("op", true);
        assert!(hub.dispute_allowed("op", 1, true));
        // The manual budget was not touched by the hint.
        assert!(hub.dispute_allowed("op", 1, false));
    }

    #[test]
    fn released_automatic_dispute_mark_allows_a_retry() {
        let hub = hub();
        let id = [7u8; 16];
        assert!(hub.auto_dispute_once(&id));
        assert!(
            !hub.auto_dispute_once(&id),
            "marked while the send is pending"
        );
        // The send failed: the mark is released and the next hit sends again.
        hub.auto_dispute_release(&id);
        assert!(hub.auto_dispute_once(&id));
    }
}
