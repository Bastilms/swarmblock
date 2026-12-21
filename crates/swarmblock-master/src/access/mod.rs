//! Access master (TECH_STACK 2.12, 5.4, 5.8, 6.4, 6.7), milestone 7c3a: core and
//! join of small masters; 7c3b part 1: public portal with email registration
//! ([`portal`], without OIDC).
//!
//! # Rollen
//!
//! * **Access master** (`[access] enabled`): a normal sub-master with an
//!   `upstream_community` peer. It manages accounts, keys and enrollment tokens
//!   ([`accounts`]), takes up small masters via [`join`], evaluates their messages
//!   per account ([`aggregate`]) and passes on community proposals and the directory
//!   of the community master unchanged (`peer/forward.rs`).
//! * **Kleiner Master**: tritt per `swarmblock-master`-Admin-API/`swarmblockctl community
//!   join` via ([`client`]). The hybrid master key never leaves the master; the
//!   connection to the access master is set up by a separate dialer.
//!
//! # Verbindungen
//!
//! The connection of small masters -> access master runs via the strict-mTLS listener
//! (`grpc_listen`) with the certificate of the access-master CA (identity `small_setup`);
//! account and key come from the certificate and store, never from messages. Each
//! registered connection has a row in `peers` (role `small_setup`, `account_id`),
//! so that envelopes, sequences, limits and sessions use the existing peer infrastructure.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, MutexGuard};

use governor::clock::DefaultClock;
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::config::{AccessConfig, MasterConfig};
use crate::error::MasterError;
use crate::state::SeenSignals;
use crate::store::Millis;

pub mod accounts;
pub mod aggregate;
pub mod client;
pub mod identity;
pub mod join;
pub mod portal;
pub mod service;

pub use identity::{
    canonical_identity, mask_identity, parse_email, CanonRules, IdentityKey, ParsedEmail,
};

type KeyedLimiter = RateLimiter<String, DefaultKeyedStateStore<String>, DefaultClock>;

/// Derivation context of the key for contact addresses and sign-in links.
const SEAL_CONTEXT: &str = "swarmblock access seal v1";
/// AAD prefix of the sealed portal data (not that of the TOTP secrets).
const SEAL_AAD_PREFIX: &str = "swarmblock access seal v1:";

/// Maximum number of remembered accounts in the runtime tables.
const MAX_TRACKED: usize = 100_000;

/// Smallest interval between two cleanup runs that are triggered because the limit of counting keys
/// was reached (an attacker at the limit thus generates only limited CPU load).
const SWEEP_MIN_INTERVAL_MS: Millis = 1_000;

/// Counters of an account (in memory, lost on restart).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct AccountStats {
    /// Angenommene Meldungen.
    pub accepted: u64,
    /// Discarded messages by reason.
    pub rejected: std::collections::BTreeMap<String, u64>,
    /// Decisions arising from (or co-carried by) contributions of this account.
    pub decisions: u64,
    /// Time of the last accepted message.
    pub last_accepted_at: Option<Millis>,
}

/// Last message of an account to a counting key.
#[derive(Debug, Clone)]
pub(crate) struct Report {
    pub at: Millis,
    /// Effective weight (trust; the minimum weight during the grace period).
    pub weight: f64,
    /// Key still in the grace period.
    pub graced: bool,
    /// Subnet of the connection IP (/24 or /48).
    pub subnet: IpNet,
    pub scenarios: BTreeSet<String>,
}

/// Contribution table (target -> account -> last message) including accounts whose votes may
/// no longer count (blocked, removed, without a valid key). Both are under the
/// same lock: whoever files a vote checks the block under the lock under which
/// they file it.
#[derive(Debug, Default)]
pub(crate) struct Contrib {
    pub targets: HashMap<IpNet, HashMap<String, Report>>,
    barred: HashSet<String>,
}

impl Contrib {
    /// Do the account's votes not count (any more)?
    pub(crate) fn is_barred(&self, account: &str) -> bool {
        self.barred.contains(account)
    }
}

/// Removes expired contributions and empty targets; returns the number of removed contributions.
pub(crate) fn sweep_targets(
    targets: &mut HashMap<IpNet, HashMap<String, Report>>,
    now: Millis,
    window_ms: Millis,
) -> usize {
    let mut removed = 0;
    for m in targets.values_mut() {
        let before = m.len();
        m.retain(|_, r| now.saturating_sub(r.at) < window_ms);
        removed += before - m.len();
    }
    targets.retain(|_, m| !m.is_empty());
    removed
}

/// Runtime state of the access master (part of `MasterState`).
pub struct AccessRuntime {
    /// Konfiguration `[access]`.
    pub cfg: AccessConfig,
    /// Public endpoint of the enrollment listener (goes into the token).
    pub endpoint: String,
    rate: KeyedLimiter,
    seen: Mutex<HashMap<String, SeenSignals>>,
    new_targets: Mutex<HashMap<String, VecDeque<Millis>>>,
    /// Address of the running session per peer (with the session identifier that set it).
    addrs: Mutex<HashMap<String, (u64, IpAddr)>>,
    contrib: Mutex<Contrib>,
    stats: Mutex<HashMap<String, AccountStats>>,
    /// Peer IDs of small masters that have unsubscribed the downstream (`receive_mode = none`),
    /// with the session identifier that reported the request.
    no_downstream: Mutex<HashMap<String, u64>>,
    /// Time of the last cleanup of the contribution table (throttled at the limit).
    last_sweep: AtomicI64,
    /// Excludes parallel joins at the small master.
    join_lock: tokio::sync::Mutex<()>,
    /// Serializes status changes (block, release, remove, self-deletion): status
    /// check and write happen under this lock, so that no change takes place in between.
    status_lock: tokio::sync::Mutex<()>,
    /// Canonicalization rules of the login identity (`[access.portal] dot_insensitive_domains`,
    /// `plus_insensitive`).
    pub rules: CanonRules,
    /// Key for identity hash and sealed contact addresses (loaded or created from the
    /// keystore on first access).
    keys: tokio::sync::OnceCell<AccessKeys>,
    /// Queue for notification emails (set when the portal runs).
    mail: std::sync::OnceLock<portal::mail::MailQueue>,
    /// Sessions of the portal (set when the portal runs): admin actions end them.
    portal_sessions: std::sync::OnceLock<std::sync::Arc<portal::Sessions>>,
}

/// Key of the access master, derived from the key store (never logged).
pub struct AccessKeys {
    /// Secret key of the identity hash.
    pub identity: IdentityKey,
    /// Own key for the hash of issuer + subject of an OIDC account (own
    /// derivation context, not the email key).
    pub oidc: IdentityKey,
    /// Own sub-key for encrypted contact addresses and sign-in links.
    pub seal: crate::users::UserKey,
}

impl std::fmt::Debug for AccessKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccessKeys(..)")
    }
}

impl std::fmt::Debug for AccessRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessRuntime").finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl AccessRuntime {
    /// New state from the configuration.
    pub fn new(master: &MasterConfig) -> Result<Self, MasterError> {
        let cfg = &master.access;
        let per_minute = NonZeroU32::new(cfg.account_decisions_per_minute)
            .ok_or_else(|| MasterError::Invalid("access rate limit is 0".into()))?;
        let burst = NonZeroU32::new(cfg.account_decision_burst)
            .ok_or_else(|| MasterError::Invalid("access burst limit is 0".into()))?;
        Ok(Self {
            cfg: cfg.clone(),
            endpoint: master.enroll_public_endpoint.clone(),
            rate: RateLimiter::keyed(Quota::per_minute(per_minute).allow_burst(burst)),
            seen: Mutex::new(HashMap::new()),
            new_targets: Mutex::new(HashMap::new()),
            addrs: Mutex::new(HashMap::new()),
            contrib: Mutex::new(Contrib::default()),
            stats: Mutex::new(HashMap::new()),
            no_downstream: Mutex::new(HashMap::new()),
            last_sweep: AtomicI64::new(0),
            join_lock: tokio::sync::Mutex::new(()),
            status_lock: tokio::sync::Mutex::new(()),
            rules: CanonRules::new(
                &cfg.portal.dot_insensitive_domains,
                cfg.portal.plus_insensitive,
            ),
            keys: tokio::sync::OnceCell::new(),
            mail: std::sync::OnceLock::new(),
            portal_sessions: std::sync::OnceLock::new(),
        })
    }

    /// Key of the access master; loaded from the keystore on first access, otherwise
    /// dort erzeugt.
    pub async fn keys(
        &self,
        keystore: &(impl crate::keystore::KeyStore + ?Sized),
    ) -> Result<&AccessKeys, MasterError> {
        self.keys
            .get_or_try_init(|| async {
                let user = crate::users::UserKey::load_or_create(keystore).await?;
                Ok(AccessKeys {
                    identity: IdentityKey::from_bytes(
                        user.derive("swarmblock access identity-hmac v1"),
                    ),
                    oidc: IdentityKey::from_bytes(
                        user.derive("swarmblock access oidc-identity-hmac v1"),
                    ),
                    // Own sub-key and own AAD prefix: portal data and
                    // TOTP secrets share neither key nor context.
                    seal: user.derived(SEAL_CONTEXT, SEAL_AAD_PREFIX),
                })
            })
            .await
    }

    /// Registers the mail queue (once; later calls remain without effect).
    pub(crate) fn set_mail(&self, q: portal::mail::MailQueue) {
        let _ = self.mail.set(q);
    }

    /// Registers the portal sessions (once; later calls remain without effect).
    pub(crate) fn set_portal_sessions(&self, s: std::sync::Arc<portal::Sessions>) {
        let _ = self.portal_sessions.set(s);
    }

    /// Ends all portal sessions of the account (block, removal, revocation by an
    /// admin). Without a running portal, no effect.
    pub(crate) fn end_portal_sessions(&self, account_id: &str) {
        if let Some(s) = self.portal_sessions.get() {
            s.delete_account(account_id);
        }
    }

    pub(crate) fn mail(&self) -> Option<&portal::mail::MailQueue> {
        self.mail.get()
    }

    pub(crate) fn rate_ok(&self, account: &str) -> bool {
        if self.rate.len() > MAX_TRACKED / 10 {
            self.rate.retain_recent();
            self.rate.shrink_to_fit();
        }
        self.rate.check_key(&account.to_owned()).is_ok()
    }

    /// Notes the `decision_id`; `false` if the account has already reported it.
    pub(crate) fn first_sight(
        &self,
        account: &str,
        id: [u8; 16],
        now: Millis,
        window_ms: Millis,
        capacity: usize,
    ) -> bool {
        let mut map = lock(&self.seen);
        if map.len() >= MAX_TRACKED && !map.contains_key(account) {
            return true;
        }
        map.entry(account.to_owned())
            .or_default()
            .insert(id, now, window_ms, capacity)
    }

    /// Source limit: at most `max` new targets per account and hour.
    pub(crate) fn new_target_allowed(&self, account: &str, now: Millis) -> bool {
        const HOUR: Millis = 3_600_000;
        let mut map = lock(&self.new_targets);
        if map.len() >= MAX_TRACKED && !map.contains_key(account) {
            return false;
        }
        let q = map.entry(account.to_owned()).or_default();
        while q.front().is_some_and(|at| now.saturating_sub(*at) >= HOUR) {
            q.pop_front();
        }
        if q.len() >= usize::try_from(self.cfg.account_new_targets_per_hour).unwrap_or(usize::MAX) {
            return false;
        }
        q.push_back(now);
        true
    }

    /// Notes the subscription request of the session `session` of the small master.
    pub(crate) fn set_downstream(&self, peer_id: &str, session: u64, wanted: bool) {
        let mut map = lock(&self.no_downstream);
        if wanted {
            map.remove(peer_id);
        } else if map.len() < MAX_TRACKED || map.contains_key(peer_id) {
            map.insert(peer_id.to_owned(), session);
        }
    }

    /// Forgets the request, but only that of the session `session`: a newer session
    /// of the same peer keeps its own.
    pub(crate) fn forget_downstream(&self, peer_id: &str, session: u64) {
        let mut map = lock(&self.no_downstream);
        if map.get(peer_id) == Some(&session) {
            map.remove(peer_id);
        }
    }

    /// Has the small master unsubscribed the downstream?
    pub(crate) fn downstream_declined(&self, peer_id: &str) -> bool {
        lock(&self.no_downstream).contains_key(peer_id)
    }

    pub(crate) fn set_addr(&self, peer_id: &str, session: u64, ip: IpAddr) {
        let mut map = lock(&self.addrs);
        if map.len() < MAX_TRACKED || map.contains_key(peer_id) {
            map.insert(peer_id.to_owned(), (session, ip));
        }
    }

    /// Forgets the address, but only that of the session `session`.
    pub(crate) fn forget_addr(&self, peer_id: &str, session: u64) {
        let mut map = lock(&self.addrs);
        if map.get(peer_id).is_some_and(|(s, _)| *s == session) {
            map.remove(peer_id);
        }
    }

    pub(crate) fn addr_of(&self, peer_id: &str) -> Option<IpAddr> {
        lock(&self.addrs).get(peer_id).map(|(_, ip)| *ip)
    }

    pub(crate) fn contrib(&self) -> MutexGuard<'_, Contrib> {
        lock(&self.contrib)
    }

    /// Takes all contributions of an account out of the quorum calculation and blocks its
    /// votes until [`Self::unbar_account`] releases them (also running messages that
    /// still want to file their vote then fail under the same lock).
    pub(crate) fn bar_account(&self, account: &str) {
        let mut c = lock(&self.contrib);
        for m in c.targets.values_mut() {
            m.remove(account);
        }
        c.targets.retain(|_, m| !m.is_empty());
        if c.barred.len() < MAX_TRACKED || c.barred.contains(account) {
            c.barred.insert(account.to_owned());
        }
    }

    /// Releases the votes of an account again (release, new key).
    pub(crate) fn unbar_account(&self, account: &str) {
        lock(&self.contrib).barred.remove(account);
    }

    /// Do the account's votes not count (any more)?
    pub(crate) fn is_barred(&self, account: &str) -> bool {
        lock(&self.contrib).is_barred(account)
    }

    /// Number of targets in the contribution table (display and tests).
    #[must_use]
    pub fn tracked_targets(&self) -> usize {
        lock(&self.contrib).targets.len()
    }

    /// Removes expired contributions and empty targets (periodic maintenance run).
    pub(crate) fn sweep(&self, now: Millis, window_ms: Millis) -> usize {
        self.last_sweep.store(now, Ordering::Relaxed);
        sweep_targets(&mut lock(&self.contrib).targets, now, window_ms)
    }

    /// Cleans up on request (limit of targets reached) at most every
    /// [`SWEEP_MIN_INTERVAL_MS`]; `None` if throttled.
    pub(crate) fn sweep_throttled(
        &self,
        targets: &mut HashMap<IpNet, HashMap<String, Report>>,
        now: Millis,
        window_ms: Millis,
    ) -> Option<usize> {
        let last = self.last_sweep.load(Ordering::Relaxed);
        if now.saturating_sub(last) < SWEEP_MIN_INTERVAL_MS
            || self
                .last_sweep
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return None;
        }
        Some(sweep_targets(targets, now, window_ms))
    }

    /// Excludes parallel joins; `None` if one is already running.
    pub(crate) fn try_join_lock(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        self.join_lock.try_lock().ok()
    }

    /// Lock for status changes of an account (see `status_lock`).
    pub(crate) async fn lock_status(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.status_lock.lock().await
    }

    pub(crate) fn count(&self, account: &str, f: impl FnOnce(&mut AccountStats)) {
        let mut map = lock(&self.stats);
        if map.len() >= MAX_TRACKED && !map.contains_key(account) {
            return;
        }
        f(map.entry(account.to_owned()).or_default());
    }

    /// Counters of an account.
    #[must_use]
    pub fn stats(&self, account: &str) -> AccountStats {
        lock(&self.stats).get(account).cloned().unwrap_or_default()
    }
}

/// Peer ID of the row in `peers` for a registered key.
#[must_use]
pub fn small_peer_id(key_id: &[u8; 32]) -> String {
    format!("ss-{}", &crate::util::hex(key_id)[..24])
}

/// Subnet (/24 or /48) of a connection IP.
#[must_use]
pub(crate) fn subnet_of(addr: IpAddr) -> IpNet {
    use ipnet::{Ipv4Net, Ipv6Net};
    match swarmblock_core::net::normalize_ip(addr) {
        IpAddr::V4(v4) => Ipv4Net::new(v4, 24)
            .map_or_else(|_| IpNet::V4(Ipv4Net::from(v4)), |n| IpNet::V4(n.trunc())),
        IpAddr::V6(v6) => Ipv6Net::new(v6, 48)
            .map_or_else(|_| IpNet::V6(Ipv6Net::from(v6)), |n| IpNet::V6(n.trunc())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> AccessRuntime {
        let cfg = MasterConfig::for_tests("acc-unit", std::env::temp_dir().join("swb-mod-unit"));
        AccessRuntime::new(&cfg).unwrap()
    }

    #[test]
    fn an_old_session_only_forgets_what_it_set() {
        let rt = runtime();
        let (old_ip, new_ip): (IpAddr, IpAddr) = (
            "203.0.113.5".parse().unwrap(),
            "198.51.100.9".parse().unwrap(),
        );
        // Reconnect: the new session (2) is registered before the old one (1) ends.
        rt.set_addr("ss-1", 1, old_ip);
        rt.set_downstream("ss-1", 1, false);
        rt.set_addr("ss-1", 2, new_ip);
        rt.set_downstream("ss-1", 2, false);
        rt.forget_addr("ss-1", 1);
        rt.forget_downstream("ss-1", 1);
        assert_eq!(rt.addr_of("ss-1"), Some(new_ip), "the new address stays");
        assert!(rt.downstream_declined("ss-1"), "receive_mode none stays");
        // The new session cleans up its own.
        rt.forget_addr("ss-1", 2);
        rt.forget_downstream("ss-1", 2);
        assert_eq!(rt.addr_of("ss-1"), None);
        assert!(!rt.downstream_declined("ss-1"));
    }

    #[test]
    fn the_sweep_removes_expired_reports_and_empty_targets() {
        let rt = runtime();
        let report = |at: Millis| Report {
            at,
            weight: 0.5,
            graced: false,
            subnet: "192.0.2.0/24".parse().unwrap(),
            scenarios: BTreeSet::new(),
        };
        {
            let mut c = rt.contrib();
            c.targets
                .entry("192.0.2.1/32".parse().unwrap())
                .or_default()
                .insert("a".into(), report(1_000));
            let both = c
                .targets
                .entry("192.0.2.2/32".parse().unwrap())
                .or_default();
            both.insert("a".into(), report(1_000));
            both.insert("b".into(), report(9_500));
        }
        assert_eq!(rt.sweep(10_000, 1_000), 2);
        let c = rt.contrib();
        assert_eq!(c.targets.len(), 1, "the empty target is gone");
        let left = c.targets.values().next().unwrap();
        assert!(left.contains_key("b") && !left.contains_key("a"));
    }

    #[test]
    fn small_peer_ids_are_valid_ids() {
        let id = small_peer_id(&[0xab; 32]);
        assert!(crate::store::validate_id(&id).is_ok());
        assert_eq!(id, format!("ss-{}", "ab".repeat(12)));
    }

    #[test]
    fn subnets_are_24_and_48() {
        let v4 = subnet_of("203.0.113.77".parse().unwrap());
        assert_eq!(v4.to_string(), "203.0.113.0/24");
        let v6 = subnet_of("2001:db8:1:2::9".parse().unwrap());
        assert_eq!(v6.to_string(), "2001:db8:1::/48");
    }
}
