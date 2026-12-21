//! Public access portal (TECH_STACK 2.12, 5.9, 5.10, 5.11), milestone 7c3b part 1:
//! self-registration and token issuance for small setups, without OIDC.
//!
//! # Aufbau
//!
//! * [`listener`]: own public HTTPS listener (TLS 1.3, `X25519MLKEM768`
//!   preferred with classic fallback, Web PKI certificate from files with
//!   reload), own router instance without admin routes.
//! * [`http`] and [`html`]: server-rendered HTML without JavaScript (forms +
//!   POST), strict CSP, all output escaped.
//! * [`service`]: the sequences sign-in link -> confirmation -> session, self-service
//!   (only one's own account), notification of the owner. Account, token and
//!   key actions use the logic of the admin management (`access/accounts.rs`).
//! * [`mail`]: mail abstraction, SMTP relay (lettre + rustls/aws-lc-rs), queue.
//! * [`disposable`]: maintainable throwaway-domain list.
//!
//! The identity is the email address. There are two stores of it: the
//! secret hash of the canonicalized address (sign-in, uniqueness, block list) and the
//! encrypted delivery address (only for notifications). Both paths are
//! designed so that `login_identity` can later also take issuer + subject from OIDC:
//! accounts only hang on an opaque hash.

use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use governor::clock::DefaultClock;
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use ipnet::IpNet;
use zeroize::Zeroizing;

use crate::config::PortalConfig;
use crate::error::MasterError;
use crate::state::MasterState;
use crate::store::{Millis, SqliteStore};

pub mod disposable;
pub mod html;
pub mod http;
pub mod listener;
pub mod mail;
pub mod oidc;
pub mod service;

use super::identity;
use super::CanonRules;
use disposable::DisposableDomains;
use mail::MailQueue;

/// Name of the session cookie (`__Host-`: only `Secure`, `Path=/`, without `Domain`).
pub const SESSION_COOKIE: &str = "__Host-swb_portal";
/// Number of events kept per account.
pub(crate) const EVENTS_KEPT: u32 = 50;
/// Maximum number of simultaneously open sign-in links. If the table is full, first
/// expired links are deleted, then the oldest are displaced (metric + alarm), never the
/// Anmeldung blockiert.
pub(crate) const MAX_OPEN_LINKS: u32 = 100_000;
/// Maximum number of simultaneously open sign-in links per address (the oldest gives way). Old
/// links remain valid until expiry, so that a third party cannot displace the owner's link with
/// own requests for its address; the address limit keeps the number
/// ohnehin klein.
pub(crate) const MAX_LINKS_PER_ADDRESS: u32 = 3;
/// Maximum number of simultaneous sessions per account (the oldest gives way).
const MAX_SESSIONS_PER_ACCOUNT: usize = 5;
/// Hard upper limit of tracked keys per limiter. When it is reached and even a
/// cleanup creates no room, new keys are rejected (the limit applies;
/// memory does not grow further). An attacker with very many source addresses can thus
/// slow down sign-in, but not fill the memory; metric and alarm show it.
const LIMITER_MAX_KEYS: usize = 100_000;
/// Smallest interval between two cleanup runs of a limiter that are triggered because the
/// upper limit is reached (limits the CPU load at the limit).
const LIMITER_SWEEP_MIN_INTERVAL_MS: Millis = 1_000;
/// Smallest interval between two alarm log lines per kind.
const ALARM_INTERVAL_MS: Millis = 60_000;

type KeyedLimiter = RateLimiter<String, DefaultKeyedStateStore<String>, DefaultClock>;

/// Throttled alarm: at most one log line per interval (the metric counts every
/// Ereignis).
pub(crate) struct AlarmThrottle {
    interval_ms: Millis,
    last: AtomicI64,
}

impl AlarmThrottle {
    pub(crate) const fn new(interval_ms: Millis) -> Self {
        Self {
            interval_ms,
            last: AtomicI64::new(i64::MIN),
        }
    }

    /// `true` if alarming may happen now (and notes the time).
    pub(crate) fn fire(&self, now: Millis) -> bool {
        let last = self.last.load(Ordering::Relaxed);
        (last == i64::MIN || now.saturating_sub(last) >= self.interval_ms)
            && self
                .last
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }
}

/// Counts the event in the metric and writes a throttled alarm log line.
/// Never personal details.
pub(crate) fn raise_alarm(throttle: &AlarmThrottle, kind: &'static str, what: &'static str) {
    crate::metrics::portal_alarm(kind);
    if throttle.fire(crate::util::now_millis()) {
        tracing::error!(alarm = kind, "portal alarm: {what}");
    }
}

fn per_hour(n: u32) -> Result<Quota, MasterError> {
    NonZeroU32::new(n)
        .map(Quota::per_hour)
        .ok_or_else(|| MasterError::Invalid("access.portal rate limit is 0".into()))
}

/// A limiter with a hard key limit.
struct Guarded {
    inner: KeyedLimiter,
    max_keys: usize,
    last_sweep: AtomicI64,
}

/// Result of a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Check {
    Allowed,
    /// The limit of the key has been reached.
    Limited,
    /// The key limit of the limiter has been reached (key rejected).
    Full,
}

impl Guarded {
    fn new(quota: Quota, max_keys: usize) -> Self {
        Self {
            inner: RateLimiter::keyed(quota),
            max_keys,
            last_sweep: AtomicI64::new(i64::MIN),
        }
    }

    /// Cleans up at most every [`LIMITER_SWEEP_MIN_INTERVAL_MS`] and only at the
    /// Grenze; sonst (periodisch) in [`Self::cleanup`].
    fn check(&self, key: &str, now: Millis) -> Check {
        if self.inner.len() >= self.max_keys {
            let last = self.last_sweep.load(Ordering::Relaxed);
            if (last == i64::MIN || now.saturating_sub(last) >= LIMITER_SWEEP_MIN_INTERVAL_MS)
                && self
                    .last_sweep
                    .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                self.cleanup();
            }
            if self.inner.len() >= self.max_keys {
                return Check::Full;
            }
        }
        if self.inner.check_key(&key.to_owned()).is_ok() {
            Check::Allowed
        } else {
            Check::Limited
        }
    }

    fn cleanup(&self) {
        self.inner.retain_recent();
        self.inner.shrink_to_fit();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.len()
    }
}

/// Rate limits of the portal (per real client IP, client network, address, domain and account).
pub(crate) struct Limits {
    link_ip: Guarded,
    link_net: Guarded,
    link_address: Guarded,
    /// Only alarm threshold per domain (never blocks); `None` = off.
    link_domain: Option<Guarded>,
    token_account: Guarded,
    token_ip: Guarded,
    request_ip: Guarded,
    full_alarm: AlarmThrottle,
    domain_alarm: AlarmThrottle,
}

/// Which limit has triggered (for metric labels; never personal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LimitKind {
    LinkIp,
    LinkNet,
    LinkAddress,
    TokenAccount,
    TokenIp,
    RequestIp,
}

impl LimitKind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::LinkIp => "link_ip",
            Self::LinkNet => "link_net",
            Self::LinkAddress => "link_address",
            Self::TokenAccount => "token_account",
            Self::TokenIp => "token_ip",
            Self::RequestIp => "request_ip",
        }
    }
}

impl Limits {
    fn new(cfg: &PortalConfig) -> Result<Self, MasterError> {
        Self::with_max_keys(cfg, LIMITER_MAX_KEYS)
    }

    fn with_max_keys(cfg: &PortalConfig, max_keys: usize) -> Result<Self, MasterError> {
        let req = NonZeroU32::new(cfg.request_ip_per_minute)
            .map(Quota::per_minute)
            .ok_or_else(|| MasterError::Invalid("access.portal rate limit is 0".into()))?;
        let g = |q| Guarded::new(q, max_keys);
        Ok(Self {
            link_ip: g(per_hour(cfg.link_ip_per_hour)?),
            link_net: g(per_hour(cfg.link_net_per_hour)?),
            link_address: g(per_hour(cfg.link_address_per_hour)?),
            link_domain: NonZeroU32::new(cfg.link_domain_per_hour).map(|n| g(Quota::per_hour(n))),
            token_account: g(per_hour(cfg.token_account_per_hour)?),
            token_ip: g(per_hour(cfg.token_ip_per_hour)?),
            request_ip: g(req),
            full_alarm: AlarmThrottle::new(ALARM_INTERVAL_MS),
            domain_alarm: AlarmThrottle::new(ALARM_INTERVAL_MS),
        })
    }

    /// Checks and consumes a limit; a hit is counted. If the key limit of the limiter
    /// is reached, it is rejected (metric + alarm); only with [`LimitKind::LinkAddress`]
    /// is it let through (see there).
    pub(crate) fn allow(&self, kind: LimitKind, key: &str) -> bool {
        let l = match kind {
            LimitKind::LinkIp => &self.link_ip,
            LimitKind::LinkNet => &self.link_net,
            LimitKind::LinkAddress => &self.link_address,
            LimitKind::TokenAccount => &self.token_account,
            LimitKind::TokenIp => &self.token_ip,
            LimitKind::RequestIp => &self.request_ip,
        };
        match l.check(key, crate::util::now_millis()) {
            Check::Allowed => true,
            Check::Limited => {
                crate::metrics::portal_rate_limited(kind.label());
                false
            }
            Check::Full => {
                crate::metrics::portal_rate_limited(kind.label());
                raise_alarm(
                    &self.full_alarm,
                    "limiter_full",
                    "a rate limiter reached its key limit; new keys are rejected",
                );
                // The address table never blocks: the limits per IP and per network already limit
                // an
                // attacker already, and a full address table (through many addresses
                // from few sources) must not prevent all sign-in links.
                kind == LimitKind::LinkAddress
            }
        }
    }

    /// Counts a sign-in link for the target domain. Never blocks: if a domain exceeds
    /// the threshold (`link_domain_per_hour`), there is only a metric and a throttled
    /// alarm. A hard limit per domain would block all users of large providers.
    /// Returns `true` if the threshold is exceeded.
    pub(crate) fn observe_domain(&self, domain: &str) -> bool {
        let Some(l) = &self.link_domain else {
            return false;
        };
        match l.check(domain, crate::util::now_millis()) {
            Check::Allowed => false,
            Check::Limited | Check::Full => {
                raise_alarm(
                    &self.domain_alarm,
                    "link_domain",
                    "sign-in links for one target domain exceed the alert threshold",
                );
                true
            }
        }
    }

    pub(crate) fn cleanup(&self) {
        for l in [
            &self.link_ip,
            &self.link_net,
            &self.link_address,
            &self.token_account,
            &self.token_ip,
            &self.request_ip,
        ]
        .into_iter()
        .chain(self.link_domain.as_ref())
        {
            l.cleanup();
        }
    }
}

/// Key of a source address for limits: IPv4 exact, IPv6 as /64.
#[must_use]
pub(crate) fn ip_key(ip: IpAddr) -> IpAddr {
    match swarmblock_core::net::normalize_ip(ip) {
        v4 @ IpAddr::V4(_) => v4,
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::from(o)
        }
    }
}

/// Key of a client network for the network limit: IPv4 /24, IPv6 /48 (like the
/// quorum subnets). `ip_key` alone (IPv6 /64) could be multiplied arbitrarily by an
/// attacker's /48 or /32.
#[must_use]
pub(crate) fn net_key(ip: IpAddr) -> String {
    crate::access::subnet_of(ip).to_string()
}

/// A portal session (in memory only; a restart signs everyone out).
#[derive(Debug, Clone)]
pub(crate) struct Session {
    pub account_id: String,
    pub csrf: String,
    pub created_at: Millis,
    pub last_seen: Millis,
}

/// Server-side sessions, separate from the panel sessions of the admin API.
pub(crate) struct Sessions {
    map: Mutex<HashMap<[u8; 32], Session>>,
    max: usize,
    ttl_ms: Millis,
    idle_ms: Millis,
}

fn session_hash(raw: &[u8]) -> [u8; 32] {
    blake3::derive_key("swarmblock portal session v1", raw)
}

fn random_b64() -> Result<String, MasterError> {
    let mut raw = Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(raw.as_mut())
        .map_err(|_| MasterError::Invalid("random generator failed".into()))?;
    Ok(URL_SAFE_NO_PAD.encode(*raw))
}

impl Sessions {
    fn new(cfg: &PortalConfig) -> Self {
        let ms = |d: std::time::Duration| i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
        Self {
            map: Mutex::new(HashMap::new()),
            max: cfg.max_sessions,
            ttl_ms: ms(cfg.session_ttl),
            idle_ms: ms(cfg.session_idle),
        }
    }

    fn live(&self, s: &Session, now: Millis) -> bool {
        now.saturating_sub(s.created_at) < self.ttl_ms
            && now.saturating_sub(s.last_seen) < self.idle_ms
    }

    /// Creates a NEW session (fresh ID, never that of an existing one) and returns
    /// cookie value and CSRF token.
    pub(crate) fn create(
        &self,
        account_id: &str,
        now: Millis,
    ) -> Result<(String, String), MasterError> {
        let cookie = random_b64()?;
        let csrf = random_b64()?;
        let raw = URL_SAFE_NO_PAD
            .decode(&cookie)
            .map_err(|_| MasterError::Invalid("session id".into()))?;
        let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        map.retain(|_, s| self.live(s, now));
        let mine: Vec<[u8; 32]> = {
            let mut v: Vec<_> = map
                .iter()
                .filter(|(_, s)| s.account_id == account_id)
                .map(|(k, s)| (*k, s.created_at))
                .collect();
            v.sort_by_key(|(_, at)| *at);
            v.into_iter().map(|(k, _)| k).collect()
        };
        if mine.len() >= MAX_SESSIONS_PER_ACCOUNT {
            for k in &mine[..=mine.len() - MAX_SESSIONS_PER_ACCOUNT] {
                map.remove(k);
            }
        }
        while map.len() >= self.max {
            let oldest = map
                .iter()
                .min_by_key(|(_, s)| s.created_at)
                .map(|(k, _)| *k);
            match oldest {
                Some(k) => map.remove(&k),
                None => break,
            };
        }
        map.insert(
            session_hash(&raw),
            Session {
                account_id: account_id.to_owned(),
                csrf: csrf.clone(),
                created_at: now,
                last_seen: now,
            },
        );
        Ok((cookie, csrf))
    }

    /// Looks up the session for the cookie value and extends the idle time.
    pub(crate) fn get(&self, cookie: &str, now: Millis) -> Option<Session> {
        let raw = (cookie.len() <= 64)
            .then(|| URL_SAFE_NO_PAD.decode(cookie).ok())
            .flatten()
            .filter(|r| r.len() == 32)?;
        let key = session_hash(&raw);
        let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        let s = map.get_mut(&key)?;
        if !(now.saturating_sub(s.created_at) < self.ttl_ms
            && now.saturating_sub(s.last_seen) < self.idle_ms)
        {
            map.remove(&key);
            return None;
        }
        s.last_seen = now;
        Some(s.clone())
    }

    /// Ends the session for the cookie value.
    pub(crate) fn delete(&self, cookie: &str) {
        if let Some(raw) = URL_SAFE_NO_PAD
            .decode(cookie)
            .ok()
            .filter(|r| r.len() == 32)
        {
            self.map
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&session_hash(&raw));
        }
    }

    /// Ends all sessions of the account.
    pub(crate) fn delete_account(&self, account_id: &str) {
        self.map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, s| s.account_id != account_id);
    }

    pub(crate) fn prune(&self, now: Millis) {
        self.map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, s| self.live(s, now));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// State of the portal (behind the router and the listener).
pub struct PortalState {
    /// Shared master state.
    pub master: Arc<MasterState<SqliteStore>>,
    /// Configuration `[access.portal]`.
    pub cfg: PortalConfig,
    pub(crate) trusted_proxies: Vec<IpNet>,
    pub(crate) disposable: DisposableDomains,
    pub(crate) mail: MailQueue,
    pub(crate) limits: Limits,
    pub(crate) sessions: Arc<Sessions>,
    /// Throttled alarm for displaced sign-in links.
    pub(crate) links_alarm: AlarmThrottle,
    /// Last audit entry per blocked identity (throttling).
    pub(crate) banned_audit: Mutex<HashMap<[u8; 32], Millis>>,
    /// OIDC providers of the login (`[[access.portal.oidc]]`; empty = off).
    pub(crate) oidc: oidc::OidcRuntime,
}

/// May the portal start? `false` if the state of the email canonicalization does not match the
/// stored one (implementation or configured `rules`) or cannot be checked. Then only the portal
/// does not start (error in the log and audit); the master continues to run.
pub async fn portal_may_start(master: &MasterState<SqliteStore>, rules: &CanonRules) -> bool {
    match identity::check_canonical_email_state(master.store.as_ref(), rules).await {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(
                error = %e,
                "access portal NOT started; the rest of the master keeps running"
            );
            if let Err(ae) = master
                .audit_checked(
                    "portal",
                    "access.portal_refused",
                    None,
                    serde_json::json!({
                        "reason": "canonical_email_changed_or_unverified",
                        "canonical_email_version": identity::CANONICAL_EMAIL_VERSION,
                    }),
                )
                .await
            {
                tracing::error!(error = %ae, "portal refusal: cannot write the audit entry");
            }
            false
        }
    }
}

impl std::fmt::Debug for PortalState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortalState").finish_non_exhaustive()
    }
}

impl PortalState {
    /// Builds the state. The mail queue `mail` is registered with the master
    /// at the same time so that events outside the portal (admin API, join)
    /// also notify the owner. A configured but missing or invalid
    /// throwaway-domain file is an error.
    pub fn new(
        master: Arc<MasterState<SqliteStore>>,
        cfg: &PortalConfig,
        mail: MailQueue,
    ) -> Result<Arc<Self>, MasterError> {
        Self::build(master, cfg, mail, &[], false)
    }

    /// As [`Self::new`], with additional trust anchors for the OIDC providers. Only for
    /// tests (a test CA for the provider); in operation the Web PKI roots apply. This
    /// hook additionally allows loopback targets of the providers (test provider on 127.0.0.1);
    /// link-local always remains blocked. The configuration has no field for this.
    #[doc(hidden)]
    pub fn new_with_oidc_roots(
        master: Arc<MasterState<SqliteStore>>,
        cfg: &PortalConfig,
        mail: MailQueue,
        oidc_roots: &[rustls::pki_types::CertificateDer<'static>],
    ) -> Result<Arc<Self>, MasterError> {
        Self::build(master, cfg, mail, oidc_roots, true)
    }

    fn build(
        master: Arc<MasterState<SqliteStore>>,
        cfg: &PortalConfig,
        mail: MailQueue,
        oidc_roots: &[rustls::pki_types::CertificateDer<'static>],
        allow_loopback_for_tests: bool,
    ) -> Result<Arc<Self>, MasterError> {
        let disposable = match &cfg.disposable_domains_file {
            Some(path) => DisposableDomains::from_file(path)?,
            None => DisposableDomains::empty(),
        };
        master.access.set_mail(mail.clone());
        let sessions = Arc::new(Sessions::new(cfg));
        // Admin actions (block, removal, key revocation) end the sessions.
        master.access.set_portal_sessions(sessions.clone());
        Ok(Arc::new(Self {
            trusted_proxies: cfg
                .trusted_proxy_nets()
                .map_err(|e| MasterError::Invalid(e.to_string()))?,
            disposable,
            mail,
            limits: Limits::new(cfg)?,
            sessions,
            links_alarm: AlarmThrottle::new(ALARM_INTERVAL_MS),
            banned_audit: Mutex::new(HashMap::new()),
            oidc: oidc::OidcRuntime::new(
                &cfg.oidc,
                &cfg.public_url,
                oidc_roots,
                allow_loopback_for_tests,
            )?,
            cfg: cfg.clone(),
            master,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sessions(max: usize) -> Sessions {
        Sessions {
            map: Mutex::new(HashMap::new()),
            max,
            ttl_ms: 10_000,
            idle_ms: 2_000,
        }
    }

    #[test]
    fn sessions_expire_idle_and_absolute_and_are_never_reused() {
        let s = sessions(100);
        let (c1, csrf1) = s.create("a-1", 0).unwrap();
        let (c2, _) = s.create("a-1", 0).unwrap();
        assert_ne!(c1, c2, "every login gets a fresh id");
        assert_eq!(s.get(&c1, 1_000).unwrap().csrf, csrf1);
        // Idle: 2 s without access.
        assert!(s.get(&c1, 2_999).is_some());
        assert!(s.get(&c1, 5_000).is_none());
        // Absolute duration despite activity.
        let (c3, _) = s.create("a-2", 0).unwrap();
        for t in (1_500..=9_000).step_by(1_500) {
            assert!(s.get(&c3, t).is_some(), "{t}");
        }
        assert!(s.get(&c3, 10_500).is_none());
        assert!(s.get("not base64!", 0).is_none());
    }

    #[test]
    fn sessions_are_bounded_per_account_and_in_total() {
        let s = sessions(8);
        let first = s.create("a-1", 0).unwrap().0;
        for t in 1..=5 {
            s.create("a-1", t).unwrap();
        }
        assert!(
            s.get(&first, 6).is_none(),
            "the oldest session of the account gave way"
        );
        assert_eq!(s.len(), MAX_SESSIONS_PER_ACCOUNT);
        for n in 0..20 {
            s.create(&format!("a-{n}x"), 10 + n).unwrap();
        }
        assert!(s.len() <= 8);
        s.delete_account("a-1");
        assert!(!s
            .map
            .lock()
            .unwrap()
            .values()
            .any(|v| v.account_id == "a-1"));
    }

    #[test]
    fn a_limiter_has_a_hard_key_cap_and_sweeps_only_when_asked_at_the_cap() {
        let g = Guarded::new(
            Quota::with_period(std::time::Duration::from_millis(50)).unwrap(),
            3,
        );
        for k in ["a", "b", "c"] {
            assert_eq!(g.check(k, 0), Check::Allowed);
        }
        let g2 = Guarded::new(Quota::per_hour(NonZeroU32::new(1).unwrap()), 10);
        assert_eq!(g2.check("a", 0), Check::Allowed);
        assert_eq!(
            g2.check("a", 0),
            Check::Limited,
            "below the cap: normal limit"
        );
        // At the limit new keys are rejected (memory does not grow).
        // At the edge even a known key is rejected (the limiter cannot
        // distinguish them): the limit applies.
        assert_eq!(g.check("a", 5), Check::Full);
        assert_eq!(g.check("d", 10), Check::Full);
        assert_eq!(g.check("e", 20), Check::Full);
        assert_eq!(g.len(), 3);
        // After the block time has expired, the next run at the limit cleans up.
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert_eq!(g.check("d", 5_000), Check::Allowed);
        assert!(g.len() <= 3);
    }

    #[test]
    fn the_limiter_does_not_sweep_on_every_call_at_the_cap() {
        let g = Guarded::new(Quota::per_hour(NonZeroU32::new(1).unwrap()), 2);
        assert_eq!(g.check("a", 0), Check::Allowed);
        assert_eq!(g.check("b", 0), Check::Allowed);
        assert_eq!(g.check("c", 5_000), Check::Full);
        let first = g.last_sweep.load(Ordering::Relaxed);
        assert_eq!(first, 5_000);
        // Within the minimum interval the time of the last run stays unchanged.
        assert_eq!(g.check("c", 5_500), Check::Full);
        assert_eq!(g.last_sweep.load(Ordering::Relaxed), first);
        assert_eq!(g.check("c", 6_100), Check::Full);
        assert_eq!(g.last_sweep.load(Ordering::Relaxed), 6_100);
    }

    #[test]
    fn at_the_key_cap_only_the_address_limit_fails_open() {
        let l = Limits::with_max_keys(&PortalConfig::default(), 2).unwrap();
        assert!(l.allow(LimitKind::LinkIp, "a"));
        assert!(l.allow(LimitKind::LinkIp, "b"));
        assert!(!l.allow(LimitKind::LinkIp, "c"), "a full IP table rejects");
        assert!(!l.allow(LimitKind::LinkIp, "a"), "and so do known keys");
        assert_eq!(l.link_ip.len(), 2);

        assert!(l.allow(LimitKind::LinkAddress, "x"));
        assert!(l.allow(LimitKind::LinkAddress, "y"));
        assert!(
            l.allow(LimitKind::LinkAddress, "z"),
            "a full address table fails open"
        );
        assert_eq!(l.link_address.len(), 2, "the new key is not stored");
    }

    #[test]
    fn alarms_are_throttled() {
        let t = AlarmThrottle::new(1_000);
        assert!(t.fire(0));
        assert!(!t.fire(999));
        assert!(t.fire(1_000));
        assert!(!t.fire(1_001));
    }

    #[test]
    fn net_keys_aggregate_ipv4_24_and_ipv6_48() {
        assert_eq!(
            net_key("203.0.113.5".parse().unwrap()),
            net_key("203.0.113.200".parse().unwrap())
        );
        assert_ne!(
            net_key("203.0.113.5".parse().unwrap()),
            net_key("203.0.114.5".parse().unwrap())
        );
        assert_eq!(
            net_key("2001:db8:1:2::1".parse().unwrap()),
            net_key("2001:db8:1:ffff::9".parse().unwrap())
        );
        assert_ne!(
            net_key("2001:db8:1::1".parse().unwrap()),
            net_key("2001:db8:2::1".parse().unwrap())
        );
    }

    #[test]
    fn ipv6_limits_use_the_64_bit_prefix() {
        let a = ip_key("2001:db8:1:2:aaaa::1".parse().unwrap());
        let b = ip_key("2001:db8:1:2:bbbb::2".parse().unwrap());
        let c = ip_key("2001:db8:1:3::1".parse().unwrap());
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(
            ip_key("::ffff:192.0.2.1".parse().unwrap()),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
    }
}
