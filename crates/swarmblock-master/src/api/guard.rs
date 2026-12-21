//! Failure budgets and blocks of the admin API authentication.
//!
//! * per source IP (all authentication types),
//! * per (user name, source IP or IPv6 /64) for password login: an attacker
//!   thus only blocks their own address for this name, never the user themselves,
//! * per user name with a high threshold, but only for addresses from which the
//!   user has not logged in successfully in the last 30 days (list of remembered
//!   addresses in memory; after a restart it is empty, and the throttle then applies
//!   to all addresses only after the high threshold).
//!
//! Login attempts are counted optimistically *before* hashing and given back on success,
//! so that parallel requests do not overtake the budget.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::store::Millis;

/// Block duration of a source IP or of a (name, IP) pair.
pub(super) const LOCKOUT: Duration = Duration::from_secs(60);
/// Block duration of the name-wide throttle for unknown addresses.
const NAME_LOCKOUT: Duration = Duration::from_secs(300);
/// From this number of tracked keys on, cleanup is performed.
const CLEANUP_THRESHOLD: usize = 10_000;
/// Lifetime of a remembered login address.
const KNOWN_IP_TTL_MS: Millis = 30 * 24 * 60 * 60 * 1000;
/// Maximum number of remembered addresses per user.
const KNOWN_IPS_PER_USER: usize = 16;

/// Token bucket per key.
struct Buckets<K> {
    per_sec: f64,
    burst: f64,
    map: HashMap<K, (f64, Instant)>,
}

impl<K: Hash + Eq + Clone> Buckets<K> {
    fn new(per_minute: u32, burst: u32) -> Self {
        Self {
            per_sec: f64::from(per_minute) / 60.0,
            burst: f64::from(burst),
            map: HashMap::new(),
        }
    }

    fn level(&self, key: &K, now: Instant) -> f64 {
        self.map.get(key).map_or(self.burst, |(tokens, at)| {
            (tokens + now.saturating_duration_since(*at).as_secs_f64() * self.per_sec)
                .min(self.burst)
        })
    }

    /// Takes a token; `false` if none is left.
    fn take(&mut self, key: &K, now: Instant) -> bool {
        let level = self.level(key, now);
        if level < 1.0 {
            self.map.insert(key.clone(), (level, now));
            return false;
        }
        self.map.insert(key.clone(), (level - 1.0, now));
        true
    }

    fn give_back(&mut self, key: &K, now: Instant) {
        if self.map.contains_key(key) {
            let level = (self.level(key, now) + 1.0).min(self.burst);
            self.map.insert(key.clone(), (level, now));
        }
    }

    fn prune(&mut self, now: Instant) {
        let (per_sec, burst) = (self.per_sec, self.burst);
        self.map.retain(|_, &mut (tokens, at)| {
            tokens + now.saturating_duration_since(at).as_secs_f64() * per_sec < burst
        });
    }
}

/// Blocks with expiry time per key.
struct Locks<K> {
    map: HashMap<K, Instant>,
}

impl<K: Hash + Eq + Clone> Locks<K> {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
        }
    }

    fn is_locked(&mut self, key: &K, now: Instant) -> bool {
        match self.map.get(key) {
            Some(until) if *until > now => true,
            Some(_) => {
                self.map.remove(key);
                false
            }
            None => false,
        }
    }

    fn lock(&mut self, key: K, until: Instant, now: Instant) {
        if self.map.len() >= CLEANUP_THRESHOLD {
            self.map.retain(|_, u| *u > now);
        }
        self.map.insert(key, until);
    }
}

/// Network key of a source address: IPv4 exact, IPv6 as /64.
#[must_use]
pub(super) fn net_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::from(o)
        }
    }
}

/// Counts of a login attempt that can be returned (see [`LoginGuard::reserve`]).
#[derive(Debug)]
pub(super) struct Reservation {
    ip: IpAddr,
    pair: (String, IpAddr),
    name: Option<String>,
}

struct Inner {
    ip: Buckets<IpAddr>,
    ip_locks: Locks<IpAddr>,
    pair: Buckets<(String, IpAddr)>,
    pair_locks: Locks<(String, IpAddr)>,
    name: Buckets<String>,
    name_locks: Locks<String>,
    known: HashMap<String, Vec<(IpAddr, Millis)>>,
}

/// Budgets and blocks of the authentication.
pub(super) struct LoginGuard {
    inner: Mutex<Inner>,
}

impl LoginGuard {
    pub(super) fn new(
        fail_per_minute: u32,
        fail_burst: u32,
        name_per_minute: u32,
        name_burst: u32,
    ) -> Self {
        Self {
            inner: Mutex::new(Inner {
                ip: Buckets::new(fail_per_minute, fail_burst),
                ip_locks: Locks::new(),
                pair: Buckets::new(fail_per_minute, fail_burst),
                pair_locks: Locks::new(),
                name: Buckets::new(name_per_minute, name_burst),
                name_locks: Locks::new(),
                known: HashMap::new(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Is the source IP blocked?
    pub(super) fn ip_locked(&self, ip: IpAddr, now: Instant) -> bool {
        self.lock().ip_locks.is_locked(&ip, now)
    }

    /// Counts a failed attempt from the source IP. `false`: budget exhausted, the IP is
    /// now blocked.
    pub(super) fn charge_ip(&self, ip: IpAddr, now: Instant) -> bool {
        let mut g = self.lock();
        if g.ip.take(&ip, now) {
            return true;
        }
        g.ip_locks.lock(ip, now + LOCKOUT, now);
        false
    }

    fn is_known(g: &Inner, name: &str, net: IpAddr, now_ms: Millis) -> bool {
        g.known.get(name).is_some_and(|v| {
            v.iter()
                .any(|(i, at)| *i == net && now_ms.saturating_sub(*at) < KNOWN_IP_TTL_MS)
        })
    }

    /// Is login as `name` from `ip` blocked (pair block or, for unknown addresses,
    /// name-wide throttle)? `name` is empty for invalid names.
    pub(super) fn login_locked(
        &self,
        name: &str,
        ip: IpAddr,
        now: Instant,
        now_ms: Millis,
    ) -> bool {
        let net = net_key(ip);
        let mut g = self.lock();
        if g.pair_locks.is_locked(&(name.to_owned(), net), now) {
            return true;
        }
        !name.is_empty()
            && g.name_locks.is_locked(&name.to_owned(), now)
            && !Self::is_known(&g, name, net, now_ms)
    }

    /// Counts a login attempt before hashing (IP, name+network and, for unknown
    /// addresses, name). `None` if this exhausts a budget (the block begins).
    pub(super) fn reserve(
        &self,
        name: &str,
        ip: IpAddr,
        now: Instant,
        now_ms: Millis,
    ) -> Option<Reservation> {
        let net = net_key(ip);
        let mut g = self.lock();
        if !g.ip.take(&ip, now) {
            g.ip_locks.lock(ip, now + LOCKOUT, now);
            return None;
        }
        let pair = (name.to_owned(), net);
        if !g.pair.take(&pair, now) {
            g.pair_locks.lock(pair, now + LOCKOUT, now);
            return None;
        }
        let mut counted_name = None;
        if !name.is_empty() && !Self::is_known(&g, name, net, now_ms) {
            if !g.name.take(&name.to_owned(), now) {
                g.name_locks.lock(name.to_owned(), now + NAME_LOCKOUT, now);
                return None;
            }
            counted_name = Some(name.to_owned());
        }
        Some(Reservation {
            ip,
            pair,
            name: counted_name,
        })
    }

    /// Returns the count of an attempt that was not a failed attempt (e.g. 503).
    pub(super) fn refund(&self, r: &Reservation, now: Instant) {
        let mut g = self.lock();
        Self::give_back(&mut g, r, now);
    }

    fn give_back(g: &mut Inner, r: &Reservation, now: Instant) {
        g.ip.give_back(&r.ip, now);
        g.pair.give_back(&r.pair, now);
        if let Some(n) = &r.name {
            g.name.give_back(n, now);
        }
    }

    /// Returns the count of a successful login and records the address.
    pub(super) fn succeed(&self, r: &Reservation, now: Instant, now_ms: Millis) {
        let mut g = self.lock();
        Self::give_back(&mut g, r, now);
        let (name, net) = (&r.pair.0, r.pair.1);
        if name.is_empty() {
            return;
        }
        if g.known.len() >= CLEANUP_THRESHOLD {
            g.known.retain(|_, v| {
                v.iter()
                    .any(|(_, at)| now_ms.saturating_sub(*at) < KNOWN_IP_TTL_MS)
            });
        }
        let list = g.known.entry(name.clone()).or_default();
        list.retain(|(i, at)| *i != net && now_ms.saturating_sub(*at) < KNOWN_IP_TTL_MS);
        list.push((net, now_ms));
        if list.len() > KNOWN_IPS_PER_USER {
            list.remove(0);
        }
    }

    /// Cleans up expired entries (called periodically).
    pub(super) fn cleanup(&self, now: Instant, now_ms: Millis) {
        let mut g = self.lock();
        g.ip.prune(now);
        g.pair.prune(now);
        g.name.prune(now);
        g.ip_locks.map.retain(|_, u| *u > now);
        g.pair_locks.map.retain(|_, u| *u > now);
        g.name_locks.map.retain(|_, u| *u > now);
        g.known.retain(|_, v| {
            v.retain(|(_, at)| now_ms.saturating_sub(*at) < KNOWN_IP_TTL_MS);
            !v.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn guard() -> LoginGuard {
        // 5 attempts per IP or pair; name throttle practically off.
        LoginGuard::new(10, 5, 1, 1000)
    }

    /// Five failed attempts and the sixth, which triggers the block.
    fn hammer(g: &LoginGuard, name: &str, from: IpAddr, now: Instant) {
        for _ in 0..5 {
            assert!(g.reserve(name, from, now, 0).is_some());
        }
        assert!(g.reserve(name, from, now, 0).is_none());
    }

    #[test]
    fn attacker_does_not_lock_out_the_legitimate_user() {
        let g = guard();
        let now = Instant::now();
        hammer(&g, "admin", ip("203.0.113.9"), now);
        assert!(g.ip_locked(ip("203.0.113.9"), now));
        // Legitimate user from another address: not blocked, login possible.
        assert!(!g.login_locked("admin", ip("198.51.100.7"), now, 0));
        assert!(g.reserve("admin", ip("198.51.100.7"), now, 0).is_some());
        // After expiry the attacker is free again.
        assert!(!g.ip_locked(ip("203.0.113.9"), now + LOCKOUT));
    }

    #[test]
    fn refund_returns_the_counts() {
        let g = guard();
        let now = Instant::now();
        for _ in 0..50 {
            let r = g.reserve("admin", ip("198.51.100.7"), now, 0).unwrap();
            g.refund(&r, now);
        }
        assert!(!g.ip_locked(ip("198.51.100.7"), now));
    }

    #[test]
    fn success_refunds_the_reservation() {
        let g = guard();
        let now = Instant::now();
        for _ in 0..50 {
            let r = g.reserve("admin", ip("198.51.100.7"), now, 0).unwrap();
            g.succeed(&r, now, 0);
        }
        assert!(!g.ip_locked(ip("198.51.100.7"), now));
    }

    #[test]
    fn ipv6_is_tracked_per_slash_64() {
        let g = guard();
        let now = Instant::now();
        for i in 0..5 {
            assert!(g
                .reserve("admin", ip(&format!("2001:db8:1:2::{i}")), now, 0)
                .is_some());
        }
        // Same /64, other address: pair budget exhausted.
        assert!(g.reserve("admin", ip("2001:db8:1:2::ff"), now, 0).is_none());
        assert!(g.login_locked("admin", ip("2001:db8:1:2:aaaa::1"), now, 0));
        assert!(!g.login_locked("admin", ip("2001:db8:1:3::1"), now, 0));
    }

    #[test]
    fn name_brake_hits_new_addresses_but_not_known_ones() {
        // Name throttle: 4 attempts.
        let g = LoginGuard::new(10, 5, 1, 4);
        let now = Instant::now();
        // Known address through a successful login.
        let known = ip("198.51.100.7");
        let r = g.reserve("admin", known, now, 1_000).unwrap();
        g.succeed(&r, now, 1_000);
        // Distributed attack from many new addresses: after 4 attempts the name
        // is blocked for unknown addresses.
        for i in 0..4 {
            let a = ip(&format!("203.0.113.{i}"));
            assert!(g.reserve("admin", a, now, 2_000).is_some());
        }
        let fresh = ip("203.0.113.100");
        assert!(g.reserve("admin", fresh, now, 2_000).is_none());
        assert!(g.login_locked("admin", fresh, now, 2_000));
        assert!(g.login_locked("admin", ip("203.0.113.1"), now, 2_000));
        // Known address: still possible.
        assert!(!g.login_locked("admin", known, now, 2_000));
        assert!(g.reserve("admin", known, now, 2_000).is_some());
        // After 30 days the address no longer counts as known.
        let later = 1_000 + KNOWN_IP_TTL_MS + 1;
        assert!(g.login_locked("admin", known, now, later));
        // Other names are not affected.
        assert!(!g.login_locked("bob", fresh, now, 2_000));
    }

    #[test]
    fn known_list_is_bounded() {
        let g = guard();
        let now = Instant::now();
        for i in 0..40 {
            let r = g
                .reserve("admin", ip(&format!("10.0.0.{i}")), now, i64::from(i))
                .unwrap();
            g.succeed(&r, now, i64::from(i));
        }
        assert!(g.lock().known["admin"].len() <= KNOWN_IPS_PER_USER);
    }

    #[test]
    fn ip_budget_is_shared_across_names() {
        let g = guard();
        let now = Instant::now();
        for i in 0..5 {
            assert!(g
                .reserve(&format!("u{i}"), ip("203.0.113.9"), now, 0)
                .is_some());
        }
        assert!(g.reserve("u9", ip("203.0.113.9"), now, 0).is_none());
        assert!(g.ip_locked(ip("203.0.113.9"), now));
        assert!(!g.charge_ip(ip("203.0.113.9"), now));
    }
}
