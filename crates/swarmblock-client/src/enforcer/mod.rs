//! Enforcement backends (TECH_STACK.md 2.2, "Enforcement (enforcer)").
//!
//! The trait [`Enforcer`] only knows typed [`IpNet`] values; to external
//! binaries only addresses formatted from `IpNet` and fixed argument lists
//! (no shell) arrive. All backends modify only their own
//! objects (nftables table `inet swarmblock`, ipset sets `swarmblock4/6`,
//! ufw rules with the comment `swarmblock`).

use std::future::Future;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ipnet::IpNet;

use crate::error::Result;

pub mod exec;
pub mod ipset;
pub mod mock;
pub mod nft;
pub mod ufw;

pub use exec::{Exec, ExecOutput, SystemExec};
pub use ipset::IpsetBackend;
pub use mock::MockEnforcer;
pub use nft::NftBackend;
pub use ufw::UfwBackend;

/// A desired entry: network and expiry time (Unix milliseconds).
pub type Desired = (IpNet, i64);

/// An entry present in the backend: network and, if the backend knows it,
/// the expiry time (Unix milliseconds).
pub type Present = (IpNet, Option<i64>);

/// Current Unix time in milliseconds.
#[must_use]
pub fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Remaining seconds until `expires_at_ms` (at least 1, at most `u32::MAX`).
#[must_use]
pub fn remaining_secs(expires_at_ms: i64, now_ms: i64) -> u32 {
    let ms = expires_at_ms.saturating_sub(now_ms).max(0);
    let secs = ms / 1000 + i64::from(ms % 1000 > 0);
    u32::try_from(secs.clamp(1, i64::from(u32::MAX))).unwrap_or(u32::MAX)
}

/// Common interface of the backends.
///
/// All methods are idempotent. The backend never deletes foreign objects.
pub trait Enforcer: Send + Sync {
    /// Name of the backend (logs/status).
    fn name(&self) -> &'static str;

    /// Reconciles the inventory idempotently with `desired`: missing entries
    /// are added, no longer desired ones are removed, entries with
    /// whose expiry deviates significantly are renewed.
    fn sync(&self, desired: &[Desired]) -> impl Future<Output = Result<()>> + Send;

    /// Adds an entry with lifetime `ttl`.
    fn add_temporary(&self, net: IpNet, ttl: Duration) -> impl Future<Output = Result<()>> + Send;

    /// Removes an entry (no error if it is missing).
    fn remove(&self, net: IpNet) -> impl Future<Output = Result<()>> + Send;

    /// Current inventory of the own objects.
    fn list(&self) -> impl Future<Output = Result<Vec<Present>>> + Send;

    /// Removes all own objects (table/sets/rules).
    fn flush_owned(&self) -> impl Future<Output = Result<()>> + Send;
}

/// Runtime choice of the backend (enum dispatch, since the trait is not
/// object-safe).
pub enum Backend {
    /// nftables.
    Nft(NftBackend),
    /// iptables + ipset.
    Ipset(IpsetBackend),
    /// ufw (experimentell).
    Ufw(UfwBackend),
    /// Test-Backend.
    Mock(MockEnforcer),
}

impl Backend {
    /// Name for log messages.
    #[must_use]
    pub fn name_for_log(&self) -> &'static str {
        Enforcer::name(self)
    }
}

impl Enforcer for Backend {
    fn name(&self) -> &'static str {
        match self {
            Self::Nft(b) => b.name(),
            Self::Ipset(b) => b.name(),
            Self::Ufw(b) => b.name(),
            Self::Mock(b) => b.name(),
        }
    }

    async fn sync(&self, desired: &[Desired]) -> Result<()> {
        match self {
            Self::Nft(b) => b.sync(desired).await,
            Self::Ipset(b) => b.sync(desired).await,
            Self::Ufw(b) => b.sync(desired).await,
            Self::Mock(b) => b.sync(desired).await,
        }
    }

    async fn add_temporary(&self, net: IpNet, ttl: Duration) -> Result<()> {
        match self {
            Self::Nft(b) => b.add_temporary(net, ttl).await,
            Self::Ipset(b) => b.add_temporary(net, ttl).await,
            Self::Ufw(b) => b.add_temporary(net, ttl).await,
            Self::Mock(b) => b.add_temporary(net, ttl).await,
        }
    }

    async fn remove(&self, net: IpNet) -> Result<()> {
        match self {
            Self::Nft(b) => b.remove(net).await,
            Self::Ipset(b) => b.remove(net).await,
            Self::Ufw(b) => b.remove(net).await,
            Self::Mock(b) => b.remove(net).await,
        }
    }

    async fn list(&self) -> Result<Vec<Present>> {
        match self {
            Self::Nft(b) => b.list().await,
            Self::Ipset(b) => b.list().await,
            Self::Ufw(b) => b.list().await,
            Self::Mock(b) => b.list().await,
        }
    }

    async fn flush_owned(&self) -> Result<()> {
        match self {
            Self::Nft(b) => b.flush_owned().await,
            Self::Ipset(b) => b.flush_owned().await,
            Self::Ufw(b) => b.flush_owned().await,
            Self::Mock(b) => b.flush_owned().await,
        }
    }
}

/// Difference between inventory and desired state.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Diff {
    /// To be added (network, expiry ms).
    pub add: Vec<Desired>,
    /// To be removed.
    pub del: Vec<IpNet>,
}

/// Tolerance from which a deviating expiry is renewed.
pub const REFRESH_SLACK_MS: i64 = 5_000;

/// Computes the difference. Entries that occur in both are only renewed
/// (delete + re-add) if the backend knows the expiry time
/// and it deviates by more than [`REFRESH_SLACK_MS`].
#[must_use]
pub fn diff(current: &[Present], desired: &[Desired]) -> Diff {
    use std::collections::BTreeMap;
    let cur: BTreeMap<IpNet, Option<i64>> = current.iter().copied().collect();
    let want: BTreeMap<IpNet, i64> = desired.iter().copied().collect();
    let mut d = Diff::default();
    for (net, exp) in &want {
        match cur.get(net) {
            None => d.add.push((*net, *exp)),
            Some(Some(c)) if (c - exp).abs() > REFRESH_SLACK_MS => {
                d.del.push(*net);
                d.add.push((*net, *exp));
            }
            Some(_) => {}
        }
    }
    for net in cur.keys() {
        if !want.contains_key(net) {
            d.del.push(*net);
        }
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn diff_adds_removes_and_refreshes() {
        let current = vec![
            (n("192.0.2.1/32"), Some(100_000)),
            (n("192.0.2.2/32"), Some(100_000)),
            (n("192.0.2.3/32"), Some(100_000)),
            (n("192.0.2.4/32"), None),
        ];
        let desired = vec![
            (n("192.0.2.1/32"), 102_000),
            (n("192.0.2.2/32"), 200_000),
            (n("192.0.2.4/32"), 5),
            (n("192.0.2.9/32"), 7),
        ];
        let d = diff(&current, &desired);
        assert_eq!(
            d.add,
            vec![(n("192.0.2.2/32"), 200_000), (n("192.0.2.9/32"), 7)]
        );
        assert_eq!(d.del, vec![n("192.0.2.2/32"), n("192.0.2.3/32")]);
    }

    #[test]
    fn remaining_secs_bounds() {
        assert_eq!(remaining_secs(1_000, 1_000), 1);
        assert_eq!(remaining_secs(5_001, 1_000), 5);
        assert_eq!(remaining_secs(i64::MAX, 0), u32::MAX);
    }
}
