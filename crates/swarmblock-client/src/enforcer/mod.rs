//! Durchsetzungs-Backends (TECH_STACK.md 2.2, "Durchsetzung (Enforcer)").
//!
//! Der Trait [`Enforcer`] kennt nur typisierte [`IpNet`]-Werte; an externe
//! Binaries gelangen ausschließlich aus `IpNet` formatierte Adressen und feste
//! Argumentlisten (keine Shell). Alle Backends verändern nur ihre eigenen
//! Objekte (nftables-Tabelle `inet swarmblock`, ipset-Sets `swarmblock4/6`,
//! ufw-Regeln mit dem Kommentar `swarmblock`).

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

/// Ein gewünschter Eintrag: Netz und Ablaufzeit (Unix-Millisekunden).
pub type Desired = (IpNet, i64);

/// Ein im Backend vorhandener Eintrag: Netz und, falls das Backend sie kennt,
/// die Ablaufzeit (Unix-Millisekunden).
pub type Present = (IpNet, Option<i64>);

/// Aktuelle Unix-Zeit in Millisekunden.
#[must_use]
pub fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Verbleibende Sekunden bis `expires_at_ms` (mindestens 1, höchstens `u32::MAX`).
#[must_use]
pub fn remaining_secs(expires_at_ms: i64, now_ms: i64) -> u32 {
    let ms = expires_at_ms.saturating_sub(now_ms).max(0);
    let secs = ms / 1000 + i64::from(ms % 1000 > 0);
    u32::try_from(secs.clamp(1, i64::from(u32::MAX))).unwrap_or(u32::MAX)
}

/// Gemeinsame Schnittstelle der Backends.
///
/// Alle Methoden sind idempotent. Das Backend löscht nie fremde Objekte.
pub trait Enforcer: Send + Sync {
    /// Name des Backends (Logs/Status).
    fn name(&self) -> &'static str;

    /// Gleicht den Bestand idempotent an `desired` an: fehlende Einträge
    /// werden hinzugefügt, nicht mehr gewünschte entfernt, Einträge mit
    /// deutlich abweichender Ablaufzeit erneuert.
    fn sync(&self, desired: &[Desired]) -> impl Future<Output = Result<()>> + Send;

    /// Fügt einen Eintrag mit Lebensdauer `ttl` hinzu.
    fn add_temporary(&self, net: IpNet, ttl: Duration) -> impl Future<Output = Result<()>> + Send;

    /// Entfernt einen Eintrag (kein Fehler, wenn er fehlt).
    fn remove(&self, net: IpNet) -> impl Future<Output = Result<()>> + Send;

    /// Aktueller Bestand der eigenen Objekte.
    fn list(&self) -> impl Future<Output = Result<Vec<Present>>> + Send;

    /// Entfernt alle eigenen Objekte (Tabelle/Sets/Regeln).
    fn flush_owned(&self) -> impl Future<Output = Result<()>> + Send;
}

/// Laufzeitwahl des Backends (Enum-Dispatch, da der Trait nicht
/// objektsicher ist).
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
    /// Name für Logmeldungen.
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

/// Differenz zwischen Bestand und Wunsch.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Diff {
    /// Hinzuzufügen (Netz, Ablaufzeit ms).
    pub add: Vec<Desired>,
    /// Zu entfernen.
    pub del: Vec<IpNet>,
}

/// Toleranz, ab der eine abweichende Ablaufzeit erneuert wird.
pub const REFRESH_SLACK_MS: i64 = 5_000;

/// Berechnet die Differenz. Einträge, die in beiden vorkommen, werden nur
/// erneuert (löschen + neu hinzufügen), wenn das Backend die Ablaufzeit kennt
/// und sie um mehr als [`REFRESH_SLACK_MS`] abweicht.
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
