//! Target backends (BSD pf, Windows firewall, mock) and the shared, diff-based
//! reconciliation.
//!
//! A backend manages exclusively *its own* entries: the own pf table or the own
//! Windows firewall rules recognizable by their name (`swarmblock-…`). Before every
//! reconciliation the actual state is read; only the difference (or the atomic
//! replacement of the own table) is written.
//! Only formatted [`IpNet`] values reach the system tools.
//!
//! In dry run ([`Backend::sync_dry`]) nothing new is written: missing entries are
//! reported as "would block", removals continue.

use std::collections::BTreeSet;

use async_trait::async_trait;
use ipnet::IpNet;

use crate::error::BackendError;

pub mod exec;
pub mod mock;
pub mod pf;
pub mod windows;

/// Result of a reconciliation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Newly written entries.
    pub added: usize,
    /// Removed entries.
    pub removed: usize,
    /// Unchanged entries.
    pub unchanged: usize,
    /// Entries in the target after the reconciliation.
    pub total: usize,
    /// In dry run: entries that would be blocked.
    pub would_block: BTreeSet<IpNet>,
}

/// Changes actually executed by a [`Backend::apply`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Applied {
    /// Written entries.
    pub added: usize,
    /// Removed entries.
    pub removed: usize,
}

/// Entries to write and to remove.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diff {
    /// Missing in the target.
    pub add: Vec<IpNet>,
    /// In the target, but no longer desired.
    pub remove: Vec<IpNet>,
    /// In both.
    pub unchanged: usize,
}

/// Computes the difference between actual and desired state.
#[must_use]
pub fn diff(current: &BTreeSet<IpNet>, desired: &BTreeSet<IpNet>) -> Diff {
    Diff {
        add: desired.difference(current).copied().collect(),
        remove: current.difference(desired).copied().collect(),
        unchanged: current.intersection(desired).count(),
    }
}

/// A target backend.
#[async_trait]
pub trait Backend: Send + Sync {
    /// Kind of the backend (label in logs).
    fn kind(&self) -> &'static str;
    /// Maximum number of entries the target accepts.
    fn max_entries(&self) -> usize;
    /// Reads the own entries of the target.
    async fn list(&self) -> Result<BTreeSet<IpNet>, BackendError>;
    /// Applies a difference (after a previous [`Backend::list`]).
    async fn apply(&self, add: &[IpNet], remove: &[IpNet]) -> Result<Applied, BackendError>;

    /// Reconciles the target with `desired`.
    async fn sync(&self, desired: &BTreeSet<IpNet>) -> Result<Report, BackendError> {
        if desired.len() > self.max_entries() {
            return Err(BackendError::Limit(format!(
                "{} desired entries exceed the limit of {}",
                desired.len(),
                self.max_entries()
            )));
        }
        let current = self.list().await?;
        let d = diff(&current, desired);
        let done = if d.add.is_empty() && d.remove.is_empty() {
            Applied::default()
        } else {
            self.apply(&d.add, &d.remove).await?
        };
        Ok(Report {
            added: done.added,
            removed: done.removed,
            unchanged: d.unchanged,
            total: d.unchanged + done.added + (d.remove.len() - done.removed.min(d.remove.len())),
            would_block: BTreeSet::new(),
        })
    }

    /// Dry-run reconciliation: writes nothing new, but removes entries that are no
    /// longer desired and reports what would be blocked.
    async fn sync_dry(&self, desired: &BTreeSet<IpNet>) -> Result<Report, BackendError> {
        let current = self.list().await?;
        let d = diff(&current, desired);
        let done = if d.remove.is_empty() {
            Applied::default()
        } else {
            self.apply(&[], &d.remove).await?
        };
        Ok(Report {
            added: 0,
            removed: done.removed,
            unchanged: d.unchanged,
            total: d.unchanged + (d.remove.len() - done.removed.min(d.remove.len())),
            would_block: d.add.into_iter().collect(),
        })
    }
}

/// Parses an entry of a target (`1.2.3.4`, `1.2.3.0/24`, `2001:db8::/32`).
#[must_use]
pub fn parse_entry(text: &str) -> Option<IpNet> {
    let text = text.trim();
    text.parse::<IpNet>()
        .ok()
        .or_else(|| text.parse::<std::net::IpAddr>().ok().map(IpNet::from))
        .map(swarmblock_core::net::normalize_net)
}

/// Notation for targets: single addresses without `/32` or `/128`.
#[must_use]
pub fn entry_text(net: &IpNet) -> String {
    if net.prefix_len() == net.max_prefix_len() {
        net.addr().to_string()
    } else {
        net.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::mock::MockBackend;

    fn set(items: &[&str]) -> BTreeSet<IpNet> {
        items.iter().map(|s| parse_entry(s).unwrap()).collect()
    }

    #[test]
    fn diff_splits_add_remove_unchanged() {
        let d = diff(
            &set(&["1.1.1.1", "2.2.2.0/24", "2001:db8::/64"]),
            &set(&["2.2.2.0/24", "3.3.3.3"]),
        );
        assert_eq!(d.add, vec![parse_entry("3.3.3.3").unwrap()]);
        assert_eq!(
            d.remove,
            vec![
                parse_entry("1.1.1.1").unwrap(),
                parse_entry("2001:db8::/64").unwrap()
            ]
        );
        assert_eq!(d.unchanged, 1);
    }

    #[test]
    fn entry_text_roundtrip() {
        for s in ["1.2.3.4", "1.2.3.0/24", "2001:db8::1", "2001:db8::/64"] {
            assert_eq!(entry_text(&parse_entry(s).unwrap()), s);
        }
        assert_eq!(parse_entry("1.2.3.4/32"), parse_entry("1.2.3.4"));
        assert!(parse_entry("not an ip").is_none());
        assert!(parse_entry("1.2.3.4; reboot").is_none());
    }

    #[tokio::test]
    async fn sync_writes_only_the_difference() {
        let t = MockBackend::new(10);
        t.preload(&["1.1.1.1", "9.9.9.9"]);
        let r = t.sync(&set(&["1.1.1.1", "2.2.2.2"])).await.unwrap();
        assert_eq!((r.added, r.removed, r.unchanged, r.total), (1, 1, 1, 2));
        assert_eq!(t.entries(), set(&["1.1.1.1", "2.2.2.2"]));
        let calls = t.apply_calls();
        t.sync(&set(&["1.1.1.1", "2.2.2.2"])).await.unwrap();
        assert_eq!(t.apply_calls(), calls);
    }

    #[tokio::test]
    async fn sync_rejects_more_than_the_limit() {
        let t = MockBackend::new(1);
        let e = t.sync(&set(&["1.1.1.1", "2.2.2.2"])).await.unwrap_err();
        assert!(matches!(e, BackendError::Limit(_)));
        assert!(t.entries().is_empty());
    }

    #[tokio::test]
    async fn dry_run_writes_nothing_new_but_removes() {
        let t = MockBackend::new(10);
        t.preload(&["1.1.1.1", "9.9.9.9"]);
        let r = t.sync_dry(&set(&["1.1.1.1", "2.2.2.2"])).await.unwrap();
        assert_eq!((r.added, r.removed, r.unchanged), (0, 1, 1));
        assert_eq!(r.would_block, set(&["2.2.2.2"]));
        assert_eq!(t.entries(), set(&["1.1.1.1"]));
    }
}
