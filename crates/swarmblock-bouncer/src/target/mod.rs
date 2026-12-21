//! Target backends (Cloudflare, AWS WAF, OPNsense, mock) and the shared, diff-based
//! reconciliation.
//!
//! A target manages exclusively *its own* entries: its own Cloudflare list, its own
//! AWS IP sets or its own OPNsense alias. Foreign lists/aliases are never touched.
//! Before every reconciliation the actual state is read; only the difference is
//! written.
//!
//! In dry run ([`Target::sync_dry`]) nothing new is written: missing entries are
//! reported as "would block", removals continue.

use std::collections::BTreeSet;

use async_trait::async_trait;
use ipnet::IpNet;

use crate::error::TargetError;

pub mod aws;
pub mod cloudflare;
pub mod http;
pub mod mock;
pub mod opnsense;
pub mod sigv4;

/// Result of a reconciliation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Newly written entries.
    pub added: usize,
    /// Removed entries.
    pub removed: usize,
    /// Unchanged entries.
    pub unchanged: usize,
    /// Entries in the target after reconciliation.
    pub total: usize,
    /// In dry run: entries that would be blocked.
    pub would_block: BTreeSet<IpNet>,
    /// Individual changes that failed.
    pub failed: usize,
    /// Changes deferred to the next run.
    pub deferred: usize,
}

/// Changes actually executed by a [`Target::apply`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Applied {
    /// Written entries.
    pub added: usize,
    /// Removed entries.
    pub removed: usize,
    /// Failed individual changes.
    pub failed: usize,
    /// Deferred changes.
    pub deferred: usize,
}

impl Applied {
    /// All changes fully executed.
    #[must_use]
    pub fn all(add: &[IpNet], remove: &[IpNet]) -> Self {
        Self {
            added: add.len(),
            removed: remove.len(),
            ..Self::default()
        }
    }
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
pub trait Target: Send + Sync {
    /// Name of the target (label in logs and metrics).
    fn name(&self) -> &str;
    /// Kind of the target.
    fn kind(&self) -> &'static str;
    /// Maximum number of entries the target accepts.
    fn max_entries(&self) -> usize;
    /// Whether the target can accept this entry (e.g. IPv6 without an IP set).
    fn accepts(&self, _net: &IpNet) -> bool {
        true
    }
    /// Number of foreign entries seen at the last [`Target::list`] and deliberately
    /// not touched.
    fn foreign_entries(&self) -> usize {
        0
    }
    /// Reads the own entries of the target.
    async fn list(&self) -> Result<BTreeSet<IpNet>, TargetError>;
    /// Applies a difference (after a previous [`Target::list`]) and reports what was
    /// actually executed.
    async fn apply(&self, add: &[IpNet], remove: &[IpNet]) -> Result<Applied, TargetError>;

    /// Reconciles the target with `desired`.
    async fn sync(&self, desired: &BTreeSet<IpNet>) -> Result<SyncReport, TargetError> {
        if desired.len() > self.max_entries() {
            return Err(TargetError::Limit(format!(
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
        Ok(SyncReport {
            added: done.added,
            removed: done.removed,
            unchanged: d.unchanged,
            // After reconciliation in the target: unchanged + actually written
            // + not yet removed.
            total: d.unchanged + done.added + (d.remove.len() - done.removed),
            would_block: BTreeSet::new(),
            failed: done.failed,
            deferred: done.deferred,
        })
    }

    /// Dry-run reconciliation: writes nothing new, but removes entries that are no
    /// longer desired and reports what would be blocked.
    async fn sync_dry(&self, desired: &BTreeSet<IpNet>) -> Result<SyncReport, TargetError> {
        let current = self.list().await?;
        let d = diff(&current, desired);
        let done = if d.remove.is_empty() {
            Applied::default()
        } else {
            self.apply(&[], &d.remove).await?
        };
        Ok(SyncReport {
            added: 0,
            removed: done.removed,
            unchanged: d.unchanged,
            total: d.unchanged + (d.remove.len() - done.removed),
            would_block: d.add.into_iter().collect(),
            failed: done.failed,
            deferred: done.deferred,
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
    use crate::target::mock::MockTarget;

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
        assert_eq!(
            parse_entry("1.2.3.4/32"),
            parse_entry("1.2.3.4"),
            "host routes are equivalent"
        );
        assert!(parse_entry("not an ip").is_none());
    }

    #[tokio::test]
    async fn sync_writes_only_the_difference() {
        let t = MockTarget::new("m", 10);
        t.preload(&["1.1.1.1", "9.9.9.9"]);
        let r = t.sync(&set(&["1.1.1.1", "2.2.2.2"])).await.unwrap();
        assert_eq!((r.added, r.removed, r.unchanged, r.total), (1, 1, 1, 2));
        assert_eq!(t.entries(), set(&["1.1.1.1", "2.2.2.2"]));
        // second run: nothing to do, no apply
        let calls = t.apply_calls();
        t.sync(&set(&["1.1.1.1", "2.2.2.2"])).await.unwrap();
        assert_eq!(t.apply_calls(), calls);
    }

    #[tokio::test]
    async fn sync_rejects_more_than_the_limit() {
        let t = MockTarget::new("m", 1);
        let e = t.sync(&set(&["1.1.1.1", "2.2.2.2"])).await.unwrap_err();
        assert!(matches!(e, TargetError::Limit(_)));
        assert!(t.entries().is_empty());
    }

    #[tokio::test]
    async fn dry_run_writes_nothing_new_but_removes() {
        let t = MockTarget::new("m", 10);
        t.preload(&["1.1.1.1", "9.9.9.9"]);
        let r = t.sync_dry(&set(&["1.1.1.1", "2.2.2.2"])).await.unwrap();
        assert_eq!((r.added, r.removed, r.unchanged), (0, 1, 1));
        assert_eq!(r.would_block, set(&["2.2.2.2"]));
        assert_eq!(t.entries(), set(&["1.1.1.1"]));
    }
}

/// Local mock HTTP server for backend tests (tests only).
#[cfg(test)]
pub mod testserver {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use axum::extract::{Request, State};
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use serde_json::Value;

    /// Recorded request.
    #[derive(Debug, Clone)]
    pub struct Recorded {
        pub method: String,
        pub path: String,
        pub query: String,
        pub headers: Vec<(String, String)>,
        pub body: Vec<u8>,
    }

    impl Recorded {
        pub fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    type Handler = Arc<dyn Fn(&Recorded) -> (u16, Value) + Send + Sync>;

    #[derive(Default)]
    struct Inner {
        routes: Vec<(String, String, Handler)>,
        log: Vec<Recorded>,
    }

    /// HTTP server on 127.0.0.1 with programmable responses per method/path.
    pub struct TestServer {
        addr: SocketAddr,
        inner: Arc<Mutex<Inner>>,
    }

    async fn handle(State(inner): State<Arc<Mutex<Inner>>>, req: Request) -> Response {
        let (parts, body) = req.into_parts();
        let body = axum::body::to_bytes(body, 16 * 1024 * 1024)
            .await
            .unwrap_or_default();
        let rec = Recorded {
            method: parts.method.to_string(),
            path: parts.uri.path().to_owned(),
            query: parts.uri.query().unwrap_or_default().to_owned(),
            headers: parts
                .headers
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_str().unwrap_or_default().to_owned()))
                .collect(),
            body: body.to_vec(),
        };
        let handler = {
            let mut g = inner.lock().unwrap();
            g.log.push(rec.clone());
            g.routes
                .iter()
                .find(|(m, p, _)| *m == rec.method && *p == rec.path)
                .map(|(_, _, h)| h.clone())
        };
        let (status, json) =
            handler.map_or_else(|| (404, serde_json::json!({"success": false})), |h| h(&rec));
        (
            StatusCode::from_u16(status).unwrap(),
            [("content-type", "application/json")],
            json.to_string(),
        )
            .into_response()
    }

    impl TestServer {
        pub async fn start() -> Self {
            let inner = Arc::new(Mutex::new(Inner::default()));
            let app = axum::Router::new()
                .fallback(handle)
                .with_state(inner.clone());
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(l, app).await.unwrap();
            });
            Self { addr, inner }
        }

        pub fn base(&self) -> String {
            format!("http://{}", self.addr)
        }

        pub fn addr(&self) -> SocketAddr {
            self.addr
        }

        pub fn respond(
            &self,
            method: &str,
            path: &str,
            h: impl Fn(&Recorded) -> (u16, Value) + Send + Sync + 'static,
        ) {
            self.inner.lock().unwrap().routes.push((
                method.to_owned(),
                path.to_owned(),
                Arc::new(h),
            ));
        }

        pub fn requests(&self) -> Vec<Recorded> {
            self.inner.lock().unwrap().log.clone()
        }
    }
}
