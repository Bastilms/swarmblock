//! Ziel-Backends (Cloudflare, AWS WAF, OPNsense, Mock) und der gemeinsame,
//! diff-basierte Abgleich.
//!
//! Ein Ziel verwaltet ausschließlich *eigene* Einträge: die eigene
//! Cloudflare-Liste, die eigenen AWS-IPSets bzw. den eigenen OPNsense-Alias.
//! Fremde Listen/Aliase werden nie angefasst. Vor jedem Abgleich wird der
//! Ist-Zustand gelesen, nur die Differenz wird geschrieben.
//!
//! Im Dry-Run ([`Target::sync_dry`]) wird nichts Neues geschrieben: fehlende
//! Einträge werden als "würde sperren" gemeldet, Entfernungen laufen weiter.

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

/// Ergebnis eines Abgleichs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Neu geschriebene Einträge.
    pub added: usize,
    /// Entfernte Einträge.
    pub removed: usize,
    /// Unveränderte Einträge.
    pub unchanged: usize,
    /// Einträge im Ziel nach dem Abgleich.
    pub total: usize,
    /// Im Dry-Run: Einträge, die gesperrt würden.
    pub would_block: BTreeSet<IpNet>,
    /// Einzelne Änderungen, die fehlgeschlagen sind.
    pub failed: usize,
    /// Änderungen, die auf den nächsten Lauf zurückgestellt wurden.
    pub deferred: usize,
}

/// Tatsächlich ausgeführte Änderungen eines [`Target::apply`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Applied {
    /// Geschriebene Einträge.
    pub added: usize,
    /// Entfernte Einträge.
    pub removed: usize,
    /// Fehlgeschlagene Einzeländerungen.
    pub failed: usize,
    /// Zurückgestellte Änderungen.
    pub deferred: usize,
}

impl Applied {
    /// Alle Änderungen vollständig ausgeführt.
    #[must_use]
    pub fn all(add: &[IpNet], remove: &[IpNet]) -> Self {
        Self {
            added: add.len(),
            removed: remove.len(),
            ..Self::default()
        }
    }
}

/// Zu schreibende und zu entfernende Einträge.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diff {
    /// Fehlt im Ziel.
    pub add: Vec<IpNet>,
    /// Im Ziel, aber nicht mehr gewünscht.
    pub remove: Vec<IpNet>,
    /// In beiden.
    pub unchanged: usize,
}

/// Berechnet die Differenz zwischen Ist- und Sollzustand.
#[must_use]
pub fn diff(current: &BTreeSet<IpNet>, desired: &BTreeSet<IpNet>) -> Diff {
    Diff {
        add: desired.difference(current).copied().collect(),
        remove: current.difference(desired).copied().collect(),
        unchanged: current.intersection(desired).count(),
    }
}

/// Ein Ziel-Backend.
#[async_trait]
pub trait Target: Send + Sync {
    /// Name des Ziels (Label in Logs und Metriken).
    fn name(&self) -> &str;
    /// Art des Ziels.
    fn kind(&self) -> &'static str;
    /// Höchstzahl Einträge, die das Ziel aufnimmt.
    fn max_entries(&self) -> usize;
    /// Ob das Ziel diesen Eintrag aufnehmen kann (z. B. IPv6 ohne IPSet).
    fn accepts(&self, _net: &IpNet) -> bool {
        true
    }
    /// Zahl fremder Einträge, die beim letzten [`Target::list`] gesehen und
    /// bewusst nicht angefasst wurden.
    fn foreign_entries(&self) -> usize {
        0
    }
    /// Liest die eigenen Einträge des Ziels.
    async fn list(&self) -> Result<BTreeSet<IpNet>, TargetError>;
    /// Wendet eine Differenz an (nach einem vorherigen [`Target::list`]) und
    /// meldet, was tatsächlich ausgeführt wurde.
    async fn apply(&self, add: &[IpNet], remove: &[IpNet]) -> Result<Applied, TargetError>;

    /// Gleicht das Ziel mit `desired` ab.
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
            // Nach dem Abgleich im Ziel: unverändert + tatsächlich geschrieben
            // + noch nicht entfernte.
            total: d.unchanged + done.added + (d.remove.len() - done.removed),
            would_block: BTreeSet::new(),
            failed: done.failed,
            deferred: done.deferred,
        })
    }

    /// Dry-Run-Abgleich: schreibt nichts Neues, entfernt aber nicht mehr
    /// gewünschte Einträge und meldet, was gesperrt würde.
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

/// Parst einen Eintrag eines Ziels (`1.2.3.4`, `1.2.3.0/24`, `2001:db8::/32`).
#[must_use]
pub fn parse_entry(text: &str) -> Option<IpNet> {
    let text = text.trim();
    text.parse::<IpNet>()
        .ok()
        .or_else(|| text.parse::<std::net::IpAddr>().ok().map(IpNet::from))
        .map(swarmblock_core::net::normalize_net)
}

/// Schreibweise für Ziele: Einzeladressen ohne `/32` bzw. `/128`.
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
        // zweiter Lauf: nichts zu tun, kein apply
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

/// Lokaler Mock-HTTP-Server für Backend-Tests (nur Tests).
#[cfg(test)]
pub mod testserver {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use axum::extract::{Request, State};
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use serde_json::Value;

    /// Aufgezeichnete Anfrage.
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

    /// HTTP-Server auf 127.0.0.1 mit programmierbaren Antworten je Methode/Pfad.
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
