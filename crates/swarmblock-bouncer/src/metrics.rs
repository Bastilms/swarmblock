//! Minimal Prometheus metrics (text format 0.0.4) without a global recorder.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::http::{header, HeaderValue};
use axum::routing::get;

type Key = (String, Vec<(String, String)>);

#[derive(Default)]
struct Inner {
    counters: BTreeMap<Key, u64>,
    gauges: BTreeMap<Key, f64>,
}

/// Metrics registry.
#[derive(Default)]
pub struct Metrics {
    inner: Mutex<Inner>,
}

fn key(name: &str, labels: &[(&str, &str)]) -> Key {
    let mut l: Vec<(String, String)> = labels
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    l.sort();
    (format!("swarmblock_bouncer_{name}"), l)
}

fn escape(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

impl Metrics {
    /// New registry.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Increases a counter.
    pub fn inc(&self, name: &str, labels: &[(&str, &str)], by: u64) {
        if let Ok(mut g) = self.inner.lock() {
            *g.counters.entry(key(name, labels)).or_insert(0) += by;
        }
    }

    /// Sets a measured value.
    pub fn set(&self, name: &str, labels: &[(&str, &str)], v: f64) {
        if let Ok(mut g) = self.inner.lock() {
            g.gauges.insert(key(name, labels), v);
        }
    }

    /// Removes all values of the family `name` (all label combinations).
    pub fn clear_gauges(&self, name: &str) {
        let full = format!("swarmblock_bouncer_{name}");
        if let Ok(mut g) = self.inner.lock() {
            g.gauges.retain(|k, _| k.0 != full);
        }
    }

    /// Counter value.
    #[must_use]
    pub fn counter(&self, name: &str, labels: &[(&str, &str)]) -> u64 {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.counters.get(&key(name, labels)).copied())
            .unwrap_or(0)
    }

    /// Measured value.
    #[must_use]
    pub fn gauge(&self, name: &str, labels: &[(&str, &str)]) -> Option<f64> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.gauges.get(&key(name, labels)).copied())
    }

    /// Text representation.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        let Ok(g) = self.inner.lock() else {
            return out;
        };
        let emit = |out: &mut String, last: &mut String, k: &Key, kind: &str, val: String| {
            if k.0 != *last {
                let _ = writeln!(out, "# TYPE {} {kind}", k.0);
                last.clone_from(&k.0);
            }
            if k.1.is_empty() {
                let _ = writeln!(out, "{} {val}", k.0);
            } else {
                let l: Vec<String> =
                    k.1.iter()
                        .map(|(a, b)| format!("{a}=\"{}\"", escape(b)))
                        .collect();
                let _ = writeln!(out, "{}{{{}}} {val}", k.0, l.join(","));
            }
        };
        let mut last = String::new();
        for (k, v) in &g.counters {
            emit(&mut out, &mut last, k, "counter", v.to_string());
        }
        last.clear();
        for (k, v) in &g.gauges {
            emit(&mut out, &mut last, k, "gauge", v.to_string());
        }
        out
    }
}

/// Runs the metrics listener (loopback) until `shutdown` is complete.
pub async fn serve(
    listener: tokio::net::TcpListener,
    metrics: Arc<Metrics>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let m = metrics.clone();
    let app = axum::Router::new().route(
        "/metrics",
        get(move || {
            let m = m.clone();
            async move {
                (
                    [(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
                    )],
                    m.render(),
                )
            }
        }),
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
}

/// Binds the metrics listener.
pub async fn bind(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(addr).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_counters_and_gauges_with_labels() {
        let m = Metrics::new();
        m.inc("sync_total", &[("target", "a"), ("result", "ok")], 2);
        m.inc("sync_total", &[("target", "a"), ("result", "ok")], 1);
        m.set("entries", &[("target", "a\"b")], 5.0);
        assert_eq!(
            m.counter("sync_total", &[("result", "ok"), ("target", "a")]),
            3
        );
        let t = m.render();
        assert!(t.contains("# TYPE swarmblock_bouncer_sync_total counter"));
        assert!(t.contains("swarmblock_bouncer_sync_total{result=\"ok\",target=\"a\"} 3"));
        assert!(t.contains("swarmblock_bouncer_entries{target=\"a\\\"b\"} 5"));
    }
}
