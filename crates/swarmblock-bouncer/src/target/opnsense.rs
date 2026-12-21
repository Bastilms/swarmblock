//! OPNsense: Alias-Verwaltung über `alias_util` der API.
//!
//! * `GET  /api/firewall/alias_util/list/{alias}` (Seiten über `current` und
//!   `rowCount`; Zeilen `{"ip": "..."}`)
//! * `POST /api/firewall/alias_util/add/{alias}` (Körper `{"address": "..."}`)
//! * `POST /api/firewall/alias_util/delete/{alias}` (Körper `{"address": "..."}`)
//!
//! Der Alias muss vorher angelegt sein (Typ Host/Netzwerk). Die `alias_util`-
//! Aufrufe ändern den Laufzeitinhalt der pf-Tabelle (kein `reconfigure`
//! nötig); der Bouncer gleicht beim Start und danach periodisch ab. Je Abgleich
//! werden höchstens [`MAX_CHANGES_PER_SYNC`] Änderungen geschrieben (erst
//! Hinzufügen, dann Entfernen), der Rest wird zurückgestellt und folgt im
//! nächsten Lauf. Ein fehlschlagender Einzelaufruf bricht den Abgleich nicht
//! ab; er wird gezählt und im Bericht als fehlgeschlagen gemeldet. API-Key und -Secret (HTTP Basic) werden vor jedem
//! Abgleich aus der Datei gelesen.

use std::collections::BTreeSet;
use std::path::PathBuf;

use async_trait::async_trait;
use ipnet::IpNet;
use serde_json::{json, Value};

use super::http::Http;
use super::{entry_text, parse_entry, Applied, Target};
use crate::error::TargetError;
use crate::fsutil::read_secret_file;

/// Zeilen je Seite beim Lesen.
const PAGE_SIZE: u64 = 1000;
/// Höchstzahl Schreibaufrufe je Abgleich.
pub const MAX_CHANGES_PER_SYNC: usize = 500;
/// Höchstzahl gelesener Seiten (Schutz vor Endlosschleifen).
const MAX_PAGES: u64 = 1000;
/// Abbruch nach so vielen Fehlern in Folge (Rest wird zurückgestellt).
const MAX_CONSECUTIVE_FAILURES: usize = 10;

/// OPNsense-Ziel.
#[derive(Debug)]
pub struct Opnsense {
    name: String,
    http: Http,
    base: String,
    alias: String,
    credentials_file: PathBuf,
    max: usize,
}

impl Opnsense {
    /// Neues Ziel.
    #[must_use]
    pub fn new(
        name: &str,
        http: Http,
        base_url: &str,
        alias: &str,
        credentials_file: PathBuf,
        max_entries: usize,
    ) -> Self {
        Self {
            name: name.to_owned(),
            http,
            base: base_url.trim_end_matches('/').to_owned(),
            alias: alias.to_owned(),
            credentials_file,
            max: max_entries,
        }
    }

    fn credentials(&self) -> Result<(String, String), TargetError> {
        let text = read_secret_file(&self.credentials_file)
            .map_err(|e| TargetError::Credentials(e.to_string()))?;
        let (mut key, mut secret) = (None, None);
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match k.trim() {
                    "key" => key = Some(v.trim().to_owned()),
                    "secret" => secret = Some(v.trim().to_owned()),
                    _ => {}
                }
            }
        }
        match (key, secret) {
            (Some(k), Some(s)) if !k.is_empty() && !s.is_empty() => Ok((k, s)),
            _ => Err(TargetError::Credentials(
                "key= and secret= are required".into(),
            )),
        }
    }

    async fn call(
        &self,
        creds: &(String, String),
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, TargetError> {
        let url = format!("{}{path}", self.base);
        let client = self.http.client().clone();
        let (status, bytes) = self
            .http
            .send(|| {
                let mut rb = client
                    .request(method.clone(), &url)
                    .basic_auth(&creds.0, Some(&creds.1))
                    .header("accept", "application/json");
                if let Some(b) = &body {
                    rb = rb.json(b);
                }
                rb
            })
            .await?;
        if !(200..300).contains(&status) {
            return Err(TargetError::Api(format!("{path} status {status}")));
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| TargetError::Response(format!("{path}: body is not JSON")))
    }
}

#[async_trait]
impl Target for Opnsense {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "opnsense"
    }

    fn max_entries(&self) -> usize {
        self.max
    }

    async fn list(&self) -> Result<BTreeSet<IpNet>, TargetError> {
        let creds = self.credentials()?;
        let mut out = BTreeSet::new();
        for page in 1..=MAX_PAGES {
            let path = format!(
                "/api/firewall/alias_util/list/{}?current={page}&rowCount={PAGE_SIZE}",
                self.alias
            );
            let v = self.call(&creds, reqwest::Method::GET, &path, None).await?;
            let rows = v
                .get("rows")
                .and_then(Value::as_array)
                .ok_or_else(|| TargetError::Response("rows missing".into()))?;
            out.extend(
                rows.iter()
                    .filter_map(|r| r.get("ip").and_then(Value::as_str))
                    .filter_map(parse_entry),
            );
            // Server können `rowCount` begrenzen; eine Seite mit weniger
            // Zeilen als `rowCount` ist die letzte.
            let row_count = v
                .get("rowCount")
                .and_then(Value::as_u64)
                .filter(|n| *n > 0)
                .map_or(PAGE_SIZE, |n| n.min(PAGE_SIZE));
            if (rows.len() as u64) < row_count {
                return Ok(out);
            }
        }
        Err(TargetError::Response(format!(
            "alias list has more than {MAX_PAGES} pages"
        )))
    }

    async fn apply(&self, add: &[IpNet], remove: &[IpNet]) -> Result<Applied, TargetError> {
        let creds = self.credentials()?;
        let mut budget = MAX_CHANGES_PER_SYNC;
        let mut out = Applied::default();
        let mut consecutive = 0usize;
        let mut last_error = String::new();
        let mut stopped = false;
        // Erst hinzufügen (Schutz hat Vorrang), dann entfernen.
        for (op, nets) in [("add", add), ("delete", remove)] {
            for n in nets {
                if stopped || budget == 0 {
                    out.deferred += 1;
                    continue;
                }
                budget -= 1;
                let path = format!("/api/firewall/alias_util/{op}/{}", self.alias);
                let result = self
                    .call(
                        &creds,
                        reqwest::Method::POST,
                        &path,
                        Some(json!({ "address": entry_text(n) })),
                    )
                    .await
                    .and_then(|v| {
                        if v.get("status").and_then(Value::as_str) == Some("done") {
                            Ok(())
                        } else {
                            Err(TargetError::Api(format!("{op} {n} was not accepted")))
                        }
                    });
                match result {
                    Ok(()) => {
                        consecutive = 0;
                        if op == "add" {
                            out.added += 1;
                        } else {
                            out.removed += 1;
                        }
                    }
                    Err(e) => {
                        out.failed += 1;
                        consecutive += 1;
                        last_error = e.to_string();
                        tracing::warn!("opnsense {}: {op} {n} failed: {e}", self.name);
                        if consecutive >= MAX_CONSECUTIVE_FAILURES {
                            stopped = true;
                        }
                    }
                }
            }
        }
        if out.deferred > 0 {
            tracing::info!(
                "opnsense {}: {} change(s) deferred to the next sync",
                self.name,
                out.deferred
            );
        }
        if out.failed > 0 && out.added + out.removed == 0 {
            return Err(TargetError::Api(format!(
                "all {} executed change(s) failed, last error: {last_error}",
                out.failed
            )));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::TempDir;
    use crate::target::http::Retry;
    use crate::target::testserver::TestServer;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    fn net(s: &str) -> IpNet {
        parse_entry(s).unwrap()
    }

    fn target(srv: &TestServer, t: &TempDir) -> Opnsense {
        let p = t.path().join("opn.cred");
        std::fs::write(&p, "key=APIKEY\nsecret=APISECRET\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        Opnsense::new(
            "fw",
            Http::new(
                None,
                Retry {
                    attempts: 2,
                    base_delay: Duration::from_millis(5),
                },
            )
            .unwrap(),
            &srv.base(),
            "swarmblock",
            p,
            100,
        )
    }

    #[tokio::test]
    async fn lists_pages_and_applies_single_changes() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        srv.respond("GET", "/api/firewall/alias_util/list/swarmblock", |r| {
            let rows = if r.query.contains("current=2") {
                json!([{"ip": "5.5.5.5"}])
            } else {
                // volle Seite (rowCount Zeilen) ohne `total`
                let mut v = vec![json!({"ip": "1.1.1.1"}), json!({"ip": "9.9.9.0/24"})];
                for i in 0..998u32 {
                    v.push(json!({"ip": format!("10.{}.{}.1", i / 250, i % 250)}));
                }
                Value::Array(v)
            };
            (200, json!({"rowCount": 1000, "current": 1, "rows": rows}))
        });
        srv.respond("POST", "/api/firewall/alias_util/add/swarmblock", |_| {
            (200, json!({"status": "done"}))
        });
        srv.respond("POST", "/api/firewall/alias_util/delete/swarmblock", |_| {
            (200, json!({"status": "done"}))
        });
        let mut o = target(&srv, &t);
        o.max = 10_000;
        let mut desired: BTreeSet<IpNet> = [net("1.1.1.1"), net("3.3.3.3"), net("2001:db8::/64")]
            .into_iter()
            .collect();
        for i in 0..998u32 {
            desired.insert(net(&format!("10.{}.{}.1", i / 250, i % 250)));
        }
        let r = o.sync(&desired).await.unwrap();
        assert_eq!((r.added, r.removed, r.unchanged), (2, 2, 999));
        let reqs = srv.requests();
        // HTTP Basic mit key:secret ("APIKEY:APISECRET")
        assert!(reqs
            .iter()
            .all(|r| r.header("authorization") == Some("Basic QVBJS0VZOkFQSVNFQ1JFVA==")));
        let bodies = |op: &str| -> BTreeSet<String> {
            reqs.iter()
                .filter(|r| r.method == "POST" && r.path.contains(op))
                .map(|r| {
                    serde_json::from_slice::<Value>(&r.body).unwrap()["address"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .collect()
        };
        assert_eq!(
            bodies("/add/"),
            ["3.3.3.3", "2001:db8::/64"]
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        );
        assert_eq!(
            bodies("/delete/"),
            ["9.9.9.0/24", "5.5.5.5"]
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        );
        assert!(reqs.iter().any(|r| r.query.contains("current=2")));
    }

    #[tokio::test]
    async fn rejected_change_and_http_errors_fail() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        srv.respond("POST", "/api/firewall/alias_util/add/swarmblock", |_| {
            (200, json!({"status": "failed"}))
        });
        let o = target(&srv, &t);
        let e = o
            .apply(&[net("1.2.3.4")], &[])
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("not accepted"), "{e}");
        assert!(e.contains("failed"), "{e}");
        srv.respond("GET", "/api/firewall/alias_util/list/swarmblock", |_| {
            (401, json!({}))
        });
        assert!(o.list().await.unwrap_err().to_string().contains("401"));
    }

    #[tokio::test]
    async fn single_failures_do_not_block_the_rest_and_adds_come_first() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        srv.respond("POST", "/api/firewall/alias_util/add/swarmblock", |_| {
            (200, json!({"status": "done"}))
        });
        srv.respond("POST", "/api/firewall/alias_util/delete/swarmblock", |r| {
            let a = serde_json::from_slice::<Value>(&r.body).unwrap();
            if a["address"] == "9.9.9.9" {
                (200, json!({"status": "failed"}))
            } else {
                (200, json!({"status": "done"}))
            }
        });
        let o = target(&srv, &t);
        let a = o
            .apply(
                &[net("3.3.3.3"), net("4.4.4.4")],
                &[net("8.8.8.8"), net("9.9.9.9"), net("7.7.7.7")],
            )
            .await
            .unwrap();
        assert_eq!((a.added, a.removed, a.failed, a.deferred), (2, 2, 1, 0));
        let reqs = srv.requests();
        let last_add = reqs.iter().rposition(|r| r.path.contains("/add/")).unwrap();
        let first_del = reqs
            .iter()
            .position(|r| r.path.contains("/delete/"))
            .unwrap();
        assert!(last_add < first_del, "adds before removes");
    }

    #[tokio::test]
    async fn budget_defers_the_rest_and_the_report_is_honest() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        srv.respond("GET", "/api/firewall/alias_util/list/swarmblock", |_| {
            (200, json!({"rowCount": 1000, "rows": []}))
        });
        srv.respond("POST", "/api/firewall/alias_util/add/swarmblock", |_| {
            (200, json!({"status": "done"}))
        });
        let mut o = target(&srv, &t);
        o.max = 10_000;
        let desired: BTreeSet<IpNet> = (0..MAX_CHANGES_PER_SYNC + 20)
            .map(|i| net(&format!("10.1.{}.{}", i / 250, i % 250 + 1)))
            .collect();
        let r = o.sync(&desired).await.unwrap();
        assert_eq!(r.added, MAX_CHANGES_PER_SYNC);
        assert_eq!(r.deferred, 20);
        assert_eq!(r.failed, 0);
        assert_eq!(r.total, MAX_CHANGES_PER_SYNC);
    }

    #[tokio::test]
    async fn consecutive_failures_stop_the_run_and_defer_the_rest() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        srv.respond("POST", "/api/firewall/alias_util/add/swarmblock", |r| {
            let a = serde_json::from_slice::<Value>(&r.body).unwrap();
            if a["address"].as_str().unwrap().starts_with("1.") {
                (200, json!({"status": "done"}))
            } else {
                (200, json!({"status": "failed"}))
            }
        });
        let o = target(&srv, &t);
        let mut add = vec![net("1.1.1.1")];
        add.extend((0..30).map(|i| net(&format!("2.2.2.{i}"))));
        let a = o.apply(&add, &[]).await.unwrap();
        assert_eq!(a.added, 1);
        assert_eq!(a.failed, MAX_CONSECUTIVE_FAILURES);
        assert_eq!(a.deferred, 31 - 1 - MAX_CONSECUTIVE_FAILURES);
    }
}
