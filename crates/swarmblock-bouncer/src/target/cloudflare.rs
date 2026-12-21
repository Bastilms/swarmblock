//! Cloudflare: IP-Liste einer Account-Rules-Liste.
//!
//! API (Rules Lists):
//! * `GET    /accounts/{account}/rules/lists/{list}/items?per_page=..&cursor=..`
//! * `POST   /accounts/{account}/rules/lists/{list}/items` (Körper: Array von
//!   `{"ip": "...", "comment": "..."}`; fügt hinzu)
//! * `DELETE /accounts/{account}/rules/lists/{list}/items` (Körper:
//!   `{"items": [{"id": "..."}]}`)
//! * `GET    /accounts/{account}/rules/lists/bulk_operations/{id}` (Status der
//!   asynchronen Operation: `pending`/`running`/`completed`/`failed`)
//!
//! Als eigen gelten nur Einträge mit dem Kommentar `swarmblock`; sie allein
//! werden gelesen, geschrieben und gelöscht. Fremde Einträge der Liste werden
//! nie angefasst, aber gezählt und gewarnt (Metrik `foreign_entries`).
//! Einträge, die nicht als IP/CIDR lesbar sind, werden ignoriert. Das API-Token wird vor jedem Abgleich neu
//! aus der Datei gelesen (Rotation ohne Neustart).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use ipnet::IpNet;
use serde_json::{json, Value};

use super::http::Http;
use super::{entry_text, parse_entry, Applied, Target};
use crate::error::TargetError;
use crate::fsutil::read_secret_file;

/// Einträge je Seite beim Lesen.
const PAGE_SIZE: usize = 500;
/// Einträge je Schreib-/Löschaufruf.
const BATCH: usize = 500;
/// Kommentar an eigenen Einträgen.
const COMMENT: &str = "swarmblock";
/// Höchstzahl gelesener Seiten (Schutz vor endloser Paginierung).
const MAX_PAGES: usize = 1000;

/// Zeitverhalten (in Tests verkürzbar).
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// Abstand der Statusabfragen einer asynchronen Operation.
    pub poll_interval: Duration,
    /// Höchstzahl Statusabfragen.
    pub max_polls: u32,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(1),
            max_polls: 120,
        }
    }
}

/// Cloudflare-Ziel.
#[derive(Debug)]
pub struct Cloudflare {
    name: String,
    http: Http,
    base: String,
    account: String,
    list: String,
    token_file: PathBuf,
    max: usize,
    timing: Timing,
    ids: Mutex<BTreeMap<IpNet, String>>,
    foreign: AtomicUsize,
}

impl Cloudflare {
    #[allow(clippy::too_many_arguments)]
    /// Neues Ziel.
    #[must_use]
    pub fn new(
        name: &str,
        http: Http,
        api_base: &str,
        account_id: &str,
        list_id: &str,
        token_file: PathBuf,
        max_entries: usize,
        timing: Timing,
    ) -> Self {
        Self {
            name: name.to_owned(),
            http,
            base: api_base.trim_end_matches('/').to_owned(),
            account: account_id.to_owned(),
            list: list_id.to_owned(),
            token_file,
            max: max_entries,
            timing,
            ids: Mutex::new(BTreeMap::new()),
            foreign: AtomicUsize::new(0),
        }
    }

    fn token(&self) -> Result<String, TargetError> {
        let text = read_secret_file(&self.token_file)
            .map_err(|e| TargetError::Credentials(e.to_string()))?;
        let t = text.trim();
        if t.is_empty() || t.contains(char::is_whitespace) {
            return Err(TargetError::Credentials(
                "API token file must contain exactly one token".into(),
            ));
        }
        Ok(t.to_owned())
    }

    fn items_url(&self) -> String {
        format!(
            "{}/accounts/{}/rules/lists/{}/items",
            self.base, self.account, self.list
        )
    }

    /// Führt eine Anfrage aus und prüft das Cloudflare-Hüllformat.
    async fn call(
        &self,
        token: &str,
        method: reqwest::Method,
        url: String,
        body: Option<Value>,
    ) -> Result<Value, TargetError> {
        let client = self.http.client().clone();
        let (status, bytes) = self
            .http
            .send(|| {
                let mut rb = client
                    .request(method.clone(), &url)
                    .bearer_auth(token)
                    .header("accept", "application/json");
                if let Some(b) = &body {
                    rb = rb.json(b);
                }
                rb
            })
            .await?;
        let v: Value = serde_json::from_slice(&bytes)
            .map_err(|_| TargetError::Response(format!("status {status}, body is not JSON")))?;
        let ok = v.get("success").and_then(Value::as_bool).unwrap_or(false);
        if !(200..300).contains(&status) || !ok {
            let msg = v
                .get("errors")
                .and_then(Value::as_array)
                .map(|e| {
                    e.iter()
                        .filter_map(|x| x.get("message").and_then(Value::as_str))
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| "no error message".into());
            return Err(TargetError::Api(format!("status {status}: {msg}")));
        }
        Ok(v)
    }

    async fn wait_operation(&self, token: &str, op: &str) -> Result<(), TargetError> {
        let url = format!(
            "{}/accounts/{}/rules/lists/bulk_operations/{op}",
            self.base, self.account
        );
        for _ in 0..self.timing.max_polls {
            let v = self
                .call(token, reqwest::Method::GET, url.clone(), None)
                .await?;
            let result = v.get("result").unwrap_or(&Value::Null);
            match result.get("status").and_then(Value::as_str) {
                Some("completed") => return Ok(()),
                Some("failed") => {
                    let err = result
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown error");
                    return Err(TargetError::Api(format!("bulk operation failed: {err}")));
                }
                Some("pending" | "running") => {}
                other => {
                    return Err(TargetError::Response(format!(
                        "unknown bulk operation status {other:?}"
                    )))
                }
            }
            tokio::time::sleep(self.timing.poll_interval).await;
        }
        Err(TargetError::Timeout(format!(
            "bulk operation {op} did not finish"
        )))
    }

    async fn run_operation(&self, token: &str, v: &Value) -> Result<(), TargetError> {
        let op = v
            .get("result")
            .and_then(|r| r.get("operation_id"))
            .and_then(Value::as_str)
            .ok_or_else(|| TargetError::Response("operation_id missing".into()))?;
        self.wait_operation(token, op).await
    }
}

#[async_trait]
impl Target for Cloudflare {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "cloudflare"
    }

    fn max_entries(&self) -> usize {
        self.max
    }

    fn foreign_entries(&self) -> usize {
        self.foreign.load(Ordering::Relaxed)
    }

    async fn list(&self) -> Result<BTreeSet<IpNet>, TargetError> {
        let token = self.token()?;
        let mut out = BTreeSet::new();
        let mut ids = BTreeMap::new();
        let mut foreign = 0usize;
        let mut cursor: Option<String> = None;
        let mut seen_cursors: BTreeSet<String> = BTreeSet::new();
        let mut pages = 0usize;
        loop {
            pages += 1;
            if pages > MAX_PAGES {
                return Err(TargetError::Response(format!(
                    "more than {MAX_PAGES} pages, giving up"
                )));
            }
            let mut url = format!("{}?per_page={PAGE_SIZE}", self.items_url());
            if let Some(c) = &cursor {
                url.push_str("&cursor=");
                url.push_str(&urlencode(c));
            }
            let v = self.call(&token, reqwest::Method::GET, url, None).await?;
            let items = v
                .get("result")
                .and_then(Value::as_array)
                .ok_or_else(|| TargetError::Response("result is not an array".into()))?;
            for it in items {
                let (Some(ip), Some(id)) = (
                    it.get("ip").and_then(Value::as_str).and_then(parse_entry),
                    it.get("id").and_then(Value::as_str),
                ) else {
                    continue;
                };
                if it.get("comment").and_then(Value::as_str) != Some(COMMENT) {
                    foreign += 1;
                    continue;
                }
                out.insert(ip);
                ids.insert(ip, id.to_owned());
            }
            cursor = v
                .get("result_info")
                .and_then(|r| r.get("cursors"))
                .and_then(|c| c.get("after"))
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
                .map(str::to_owned);
            let Some(next) = &cursor else { break };
            if items.is_empty() {
                break;
            }
            if !seen_cursors.insert(next.clone()) {
                return Err(TargetError::Response(
                    "pagination cursor repeated, giving up".into(),
                ));
            }
        }
        self.foreign.store(foreign, Ordering::Relaxed);
        if foreign > 0 {
            tracing::warn!(
                "cloudflare {}: {foreign} foreign entries (without the comment {COMMENT:?}) in the list are left untouched",
                self.name
            );
        }
        *self
            .ids
            .lock()
            .map_err(|_| TargetError::Api("poisoned".into()))? = ids;
        Ok(out)
    }

    async fn apply(&self, add: &[IpNet], remove: &[IpNet]) -> Result<Applied, TargetError> {
        let token = self.token()?;
        // Erst entfernen (schafft Platz), dann hinzufügen.
        let remove_ids: Vec<String> = {
            let ids = self
                .ids
                .lock()
                .map_err(|_| TargetError::Api("poisoned".into()))?;
            remove.iter().filter_map(|n| ids.get(n).cloned()).collect()
        };
        for chunk in remove_ids.chunks(BATCH) {
            let body =
                json!({ "items": chunk.iter().map(|id| json!({ "id": id })).collect::<Vec<_>>() });
            let v = self
                .call(
                    &token,
                    reqwest::Method::DELETE,
                    self.items_url(),
                    Some(body),
                )
                .await?;
            self.run_operation(&token, &v).await?;
        }
        for chunk in add.chunks(BATCH) {
            let body = Value::Array(
                chunk
                    .iter()
                    .map(|n| json!({ "ip": entry_text(n), "comment": COMMENT }))
                    .collect(),
            );
            let v = self
                .call(&token, reqwest::Method::POST, self.items_url(), Some(body))
                .await?;
            self.run_operation(&token, &v).await?;
        }
        Ok(Applied::all(add, remove))
    }
}

/// Prozentkodierung für Query-Werte.
fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::TempDir;
    use crate::target::http::Retry;
    use crate::target::testserver::{Recorded, TestServer};
    use std::os::unix::fs::PermissionsExt;

    fn token_file(t: &TempDir) -> PathBuf {
        let p = t.path().join("cf.token");
        std::fs::write(&p, "cf-secret-token\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p
    }

    fn target(srv: &TestServer, t: &TempDir) -> Cloudflare {
        Cloudflare::new(
            "cf",
            Http::new(
                None,
                Retry {
                    attempts: 3,
                    base_delay: Duration::from_millis(5),
                },
            )
            .unwrap(),
            &srv.base(),
            "acc1",
            "list1",
            token_file(t),
            100,
            Timing {
                poll_interval: Duration::from_millis(5),
                max_polls: 5,
            },
        )
    }

    fn net(s: &str) -> IpNet {
        parse_entry(s).unwrap()
    }

    fn page(items: &[(&str, &str)], after: Option<&str>) -> Value {
        json!({
            "success": true, "errors": [],
            "result": items.iter().map(|(id, ip)| json!({"id": id, "ip": ip, "comment": "swarmblock"})).collect::<Vec<_>>(),
            "result_info": { "cursors": { "after": after } }
        })
    }

    #[tokio::test]
    async fn lists_with_pagination_and_syncs_via_bulk_operations() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        srv.respond(
            "GET",
            "/accounts/acc1/rules/lists/list1/items",
            |r: &Recorded| {
                if r.query.contains("cursor=c2") {
                    (200, page(&[("i3", "2001:db8::/64")], None))
                } else {
                    (
                        200,
                        page(&[("i1", "1.1.1.1"), ("i2", "9.9.9.0/24")], Some("c2")),
                    )
                }
            },
        );
        srv.respond("DELETE", "/accounts/acc1/rules/lists/list1/items", |_| {
            (
                200,
                json!({"success": true, "result": {"operation_id": "op-del"}}),
            )
        });
        srv.respond("POST", "/accounts/acc1/rules/lists/list1/items", |_| {
            (
                200,
                json!({"success": true, "result": {"operation_id": "op-add"}}),
            )
        });
        let polls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let p2 = polls.clone();
        srv.respond(
            "GET",
            "/accounts/acc1/rules/lists/bulk_operations/op-del",
            move |_| {
                // erst "running", dann "completed"
                let n = p2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let st = if n == 0 { "running" } else { "completed" };
                (200, json!({"success": true, "result": {"status": st}}))
            },
        );
        srv.respond(
            "GET",
            "/accounts/acc1/rules/lists/bulk_operations/op-add",
            |_| {
                (
                    200,
                    json!({"success": true, "result": {"status": "completed"}}),
                )
            },
        );

        let cf = target(&srv, &t);
        let desired: BTreeSet<IpNet> = [net("1.1.1.1"), net("3.3.3.3"), net("2001:db8::1")]
            .into_iter()
            .collect();
        let r = cf.sync(&desired).await.unwrap();
        assert_eq!((r.added, r.removed, r.unchanged), (2, 2, 1));

        let reqs = srv.requests();
        // Authentifizierung ohne Token in URL
        assert!(reqs
            .iter()
            .all(|r| r.header("authorization") == Some("Bearer cf-secret-token")));
        assert!(reqs.iter().all(|r| !r.query.contains("secret")));
        let del = reqs.iter().find(|r| r.method == "DELETE").unwrap();
        let body: Value = serde_json::from_slice(&del.body).unwrap();
        let ids: BTreeSet<&str> = body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["i2", "i3"].into_iter().collect());
        let post = reqs.iter().find(|r| r.method == "POST").unwrap();
        let body: Value = serde_json::from_slice(&post.body).unwrap();
        let ips: BTreeSet<&str> = body
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["ip"].as_str().unwrap())
            .collect();
        assert_eq!(ips, ["3.3.3.3", "2001:db8::1"].into_iter().collect());
        assert_eq!(body[0]["comment"], "swarmblock");
        // Reihenfolge: Löschen vor Hinzufügen
        let pos = |m: &str| {
            reqs.iter()
                .position(|r| r.method == m && !r.path.contains("bulk"))
                .unwrap()
        };
        assert!(pos("DELETE") < pos("POST"));
        assert!(polls.load(std::sync::atomic::Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn retries_transient_errors_and_reports_api_errors() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n2 = n.clone();
        srv.respond("GET", "/accounts/acc1/rules/lists/list1/items", move |_| {
            if n2.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 2 {
                (503, json!({"success": false}))
            } else {
                (200, page(&[("i1", "1.1.1.1")], None))
            }
        });
        let cf = target(&srv, &t);
        assert_eq!(cf.list().await.unwrap().len(), 1);
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 3);

        let srv2 = TestServer::start().await;
        srv2.respond("GET", "/accounts/acc1/rules/lists/list1/items", |_| {
            (
                403,
                json!({"success": false, "errors": [{"code": 10000, "message": "Authentication error"}]}),
            )
        });
        let cf2 = target(&srv2, &t);
        let e = cf2.list().await.unwrap_err().to_string();
        assert!(
            e.contains("403") && e.contains("Authentication error"),
            "{e}"
        );
        assert!(!e.contains("cf-secret-token"));
        // 403 wird nicht wiederholt
        assert_eq!(srv2.requests().len(), 1);
    }

    #[tokio::test]
    async fn failed_bulk_operation_is_an_error() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        srv.respond("POST", "/accounts/acc1/rules/lists/list1/items", |_| {
            (
                200,
                json!({"success": true, "result": {"operation_id": "x"}}),
            )
        });
        srv.respond(
            "GET",
            "/accounts/acc1/rules/lists/bulk_operations/x",
            |_| {
                (
                    200,
                    json!({"success": true, "result": {"status": "failed", "error": "list full"}}),
                )
            },
        );
        let cf = target(&srv, &t);
        let e = cf
            .apply(&[net("1.2.3.4")], &[])
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("list full"), "{e}");
    }

    #[tokio::test]
    async fn missing_token_file_is_a_credentials_error() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        let mut cf = target(&srv, &t);
        cf.token_file = t.path().join("missing");
        assert!(matches!(cf.list().await, Err(TargetError::Credentials(_))));
    }

    #[tokio::test]
    async fn foreign_entries_are_counted_and_never_deleted() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        srv.respond("GET", "/accounts/acc1/rules/lists/list1/items", |_| {
            (
                200,
                json!({"success": true, "result": [
                    {"id": "mine", "ip": "1.1.1.1", "comment": "swarmblock"},
                    {"id": "theirs", "ip": "9.9.9.9", "comment": "office"},
                    {"id": "nocomment", "ip": "8.8.8.8"}
                ], "result_info": {"cursors": {"after": null}}}),
            )
        });
        srv.respond("DELETE", "/accounts/acc1/rules/lists/list1/items", |_| {
            (
                200,
                json!({"success": true, "result": {"operation_id": "d"}}),
            )
        });
        srv.respond(
            "GET",
            "/accounts/acc1/rules/lists/bulk_operations/d",
            |_| {
                (
                    200,
                    json!({"success": true, "result": {"status": "completed"}}),
                )
            },
        );
        let cf = target(&srv, &t);
        let r = cf.sync(&BTreeSet::new()).await.unwrap();
        assert_eq!((r.removed, r.unchanged), (1, 0));
        assert_eq!(cf.foreign_entries(), 2);
        let del = srv
            .requests()
            .into_iter()
            .find(|r| r.method == "DELETE")
            .unwrap();
        let body: Value = serde_json::from_slice(&del.body).unwrap();
        assert_eq!(body["items"], json!([{"id": "mine"}]));
    }

    #[tokio::test]
    async fn constant_cursor_and_endless_pagination_are_aborted() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        srv.respond("GET", "/accounts/acc1/rules/lists/list1/items", |_| {
            (200, page(&[("i1", "1.1.1.1")], Some("same")))
        });
        let cf = target(&srv, &t);
        let e = cf.list().await.unwrap_err().to_string();
        assert!(e.contains("cursor repeated"), "{e}");
        assert!(srv.requests().len() <= 3);

        let srv2 = TestServer::start().await;
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        srv2.respond("GET", "/accounts/acc1/rules/lists/list1/items", move |_| {
            let i = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (200, page(&[("i", "1.1.1.1")], Some(&format!("cursor-{i}"))))
        });
        let cf2 = target(&srv2, &t);
        let e = cf2.list().await.unwrap_err().to_string();
        assert!(e.contains("pages"), "{e}");
        assert_eq!(srv2.requests().len(), MAX_PAGES);
    }
}
