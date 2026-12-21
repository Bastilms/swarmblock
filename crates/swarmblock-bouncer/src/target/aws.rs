//! AWS WAF v2: zwei IPSets (IPv4 und IPv6), per SigV4-signiertem JSON-Aufruf
//! (`GetIPSet`/`UpdateIPSet`, Protokoll `application/x-amz-json-1.1`).
//!
//! `UpdateIPSet` ersetzt die komplette Adressliste und verlangt das beim
//! Lesen gelieferte `LockToken` (optimistisches Sperren). Ein Konflikt
//! (`WAFOptimisticLockException`) führt zu einem Fehler; der nächste Abgleich
//! liest neu. Zugangsdaten werden vor jedem Abgleich neu aus Datei bzw.
//! Umgebung gelesen. Es werden ausschließlich die konfigurierten IPSets
//! verändert. Adressen werden immer als CIDR geschrieben (`1.2.3.4/32`).
//!
//! # Besitz
//!
//! Weil `UpdateIPSet` das ganze Set ersetzt, gehört das Set exklusiv diesem
//! Bouncer. Jede Schreibung setzt die Beschreibung des IPSets auf einen
//! Fingerabdruck der geschriebenen Adressen (`swarmblock-managed:<hex>`). Passt
//! der Fingerabdruck beim Lesen nicht zu den vorhandenen Adressen (Set nicht
//! von uns zuletzt geschrieben, z. B. beim ersten Lauf oder nach einer
//! Fremdänderung) und ist das Set nicht leer, wird gewarnt und dieses Ziel
//! bricht ab, bis in der Konfiguration `take_ownership = true` gesetzt wird.
//! Dann werden fremde Einträge überschrieben (und die Beschreibung ersetzt).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use ipnet::IpNet;
use serde_json::{json, Value};

use super::http::Http;
use super::sigv4::{self, Credentials, SignInput};
use super::{parse_entry, Applied, Target};
use crate::config::IpSetRef;
use crate::error::TargetError;
use crate::fsutil::read_secret_file;

const SERVICE: &str = "wafv2";
const TARGET_PREFIX: &str = "AWSWAF_20190729";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Family {
    V4,
    V6,
}

fn family(net: &IpNet) -> Family {
    match net {
        IpNet::V4(_) => Family::V4,
        IpNet::V6(_) => Family::V6,
    }
}

#[derive(Debug, Clone)]
struct SetState {
    addresses: BTreeSet<IpNet>,
    lock_token: String,
}

/// Präfix der Beschreibung eines von diesem Bouncer geschriebenen IPSets.
const MARKER_PREFIX: &str = "swarmblock-managed:";

/// Beschreibung mit dem Fingerabdruck der Adressen.
fn marker(addresses: &BTreeSet<IpNet>) -> String {
    let mut h = blake3::Hasher::new();
    for a in addresses {
        h.update(a.to_string().as_bytes());
        h.update(b"\n");
    }
    format!("{MARKER_PREFIX}{}", &h.finalize().to_hex()[..32])
}

/// AWS-WAF-Ziel.
#[derive(Debug)]
pub struct AwsWaf {
    name: String,
    http: Http,
    endpoint: reqwest::Url,
    host: String,
    region: String,
    scope: String,
    v4: IpSetRef,
    v6: Option<IpSetRef>,
    credentials_file: Option<PathBuf>,
    max: usize,
    take_ownership: bool,
    foreign: AtomicUsize,
    cache: Mutex<BTreeMap<Family, SetState>>,
}

impl AwsWaf {
    #[allow(clippy::too_many_arguments)]
    /// Neues Ziel. `endpoint`: Standard `https://wafv2.<region>.amazonaws.com`.
    pub fn new(
        name: &str,
        http: Http,
        region: &str,
        scope: &str,
        v4: IpSetRef,
        v6: Option<IpSetRef>,
        credentials_file: Option<PathBuf>,
        max_entries: usize,
        endpoint: Option<&str>,
        take_ownership: bool,
    ) -> Result<Self, TargetError> {
        let url = endpoint.map_or_else(
            || format!("https://wafv2.{region}.amazonaws.com/"),
            str::to_owned,
        );
        let endpoint = reqwest::Url::parse(&url)
            .map_err(|e| TargetError::Credentials(format!("invalid endpoint: {e}")))?;
        let host = match (endpoint.host_str(), endpoint.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_owned(),
            _ => return Err(TargetError::Credentials("endpoint has no host".into())),
        };
        Ok(Self {
            name: name.to_owned(),
            http,
            endpoint,
            host,
            region: region.to_owned(),
            scope: scope.to_owned(),
            v4,
            v6,
            credentials_file,
            max: max_entries,
            take_ownership,
            foreign: AtomicUsize::new(0),
            cache: Mutex::new(BTreeMap::new()),
        })
    }

    /// Liest die Zugangsdaten aus Datei (`key=value`) oder Umgebung.
    fn credentials(&self) -> Result<Credentials, TargetError> {
        let (mut id, mut secret, mut token) = (None, None, None);
        if let Some(path) = &self.credentials_file {
            let text =
                read_secret_file(path).map_err(|e| TargetError::Credentials(e.to_string()))?;
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = line.split_once('=') {
                    let v = v.trim().to_owned();
                    match k.trim() {
                        "aws_access_key_id" => id = Some(v),
                        "aws_secret_access_key" => secret = Some(v),
                        "aws_session_token" => token = Some(v),
                        _ => {}
                    }
                }
            }
        } else {
            id = std::env::var("AWS_ACCESS_KEY_ID").ok();
            secret = std::env::var("AWS_SECRET_ACCESS_KEY").ok();
            token = std::env::var("AWS_SESSION_TOKEN").ok();
        }
        match (id, secret) {
            (Some(a), Some(s)) if !a.is_empty() && !s.is_empty() => Ok(Credentials {
                access_key: a,
                secret_key: s,
                session_token: token.filter(|t| !t.is_empty()),
            }),
            _ => Err(TargetError::Credentials(
                "aws_access_key_id and aws_secret_access_key are required".into(),
            )),
        }
    }

    fn set_ref(&self, fam: Family) -> Option<&IpSetRef> {
        match fam {
            Family::V4 => Some(&self.v4),
            Family::V6 => self.v6.as_ref(),
        }
    }

    async fn call(
        &self,
        creds: &Credentials,
        op: &str,
        body: &Value,
    ) -> Result<Value, TargetError> {
        let payload = serde_json::to_vec(body)
            .map_err(|e| TargetError::Response(format!("cannot encode request: {e}")))?;
        let client = self.http.client().clone();
        let target = format!("{TARGET_PREFIX}.{op}");
        let (status, bytes) = self
            .http
            .send(|| {
                let amz_date = sigv4::amz_date(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs()),
                );
                let mut headers: Vec<(&str, &str)> = vec![
                    ("content-type", "application/x-amz-json-1.1"),
                    ("host", &self.host),
                    ("x-amz-date", &amz_date),
                    ("x-amz-target", &target),
                ];
                if let Some(t) = &creds.session_token {
                    headers.push(("x-amz-security-token", t));
                }
                let sig = sigv4::sign(
                    creds,
                    &SignInput {
                        method: "POST",
                        path: "/",
                        query: "",
                        headers: &headers,
                        body: &payload,
                        region: &self.region,
                        service: SERVICE,
                        amz_date: &amz_date,
                    },
                );
                let mut rb = client
                    .post(self.endpoint.clone())
                    .header("content-type", "application/x-amz-json-1.1")
                    .header("x-amz-date", &amz_date)
                    .header("x-amz-target", &target)
                    .header("authorization", sig.authorization)
                    .body(payload.clone());
                if let Some(t) = &creds.session_token {
                    rb = rb.header("x-amz-security-token", t);
                }
                rb
            })
            .await?;
        let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if status != 200 {
            let kind = v.get("__type").and_then(Value::as_str).unwrap_or("error");
            let msg = v
                .get("message")
                .or_else(|| v.get("Message"))
                .and_then(Value::as_str)
                .unwrap_or("no message");
            return Err(TargetError::Api(format!(
                "{op} status {status}: {kind}: {msg}"
            )));
        }
        Ok(v)
    }
}

#[async_trait]
impl Target for AwsWaf {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "aws_waf"
    }

    fn max_entries(&self) -> usize {
        self.max
    }

    fn accepts(&self, net: &IpNet) -> bool {
        self.set_ref(family(net)).is_some()
    }

    fn foreign_entries(&self) -> usize {
        self.foreign.load(Ordering::Relaxed)
    }

    async fn list(&self) -> Result<BTreeSet<IpNet>, TargetError> {
        let creds = self.credentials()?;
        let mut all = BTreeSet::new();
        let mut cache = BTreeMap::new();
        let mut foreign = 0usize;
        for fam in [Family::V4, Family::V6] {
            let Some(set) = self.set_ref(fam) else {
                continue;
            };
            let v = self
                .call(
                    &creds,
                    "GetIPSet",
                    &json!({ "Name": set.name, "Scope": self.scope, "Id": set.id }),
                )
                .await?;
            let lock_token = v
                .get("LockToken")
                .and_then(Value::as_str)
                .ok_or_else(|| TargetError::Response("LockToken missing".into()))?
                .to_owned();
            let ipset = v
                .get("IPSet")
                .ok_or_else(|| TargetError::Response("IPSet missing".into()))?;
            let addresses: BTreeSet<IpNet> = ipset
                .get("Addresses")
                .and_then(Value::as_array)
                .ok_or_else(|| TargetError::Response("Addresses missing".into()))?
                .iter()
                .filter_map(Value::as_str)
                .filter_map(parse_entry)
                .filter(|n| family(n) == fam)
                .collect();
            let ours = addresses.is_empty()
                || ipset.get("Description").and_then(Value::as_str)
                    == Some(marker(&addresses).as_str());
            if !ours {
                foreign += addresses.len();
                if self.take_ownership {
                    tracing::warn!(
                        "aws_waf {}: IPSet {} holds {} entries not written by this bouncer; they are overwritten (take_ownership = true)",
                        self.name,
                        set.name,
                        addresses.len()
                    );
                }
            }
            all.extend(addresses.iter().copied());
            cache.insert(
                fam,
                SetState {
                    addresses,
                    lock_token,
                },
            );
        }
        if foreign > 0 && !self.take_ownership {
            self.foreign.store(foreign, Ordering::Relaxed);
            tracing::warn!(
                "aws_waf {}: the IPSet(s) hold {foreign} entries that were not written by this bouncer; this target is skipped until aws_waf.take_ownership = true confirms that they may be overwritten",
                self.name
            );
            return Err(TargetError::Api(format!(
                "{foreign} foreign entries in the IPSet(s); set take_ownership = true to let this bouncer own them"
            )));
        }
        self.foreign.store(0, Ordering::Relaxed);
        *self
            .cache
            .lock()
            .map_err(|_| TargetError::Api("poisoned".into()))? = cache;
        Ok(all)
    }

    async fn apply(&self, add: &[IpNet], remove: &[IpNet]) -> Result<Applied, TargetError> {
        let creds = self.credentials()?;
        for fam in [Family::V4, Family::V6] {
            let adds: Vec<IpNet> = add.iter().copied().filter(|n| family(n) == fam).collect();
            let removes: Vec<IpNet> = remove
                .iter()
                .copied()
                .filter(|n| family(n) == fam)
                .collect();
            if adds.is_empty() && removes.is_empty() {
                continue;
            }
            let set = self.set_ref(fam).ok_or_else(|| {
                TargetError::Limit("no IPSet configured for this address family".into())
            })?;
            let state = self
                .cache
                .lock()
                .map_err(|_| TargetError::Api("poisoned".into()))?
                .get(&fam)
                .cloned()
                .ok_or_else(|| TargetError::Api("IPSet state not read yet".into()))?;
            let mut next = state.addresses.clone();
            for r in &removes {
                next.remove(r);
            }
            next.extend(adds.iter().copied());
            if next.len() > self.max {
                return Err(TargetError::Limit(format!(
                    "IPSet {} would hold {} entries (limit {})",
                    set.name,
                    next.len(),
                    self.max
                )));
            }
            let body = json!({
                "Name": set.name,
                "Scope": self.scope,
                "Id": set.id,
                "Addresses": next.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "LockToken": state.lock_token,
                "Description": marker(&next),
            });
            let v = self.call(&creds, "UpdateIPSet", &body).await?;
            let next_token = v
                .get("NextLockToken")
                .and_then(Value::as_str)
                .ok_or_else(|| TargetError::Response("NextLockToken missing".into()))?
                .to_owned();
            if let Ok(mut c) = self.cache.lock() {
                c.insert(
                    fam,
                    SetState {
                        addresses: next,
                        lock_token: next_token,
                    },
                );
            }
        }
        Ok(Applied::all(add, remove))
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

    fn cred_file(t: &TempDir) -> PathBuf {
        let p = t.path().join("aws.cred");
        std::fs::write(
            &p,
            "aws_access_key_id=AKIDEXAMPLE\naws_secret_access_key=wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY\naws_session_token=SESSIONTOKEN\n",
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p
    }

    fn target(srv: &TestServer, t: &TempDir, v6: bool) -> AwsWaf {
        AwsWaf::new(
            "waf",
            Http::new(
                None,
                Retry {
                    attempts: 2,
                    base_delay: Duration::from_millis(5),
                },
            )
            .unwrap(),
            "eu-central-1",
            "REGIONAL",
            IpSetRef {
                name: "sb4".into(),
                id: "id4".into(),
            },
            v6.then(|| IpSetRef {
                name: "sb6".into(),
                id: "id6".into(),
            }),
            Some(cred_file(t)),
            100,
            Some(&srv.base()),
            false,
        )
        .unwrap()
    }

    /// Antwort für ein von uns zuletzt geschriebenes Set.
    fn get_response(addrs: &[&str], token: &str) -> Value {
        let set: BTreeSet<IpNet> = addrs.iter().map(|a| net(a)).collect();
        json!({ "IPSet": { "Addresses": addrs, "Description": marker(&set), "Name": "x" }, "LockToken": token })
    }

    #[tokio::test]
    async fn syncs_both_ipsets_with_lock_tokens_and_valid_signatures() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        srv.respond("POST", "/", |r| {
            let target = r.header("x-amz-target").unwrap_or_default().to_owned();
            let body: Value = serde_json::from_slice(&r.body).unwrap();
            match (target.as_str(), body["Id"].as_str()) {
                ("AWSWAF_20190729.GetIPSet", Some("id4")) => {
                    (200, get_response(&["1.1.1.1/32", "9.9.9.0/24"], "lock4"))
                }
                ("AWSWAF_20190729.GetIPSet", Some("id6")) => {
                    (200, get_response(&["2001:db8::/64"], "lock6"))
                }
                ("AWSWAF_20190729.UpdateIPSet", Some(_)) => (200, json!({"NextLockToken": "next"})),
                _ => (
                    400,
                    json!({"__type": "WAFInvalidParameterException", "message": "bad"}),
                ),
            }
        });
        let w = target(&srv, &t, true);
        let desired: BTreeSet<IpNet> = [net("1.1.1.1"), net("3.3.3.3"), net("2001:db8::5")]
            .into_iter()
            .collect();
        let r = w.sync(&desired).await.unwrap();
        assert_eq!((r.added, r.removed, r.unchanged), (2, 2, 1));

        let reqs = srv.requests();
        let updates: Vec<&_> = reqs
            .iter()
            .filter(|r| r.header("x-amz-target") == Some("AWSWAF_20190729.UpdateIPSet"))
            .collect();
        assert_eq!(updates.len(), 2);
        for r in &reqs {
            assert_eq!(r.header("content-type"), Some("application/x-amz-json-1.1"));
            assert_eq!(r.header("x-amz-security-token"), Some("SESSIONTOKEN"));
            let auth = r.header("authorization").unwrap();
            assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"));
            assert!(auth.contains("/eu-central-1/wafv2/aws4_request"));
            assert!(auth.contains(
                "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target"
            ));
            // Signatur serverseitig nachrechnen.
            let date = r.header("x-amz-date").unwrap();
            let creds = Credentials {
                access_key: "AKIDEXAMPLE".into(),
                secret_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
                session_token: None,
            };
            let expected = sigv4::sign(
                &creds,
                &SignInput {
                    method: "POST",
                    path: "/",
                    query: "",
                    headers: &[
                        ("content-type", "application/x-amz-json-1.1"),
                        ("host", r.header("host").unwrap()),
                        ("x-amz-date", date),
                        ("x-amz-security-token", "SESSIONTOKEN"),
                        ("x-amz-target", r.header("x-amz-target").unwrap()),
                    ],
                    body: &r.body,
                    region: "eu-central-1",
                    service: "wafv2",
                    amz_date: date,
                },
            );
            assert_eq!(auth, expected.authorization);
        }
        let v4 = updates
            .iter()
            .map(|r| serde_json::from_slice::<Value>(&r.body).unwrap())
            .find(|b| b["Id"] == "id4")
            .unwrap();
        assert_eq!(v4["LockToken"], "lock4");
        assert_eq!(v4["Name"], "sb4");
        assert_eq!(v4["Scope"], "REGIONAL");
        assert_eq!(
            v4["Description"],
            marker(&[net("1.1.1.1"), net("3.3.3.3")].into_iter().collect())
        );
        let addrs: BTreeSet<&str> = v4["Addresses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        assert_eq!(addrs, ["1.1.1.1/32", "3.3.3.3/32"].into_iter().collect());
        let v6 = updates
            .iter()
            .map(|r| serde_json::from_slice::<Value>(&r.body).unwrap())
            .find(|b| b["Id"] == "id6")
            .unwrap();
        assert_eq!(v6["LockToken"], "lock6");
        assert_eq!(v6["Addresses"], json!(["2001:db8::5/128"]));
    }

    #[tokio::test]
    async fn without_v6_ipset_v6_entries_are_not_accepted() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        let w = target(&srv, &t, false);
        assert!(w.accepts(&net("1.2.3.4")));
        assert!(!w.accepts(&net("2001:db8::1")));
    }

    #[tokio::test]
    async fn lock_conflict_and_limit_are_errors() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        srv.respond("POST", "/", |r| {
            if r.header("x-amz-target") == Some("AWSWAF_20190729.GetIPSet") {
                (200, get_response(&[], "lock"))
            } else {
                (
                    400,
                    json!({"__type": "WAFOptimisticLockException", "message": "stale token"}),
                )
            }
        });
        let w = target(&srv, &t, false);
        w.list().await.unwrap();
        let e = w
            .apply(&[net("1.2.3.4")], &[])
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("WAFOptimisticLockException") && e.contains("stale token"),
            "{e}"
        );
        let many: Vec<IpNet> = (0..101u32)
            .map(|i| {
                IpNet::from(std::net::IpAddr::from(std::net::Ipv4Addr::from(
                    0x0a00_0000 + i,
                )))
            })
            .collect();
        let e = w.apply(&many, &[]).await.unwrap_err();
        assert!(matches!(e, TargetError::Limit(_)));
    }

    #[tokio::test]
    async fn missing_credentials_are_reported_without_secrets() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        let mut w = target(&srv, &t, false);
        let p = t.path().join("empty.cred");
        std::fs::write(&p, "aws_access_key_id=A\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        w.credentials_file = Some(p);
        assert!(matches!(w.list().await, Err(TargetError::Credentials(_))));
    }

    #[tokio::test]
    async fn foreign_entries_abort_the_target_until_ownership_is_taken() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        srv.respond("POST", "/", |r| {
            match r.header("x-amz-target").unwrap_or_default() {
                "AWSWAF_20190729.GetIPSet" => (
                    200,
                    // fremd gepflegtes Set: andere Beschreibung
                    json!({"IPSet": {"Addresses": ["7.7.7.7/32"], "Description": "office", "Name": "x"}, "LockToken": "l"}),
                ),
                _ => (200, json!({"NextLockToken": "n"})),
            }
        });
        let mut w = target(&srv, &t, false);
        let e = w.sync(&BTreeSet::new()).await.unwrap_err().to_string();
        assert!(e.contains("take_ownership"), "{e}");
        assert_eq!(w.foreign_entries(), 1);
        // nichts wurde geschrieben
        assert!(srv
            .requests()
            .iter()
            .all(|r| r.header("x-amz-target") != Some("AWSWAF_20190729.UpdateIPSet")));
        // Bestätigt: wird übernommen und mit unserem Fingerabdruck beschrieben.
        w.take_ownership = true;
        let r = w
            .sync(&[net("1.2.3.4")].into_iter().collect())
            .await
            .unwrap();
        assert_eq!((r.added, r.removed), (1, 1));
        assert_eq!(w.foreign_entries(), 0);
    }

    #[tokio::test]
    async fn an_empty_set_needs_no_confirmation() {
        let t = TempDir::new();
        let srv = TestServer::start().await;
        srv.respond("POST", "/", |r| {
            match r.header("x-amz-target").unwrap_or_default() {
                "AWSWAF_20190729.GetIPSet" => (
                    200,
                    json!({"IPSet": {"Addresses": [], "Name": "x"}, "LockToken": "l"}),
                ),
                _ => (200, json!({"NextLockToken": "n"})),
            }
        });
        let w = target(&srv, &t, false);
        let r = w
            .sync(&[net("1.2.3.4")].into_iter().collect())
            .await
            .unwrap();
        assert_eq!(r.added, 1);
    }
}
