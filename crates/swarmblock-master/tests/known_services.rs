//! Known services (TECH_STACK 5.5, ADR-0016): downloads from a local HTTPS vendor, adoption,
//! pending confirmation, the signed-list limit, separation from the API allowlist, the community
//! scope, roles, and the removal of a service at the next start.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipnet::IpNet;
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use swarmblock_core::pki::{CertificateAuthority, Identity};
use swarmblock_core::tls;
use swarmblock_master::api::tokens::create_api_token;
use swarmblock_master::api::{admin_tls_config, bind_admin, serve_admin, ApiState};
use swarmblock_master::clock::{Clock, ManualClock};
use swarmblock_master::config::{KnownServiceConfig, KnownServiceScope, MasterConfig};
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::known_services::Fetcher;
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{
    AllowlistStore, ApiRole, ApiScope, AuditLog, SqliteStore, ZoneStore,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::rustls::crypto::aws_lc_rs::default_provider;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

/// Path to (status, body) of the vendor.
type Routes = Arc<Mutex<HashMap<String, (u16, Vec<u8>)>>>;

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-ks-{hex}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn now_ms() -> i64 {
    swarmblock_master::util::now_millis()
}

/// Local HTTPS vendor: serves a body (and status) per path, with a certificate of its own CA.
struct Vendor {
    port: u16,
    ca_der: Vec<u8>,
    routes: Routes,
}

impl Vendor {
    async fn start() -> Self {
        let ca = CertificateAuthority::generate("known-test-ca").unwrap();
        let (cert, key) = ca
            .issue_server_cert(
                &Identity::Master {
                    master_id: "vendor".into(),
                },
                &["localhost".into()],
                &[],
                Duration::from_secs(86_400),
            )
            .unwrap();
        let server = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let routes: Routes = Arc::default();
        let serve = routes.clone();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let (acc, routes) = (acceptor.clone(), serve.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let mut head = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    let text = String::from_utf8_lossy(&head).to_string();
                    let path = text.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    let (status, body) = routes
                        .lock()
                        .unwrap()
                        .get(&path)
                        .cloned()
                        .unwrap_or((404, Vec::new()));
                    let head = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(head.as_bytes()).await;
                    let _ = tls.write_all(&body).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        Self {
            port,
            ca_der: ca.cert_der().to_vec(),
            routes,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    fn set(&self, path: &str, status: u16, body: impl Into<Vec<u8>>) {
        self.routes
            .lock()
            .unwrap()
            .insert(path.to_owned(), (status, body.into()));
    }

    fn fetcher(&self) -> Fetcher {
        Fetcher::for_tests(&[CertificateDer::from(self.ca_der.clone())]).unwrap()
    }
}

/// A service with one URL at `/<name>`.
fn service(vendor: &Vendor, name: &str, scope: KnownServiceScope) -> KnownServiceConfig {
    KnownServiceConfig {
        name: name.to_owned(),
        urls: vec![vendor.url(&format!("/{name}"))],
        scope,
    }
}

/// Plain-text list, one network per line.
fn lines(nets: &[&str]) -> String {
    nets.join("\n")
}

/// `n` public /24 networks with a gap between them (never siblings, so they do not merge).
fn spaced_24s(base: u32, n: u32) -> Vec<String> {
    (0..n)
        .map(|i| format!("{}/24", std::net::Ipv4Addr::from(base + (i << 9))))
        .collect()
}

struct Node {
    _tmp: TempDir,
    cfg: MasterConfig,
    store: Arc<SqliteStore>,
    identity: Arc<MasterIdentity>,
    clock: Arc<ManualClock>,
    state: Arc<MasterState<SqliteStore>>,
}

impl Node {
    async fn start(services: Vec<KnownServiceConfig>) -> Self {
        let tmp = TempDir::new();
        let cfg = MasterConfig {
            known_services: services,
            ..MasterConfig::for_tests("m1", tmp.0.join("data"))
        };
        init(&cfg).await.unwrap();
        let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
        let identity = Arc::new(
            MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
                .await
                .unwrap(),
        );
        let clock = Arc::new(ManualClock::new(now_ms()));
        store
            .create_zone("zone-a", "{}", clock.now_millis())
            .await
            .unwrap();
        let state = MasterState::new(store.clone(), identity.clone(), &cfg, clock.clone()).unwrap();
        Self {
            _tmp: tmp,
            cfg,
            store,
            identity,
            clock,
            state,
        }
    }

    async fn audit_actions(&self) -> Vec<String> {
        self.store
            .list(500, None)
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.action)
            .collect()
    }

    /// Starts the admin API on a TLS listener and returns the base URL and a client.
    async fn http(&self) -> Http {
        let api = ApiState::new(self.state.clone(), &self.cfg).unwrap();
        let listener = bind_admin("127.0.0.1:0".parse().unwrap(), &[])
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let tls_cfg = admin_tls_config(&self.identity).unwrap();
        tokio::spawn(async move {
            serve_admin(
                listener,
                api,
                tls_cfg,
                Duration::from_secs(10),
                std::future::pending(),
            )
            .await
            .unwrap();
        });
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.identity.ca.cert_der().to_vec()))
            .unwrap();
        let mut c = tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::new(
            tls::crypto_provider(),
        ))
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(c)
            .build()
            .unwrap();
        Http {
            base: format!("https://127.0.0.1:{}", addr.port()),
            client,
            clock: self.clock.clone(),
            store: self.store.clone(),
        }
    }
}

/// Admin API client with a token per role.
struct Http {
    base: String,
    client: reqwest::Client,
    clock: Arc<ManualClock>,
    store: Arc<SqliteStore>,
}

impl Http {
    async fn token(&self, name: &str, role: ApiRole, scope: &str) -> String {
        create_api_token(
            self.store.as_ref(),
            name,
            role,
            &scope.parse::<ApiScope>().unwrap(),
            Duration::from_secs(3600),
            self.clock.now_millis(),
        )
        .await
        .unwrap()
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut r = self
            .client
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(token);
        if let Some(b) = body {
            r = r.json(&b);
        }
        let resp = r.send().await.unwrap();
        let status = resp.status();
        let bytes = resp.bytes().await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
}

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

async fn list_view(http: &Http, token: &str) -> Value {
    let (s, v) = http
        .call(Method::GET, "/api/v1/known-services", token, None)
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

async fn confirm(http: &Http, token: &str, name: &str, hash: &str) -> (StatusCode, Value) {
    http.call(
        Method::POST,
        &format!("/api/v1/known-services/{name}/confirm"),
        token,
        Some(json!({ "hash": hash })),
    )
    .await
}

#[tokio::test]
async fn first_download_is_pending_until_confirmed() {
    let vendor = Vendor::start().await;
    vendor.set("/edge", 200, lines(&["173.245.48.0/20", "103.21.244.0/22"]));
    let node = Node::start(vec![service(&vendor, "edge", KnownServiceScope::Global)]).await;
    let svc = node.cfg.known_services[0].clone();
    node.state
        .refresh_known_service(&vendor.fetcher(), &svc)
        .await;

    let http = node.http().await;
    let admin = http.token("admin", ApiRole::Admin, "master").await;
    let view = list_view(&http, &admin).await;
    let entry = &view[0];
    assert_eq!(entry["name"], "edge");
    assert_eq!(entry["scope"], "global");
    assert_eq!(
        entry["entries"], 0,
        "nothing is in force before the confirmation"
    );
    assert_eq!(entry["pending"]["entries"], 2);
    assert_eq!(entry["pending"]["added_count"], 2);
    assert_eq!(entry["pending"]["removed_count"], 0);
    assert!(entry["last_success_at"].is_number());
    assert!(node
        .audit_actions()
        .await
        .iter()
        .any(|a| a == "alarm.known_service_pending"));

    // Not in force yet: the global allowlist of the API stays empty and the services are absent.
    let (s, v) = http
        .call(Method::GET, "/api/v1/allowlist/global", &admin, None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["entries"], json!([]));

    let hash = entry["pending"]["hash"].as_str().unwrap().to_owned();
    let (s, v) = confirm(&http, &admin, "edge", &hash).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["entries"], 2);
    assert_eq!(v["pending"], Value::Null);
    let actions = node.audit_actions().await;
    assert!(actions.iter().any(|a| a == "known_service.confirm"));
    assert!(actions.iter().any(|a| a == "known_service.adopt"));

    // A second pending state must not be confirmed with the old hash.
    let (s, _) = confirm(&http, &admin, "edge", &hash).await;
    assert_eq!(s, StatusCode::CONFLICT);
}

#[tokio::test]
async fn confirm_with_wrong_hash_is_refused_and_changes_nothing() {
    let vendor = Vendor::start().await;
    vendor.set("/edge", 200, lines(&["173.245.48.0/20"]));
    let node = Node::start(vec![service(&vendor, "edge", KnownServiceScope::Global)]).await;
    node.state
        .refresh_known_service(&vendor.fetcher(), &node.cfg.known_services[0])
        .await;
    let http = node.http().await;
    let admin = http.token("admin", ApiRole::Admin, "master").await;
    let (s, _) = confirm(&http, &admin, "edge", &"0".repeat(64)).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let view = list_view(&http, &admin).await;
    assert_eq!(view[0]["entries"], 0);
    assert!(view[0]["pending"].is_object(), "the pending state is kept");
    assert!(!node
        .audit_actions()
        .await
        .iter()
        .any(|a| a == "known_service.adopt"));
}

#[tokio::test]
async fn small_change_is_adopted_and_large_change_waits_for_confirmation() {
    let vendor = Vendor::start().await;
    let base: Vec<String> = spaced_24s(0x2D00_0000, 10);
    let base_refs: Vec<&str> = base.iter().map(String::as_str).collect();
    vendor.set("/edge", 200, lines(&base_refs));
    let node = Node::start(vec![service(&vendor, "edge", KnownServiceScope::Global)]).await;
    let svc = node.cfg.known_services[0].clone();
    let fetcher = vendor.fetcher();
    node.state.refresh_known_service(&fetcher, &svc).await;
    let http = node.http().await;
    let admin = http.token("admin", ApiRole::Admin, "master").await;
    let hash = list_view(&http, &admin).await[0]["pending"]["hash"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        confirm(&http, &admin, "edge", &hash).await.0,
        StatusCode::OK
    );

    // One of ten entries replaced (10 %): adopted at once, no confirmation.
    let mut small = base.clone();
    small[9] = "45.0.200.0/24".to_owned();
    let small_refs: Vec<&str> = small.iter().map(String::as_str).collect();
    vendor.set("/edge", 200, lines(&small_refs));
    node.state.refresh_known_service(&fetcher, &svc).await;
    let view = list_view(&http, &admin).await;
    assert_eq!(view[0]["entries"], 10);
    assert_eq!(view[0]["pending"], Value::Null);
    assert!(node
        .audit_actions()
        .await
        .iter()
        .any(|a| a == "known_service.adopt"));

    // Six of ten replaced (60 %): pending, the entries in force stay.
    let mut large = small.clone();
    for (i, entry) in large.iter_mut().enumerate().take(6) {
        *entry = format!("46.{i}.0.0/24");
    }
    let large_refs: Vec<&str> = large.iter().map(String::as_str).collect();
    vendor.set("/edge", 200, lines(&large_refs));
    node.state.refresh_known_service(&fetcher, &svc).await;
    let view = list_view(&http, &admin).await;
    assert_eq!(view[0]["entries"], 10);
    assert_eq!(view[0]["pending"]["added_count"], 6);
    assert_eq!(view[0]["pending"]["removed_count"], 6);
    assert!(node
        .audit_actions()
        .await
        .iter()
        .any(|a| a == "alarm.known_service_pending"));
}

#[tokio::test]
async fn failed_download_keeps_the_last_state_and_alarms_once_a_day() {
    let vendor = Vendor::start().await;
    let base: Vec<String> = spaced_24s(0x2D00_0000, 4);
    let base_refs: Vec<&str> = base.iter().map(String::as_str).collect();
    vendor.set("/edge", 200, lines(&base_refs));
    let node = Node::start(vec![service(&vendor, "edge", KnownServiceScope::Global)]).await;
    let svc = node.cfg.known_services[0].clone();
    let fetcher = vendor.fetcher();
    node.state.refresh_known_service(&fetcher, &svc).await;
    let http = node.http().await;
    let admin = http.token("admin", ApiRole::Admin, "master").await;
    let hash = list_view(&http, &admin).await[0]["pending"]["hash"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        confirm(&http, &admin, "edge", &hash).await.0,
        StatusCode::OK
    );

    vendor.set("/edge", 500, Vec::new());
    node.state.refresh_known_service(&fetcher, &svc).await;
    node.state.refresh_known_service(&fetcher, &svc).await;
    let view = list_view(&http, &admin).await;
    assert_eq!(
        view[0]["entries"], 4,
        "the last adopted state stays in force"
    );
    assert!(view[0]["last_error"]
        .as_str()
        .unwrap()
        .contains("HTTP status 500"));
    let alarms = node
        .audit_actions()
        .await
        .into_iter()
        .filter(|a| a == "alarm.known_service_failed")
        .count();
    assert_eq!(alarms, 1, "one failure alarm per day while it lasts");

    // Too large (more than 1 MiB) and an entry that is not public: both keep the state.
    vendor.set("/edge", 200, vec![b'1'; 1024 * 1024 + 1]);
    node.state.refresh_known_service(&fetcher, &svc).await;
    assert_eq!(list_view(&http, &admin).await[0]["entries"], 4);
    vendor.set("/edge", 200, "10.0.0.0/8\n");
    node.state.refresh_known_service(&fetcher, &svc).await;
    let view = list_view(&http, &admin).await;
    assert_eq!(view[0]["entries"], 4);
    assert!(view[0]["last_error"]
        .as_str()
        .unwrap()
        .contains("not public"));

    // A success clears the error.
    vendor.set("/edge", 200, lines(&base_refs));
    node.state.refresh_known_service(&fetcher, &svc).await;
    let view = list_view(&http, &admin).await;
    assert_eq!(view[0]["last_error"], Value::Null);
}

#[tokio::test]
async fn all_urls_must_succeed_and_community_scope_feeds_the_community_list() {
    let vendor = Vendor::start().await;
    vendor.set("/v4", 200, lines(&["173.245.48.0/20"]));
    vendor.set("/v6", 200, lines(&["2400:cb00::/32"]));
    let two_urls = KnownServiceConfig {
        name: "cdn".into(),
        urls: vec![vendor.url("/v4"), vendor.url("/missing")],
        scope: KnownServiceScope::Global,
    };
    let community = KnownServiceConfig {
        name: "roots".into(),
        urls: vec![vendor.url("/v4"), vendor.url("/v6")],
        scope: KnownServiceScope::Community,
    };
    let node = Node::start(vec![two_urls.clone(), community.clone()]).await;
    let fetcher = vendor.fetcher();
    node.state.refresh_known_service(&fetcher, &two_urls).await;
    let http = node.http().await;
    let admin = http.token("admin", ApiRole::Admin, "master").await;
    let view = list_view(&http, &admin).await;
    assert_eq!(
        view[0]["pending"],
        Value::Null,
        "one URL failed: nothing is downloaded"
    );
    assert!(view[0]["last_error"]
        .as_str()
        .unwrap()
        .contains("HTTP status 404"));

    // The community service is pending too (first download); after confirmation it feeds the
    // community allowlist, which then holds the built-in list plus both networks.
    node.state.refresh_known_service(&fetcher, &community).await;
    let view = list_view(&http, &admin).await;
    let entry = view
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "roots")
        .unwrap()
        .clone();
    assert_eq!(entry["scope"], "community");
    let hash = entry["pending"]["hash"].as_str().unwrap().to_owned();
    assert_eq!(
        confirm(&http, &admin, "roots", &hash).await.0,
        StatusCode::OK
    );
    let count = node.state.reload_community_allowlist().await.unwrap();
    assert!(count >= 2 + swarmblock_master::allowlist::builtin().nets().len());
    // Community entries are not part of the global allowlist of the API.
    let (_, v) = http
        .call(Method::GET, "/api/v1/allowlist/global", &admin, None)
        .await;
    assert_eq!(v["entries"], json!([]));
}

#[tokio::test]
async fn signed_list_limit_refuses_an_adoption_over_2000_entries() {
    let vendor = Vendor::start().await;
    // 1000 networks in the API global list, 1001 in the service: 2001 entries, refused.
    let over: Vec<String> = spaced_24s(0x2D00_0000, 1001);
    let over_refs: Vec<&str> = over.iter().map(String::as_str).collect();
    vendor.set("/big", 200, lines(&over_refs));
    let node = Node::start(vec![service(&vendor, "big", KnownServiceScope::Global)]).await;
    let fetcher = vendor.fetcher();
    let api_global: Vec<IpNet> = spaced_24s(0x3C00_0000, 1000)
        .iter()
        .map(|s| net(s))
        .collect();
    node.state.replace_allowlist(None, api_global);
    // The first download is pending; confirming it must be refused by the limit.
    node.state
        .refresh_known_service(&fetcher, &node.cfg.known_services[0])
        .await;
    let http = node.http().await;
    let admin = http.token("admin", ApiRole::Admin, "master").await;
    let view = list_view(&http, &admin).await;
    assert!(view[0]["pending"].is_object(), "{view}");
    let hash = view[0]["pending"]["hash"].as_str().unwrap().to_owned();
    let (s, v) = confirm(&http, &admin, "big", &hash).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    let view = list_view(&http, &admin).await;
    assert_eq!(view[0]["entries"], 0);
    assert!(view[0]["last_error"]
        .as_str()
        .unwrap()
        .contains("exceed 2000"));
    assert!(node
        .audit_actions()
        .await
        .iter()
        .any(|a| a == "alarm.known_service_refused"));

    // 1000 service networks with 1000 API networks: exactly at the limit, accepted.
    let at_limit: Vec<String> = spaced_24s(0x2D00_0000, 1000);
    let at_refs: Vec<&str> = at_limit.iter().map(String::as_str).collect();
    vendor.set("/big", 200, lines(&at_refs));
    node.state
        .refresh_known_service(&fetcher, &node.cfg.known_services[0])
        .await;
    let hash = list_view(&http, &admin).await[0]["pending"]["hash"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(confirm(&http, &admin, "big", &hash).await.0, StatusCode::OK);

    // The global list (API 1000 + services 1000) fills the signed list of every zone: a zone list
    // of 1000 more entries would be cut, so the PUT is refused before anything is stored.
    let (s, _) = http
        .call(
            Method::PUT,
            "/api/v1/zones/zone-a/allowlist",
            &admin,
            Some(json!({ "entries": spaced_24s(0x4000_0000, 1000) })),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(node
        .store
        .list_allowlists()
        .await
        .unwrap()
        .iter()
        .all(|(scope, _)| scope != "zone:zone-a"));
}

#[tokio::test]
async fn service_entries_stay_separate_from_the_api_allowlist() {
    let vendor = Vendor::start().await;
    vendor.set("/edge", 200, lines(&["173.245.48.0/20"]));
    let node = Node::start(vec![service(&vendor, "edge", KnownServiceScope::Global)]).await;
    let fetcher = vendor.fetcher();
    node.state
        .refresh_known_service(&fetcher, &node.cfg.known_services[0])
        .await;
    let http = node.http().await;
    let admin = http.token("admin", ApiRole::Admin, "master").await;
    let hash = list_view(&http, &admin).await[0]["pending"]["hash"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        confirm(&http, &admin, "edge", &hash).await.0,
        StatusCode::OK
    );

    // The service entry is in force for protection, but GET shows only the API's own list.
    let (_, v) = http
        .call(Method::GET, "/api/v1/allowlist/global", &admin, None)
        .await;
    assert_eq!(v["entries"], json!([]));
    assert!(node
        .state
        .allow()
        .is_protected_ip("zone-a", "173.245.50.1".parse().unwrap()));

    // A PUT stores only what was sent, and the service entry survives it.
    let (s, _) = http
        .call(
            Method::PUT,
            "/api/v1/allowlist/global",
            &admin,
            Some(json!({ "entries": ["45.33.32.0/24"] })),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let stored = node.store.list_allowlists().await.unwrap();
    let global = stored
        .iter()
        .find(|(scope, _)| scope.as_str() == "global")
        .unwrap();
    assert_eq!(global.1, vec!["45.33.32.0/24".to_owned()]);
    assert!(node
        .state
        .allow()
        .is_protected_ip("zone-a", "173.245.50.1".parse().unwrap()));
    let (_, v) = http
        .call(Method::GET, "/api/v1/allowlist/global", &admin, None)
        .await;
    assert_eq!(v["entries"], json!(["45.33.32.0/24"]));
}

#[tokio::test]
async fn removed_service_leaves_the_allowlist_at_the_next_start() {
    let vendor = Vendor::start().await;
    vendor.set("/edge", 200, lines(&["173.245.48.0/20"]));
    let node = Node::start(vec![service(&vendor, "edge", KnownServiceScope::Global)]).await;
    let fetcher = vendor.fetcher();
    node.state
        .refresh_known_service(&fetcher, &node.cfg.known_services[0])
        .await;
    let http = node.http().await;
    let admin = http.token("admin", ApiRole::Admin, "master").await;
    let hash = list_view(&http, &admin).await[0]["pending"]["hash"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        confirm(&http, &admin, "edge", &hash).await.0,
        StatusCode::OK
    );
    assert!(node
        .state
        .allow()
        .is_protected_ip("zone-a", "173.245.50.1".parse().unwrap()));

    // Restart without the service: the adopted state is not loaded any more.
    let cfg = MasterConfig {
        known_services: Vec::new(),
        ..node.cfg.clone()
    };
    let restarted = MasterState::new(
        node.store.clone(),
        node.identity.clone(),
        &cfg,
        node.clock.clone(),
    )
    .unwrap();
    restarted.restore_runtime().await.unwrap();
    assert!(!restarted
        .allow()
        .is_protected_ip("zone-a", "173.245.50.1".parse().unwrap()));

    // The same service configured again at the next start: the stored state comes back at once,
    // without a download.
    let cfg = MasterConfig {
        known_services: vec![service(&vendor, "edge", KnownServiceScope::Global)],
        ..node.cfg.clone()
    };
    let again = MasterState::new(
        node.store.clone(),
        node.identity.clone(),
        &cfg,
        node.clock.clone(),
    )
    .unwrap();
    again.restore_runtime().await.unwrap();
    assert!(again
        .allow()
        .is_protected_ip("zone-a", "173.245.50.1".parse().unwrap()));
}

#[tokio::test]
async fn roles_are_checked_for_read_and_confirm() {
    let vendor = Vendor::start().await;
    vendor.set("/edge", 200, lines(&["173.245.48.0/20"]));
    let node = Node::start(vec![service(&vendor, "edge", KnownServiceScope::Global)]).await;
    node.state
        .refresh_known_service(&vendor.fetcher(), &node.cfg.known_services[0])
        .await;
    let http = node.http().await;
    let viewer = http.token("viewer", ApiRole::Viewer, "master").await;
    let operator = http.token("operator", ApiRole::Operator, "master").await;
    let zone_admin = http
        .token("zone-admin", ApiRole::Admin, "zone:zone-a")
        .await;
    let admin = http.token("admin", ApiRole::Admin, "master").await;
    assert_eq!(
        http.call(Method::GET, "/api/v1/known-services", &viewer, None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        http.call(Method::GET, "/api/v1/known-services", &zone_admin, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let hash = list_view(&http, &admin).await[0]["pending"]["hash"]
        .as_str()
        .unwrap()
        .to_owned();
    for token in [&viewer, &operator, &zone_admin] {
        let (s, _) = confirm(&http, token, "edge", &hash).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        confirm(&http, &admin, "unknown", &hash).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        confirm(&http, &admin, "edge", &hash).await.0,
        StatusCode::OK
    );
}

/// Adopts `base` for `edge` (first download, then the operator's confirmation).
async fn adopt_first(vendor: &Vendor, node: &Node, http: &Http, admin: &str, base: &[String]) {
    let refs: Vec<&str> = base.iter().map(String::as_str).collect();
    vendor.set("/edge", 200, lines(&refs));
    node.state
        .refresh_known_service(&vendor.fetcher(), &node.cfg.known_services[0])
        .await;
    let hash = list_view(http, admin).await[0]["pending"]["hash"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(confirm(http, admin, "edge", &hash).await.0, StatusCode::OK);
}

#[tokio::test]
async fn small_steps_add_up_against_the_last_confirmed_list() {
    let vendor = Vendor::start().await;
    let base: Vec<String> = spaced_24s(0x2D00_0000, 20);
    let node = Node::start(vec![service(&vendor, "edge", KnownServiceScope::Global)]).await;
    let http = node.http().await;
    let admin = http.token("admin", ApiRole::Admin, "master").await;
    adopt_first(&vendor, &node, &http, &admin, &base).await;

    // Each step replaces one more entry. One step moves 2 of 20 entries (10 %); two steps move
    // 4 of 20 (20 %, not more than 20 %) and are adopted. The third moves 6 of 20 against the
    // confirmed list (30 %): it waits for a confirmation, the adopted list stays.
    let mut list = base.clone();
    for step in 0..3 {
        list[step] = format!("46.{step}.0.0/24");
        let refs: Vec<&str> = list.iter().map(String::as_str).collect();
        vendor.set("/edge", 200, lines(&refs));
        node.state
            .refresh_known_service(&vendor.fetcher(), &node.cfg.known_services[0])
            .await;
    }
    let view = list_view(&http, &admin).await;
    assert_eq!(view[0]["entries"], 20);
    assert_eq!(view[0]["pending"]["added_count"], 1);
    assert_eq!(view[0]["pending"]["removed_count"], 1);
    assert!(node
        .audit_actions()
        .await
        .iter()
        .any(|a| a == "alarm.known_service_pending"));
}

#[tokio::test]
async fn pending_state_lists_every_change_and_the_covered_ipv4_space() {
    let vendor = Vendor::start().await;
    let body: Vec<String> = spaced_24s(0x2D00_0000, 60);
    let refs: Vec<&str> = body.iter().map(String::as_str).collect();
    vendor.set("/edge", 200, lines(&refs));
    let node = Node::start(vec![service(&vendor, "edge", KnownServiceScope::Global)]).await;
    node.state
        .refresh_known_service(&vendor.fetcher(), &node.cfg.known_services[0])
        .await;
    let http = node.http().await;
    let admin = http.token("admin", ApiRole::Admin, "master").await;
    let view = list_view(&http, &admin).await;
    let pending = &view[0]["pending"];
    // More than the first 50 entries: all of them are listed.
    assert_eq!(pending["added"].as_array().unwrap().len(), 60);
    assert_eq!(pending["ipv4_before"], 0);
    assert_eq!(pending["ipv4_after"], 60 * 256);
}

#[tokio::test]
async fn a_stored_adoption_missing_from_memory_is_applied_by_the_next_run() {
    let vendor = Vendor::start().await;
    let base: Vec<String> = spaced_24s(0x2D00_0000, 10);
    let node = Node::start(vec![service(&vendor, "edge", KnownServiceScope::Global)]).await;
    let http = node.http().await;
    let admin = http.token("admin", ApiRole::Admin, "master").await;
    adopt_first(&vendor, &node, &http, &admin, &base).await;

    // A write that failed after the adoption was stored: the store holds the new list, memory the old.
    let mut stored = base.clone();
    stored[9] = "45.0.200.0/24".to_owned();
    node.store
        .set_allowlist("known:edge", &stored, now_ms(), "system")
        .await
        .unwrap();
    assert!(!node
        .state
        .allow()
        .service_nets()
        .contains(&net("45.0.200.0/24")));

    // The next download finds the stored list: unchanged, but memory and blocks follow the store.
    let refs: Vec<&str> = stored.iter().map(String::as_str).collect();
    vendor.set("/edge", 200, lines(&refs));
    node.state
        .refresh_known_service(&vendor.fetcher(), &node.cfg.known_services[0])
        .await;
    let memory = node.state.allow().service_nets();
    assert!(memory.contains(&net("45.0.200.0/24")));
    assert!(!memory.contains(&net(&base[9])));
}

#[tokio::test]
async fn failures_name_the_service_and_the_host_but_not_the_url() {
    let vendor = Vendor::start().await;
    vendor.set("/edge", 500, Vec::new());
    let node = Node::start(vec![service(&vendor, "edge", KnownServiceScope::Global)]).await;
    node.state
        .refresh_known_service(&vendor.fetcher(), &node.cfg.known_services[0])
        .await;
    let http = node.http().await;
    let admin = http.token("admin", ApiRole::Admin, "master").await;
    let error = list_view(&http, &admin).await[0]["last_error"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        error.contains("edge") && error.contains("localhost"),
        "{error}"
    );
    assert!(
        !error.contains("/edge") && !error.contains("https://"),
        "{error}"
    );
}

#[tokio::test]
async fn a_url_without_entries_fails_the_whole_service() {
    let vendor = Vendor::start().await;
    vendor.set("/empty", 200, "# no addresses yet\n");
    vendor.set("/edge", 200, lines(&["173.245.48.0/20"]));
    let svc = KnownServiceConfig {
        name: "edge".to_owned(),
        urls: vec![vendor.url("/empty"), vendor.url("/edge")],
        scope: KnownServiceScope::Global,
    };
    let node = Node::start(vec![svc.clone()]).await;
    node.state
        .refresh_known_service(&vendor.fetcher(), &svc)
        .await;
    let http = node.http().await;
    let admin = http.token("admin", ApiRole::Admin, "master").await;
    let view = list_view(&http, &admin).await;
    assert!(view[0]["last_error"]
        .as_str()
        .is_some_and(|e| e.contains("no addresses")));
    assert_eq!(view[0]["pending"], Value::Null);
}

#[tokio::test]
async fn a_refused_small_change_makes_an_older_pending_list_unconfirmable() {
    let vendor = Vendor::start().await;
    let base: Vec<String> = spaced_24s(0x2D00_0000, 1000);
    let node = Node::start(vec![service(&vendor, "big", KnownServiceScope::Global)]).await;
    let fetcher = vendor.fetcher();
    // 1000 API networks: with 1000 service networks exactly at the signed limit of 2000.
    let api_global: Vec<IpNet> = spaced_24s(0x3C00_0000, 1000)
        .iter()
        .map(|s| net(s))
        .collect();
    node.state.replace_allowlist(None, api_global);
    let http = node.http().await;
    let admin = http.token("admin", ApiRole::Admin, "master").await;

    // Confirmed baseline.
    let refs: Vec<&str> = base.iter().map(String::as_str).collect();
    vendor.set("/big", 200, lines(&refs));
    node.state
        .refresh_known_service(&fetcher, &node.cfg.known_services[0])
        .await;
    let hash = list_view(&http, &admin).await[0]["pending"]["hash"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(confirm(&http, &admin, "big", &hash).await.0, StatusCode::OK);

    // A large change (400 of 1000 entries) waits for confirmation.
    let mut large: Vec<String> = spaced_24s(0x4600_0000, 400);
    large.extend(base[400..].iter().cloned());
    let refs: Vec<&str> = large.iter().map(String::as_str).collect();
    vendor.set("/big", 200, lines(&refs));
    node.state
        .refresh_known_service(&fetcher, &node.cfg.known_services[0])
        .await;
    let stale = list_view(&http, &admin).await[0]["pending"]["hash"]
        .as_str()
        .unwrap()
        .to_owned();

    // A small change against the confirmed list (one more network) is refused by the limit
    // (1001 + 1000 > 2000). The older pending list must no longer be confirmable.
    let mut small = base.clone();
    small.push("46.99.0.0/24".to_owned());
    let refs: Vec<&str> = small.iter().map(String::as_str).collect();
    vendor.set("/big", 200, lines(&refs));
    node.state
        .refresh_known_service(&fetcher, &node.cfg.known_services[0])
        .await;
    let view = list_view(&http, &admin).await;
    assert!(view[0]["pending"].is_null(), "{view}");
    assert_eq!(
        confirm(&http, &admin, "big", &stale).await.0,
        StatusCode::CONFLICT
    );
}
