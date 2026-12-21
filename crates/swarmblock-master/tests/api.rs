//! Integrationstests der Admin-REST-API (echter TLS-Listener, gepinnte CA).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use swarmblock_core::crypto::{HybridKeyPair, CTX_ENROLL};
use swarmblock_core::pki::{generate_csr, Identity};
use swarmblock_core::tls;
use swarmblock_core::transport::connect_enrollment;
use swarmblock_master::api::tokens::create_api_token;
use swarmblock_master::api::{admin_tls_config, bind_admin, serve_admin, ApiState};
use swarmblock_master::clock::{Clock, ManualClock};
use swarmblock_master::config::{LimitsConfig, MasterConfig};
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::serve::serve_enrollment;
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{
    AllowlistStore, ApiRole, ApiScope, ApiTokenStore, AuditLog, ClientStatus, ClientStore,
    CommunityStore, CommunityVote, NewCommunityDecision, PeerStore, SqliteStore, ZoneStore,
};
use swarmblock_proto::v1::enrollment_service_client::EnrollmentServiceClient;
use swarmblock_proto::v1::EnrollRequest;
use tokio::net::TcpListener;

const PASSPHRASE: &str = "correct horse battery staple";
const BAD_IP: &str = "45.33.32.156";

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-api-{hex}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn test_config(tmp: &TempDir) -> MasterConfig {
    MasterConfig {
        admin_allowed_origins: vec!["https://panel.example.com".into()],
        limits: LimitsConfig {
            enroll_per_minute: 600,
            enroll_burst: 100,
            api_auth_fail_burst: 100,
            api_auth_fail_per_minute: 100,
            api_write_burst: 1000,
            api_write_per_minute: 1000,
            ..LimitsConfig::default()
        },
        ..MasterConfig::for_tests("m1", tmp.0.join("data"))
    }
}

struct Env {
    _tmp: TempDir,
    cfg: MasterConfig,
    store: Arc<SqliteStore>,
    state: Arc<MasterState<SqliteStore>>,
    clock: Arc<ManualClock>,
    base: String,
    http: reqwest::Client,
    enroll_addr: SocketAddr,
    identity: Arc<MasterIdentity>,
}

impl Env {
    async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    async fn start_with(f: impl FnOnce(&mut MasterConfig)) -> Self {
        let tmp = TempDir::new();
        let mut cfg = test_config(&tmp);
        f(&mut cfg);
        init(&cfg).await.unwrap();
        let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
        let identity = Arc::new(
            MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
                .await
                .unwrap(),
        );
        let clock = Arc::new(ManualClock::new(swarmblock_master::util::now_millis()));
        for z in ["zone-a", "zone-b"] {
            store
                .create_zone(z, "{}", clock.now_millis())
                .await
                .unwrap();
        }
        let state = MasterState::new(store.clone(), identity.clone(), &cfg, clock.clone()).unwrap();
        let api_state = ApiState::new(state.clone(), &cfg).unwrap();
        let listener = bind_admin("127.0.0.1:0".parse().unwrap(), &[])
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let tls_cfg = admin_tls_config(&identity).unwrap();
        tokio::spawn(async move {
            serve_admin(
                listener,
                api_state,
                tls_cfg,
                Duration::from_secs(10),
                std::future::pending(),
            )
            .await
            .unwrap();
        });
        let enroll_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let enroll_addr = enroll_listener.local_addr().unwrap();
        {
            let (identity, store, cfg) = (identity.clone(), store.clone(), cfg.clone());
            tokio::spawn(async move {
                serve_enrollment(enroll_listener, &identity, store, &cfg)
                    .await
                    .unwrap();
            });
        }
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(pinned_client_config(identity.ca.cert_der()))
            .build()
            .unwrap();
        Self {
            _tmp: tmp,
            cfg,
            store,
            state,
            clock,
            base: format!("https://127.0.0.1:{}", addr.port()),
            http,
            enroll_addr,
            identity,
        }
    }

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
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.call_h(method, path, token, body, None).await
    }

    async fn call_h(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
        origin: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut r = self.http.request(method, format!("{}{path}", self.base));
        if let Some(t) = token {
            r = r.bearer_auth(t);
        }
        if let Some(o) = origin {
            r = r.header("Origin", o);
        }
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

    async fn get(&self, path: &str, t: &str) -> (StatusCode, Value) {
        self.call(Method::GET, path, Some(t), None).await
    }
    async fn post(&self, path: &str, t: &str, b: Value) -> (StatusCode, Value) {
        self.call(Method::POST, path, Some(t), Some(b)).await
    }
    async fn put(&self, path: &str, t: &str, b: Value) -> (StatusCode, Value) {
        self.call(Method::PUT, path, Some(t), Some(b)).await
    }
}

fn pinned_client_config(ca: &[u8]) -> tokio_rustls::rustls::ClientConfig {
    use tokio_rustls::rustls::pki_types::CertificateDer;
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.to_vec())).unwrap();
    let mut c = ClientConfig::builder_with_provider(Arc::new(tls::crypto_provider()))
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    c.resumption = tokio_rustls::rustls::client::Resumption::disabled();
    c
}

#[tokio::test]
async fn openapi_json_is_available() {
    let env = Env::start().await;
    let (s, v) = env
        .call(Method::GET, "/api/v1/openapi.json", None, None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["info"]["title"], "swarmblock admin API");
    assert!(v["paths"]["/api/v1/zones"].is_object());
    assert!(v["paths"]["/api/v1/zones/{zone}/decisions/block"].is_object());
}

#[tokio::test]
async fn authentication_rejects_missing_invalid_expired_and_revoked_tokens() {
    let env = Env::start().await;
    let (s, _) = env.call(Method::GET, "/api/v1/zones", None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = env.get("/api/v1/zones", "garbage").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let good = env.token("ok", ApiRole::Viewer, "master").await;
    assert_eq!(env.get("/api/v1/zones", &good).await.0, StatusCode::OK);
    // richtige ID, falsches Geheimnis
    let id = good.split('.').nth(1).unwrap();
    let forged = format!("swbt1.{id}.{}", "A".repeat(43));
    assert_eq!(
        env.get("/api/v1/zones", &forged).await.0,
        StatusCode::UNAUTHORIZED
    );

    let revoked = env.token("gone", ApiRole::Viewer, "master").await;
    let rid = revoked.split('.').nth(1).unwrap();
    assert!(env
        .store
        .revoke_api_token(rid, env.clock.now_millis())
        .await
        .unwrap());
    assert_eq!(
        env.get("/api/v1/zones", &revoked).await.0,
        StatusCode::UNAUTHORIZED
    );

    env.clock.advance(3_601_000);
    assert_eq!(
        env.get("/api/v1/zones", &good).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn tls_requires_x25519mlkem768() {
    use tokio_rustls::rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    let env = Env::start().await;
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(env.identity.ca.cert_der().to_vec()))
        .unwrap();
    let mut provider = default_provider();
    provider.kx_groups = vec![kx_group::X25519];
    let cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let port: u16 = env.base.rsplit(':').next().unwrap().parse().unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let res = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await;
    assert!(res.is_err());
}

#[tokio::test]
async fn viewer_cannot_write_and_scope_is_enforced() {
    let env = Env::start().await;
    let viewer = env.token("viewer", ApiRole::Viewer, "zone:zone-a").await;
    let (s, _) = env
        .post(
            "/api/v1/zones/zone-a/decisions/block",
            &viewer,
            json!({"target": BAD_IP, "ttl_secs": 600}),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(
        env.get("/api/v1/zones/zone-a/clients", &viewer).await.0,
        StatusCode::OK
    );
    assert_eq!(
        env.get("/api/v1/zones/zone-a/policy", &viewer).await.0,
        StatusCode::FORBIDDEN
    );

    let op = env.token("op-a", ApiRole::Operator, "zone:zone-a").await;
    let (s, v) = env.get("/api/v1/zones", &op).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v.as_array().unwrap().len(), 1);
    assert_eq!(v[0]["zone_id"], "zone-a");
    for (m, path, body) in [
        (Method::GET, "/api/v1/zones/zone-b/clients", None),
        (Method::GET, "/api/v1/zones/zone-b/stats", None),
        (
            Method::POST,
            "/api/v1/zones/zone-b/decisions/block",
            Some(json!({"target": BAD_IP, "ttl_secs": 600})),
        ),
        (
            Method::PUT,
            "/api/v1/zones/zone-b/allowlist",
            Some(json!({"entries": [BAD_IP]})),
        ),
    ] {
        let (s, _) = env.call(m, path, Some(&op), body).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{path}");
    }
    assert!(env.store.list_clients("zone-b").await.unwrap().is_empty());
    assert!(env.state.allow().zone_nets("zone-b").is_empty());
}

#[tokio::test]
async fn block_prefix_rules_and_cut_out() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    let admin = env.token("adm", ApiRole::Admin, "zone:zone-a").await;
    let wide = json!({"target": "45.33.0.0/16", "ttl_secs": 3600, "reason": "campaign"});
    assert_eq!(
        env.post("/api/v1/zones/zone-a/decisions/block", &op, wide.clone())
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let (s, v) = env
        .post(
            "/api/v1/zones/zone-a/decisions/block",
            &admin,
            json!({"target": "45.33.0.0/16", "ttl_secs": 3600}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "reason is required: {v}");
    let (s, v) = env
        .post("/api/v1/zones/zone-a/decisions/block", &admin, wide)
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["decisions"][0]["override_class"], "admin_wide");

    // Allowlist-Eintrag wird beim Block ausgeschnitten.
    let (s, _) = env
        .put(
            "/api/v1/zones/zone-a/allowlist",
            &op,
            json!({"entries": ["46.1.1.9"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = env
        .post(
            "/api/v1/zones/zone-a/decisions/block",
            &op,
            json!({"target": "46.1.1.0/24", "ttl_secs": 600}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert!(v["decisions"].as_array().unwrap().len() > 1);
    assert_eq!(v["cut_out"][0], "46.1.1.9/32");

    // Vollstaendig geschuetzt: 422 mit Netzen.
    let (s, v) = env
        .post(
            "/api/v1/zones/zone-a/decisions/block",
            &op,
            json!({"target": "46.1.1.9", "ttl_secs": 600}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(v["protected"][0], "46.1.1.9/32");
}

#[tokio::test]
async fn decisions_list_filter_paging_allow_and_delete() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "master").await;
    let viewer = env.token("view", ApiRole::Viewer, "master").await;
    for ip in ["45.1.1.1", "45.1.1.2", "45.1.1.3"] {
        let (s, _) = env
            .post(
                "/api/v1/zones/zone-a/decisions/block",
                &op,
                json!({"target": ip, "ttl_secs": 600}),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED);
    }
    let (_, v) = env
        .get("/api/v1/zones/zone-a/decisions?limit=2", &viewer)
        .await;
    assert_eq!(v["decisions"].as_array().unwrap().len(), 2);
    let next = v["next_after_version"].as_u64().unwrap();
    let (_, v) = env
        .get(
            &format!("/api/v1/zones/zone-a/decisions?limit=2&after_version={next}"),
            &viewer,
        )
        .await;
    assert_eq!(v["decisions"].as_array().unwrap().len(), 1);
    assert!(v["next_after_version"].is_null());
    let (_, v) = env
        .get("/api/v1/zones/zone-a/decisions?target=45.1.1.2", &viewer)
        .await;
    assert_eq!(v["decisions"].as_array().unwrap().len(), 1);
    let (s, _) = env
        .get("/api/v1/zones/zone-a/decisions?action=bogus", &viewer)
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, v) = env
        .post(
            "/api/v1/zones/zone-a/decisions/allow",
            &op,
            json!({"target": "45.1.1.0/24", "ttl_secs": 600}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["removed_blocks"].as_array().unwrap().len(), 3);
    let (_, v) = env
        .get("/api/v1/zones/zone-a/decisions?action=allow", &viewer)
        .await;
    let id = v["decisions"][0]["decision_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (s, _) = env
        .call(
            Method::DELETE,
            &format!("/api/v1/zones/zone-a/decisions/{id}"),
            Some(&op),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = env
        .call(
            Method::DELETE,
            &format!("/api/v1/zones/zone-a/decisions/{id}"),
            Some(&op),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn dry_run_endpoints_require_admin_and_master_scope_for_master() {
    let env = Env::start().await;
    let body = json!({"enabled": true});
    let op = env.token("op", ApiRole::Operator, "master").await;
    let za = env.token("za", ApiRole::Admin, "zone:zone-a").await;
    let am = env.token("am", ApiRole::Admin, "master").await;
    assert_eq!(
        env.put("/api/v1/master/dry-run", &op, body.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.put("/api/v1/master/dry-run", &za, body.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    assert!(!env.state.master_dry_run().await.unwrap().enabled);
    assert_eq!(
        env.put("/api/v1/master/dry-run", &am, body.clone()).await.0,
        StatusCode::NO_CONTENT
    );
    assert!(env.state.master_dry_run().await.unwrap().enabled);

    assert_eq!(
        env.put("/api/v1/zones/zone-a/dry-run", &op, body.clone())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.put("/api/v1/zones/zone-a/dry-run", &za, body.clone())
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        env.put("/api/v1/zones/zone-b/dry-run", &za, body).await.0,
        StatusCode::NOT_FOUND
    );
    assert!(env.store.get_zone("zone-a").await.unwrap().unwrap().dry_run);
    assert!(!env.store.get_zone("zone-b").await.unwrap().unwrap().dry_run);
}

#[tokio::test]
async fn policy_set_takes_effect_at_runtime() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    let adm = env.token("adm", ApiRole::Admin, "zone:zone-a").await;
    assert_eq!(env.state.zone_policy("zone-a").await.unwrap().t_local, 3.0);
    let (s, mut policy) = env.get("/api/v1/zones/zone-a/policy", &op).await;
    assert_eq!(s, StatusCode::OK);
    policy["t_local"] = json!(7.5);
    assert_eq!(
        env.put("/api/v1/zones/zone-a/policy", &op, policy.clone())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (s, _) = env
        .put("/api/v1/zones/zone-a/policy", &adm, policy.clone())
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(env.state.zone_policy("zone-a").await.unwrap().t_local, 7.5);
    let stored = env
        .store
        .get_zone("zone-a")
        .await
        .unwrap()
        .unwrap()
        .policy_json;
    assert!(stored.contains("7.5"));
    policy["t_local"] = json!(-1.0);
    assert_eq!(
        env.put("/api/v1/zones/zone-a/policy", &adm, policy).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        env.put("/api/v1/zones/zone-a/policy", &adm, json!({"nope": 1}))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(env.state.zone_policy("zone-a").await.unwrap().t_local, 7.5);
}

#[tokio::test]
async fn single_client_switch_is_audited_on_zone_create_and_policy_set() {
    let env = Env::start().await;
    let am = env.token("am", ApiRole::Admin, "master").await;
    let adm = env.token("adm", ApiRole::Admin, "zone:zone-a").await;

    // Zone mit eingeschaltetem Einzel-Client-Modus anlegen.
    let policy = json!({
        "t_local": 3.0,
        "max_trust": 0.9,
        "per_client_cap": 4.0,
        "allow_single_client": true
    });
    let (s, _) = env
        .post(
            "/api/v1/zones",
            &am,
            json!({"zone_id": "zone-c", "policy": policy}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let created = audit_events(&env, &am, "zone.create").await;
    let entry = created
        .iter()
        .find(|e| e["target"] == "zone-c")
        .expect("zone.create entry");
    assert_eq!(entry["details"]["result"], "intended");
    assert_eq!(entry["details"]["allow_single_client"], true);
    let hash = entry["details"]["policy_blake3"].as_str().unwrap();
    assert_eq!(hash.len(), 64);

    // Umschalten von aus auf ein in zone-a.
    let (s, mut policy) = env.get("/api/v1/zones/zone-a/policy", &adm).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(policy["allow_single_client"], false);
    policy["max_trust"] = json!(0.9);
    policy["per_client_cap"] = json!(4.0);
    policy["allow_single_client"] = json!(true);
    let (s, _) = env.put("/api/v1/zones/zone-a/policy", &adm, policy).await;
    assert_eq!(s, StatusCode::OK);
    let set = audit_events(&env, &am, "zone.policy_set").await;
    let entry = set
        .iter()
        .find(|e| e["target"] == "zone-a")
        .expect("zone.policy_set entry");
    assert_eq!(entry["details"]["result"], "intended");
    assert_eq!(entry["details"]["allow_single_client"], true);
    assert_eq!(entry["details"]["allow_single_client_previous"], false);
}

#[tokio::test]
async fn allowlist_changes_take_effect_and_persist() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    let am = env.token("am", ApiRole::Admin, "master").await;
    let ip: std::net::IpAddr = BAD_IP.parse().unwrap();
    assert!(!env.state.allow().is_protected_ip("zone-a", ip));
    assert_eq!(
        env.put(
            "/api/v1/allowlist/global",
            &op,
            json!({"entries": [BAD_IP]})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.get("/api/v1/allowlist/global", &op).await.0,
        StatusCode::FORBIDDEN
    );
    let (s, _) = env
        .put(
            "/api/v1/zones/zone-a/allowlist",
            &op,
            json!({"entries": [BAD_IP]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(env.state.allow().is_protected_ip("zone-a", ip));
    assert!(!env.state.allow().is_protected_ip("zone-b", ip));
    let (_, v) = env.get("/api/v1/zones/zone-a/allowlist", &op).await;
    assert_eq!(v["entries"][0], "45.33.32.156/32");
    let (s, _) = env
        .put(
            "/api/v1/allowlist/global",
            &am,
            json!({"entries": ["8.8.8.0/24"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(env
        .state
        .allow()
        .is_protected_ip("zone-b", "8.8.8.8".parse().unwrap()));
    assert_eq!(
        env.put(
            "/api/v1/zones/zone-a/allowlist",
            &op,
            json!({"entries": ["nope"]})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert!(env
        .store
        .get_allowlist("zone:zone-a")
        .await
        .unwrap()
        .is_some());

    // Neustart: persistierte Listen werden geladen.
    let fresh = MasterState::new(
        env.store.clone(),
        env.identity.clone(),
        &env.cfg,
        env.clock.clone(),
    )
    .unwrap();
    assert!(!fresh.allow().is_protected_ip("zone-a", ip));
    fresh.restore_runtime().await.unwrap();
    assert!(fresh.allow().is_protected_ip("zone-a", ip));
    assert!(fresh
        .allow()
        .is_protected_ip("zone-b", "8.8.8.8".parse().unwrap()));

    // Leeren wirkt ebenfalls.
    env.put(
        "/api/v1/zones/zone-a/allowlist",
        &op,
        json!({"entries": []}),
    )
    .await;
    assert!(!env.state.allow().is_protected_ip("zone-a", ip));
}

/// Current version of a zone in the store.
async fn zone_version(env: &Env, zone: &str) -> u64 {
    use swarmblock_master::store::DecisionStore;
    env.store
        .snapshot(zone, env.clock.now_millis())
        .await
        .unwrap()
        .version
}

#[tokio::test]
async fn allowlist_put_bumps_version_only_when_effective_list_changes() {
    let env = Env::start().await;
    let am = env.token("am", ApiRole::Admin, "master").await;
    let (a0, b0) = (
        zone_version(&env, "zone-a").await,
        zone_version(&env, "zone-b").await,
    );

    // Zone change: only zone-a gets a new version.
    let (s, _) = env
        .put(
            "/api/v1/zones/zone-a/allowlist",
            &am,
            json!({"entries": ["46.44.1.0/24"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (a1, b1) = (
        zone_version(&env, "zone-a").await,
        zone_version(&env, "zone-b").await,
    );
    assert!(a1 > a0);
    assert_eq!(b1, b0);

    // Unchanged: no new version.
    let (s, _) = env
        .put(
            "/api/v1/zones/zone-a/allowlist",
            &am,
            json!({"entries": ["46.44.1.0/24"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(zone_version(&env, "zone-a").await, a1);

    // Global change: all zones get a new version.
    let (s, _) = env
        .put(
            "/api/v1/allowlist/global",
            &am,
            json!({"entries": ["46.44.2.0/24"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (a2, b2) = (
        zone_version(&env, "zone-a").await,
        zone_version(&env, "zone-b").await,
    );
    assert!(a2 > a1);
    assert!(b2 > b1);

    // A zone entry that the global list already covers: the effective list stays the same,
    // so no new version (zone-a keeps 46.44.1.0/24; 46.44.2.0/24 is only listed twice).
    let (s, _) = env
        .put(
            "/api/v1/zones/zone-a/allowlist",
            &am,
            json!({"entries": ["46.44.1.0/24", "46.44.2.0/24"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(zone_version(&env, "zone-a").await, a2);
    assert_eq!(zone_version(&env, "zone-b").await, b2);
}

#[tokio::test]
async fn allowlist_version_bumps_at_start_only_when_config_allowlist_changed() {
    let env = Env::start().await;
    let (a0, b0) = (
        zone_version(&env, "zone-a").await,
        zone_version(&env, "zone-b").await,
    );

    // First start without a stored fingerprint: bump once.
    let fresh = MasterState::new(
        env.store.clone(),
        env.identity.clone(),
        &env.cfg,
        env.clock.clone(),
    )
    .unwrap();
    fresh.restore_runtime().await.unwrap();
    let (a1, b1) = (
        zone_version(&env, "zone-a").await,
        zone_version(&env, "zone-b").await,
    );
    assert!(a1 > a0 && b1 > b0);

    // Same configuration: no bump.
    let again = MasterState::new(
        env.store.clone(),
        env.identity.clone(),
        &env.cfg,
        env.clock.clone(),
    )
    .unwrap();
    again.restore_runtime().await.unwrap();
    assert_eq!(zone_version(&env, "zone-a").await, a1);
    assert_eq!(zone_version(&env, "zone-b").await, b1);

    // Changed config allowlist: the effective list is new, so bump.
    let mut changed = env.cfg.clone();
    changed.allowlist.global = vec!["46.44.3.0/24".to_owned()];
    let restarted = MasterState::new(
        env.store.clone(),
        env.identity.clone(),
        &changed,
        env.clock.clone(),
    )
    .unwrap();
    restarted.restore_runtime().await.unwrap();
    let (a2, b2) = (
        zone_version(&env, "zone-a").await,
        zone_version(&env, "zone-b").await,
    );
    assert!(a2 > a1 && b2 > b1);
    assert!(restarted
        .allow()
        .global_overlaps(&"46.44.3.7/32".parse().unwrap()));
}

#[tokio::test]
async fn enrollment_token_via_api_then_enroll_and_approve() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    let viewer = env.token("v", ApiRole::Viewer, "zone:zone-a").await;
    let body = json!({"kind": "client", "ttl_secs": 600});
    assert_eq!(
        env.post(
            "/api/v1/zones/zone-a/enrollment-tokens",
            &viewer,
            body.clone()
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.post(
            "/api/v1/zones/zone-a/enrollment-tokens",
            &op,
            json!({"kind": "client", "ttl_secs": 10_000_000})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (s, v) = env
        .post("/api/v1/zones/zone-a/enrollment-tokens", &op, body)
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let token = swarmblock_core::enroll_token::EnrollmentToken::parse(v["token"].as_str().unwrap())
        .unwrap();
    assert_eq!(token.zone_id, "zone-a");

    let key = Arc::new(HybridKeyPair::generate().unwrap());
    let (csr, _) = generate_csr(&Identity::Client {
        zone_id: "h".into(),
        client_id: "h".into(),
    })
    .unwrap();
    let cfg = tls::enrollment_client_config_pinned(token.master_ca_fingerprint).unwrap();
    let (channel, _, exporter) = connect_enrollment(
        &format!("http://localhost:{}", env.enroll_addr.port()),
        env.enroll_addr,
        cfg,
        key.clone(),
        token.master_key_id,
    )
    .await
    .unwrap();
    let pk = key.public_key().to_bytes();
    let mut msg = Vec::new();
    msg.extend_from_slice(blake3::hash(&*token.secret).as_bytes());
    msg.extend_from_slice(blake3::hash(&csr).as_bytes());
    msg.extend_from_slice(&pk);
    msg.extend_from_slice(&exporter);
    let proof = key.sign(CTX_ENROLL, &msg).unwrap().to_bytes();
    EnrollmentServiceClient::new(channel)
        .enroll(EnrollRequest {
            token: token.secret.to_vec(),
            csr_der: csr,
            proof,
            hybrid_public_key: pk,
        })
        .await
        .unwrap();

    let (_, v) = env.get("/api/v1/zones/zone-a/clients", &op).await;
    let id = v[0]["client_id"].as_str().unwrap().to_owned();
    assert_eq!(v[0]["status"], "pending");
    let (s, _) = env
        .post(
            &format!("/api/v1/zones/zone-a/clients/{id}/approve"),
            &op,
            json!({}),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        env.store
            .get_client("zone-a", &id)
            .await
            .unwrap()
            .unwrap()
            .status,
        ClientStatus::Active
    );
    let (s, _) = env
        .post(
            &format!("/api/v1/zones/zone-a/clients/{id}/approve"),
            &op,
            json!({}),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    // Client-Dry-Run nur durch admin.
    let dr = json!({"enabled": true});
    assert_eq!(
        env.put(
            &format!("/api/v1/zones/zone-a/clients/{id}/dry-run"),
            &op,
            dr.clone()
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let adm = env.token("adm", ApiRole::Admin, "zone:zone-a").await;
    assert_eq!(
        env.put(
            &format!("/api/v1/zones/zone-a/clients/{id}/dry-run"),
            &adm,
            dr
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let (s, _) = env
        .post(
            &format!("/api/v1/zones/zone-a/clients/{id}/suspend"),
            &op,
            json!({}),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = env
        .call(
            Method::DELETE,
            &format!("/api/v1/zones/zone-a/clients/{id}"),
            Some(&op),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(env.store.list_clients("zone-a").await.unwrap().is_empty());
}

#[tokio::test]
async fn audit_records_token_name_and_is_filtered_by_scope() {
    let env = Env::start().await;
    let op_a = env.token("alice", ApiRole::Operator, "zone:zone-a").await;
    let op_b = env.token("bob", ApiRole::Operator, "zone:zone-b").await;
    let adm_a = env.token("adm-a", ApiRole::Admin, "zone:zone-a").await;
    let am = env.token("adm-m", ApiRole::Admin, "master").await;
    env.post(
        "/api/v1/zones/zone-a/decisions/block",
        &op_a,
        json!({"target": "45.1.1.1", "ttl_secs": 60}),
    )
    .await;
    env.post(
        "/api/v1/zones/zone-b/decisions/block",
        &op_b,
        json!({"target": "45.2.2.2", "ttl_secs": 60}),
    )
    .await;
    env.put("/api/v1/master/dry-run", &am, json!({"enabled": false}))
        .await;

    assert_eq!(
        env.get("/api/v1/audit", &op_a).await.0,
        StatusCode::FORBIDDEN
    );
    let (s, v) = env.get("/api/v1/audit", &am).await;
    assert_eq!(s, StatusCode::OK);
    let ev = v["events"].as_array().unwrap();
    assert!(ev
        .iter()
        .any(|e| e["actor"] == "alice" && e["action"] == "decision.manual_block"));
    assert!(ev.iter().any(|e| e["actor"] == "bob"));
    assert!(ev
        .iter()
        .any(|e| e["actor"] == "adm-m" && e["action"] == "dry_run.set"));

    let (_, v) = env.get("/api/v1/audit", &adm_a).await;
    let ev = v["events"].as_array().unwrap();
    assert!(ev.iter().any(|e| e["actor"] == "alice"));
    assert!(!ev
        .iter()
        .any(|e| e["actor"] == "bob" || e["actor"] == "adm-m"));
    let (_, v) = env.get("/api/v1/audit?limit=1", &am).await;
    assert_eq!(v["events"].as_array().unwrap().len(), 1);
    assert!(v["next_before_id"].is_i64());
}

#[tokio::test]
async fn origin_header_is_checked_for_writes_only() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    let body = json!({"target": "45.1.1.1", "ttl_secs": 60});
    let path = "/api/v1/zones/zone-a/decisions/block";
    let (s, _) = env
        .call_h(
            Method::POST,
            path,
            Some(&op),
            Some(body.clone()),
            Some("https://evil.example"),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = env
        .call_h(
            Method::POST,
            path,
            Some(&op),
            Some(body.clone()),
            Some("https://panel.example.com"),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = env
        .call_h(
            Method::POST,
            path,
            Some(&op),
            Some(json!({"target": "45.1.1.2", "ttl_secs": 60})),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = env
        .call_h(
            Method::GET,
            "/api/v1/zones",
            Some(&op),
            None,
            Some("https://evil.example"),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn failed_authentication_is_rate_limited_per_ip() {
    let env = Env::start_with(|c| {
        c.limits.api_auth_fail_burst = 3;
        c.limits.api_auth_fail_per_minute = 1;
    })
    .await;
    let good = env.token("good", ApiRole::Viewer, "master").await;
    let mut codes = Vec::new();
    for _ in 0..5 {
        codes.push(env.get("/api/v1/zones", "swbt1.abcdefghij.x").await.0);
    }
    assert_eq!(&codes[..3], &[StatusCode::UNAUTHORIZED; 3]);
    assert_eq!(codes[3], StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(codes[4], StatusCode::TOO_MANY_REQUESTS);
    // Auch ein gueltiges Token wird von der gesperrten IP nicht mehr angenommen.
    assert_eq!(
        env.get("/api/v1/zones", &good).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn write_requests_are_rate_limited_per_token() {
    let env = Env::start_with(|c| {
        c.limits.api_write_burst = 2;
        c.limits.api_write_per_minute = 1;
    })
    .await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    let mut codes = Vec::new();
    for i in 1..=4 {
        codes.push(
            env.post(
                "/api/v1/zones/zone-a/decisions/block",
                &op,
                json!({"target": format!("45.1.1.{i}"), "ttl_secs": 60}),
            )
            .await
            .0,
        );
    }
    assert_eq!(codes[0], StatusCode::CREATED);
    assert!(
        codes[2..]
            .iter()
            .all(|c| *c == StatusCode::TOO_MANY_REQUESTS),
        "{codes:?}"
    );
    // Lesen bleibt unbegrenzt.
    assert_eq!(env.get("/api/v1/zones", &op).await.0, StatusCode::OK);
}

#[tokio::test]
async fn api_token_management_is_master_admin_only() {
    let env = Env::start().await;
    let am = env.token("root", ApiRole::Admin, "master").await;
    let za = env.token("za", ApiRole::Admin, "zone:zone-a").await;
    assert_eq!(
        env.get("/api/v1/api-tokens", &za).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.post("/api/v1/zones", &za, json!({"zone_id": "zone-c"}))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let body = json!({"name": "ci", "role": "viewer", "scope": "zone:zone-a", "ttl_secs": 3600});
    assert_eq!(
        env.post("/api/v1/api-tokens", &za, body.clone()).await.0,
        StatusCode::FORBIDDEN
    );
    let (s, v) = env.post("/api/v1/api-tokens", &am, body.clone()).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let new = v["token"].as_str().unwrap().to_owned();
    assert!(!v["info"].to_string().contains(&new));
    assert_eq!(
        env.get("/api/v1/zones/zone-a/clients", &new).await.0,
        StatusCode::OK
    );
    assert_eq!(
        env.post("/api/v1/api-tokens", &am, body).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        env.post(
            "/api/v1/api-tokens",
            &am,
            json!({"name": "x", "role": "root", "scope": "master", "ttl_secs": 60})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (_, v) = env.get("/api/v1/api-tokens", &am).await;
    assert!(v.as_array().unwrap().iter().any(|t| t["name"] == "ci"));
    assert!(!v.to_string().contains("hash"));
    let id = new.split('.').nth(1).unwrap();
    let (s, _) = env
        .call(
            Method::DELETE,
            &format!("/api/v1/api-tokens/{id}"),
            Some(&am),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        env.get("/api/v1/zones/zone-a/clients", &new).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (s, _) = env
        .post("/api/v1/zones", &am, json!({"zone_id": "zone-c"}))
        .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(
        env.post("/api/v1/zones", &am, json!({"zone_id": "zone-c"}))
            .await
            .0,
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn stats_are_scoped_and_viewer_gets_counters_only() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    let viewer = env.token("v", ApiRole::Viewer, "zone:zone-a").await;
    env.post(
        "/api/v1/zones/zone-a/decisions/block",
        &op,
        json!({"target": "45.1.1.1", "ttl_secs": 600}),
    )
    .await;
    let (s, v) = env.get("/api/v1/zones/zone-a/stats", &op).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["decisions"]["block"], 1);
    assert_eq!(v["top_targets"][0]["target"], "45.1.1.1/32");
    let (_, v) = env.get("/api/v1/zones/zone-a/stats", &viewer).await;
    assert_eq!(v["decisions"]["total"], 1);
    assert!(v["top_targets"].as_array().unwrap().is_empty());
    assert_eq!(
        env.get("/api/v1/zones/zone-b/stats", &viewer).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn errors_are_generic_json() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "master").await;
    let (s, v) = env.get("/api/v1/nope", &op).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(v["error"], "not_found");
    let r = env
        .http
        .post(format!("{}/api/v1/zones/zone-a/decisions/block", env.base))
        .bearer_auth(&op)
        .header("content-type", "application/json")
        .body("{not json")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["message"], "invalid json body");
}

#[tokio::test]
async fn binding_to_non_loopback_requires_allowed_network() {
    let any: SocketAddr = "0.0.0.0:0".parse().unwrap();
    assert!(bind_admin(any, &[]).await.is_err());
    assert!(bind_admin(any, &["10.0.0.0/8".parse().unwrap()])
        .await
        .is_err());
    assert!(bind_admin(any, &["0.0.0.0/0".parse().unwrap()])
        .await
        .is_ok());
    assert!(bind_admin("127.0.0.1:0".parse().unwrap(), &[])
        .await
        .is_ok());

    let tmp = TempDir::new();
    let mut cfg = test_config(&tmp);
    cfg.admin_listen = "0.0.0.0:8443".parse().unwrap();
    assert!(cfg.validate().is_err());
    cfg.admin_allowed_networks = vec!["0.0.0.0/0".into()];
    cfg.validate().unwrap();
    cfg.admin_allowed_networks = vec!["bogus".into()];
    assert!(cfg.validate().is_err());
}

#[test]
fn master_cli_creates_api_token_and_exports_ca() {
    use std::process::Command;
    let tmp = TempDir::new();
    let data = tmp.0.join("data");
    let config = tmp.0.join("master.toml");
    std::fs::write(
        &config,
        format!(
            "master_id = \"cli-master\"\ndata_dir = \"{}\"\ngrpc_listen = \"127.0.0.1:17543\"\nenroll_listen = \"127.0.0.1:17544\"\nenroll_public_endpoint = \"localhost:17544\"\nserver_names = [\"localhost\"]\n[keystore]\npassphrase_env = \"SWB_TEST_PASSPHRASE\"\n",
            data.display()
        ),
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_swarmblock-master");
    let run = |args: &[&str]| {
        Command::new(bin)
            .args(args)
            .env("SWB_TEST_PASSPHRASE", PASSPHRASE)
            .output()
            .unwrap()
    };
    let cfg = config.to_str().unwrap();
    assert!(run(&["init", "--config", cfg]).status.success());
    let o = run(&[
        "api-token",
        "create",
        "--config",
        cfg,
        "--name",
        "boot",
        "--role",
        "admin",
        "--scope",
        "master",
        "--ttl",
        "1d",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let token = String::from_utf8(o.stdout).unwrap();
    assert!(swarmblock_master::api::tokens::parse_token(token.trim()).is_some());
    assert_eq!(token.trim().lines().count(), 1);
    // Doppelter Name und unbekannte Zone scheitern.
    assert!(!run(&[
        "api-token",
        "create",
        "--config",
        cfg,
        "--name",
        "boot",
        "--role",
        "admin",
        "--scope",
        "master",
        "--ttl",
        "1d"
    ])
    .status
    .success());
    assert!(!run(&[
        "api-token",
        "create",
        "--config",
        cfg,
        "--name",
        "z",
        "--role",
        "viewer",
        "--scope",
        "zone:nope",
        "--ttl",
        "1d"
    ])
    .status
    .success());
    assert!(!run(&[
        "api-token",
        "create",
        "--config",
        cfg,
        "--name",
        "t",
        "--role",
        "root",
        "--scope",
        "master",
        "--ttl",
        "1d"
    ])
    .status
    .success());
    let o = run(&["ca-export", "--config", cfg]);
    assert!(String::from_utf8(o.stdout)
        .unwrap()
        .starts_with("-----BEGIN CERTIFICATE-----"));
}

#[test]
fn master_cli_peer_export_prints_offer_and_fingerprints() {
    use std::process::Command;
    let tmp = TempDir::new();
    let config = tmp.0.join("master.toml");
    let write = |peer: &str| {
        std::fs::write(
            &config,
            format!(
                "master_id = \"cli-peer\"\ndata_dir = \"{}\"\ngrpc_listen = \"127.0.0.1:17643\"\nenroll_listen = \"127.0.0.1:17644\"\nenroll_public_endpoint = \"localhost:17644\"\nserver_names = [\"localhost\"]\n[keystore]\npassphrase_env = \"SWB_TEST_PASSPHRASE\"\n{peer}",
                tmp.0.join("data").display()
            ),
        )
        .unwrap();
    };
    write("");
    let bin = env!("CARGO_BIN_EXE_swarmblock-master");
    let run = |args: &[&str]| {
        Command::new(bin)
            .args(args)
            .env("SWB_TEST_PASSPHRASE", PASSPHRASE)
            .output()
            .unwrap()
    };
    let cfg = config.to_str().unwrap();
    assert!(run(&["init", "--config", cfg]).status.success());
    // Ohne peer.public_endpoint kein Angebot.
    assert!(!run(&["peer", "export", "--config", cfg]).status.success());
    write("[peer]\npublic_endpoint = \"localhost:17645\"\n");
    let o = run(&["peer", "export", "--config", cfg]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8(o.stdout).unwrap();
    assert_eq!(out.trim().lines().count(), 1);
    let offer = swarmblock_master::peer::PeerOffer::decode(&out).unwrap();
    assert_eq!(offer.master_id, "cli-peer");
    assert_eq!(offer.endpoint, "localhost:17645");
    assert_eq!(offer.tls_server_name, "localhost");
    let err = String::from_utf8(o.stderr).unwrap();
    assert!(err.contains(&offer.ca_fingerprint) && err.contains(&offer.key_id));
}

// ------------------------------------------------ Trusted Proxies, Quell-IP-Filter

impl Env {
    async fn get_xff(&self, path: &str, token: &str, xff: &[&str]) -> (StatusCode, Value) {
        let mut r = self
            .http
            .get(format!("{}{path}", self.base))
            .bearer_auth(token);
        for v in xff {
            r = r.header("X-Forwarded-For", *v);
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

fn limit_failures(c: &mut MasterConfig) {
    c.limits.api_auth_fail_burst = 3;
    c.limits.api_auth_fail_per_minute = 1;
}

#[tokio::test]
async fn forwarded_for_is_ignored_without_trusted_proxy() {
    let env = Env::start_with(limit_failures).await;
    let good = env.token("good", ApiRole::Viewer, "master").await;
    // Wechselnde X-Forwarded-For-Werte umgehen das Limit nicht: es gilt die Peer-IP.
    let mut codes = Vec::new();
    for i in 0..5 {
        let xff = format!("198.51.100.{i}");
        codes.push(
            env.get_xff("/api/v1/zones", "swbt1.abcdefghij.x", &[&xff])
                .await
                .0,
        );
    }
    assert_eq!(&codes[..3], &[StatusCode::UNAUTHORIZED; 3]);
    assert_eq!(codes[3], StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        env.get_xff("/api/v1/zones", &good, &["203.0.113.77"])
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// P-02: ein kaputter `X-Forwarded-For` von einem vertrauten Proxy darf die Auth-Sperre der
/// Proxy-Adresse nicht ausloesen (sie traefe alle Nutzer hinter dem Proxy).
#[tokio::test]
async fn an_invalid_forwarded_for_cannot_lock_out_the_proxy_address() {
    let env = Env::start_with(|c| {
        limit_failures(c);
        c.admin_trusted_proxies = vec!["127.0.0.0/8".into()];
        c.admin_allowed_sources = vec!["127.0.0.0/8".into(), "198.51.100.0/24".into()];
    })
    .await;
    let good = env.token("good", ApiRole::Viewer, "master").await;
    for _ in 0..10 {
        // Falscher Token UND kaputter Header: wuerde auf die Proxy-IP gezaehlt.
        assert_eq!(
            env.get_xff("/api/v1/zones", "swbt1.abcdefghij.x", &["garbage"])
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    // Ohne Header gilt die Proxy-Adresse (127.0.0.1) selbst: sie ist nicht gesperrt.
    assert_eq!(
        env.get_xff("/api/v1/zones", &good, &[]).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn trusted_proxy_forwards_real_client_ip_for_limits_lockout_and_audit() {
    let env = Env::start_with(|c| {
        limit_failures(c);
        c.admin_trusted_proxies = vec!["127.0.0.0/8".into()];
        // Quell-Filter: echte Adressen muessen erlaubt sein.
        c.admin_allowed_sources = vec!["198.51.100.0/24".into(), "203.0.113.0/24".into()];
    })
    .await;
    let good = env.token("good", ApiRole::Viewer, "master").await;
    // Spoofing: der Angreifer stellt eigene Eintraege voran; massgeblich ist der
    // rechteste nicht vertrauenswuerdige Eintrag (hier 198.51.100.9).
    let mut codes = Vec::new();
    for i in 0..4 {
        let spoof = format!("203.0.113.{i}, 198.51.100.9, 127.0.0.2");
        codes.push(
            env.get_xff("/api/v1/zones", "swbt1.abcdefghij.x", &[&spoof])
                .await
                .0,
        );
    }
    assert_eq!(&codes[..3], &[StatusCode::UNAUTHORIZED; 3]);
    assert_eq!(codes[3], StatusCode::TOO_MANY_REQUESTS);
    // Dieselbe echte IP bleibt gesperrt, egal was links steht ...
    assert_eq!(
        env.get_xff("/api/v1/zones", &good, &["203.0.113.50, 198.51.100.9"])
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    // ... eine andere echte IP ist nicht betroffen.
    assert_eq!(
        env.get_xff("/api/v1/zones", &good, &["198.51.100.10"])
            .await
            .0,
        StatusCode::OK
    );
    // Ungueltiger Eintrag von einem vertrauten Proxy: 400, bevor Filter oder Auth-Limit
    // zaehlen (sonst liesse sich die Sperre der Proxy-IP und damit aller Nutzer dahinter
    // ausloesen).
    for _ in 0..6 {
        assert_eq!(
            env.get_xff("/api/v1/zones", &good, &["198.51.100.10, garbage"])
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    // Der Proxy bleibt nutzbar: eine andere echte IP ist weiterhin nicht gesperrt.
    assert_eq!(
        env.get_xff("/api/v1/zones", &good, &["198.51.100.11"])
            .await
            .0,
        StatusCode::OK
    );

    // Audit enthaelt die echte Client-IP.
    let admin = env.token("adm", ApiRole::Admin, "master").await;
    let r = env
        .http
        .post(format!("{}/api/v1/zones/zone-a/decisions/block", env.base))
        .bearer_auth(&admin)
        .header("X-Forwarded-For", "198.51.100.20")
        .json(&json!({"target": "45.33.32.156", "reason": "test", "ttl_secs": 600}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let (_, v) = env
        .get_xff("/api/v1/audit", &admin, &["198.51.100.20"])
        .await;
    assert!(
        v.to_string().contains("198.51.100.20"),
        "audit lacks source ip: {v}"
    );
}

#[tokio::test]
async fn source_filter_rejects_with_403_before_token_check() {
    // Default: nur Loopback (+ admin_allowed_networks) -> Test-Peer 127.0.0.1 ist erlaubt.
    let env = Env::start().await;
    let t = env.token("t", ApiRole::Viewer, "master").await;
    assert_eq!(env.get("/api/v1/zones", &t).await.0, StatusCode::OK);

    // Eigene Quell-Liste ohne Loopback: der Listener schliesst die Verbindung schon vor
    // dem TLS-Handshake (Peer ist weder erlaubte Quelle noch Trusted Proxy).
    let env = Env::start_with(|c| c.admin_allowed_sources = vec!["198.51.100.0/24".into()]).await;
    let t = env.token("t", ApiRole::Viewer, "master").await;
    for path in ["/api/v1/zones", "/api/v1/openapi.json"] {
        let res = env
            .http
            .get(format!("{}{path}", env.base))
            .bearer_auth(&t)
            .send()
            .await;
        assert!(
            res.is_err(),
            "connection must be refused before TLS: {path}"
        );
    }

    // admin_allowed_networks erweitert den Default.
    let cfg_default = {
        let tmp = TempDir::new();
        let mut c = test_config(&tmp);
        c.admin_allowed_networks = vec!["10.1.0.0/16".into()];
        c.admin_source_nets().unwrap()
    };
    let has = |s: &str| {
        cfg_default
            .iter()
            .any(|n| n.contains(&s.parse::<std::net::IpAddr>().unwrap()))
    };
    assert!(has("127.0.0.1") && has("::1") && has("10.1.2.3"));
    assert!(!has("10.2.0.1"));
}

/// Peer-Angebot eines zweiten, frisch initialisierten Masters.
async fn foreign_offer(env: &Env, id: &str) -> String {
    let dir = env._tmp.0.join(format!("other-{id}"));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = MasterConfig {
        peer: swarmblock_master::config::PeerConfig {
            public_endpoint: Some("203.0.113.9:7445".into()),
            ..Default::default()
        },
        ..MasterConfig::for_tests(id, dir.join("data"))
    };
    init(&cfg).await.unwrap();
    swarmblock_master::peer::export_peer_offer(&cfg)
        .await
        .unwrap()
        .encode()
        .unwrap()
}

#[tokio::test]
async fn peer_endpoints_require_master_admin_for_writes_and_master_scope_for_reads() {
    let env = Env::start().await;
    let offer = foreign_offer(&env, "peer-b").await;
    let admin = env.token("adm", ApiRole::Admin, "master").await;
    let viewer = env.token("view", ApiRole::Viewer, "master").await;
    let operator = env.token("oper", ApiRole::Operator, "master").await;
    let zone_admin = env.token("zadm", ApiRole::Admin, "zone:zone-a").await;
    let zone_viewer = env.token("zview", ApiRole::Viewer, "zone:zone-a").await;
    let body = json!({ "offer": offer });

    // Schreiben: nur admin@master.
    assert_eq!(
        env.call(Method::POST, "/api/v1/peers", None, Some(body.clone()))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    for t in [&viewer, &operator, &zone_admin, &zone_viewer] {
        assert_eq!(
            env.post("/api/v1/peers", t, body.clone()).await.0,
            StatusCode::FORBIDDEN
        );
    }
    assert!(env.store.list_peers().await.unwrap().is_empty());

    // Import mit restriktiven Standardwerten; Fingerprints in der Antwort.
    let (s, v) = env.post("/api/v1/peers", &admin, body.clone()).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["peer_id"], "peer-b");
    assert_eq!(v["role"], "peer");
    assert_eq!(v["trust_level"], "untrusted");
    assert_eq!(v["send_enabled"], false);
    assert_eq!(v["receive_mode"], "none");
    assert_eq!(v["enabled"], true);
    assert_eq!(v["connected"], false);
    assert_eq!(v["ca_fingerprint"].as_str().unwrap().len(), 64);
    assert_eq!(v["key_id"].as_str().unwrap().len(), 64);
    assert_eq!(v["endpoint"], "203.0.113.9:7445");
    // Pins werden nicht ausgeliefert.
    assert!(v.get("public_key").is_none() && v.get("ca_cert_der").is_none());

    // Doppelter Import: 409. Muell: 400. Eigenes Angebot: 400.
    assert_eq!(
        env.post("/api/v1/peers", &admin, body).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        env.post("/api/v1/peers", &admin, json!({"offer": "garbage"}))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        env.post(
            "/api/v1/peers",
            &admin,
            json!({"offer": foreign_offer(&env, "peer-c").await, "role": "boss"})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        env.post(
            "/api/v1/peers",
            &admin,
            json!({"offer": foreign_offer(&env, "peer-d").await, "rate_limits": {"nope": 1}})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let own = swarmblock_master::peer::export_peer_offer(&MasterConfig {
        peer: swarmblock_master::config::PeerConfig {
            public_endpoint: Some("203.0.113.1:7445".into()),
            ..Default::default()
        },
        ..env.cfg.clone()
    })
    .await
    .unwrap()
    .encode()
    .unwrap();
    assert_eq!(
        env.post("/api/v1/peers", &admin, json!({"offer": own}))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    // Lesen: master-weit ab viewer, zonengebundene Tokens nicht.
    let (s, list) = env.get("/api/v1/peers", &viewer).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(
        env.get("/api/v1/peers/peer-b", &viewer).await.0,
        StatusCode::OK
    );
    assert_eq!(
        env.get("/api/v1/peers", &zone_viewer).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.get("/api/v1/peers/peer-b", &zone_admin).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.get("/api/v1/peers/unknown", &viewer).await.0,
        StatusCode::NOT_FOUND
    );

    // Aendern: nur admin@master; Modi, Rolle, Policies.
    let upd = json!({"role": "upstream_community", "trust_level": "trusted", "send_enabled": true,
        "receive_mode": "observe", "operator_id": "op-1", "accept_policy": {"max_ttl_secs": 60}});
    assert_eq!(
        env.put("/api/v1/peers/peer-b", &operator, upd.clone())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (s, v) = env.put("/api/v1/peers/peer-b", &admin, upd).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["role"], "upstream_community");
    assert_eq!(v["receive_mode"], "observe");
    assert_eq!(v["send_enabled"], true);
    assert_eq!(v["operator_id"], "op-1");
    assert_eq!(v["accept_policy"]["max_ttl_secs"], 60);
    assert_eq!(
        env.put(
            "/api/v1/peers/peer-b",
            &admin,
            json!({"receive_mode": "maybe"})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        env.put("/api/v1/peers/unknown", &admin, json!({})).await.0,
        StatusCode::NOT_FOUND
    );

    // Aktivieren/Deaktivieren.
    assert_eq!(
        env.put(
            "/api/v1/peers/peer-b/enabled",
            &operator,
            json!({"enabled": false})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.put(
            "/api/v1/peers/peer-b/enabled",
            &admin,
            json!({"enabled": false})
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        env.get("/api/v1/peers/peer-b", &viewer).await.1["enabled"],
        false
    );

    // Entfernen: nur admin@master; danach 404, Neuimport verweigert (Schluessel gesperrt).
    assert_eq!(
        env.call(
            Method::DELETE,
            "/api/v1/peers/peer-b",
            Some(&operator),
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.call(Method::DELETE, "/api/v1/peers/peer-b", Some(&admin), None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        env.get("/api/v1/peers/peer-b", &viewer).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        env.call(Method::DELETE, "/api/v1/peers/peer-b", Some(&admin), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        env.post("/api/v1/peers", &admin, json!({"offer": offer}))
            .await
            .0,
        StatusCode::CONFLICT
    );

    // Audit: Import (mit Fingerprints), Aenderung, Deaktivierung, Entfernung.
    let (_, audit) = env.get("/api/v1/audit", &admin).await;
    let events = audit["events"].as_array().unwrap();
    let find = |a: &str| {
        events
            .iter()
            .find(|e| e["action"] == a)
            .unwrap_or_else(|| panic!("no {a}"))
    };
    let imp = find("peer.import");
    assert_eq!(imp["target"], "peer-b");
    assert_eq!(imp["actor"], "adm");
    assert_eq!(imp["details"]["ca_fingerprint"].as_str().unwrap().len(), 64);
    assert_eq!(imp["details"]["key_id"].as_str().unwrap().len(), 64);
    assert!(find("peer.update")["details"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f == "receive_mode"));
    find("peer.disable");
    assert_eq!(find("peer.remove")["details"]["key_revoked"], true);

    // OpenAPI kennt die Pfade.
    let (_, doc) = env
        .call(Method::GET, "/api/v1/openapi.json", None, None)
        .await;
    assert!(doc["paths"]["/api/v1/peers"].is_object());
    assert!(doc["paths"]["/api/v1/peers/{id}/enabled"].is_object());
}

#[tokio::test]
async fn peer_remove_with_keep_key_skips_revocation_and_allows_reimport() {
    let env = Env::start().await;
    let offer = foreign_offer(&env, "peer-b").await;
    let admin = env.token("adm", ApiRole::Admin, "master").await;
    let body = json!({ "offer": offer });
    let (s, v) = env.post("/api/v1/peers", &admin, body.clone()).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        env.call(
            Method::DELETE,
            "/api/v1/peers/peer-b?keep_key=true",
            Some(&admin),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let (_, audit) = env.get("/api/v1/audit", &admin).await;
    let removed = audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "peer.remove")
        .unwrap();
    assert_eq!(removed["details"]["key_revoked"], false);
    assert_eq!(removed["details"]["keep_key"], true);
    // Der Schluessel ist nicht gesperrt: der erneute Import gelingt.
    let (s, v) = env.post("/api/v1/peers", &admin, body).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
}

// ------------------------------------------------------------ Sicherheitsfixes

/// Fuehrt SQL direkt gegen die Datenbank des Test-Masters aus (Fehlerinjektion).
async fn inject_sql(env: &Env, sql: &str) {
    use sqlx::sqlite::SqliteConnectOptions;
    use sqlx::{ConnectOptions, Connection};
    let mut conn = SqliteConnectOptions::new()
        .filename(env.cfg.db_path())
        .connect()
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
}

#[tokio::test]
async fn allowlist_width_rules_by_role() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    let adm = env.token("adm", ApiRole::Admin, "master").await;
    let zone = "/api/v1/zones/zone-a/allowlist";

    // Operator: zwei Halb-Netze (alles) -> unterhalb der harten Untergrenze: 422.
    let (s, _) = env
        .put(
            zone,
            &op,
            json!({"entries": ["0.0.0.0/1", "128.0.0.0/1"], "reason": "x"}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    // Operator: breiter als /24 aber oberhalb der Untergrenze: 403 (nur admin).
    for net in ["8.8.0.0/20", "2001:4860::/32"] {
        let (s, _) = env
            .put(zone, &op, json!({"entries": [net], "reason": "x"}))
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{net}");
    }
    // Operator: /24 und /64 sind in Ordnung.
    let (s, _) = env
        .put(
            zone,
            &op,
            json!({"entries": ["8.8.8.0/24", "2001:4860::/64"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);

    // Admin: breit nur mit Begruendung.
    let (s, _) = env
        .put(zone, &adm, json!({"entries": ["8.8.0.0/20"]}))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = env
        .put(
            zone,
            &adm,
            json!({"entries": ["8.8.0.0/20"], "reason": "  "}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    // Admin: harte Untergrenze gilt auch fuer ihn.
    for net in ["8.0.0.0/8", "0.0.0.0/1", "2001::/16"] {
        let (s, _) = env
            .put(zone, &adm, json!({"entries": [net], "reason": "x"}))
            .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{net}");
    }
    let (s, v) = env
        .put(
            zone,
            &adm,
            json!({"entries": ["8.8.0.0/16", "2001:4860::/32"], "reason": "partner network"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Begruendung steht im Audit.
    let (_, audit) = env.get("/api/v1/audit", &adm).await;
    assert!(audit["events"].as_array().unwrap().iter().any(|e| {
        e["action"] == "allowlist.set" && e["details"]["reason"] == "partner network"
    }));

    // Globale Allowlist: dieselbe Untergrenze.
    let global = "/api/v1/allowlist/global";
    let (s, _) = env
        .put(
            global,
            &adm,
            json!({"entries": ["0.0.0.0/1"], "reason": "x"}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = env
        .put(
            global,
            &adm,
            json!({"entries": ["8.0.0.0/8"], "reason": "x"}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = env
        .put(global, &adm, json!({"entries": ["9.9.0.0/16"]}))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = env
        .put(
            global,
            &adm,
            json!({"entries": ["9.9.0.0/16"], "reason": "dns"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn audit_failure_blocks_security_relevant_writes() {
    use swarmblock_master::admin::{Actor, Admin, AdminError};
    use swarmblock_master::store::NewClient;

    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    let adm = env.token("adm", ApiRole::Admin, "master").await;
    let kp = HybridKeyPair::generate().unwrap();
    env.store
        .add_client(&NewClient {
            zone_id: "zone-a".into(),
            client_id: "client-1".into(),
            kind: swarmblock_master::store::ClientKind::Client,
            hybrid_public_key: kp.public_key().to_bytes(),
            cert_serial: Some(vec![1]),
            enrolled_at: 1,
        })
        .await
        .unwrap();
    let tokens_before = env.store.list_api_tokens().await.unwrap().len();
    let policy_before = env.state.zone_policy("zone-a").await.unwrap().t_local;

    inject_sql(
        &env,
        "CREATE TRIGGER inject_audit_failure BEFORE INSERT ON audit_events \
         BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
    )
    .await;

    // Allowlist
    let ip: std::net::IpAddr = BAD_IP.parse().unwrap();
    let (s, _) = env
        .put(
            "/api/v1/zones/zone-a/allowlist",
            &op,
            json!({"entries": [BAD_IP]}),
        )
        .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!env.state.allow().is_protected_ip("zone-a", ip));
    assert!(env
        .store
        .get_allowlist("zone:zone-a")
        .await
        .unwrap()
        .is_none());
    // Policy
    let (_, mut policy) = env.get("/api/v1/zones/zone-a/policy", &adm).await;
    policy["t_local"] = json!(9.5);
    let (s, _) = env.put("/api/v1/zones/zone-a/policy", &adm, policy).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        env.state.zone_policy("zone-a").await.unwrap().t_local,
        policy_before
    );
    // API-Token anlegen
    let body = json!({"name": "ci", "role": "viewer", "scope": "master", "ttl_secs": 3600});
    let (s, _) = env.post("/api/v1/api-tokens", &adm, body).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        env.store.list_api_tokens().await.unwrap().len(),
        tokens_before
    );
    // API-Token widerrufen
    let victim = env.token("victim", ApiRole::Viewer, "master").await;
    let vid = victim.split('.').nth(1).unwrap().to_owned();
    let (s, _) = env
        .call(
            Method::DELETE,
            &format!("/api/v1/api-tokens/{vid}"),
            Some(&adm),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        env.get("/api/v1/zones", &victim).await.0,
        StatusCode::OK,
        "token must not be revoked"
    );
    // Zone anlegen
    let (s, _) = env
        .post("/api/v1/zones", &adm, json!({"zone_id": "zone-c"}))
        .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(env.store.get_zone("zone-c").await.unwrap().is_none());

    // Client freigeben / sperren / entfernen und Dry-Run
    let admin = Admin::new(env.state.clone());
    let actor = Actor::admin("tester");
    assert!(matches!(
        admin.approve_client("zone-a", "client-1", &actor).await,
        Err(AdminError::Internal(_))
    ));
    assert!(matches!(
        admin.suspend_client("zone-a", "client-1", &actor).await,
        Err(AdminError::Internal(_))
    ));
    assert!(matches!(
        admin.remove_client("zone-a", "client-1", &actor).await,
        Err(AdminError::Internal(_))
    ));
    let c = env
        .store
        .get_client("zone-a", "client-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(c.status, ClientStatus::Pending);
    assert!(matches!(
        admin
            .set_dry_run(
                &swarmblock_master::admin::DryRunScope::Zone("zone-a".into()),
                true,
                None,
                &actor
            )
            .await,
        Err(AdminError::Internal(_))
    ));
    assert!(!env.store.get_zone("zone-a").await.unwrap().unwrap().dry_run);

    // Nach Entfernen der Stoerung funktioniert alles wieder.
    inject_sql(&env, "DROP TRIGGER inject_audit_failure").await;
    admin
        .approve_client("zone-a", "client-1", &actor)
        .await
        .unwrap();
    let c = env
        .store
        .get_client("zone-a", "client-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(c.status, ClientStatus::Active);
}

#[tokio::test]
async fn multibyte_error_text_does_not_panic() {
    let env = Env::start().await;
    let adm = env.token("adm", ApiRole::Admin, "zone:zone-a").await;
    for pad in 0..4 {
        let name = format!("{}{}", "a".repeat(pad), "\u{00e4}".repeat(400));
        let mut policy = serde_json::Map::new();
        policy.insert(name, json!(1));
        let (s, v) = env
            .put("/api/v1/zones/zone-a/policy", &adm, Value::Object(policy))
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "pad {pad}");
        assert!(v["message"].as_str().unwrap().len() <= 300);
    }
}

async fn audit_events(env: &Env, admin: &str, action: &str) -> Vec<Value> {
    let (_, audit) = env.get("/api/v1/audit?limit=500", admin).await;
    audit["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == action)
        .cloned()
        .collect()
}

#[tokio::test]
async fn peer_api_audits_intended_values_warns_without_operator_and_fails_closed() {
    let env = Env::start().await;
    let admin = env.token("adm", ApiRole::Admin, "master").await;

    // Import mit apply ohne operator_id: Warnung in der Antwort und Audit-Hinweis.
    let (s, v) = env
        .post(
            "/api/v1/peers",
            &admin,
            json!({"offer": foreign_offer(&env, "peer-b").await, "receive_mode": "apply"}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["warnings"].as_array().unwrap().len(), 1);
    let warn = audit_events(&env, &admin, "peer.warning").await;
    assert_eq!(warn.len(), 1);
    assert_eq!(warn[0]["target"], "peer-b");
    assert_eq!(warn[0]["details"]["warning"], "apply_without_operator_id");
    // Der Import ist vor der Aenderung (intended) und danach (applied) auditiert.
    let imports = audit_events(&env, &admin, "peer.import").await;
    assert!(imports.iter().any(|e| e["details"]["result"] == "intended"));
    assert!(imports.iter().any(|e| e["details"]["result"] == "applied"));

    // Aenderung: Alt-/Neu-Werte im Audit; mit operator_id verschwindet die Warnung.
    let (s, v) = env
        .put(
            "/api/v1/peers/peer-b",
            &admin,
            json!({"trust_score": 0.7, "trust_level": "trusted", "operator_id": "op-1",
                "accept_policy": {"max_ttl_secs": 60}}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["warnings"].as_array().unwrap().is_empty());
    let upd = audit_events(&env, &admin, "peer.update").await;
    assert_eq!(upd.len(), 1);
    let ch = &upd[0]["details"]["changes"];
    assert_eq!(upd[0]["details"]["result"], "intended");
    assert_eq!(ch["trust_score"]["old"], 0.0);
    assert_eq!(ch["trust_score"]["new"], 0.7);
    assert_eq!(ch["trust_level"]["old"], "untrusted");
    assert_eq!(ch["trust_level"]["new"], "trusted");
    assert_eq!(ch["operator_id"]["new"], "op-1");
    assert_eq!(ch["accept_policy"]["new"]["max_ttl_secs"], 60);
    assert!(
        ch.get("receive_mode").is_none(),
        "unchanged fields are not listed"
    );

    // Entfernen des operator_id bei apply: erneut Warnung und Hinweis.
    let (s, v) = env
        .put("/api/v1/peers/peer-b", &admin, json!({"operator_id": ""}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["warnings"].as_array().unwrap().len(), 1);
    assert_eq!(audit_events(&env, &admin, "peer.warning").await.len(), 2);

    // Fail-closed: scheitert das Audit, aendert sich nichts.
    inject_sql(
        &env,
        "CREATE TRIGGER inject_audit_failure BEFORE INSERT ON audit_events \
         BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
    )
    .await;
    let (s, _) = env
        .put("/api/v1/peers/peer-b", &admin, json!({"trust_score": 0.1}))
        .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    let (s, _) = env
        .put(
            "/api/v1/peers/peer-b/enabled",
            &admin,
            json!({"enabled": false}),
        )
        .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    let (s, _) = env
        .call(
            Method::POST,
            "/api/v1/peers/peer-b/withdraw",
            Some(&admin),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    let (s, _) = env
        .call(Method::DELETE, "/api/v1/peers/peer-b", Some(&admin), None)
        .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    let (s, _) = env
        .post(
            "/api/v1/peers",
            &admin,
            json!({"offer": foreign_offer(&env, "peer-c").await}),
        )
        .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    let p = env.store.get_peer("peer-b").await.unwrap().unwrap();
    assert!(p.enabled);
    assert!((p.trust_score - 0.7).abs() < 1e-9);
    assert!(env.store.get_peer("peer-c").await.unwrap().is_none());
    inject_sql(&env, "DROP TRIGGER inject_audit_failure").await;
}

#[tokio::test]
async fn importing_an_offer_with_own_pins_is_rejected() {
    let env = Env::start().await;
    let admin = env.token("adm", ApiRole::Admin, "master").await;
    // Eigene CA und eigener Schluessel unter fremder Master-ID.
    let own = swarmblock_master::peer::export_peer_offer(&MasterConfig {
        peer: swarmblock_master::config::PeerConfig {
            public_endpoint: Some("203.0.113.1:7445".into()),
            ..Default::default()
        },
        ..env.cfg.clone()
    })
    .await
    .unwrap();
    let mut forged = own.clone();
    forged.master_id = "peer-evil".into();
    let (s, v) = env
        .post(
            "/api/v1/peers",
            &admin,
            json!({"offer": forged.encode().unwrap()}),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["message"].as_str().unwrap().contains("own"));
    assert!(env.store.list_peers().await.unwrap().is_empty());
}

#[tokio::test]
async fn access_endpoints_are_admin_only_mask_identities_and_limit_open_tokens() {
    let env = Env::start_with(|c| {
        c.access.enabled = true;
        c.access.data_endpoint = "127.0.0.1:9".into();
        c.access.max_open_tokens = 2;
        c.peer_listen = Some("127.0.0.1:0".parse().unwrap());
    })
    .await;
    let admin = env.token("adm", ApiRole::Admin, "master").await;
    let viewer = env.token("view", ApiRole::Viewer, "master").await;
    let operator = env.token("oper", ApiRole::Operator, "master").await;
    let zone_admin = env.token("zadm", ApiRole::Admin, "zone:zone-a").await;
    let body = json!({ "login_identity": "Alice+x@Example.com" });

    // Schreiben nur admin@master; Lesen ab viewer (master-weit).
    assert_eq!(
        env.call(
            Method::POST,
            "/api/v1/access/accounts",
            None,
            Some(body.clone())
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    for t in [&viewer, &operator, &zone_admin] {
        assert_eq!(
            env.post("/api/v1/access/accounts", t, body.clone()).await.0,
            StatusCode::FORBIDDEN
        );
    }
    let (s, v) = env.post("/api/v1/access/accounts", &admin, body).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["account_id"].as_str().unwrap().to_owned();
    assert_eq!(v["login_identity"], "a***@e***.com");
    assert_eq!(v["status"], "active");
    let (s, list) = env.get("/api/v1/access/accounts", &viewer).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list[0]["login_identity"], "a***@e***.com");
    assert!(!list.to_string().contains("alice"));
    assert_eq!(
        env.get("/api/v1/access/accounts", &zone_admin).await.0,
        StatusCode::FORBIDDEN
    );
    let (s, d) = env
        .get(&format!("/api/v1/access/accounts/{id}"), &viewer)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(d["keys"].as_array().unwrap().len(), 0);
    assert_eq!(
        env.get("/api/v1/access/accounts/a-unknown", &viewer)
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // Token: ohne Community-Peer nicht ausstellbar; danach begrenzt und invalidierbar.
    let tokens = format!("/api/v1/access/accounts/{id}/tokens");
    assert_eq!(
        env.post(&tokens, &admin, json!({})).await.0,
        StatusCode::CONFLICT
    );
    let offer = foreign_offer(&env, "com-up").await;
    let (s, v) = env
        .post(
            "/api/v1/peers",
            &admin,
            json!({ "offer": offer, "role": "upstream_community" }),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for t in [&viewer, &operator] {
        assert_eq!(
            env.post(&tokens, t, json!({})).await.0,
            StatusCode::FORBIDDEN
        );
    }
    for _ in 0..2 {
        let (s, v) = env.post(&tokens, &admin, json!({})).await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        assert!(v["token"].as_str().unwrap().starts_with("swba1."));
    }
    assert_eq!(
        env.post(&tokens, &admin, json!({})).await.0,
        StatusCode::CONFLICT
    );
    let (s, v) = env.call(Method::DELETE, &tokens, Some(&admin), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["invalidated"], 2);
    assert_eq!(
        env.post(&tokens, &admin, json!({})).await.0,
        StatusCode::CREATED
    );

    // Sperren und Entfernen mit Sperreintrag; unbekannter Schluessel -> 404.
    assert_eq!(
        env.call(
            Method::DELETE,
            &format!("/api/v1/access/accounts/{id}/keys/{}", "0".repeat(64)),
            Some(&admin),
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        env.post(
            &format!("/api/v1/access/accounts/{id}/suspend"),
            &viewer,
            json!({})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.post(
            &format!("/api/v1/access/accounts/{id}/suspend"),
            &admin,
            json!({})
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        env.call(
            Method::DELETE,
            &format!("/api/v1/access/accounts/{id}?ban=true"),
            Some(&operator),
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.call(
            Method::DELETE,
            &format!("/api/v1/access/accounts/{id}?ban=true"),
            Some(&admin),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let (_, d) = env
        .get(&format!("/api/v1/access/accounts/{id}"), &viewer)
        .await;
    assert_eq!(d["status"], "removed");
    assert!(d["login_identity"].is_null());
    // Der Beitritt ist ebenfalls nur fuer admin@master.
    assert_eq!(
        env.post("/api/v1/community/join", &operator, json!({ "token": "x" }))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    // Ein Access-Master selbst tritt keinem anderen bei.
    assert_eq!(
        env.post(
            "/api/v1/community/join",
            &admin,
            json!({ "token": "garbage" })
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
}

/// Aktive Decisions einer Zone aus dem Store: (Ziel, Ablauf).
async fn active_targets(env: &Env, zone: &str) -> Vec<(ipnet::IpNet, i64)> {
    use swarmblock_master::store::DecisionStore;
    env.store
        .active_decisions(zone, env.clock.now_millis())
        .await
        .unwrap()
        .into_iter()
        .map(|d| {
            let net =
                swarmblock_core::blocklist::ip_prefix_to_net(d.target.as_ref().unwrap()).unwrap();
            (net, d.expires_at_ms)
        })
        .collect()
}

#[tokio::test]
async fn allowlist_change_revokes_decisions_inside_the_new_range() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "master").await;
    let am = env.token("adm", ApiRole::Admin, "master").await;
    let (s, _) = env
        .post(
            "/api/v1/zones/zone-a/decisions/block",
            &op,
            json!({"target": "46.5.5.5", "ttl_secs": 600}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(active_targets(&env, "zone-a").await.len(), 1);

    let (s, v) = env
        .put(
            "/api/v1/zones/zone-a/allowlist",
            &op,
            json!({"entries": ["46.5.5.5"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["decisions_revoked"], 1);
    assert_eq!(v["decisions_cut"], 0);
    assert!(active_targets(&env, "zone-a").await.is_empty());
    let events = audit_events(&env, &am, "allowlist.adjust_decisions").await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["target"], "zone-a");
}

#[tokio::test]
async fn allowlist_change_cuts_partially_overlapping_decisions_and_keeps_expiry() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "master").await;
    let (s, _) = env
        .post(
            "/api/v1/zones/zone-a/decisions/block",
            &op,
            json!({"target": "46.6.6.0/24", "ttl_secs": 600}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let before = active_targets(&env, "zone-a").await;
    assert_eq!(before.len(), 1);
    let expires = before[0].1;

    let (s, v) = env
        .put(
            "/api/v1/zones/zone-a/allowlist",
            &op,
            json!({"entries": ["46.6.6.16/28"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["decisions_cut"], 1);
    assert_eq!(v["decisions_revoked"], 0);

    let after = active_targets(&env, "zone-a").await;
    assert!(!after.is_empty());
    let allowed: ipnet::IpNet = "46.6.6.16/28".parse().unwrap();
    let mut covered: u64 = 0;
    for (net, exp) in &after {
        assert_eq!(*exp, expires, "expiry must stay unchanged");
        assert!(
            !net.contains(&allowed.network()),
            "{net} must exclude {allowed}"
        );
        assert!(
            !net.contains(&allowed.broadcast()),
            "{net} must exclude {allowed}"
        );
        assert!("46.6.6.0/24".parse::<ipnet::IpNet>().unwrap().contains(net));
        covered += 1u64 << (32 - net.prefix_len());
    }
    assert_eq!(
        covered,
        256 - 16,
        "remaining parts must cover the /24 minus the /28"
    );
}

#[tokio::test]
async fn allowlist_change_is_scoped_to_its_zone() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "master").await;
    for zone in ["zone-a", "zone-b"] {
        let (s, _) = env
            .post(
                &format!("/api/v1/zones/{zone}/decisions/block"),
                &op,
                json!({"target": "46.7.7.7", "ttl_secs": 600}),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED);
    }
    let (s, v) = env
        .put(
            "/api/v1/zones/zone-a/allowlist",
            &op,
            json!({"entries": ["46.7.7.7"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["decisions_revoked"], 1);
    assert!(active_targets(&env, "zone-a").await.is_empty());
    assert_eq!(active_targets(&env, "zone-b").await.len(), 1);
}

#[tokio::test]
async fn allowlist_cut_beyond_max_block_parts_revokes_the_decision() {
    let env = Env::start_with(|c| c.service.max_block_parts = 1).await;
    let op = env.token("op", ApiRole::Operator, "master").await;
    let (s, _) = env
        .post(
            "/api/v1/zones/zone-a/decisions/block",
            &op,
            json!({"target": "46.8.8.0/24", "ttl_secs": 600}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, v) = env
        .put(
            "/api/v1/zones/zone-a/allowlist",
            &op,
            json!({"entries": ["46.8.8.16/28"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["decisions_revoked"], 1);
    assert_eq!(v["decisions_cut"], 0);
    assert!(active_targets(&env, "zone-a").await.is_empty());
}

#[tokio::test]
async fn allowlist_that_would_fragment_an_admin_block_is_rejected_unchanged() {
    // Drei Eintraege in einem admin_wide-/16 ergeben mehr Teile als erlaubt: der Admin-Block
    // bleibt, die Allowlist wird nicht gespeichert.
    let env = Env::start_with(|c| c.service.max_block_parts = 2).await;
    let op = env.token("op", ApiRole::Operator, "master").await;
    let admin = env.token("adm", ApiRole::Admin, "master").await;
    let (s, v) = env
        .post(
            "/api/v1/zones/zone-a/decisions/block",
            &admin,
            json!({"target": "46.9.0.0/16", "ttl_secs": 600, "reason": "campaign"}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["decisions"][0]["override_class"], "admin_wide");
    let block_id = v["decisions"][0]["decision_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let before = active_targets(&env, "zone-a").await;
    assert_eq!(before.len(), 1);

    let (s, v) = env
        .put(
            "/api/v1/zones/zone-a/allowlist",
            &op,
            json!({"entries": ["46.9.0.10/32", "46.9.0.20/32", "46.9.0.30/32"]}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["error"], "admin_block_fragmented", "{v}");
    assert!(v["message"].as_str().unwrap().contains(&block_id), "{v}");

    assert!(env
        .store
        .get_allowlist("zone:zone-a")
        .await
        .unwrap()
        .is_none_or(|e| e.is_empty()));
    assert!(env.state.allow().zone_nets("zone-a").is_empty());
    assert_eq!(active_targets(&env, "zone-a").await, before);
}

#[tokio::test]
async fn block_over_admin_network_discloses_only_zone_entries_to_non_master_admins() {
    let env = Env::start_with(|c| c.admin_allowed_networks = vec!["46.44.5.7/32".into()]).await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    let zone_admin = env.token("zadm", ApiRole::Admin, "zone:zone-a").await;
    let master_admin = env.token("root", ApiRole::Admin, "master").await;
    let (s, _) = env
        .put(
            "/api/v1/zones/zone-a/allowlist",
            &op,
            json!({"entries": ["46.44.5.9"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);

    // Operator: Zonen-Allowlist-Eintrag darf genannt werden, das Admin-Netz nicht.
    let body = json!({"target": "46.44.5.0/24", "ttl_secs": 600});
    let (s, v) = env
        .post("/api/v1/zones/zone-a/decisions/block", &op, body.clone())
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let cut = v["cut_out"].to_string();
    assert!(cut.contains("46.44.5.9/32"), "{cut}");
    assert!(cut.contains("protected"), "{cut}");
    assert!(!cut.contains("46.44.5.7"), "admin address leaked: {cut}");

    // Zonen-Admin ist kein Master-Admin: gleiche Sicht wie Operator.
    let (s, v) = env
        .post(
            "/api/v1/zones/zone-a/decisions/block",
            &zone_admin,
            body.clone(),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert!(!v["cut_out"].to_string().contains("46.44.5.7"), "{v}");

    // Master-Admin sieht alles.
    let (s, v) = env
        .post("/api/v1/zones/zone-a/decisions/block", &master_admin, body)
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let cut = v["cut_out"].to_string();
    assert!(cut.contains("46.44.5.7/32"), "{cut}");
    assert!(cut.contains("46.44.5.9/32"), "{cut}");

    // 422 target_protected: Operator sieht kein Admin-Netz, Master-Admin schon.
    let target = json!({"target": "46.44.5.7", "ttl_secs": 600});
    let (s, v) = env
        .post("/api/v1/zones/zone-a/decisions/block", &op, target.clone())
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["error"], "target_protected");
    assert_eq!(v["protected"], json!(["protected"]));
    let (s, v) = env
        .post(
            "/api/v1/zones/zone-a/decisions/block",
            &master_admin,
            target,
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["protected"], json!(["46.44.5.7/32"]));
}

#[tokio::test]
async fn an_admin_lifts_a_ban_and_the_address_registers_again_and_other_roles_are_refused() {
    let env = Env::start_with(|c| {
        c.access.enabled = true;
        c.access.data_endpoint = "127.0.0.1:9".into();
        c.peer_listen = Some("127.0.0.1:0".parse().unwrap());
    })
    .await;
    let admin = env.token("adm", ApiRole::Admin, "master").await;
    let viewer = env.token("view", ApiRole::Viewer, "master").await;
    let operator = env.token("oper", ApiRole::Operator, "master").await;
    let zone_admin = env.token("zadm", ApiRole::Admin, "zone:zone-a").await;
    let unban = "/api/v1/access/bans/unban";
    let identity = json!({ "login_identity": "Mallory+x@Example.com" });

    // Sperre: Konto anlegen und mit Sperreintrag entfernen.
    let (s, v) = env
        .post(
            "/api/v1/access/accounts",
            &admin,
            json!({ "login_identity": "mallory@example.com" }),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["account_id"].as_str().unwrap().to_owned();
    assert_eq!(
        env.call(
            Method::DELETE,
            &format!("/api/v1/access/accounts/{id}?ban=true"),
            Some(&admin),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let (s, _) = env
        .post(
            "/api/v1/access/accounts",
            &admin,
            json!({ "login_identity": "mallory@example.com" }),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "the ban still holds");

    // Aufheben nur durch admin@master; ohne Anmeldung 401, mit anderer Rolle 403.
    assert_eq!(
        env.call(Method::POST, unban, None, Some(identity.clone()))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    for t in [&viewer, &operator, &zone_admin] {
        assert_eq!(
            env.post(unban, t, identity.clone()).await.0,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        env.post(
            unban,
            &admin,
            json!({ "login_identity": "kein-Adressformat" })
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    // Ohne Sperreintrag: 404 (auch nach dem Aufheben).
    assert_eq!(
        env.post(
            unban,
            &admin,
            json!({ "login_identity": "nobody@example.com" })
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        env.post(unban, &admin, identity.clone()).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        env.post(unban, &admin, identity.clone()).await.0,
        StatusCode::NOT_FOUND
    );

    // Die Adresse ist wieder anlegbar.
    let (s, v) = env
        .post(
            "/api/v1/access/accounts",
            &admin,
            json!({ "login_identity": "mallory@example.com" }),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // Audit: genau ein Eintrag, ohne Adresse.
    let events = env.store.list(500, None).await.unwrap();
    let removed: Vec<_> = events
        .iter()
        .filter(|e| e.action == "access.ban_removed")
        .collect();
    assert_eq!(removed.len(), 1);
    let text = format!("{:?}", removed[0]);
    assert!(
        !text.to_lowercase().contains("mallory") && !text.contains("example.com"),
        "{text}"
    );
}

// -------------------------------------------------- Community-Rueckzug (Admin)

/// Inserts a community decision directly into the store (target `198.51.100.x/32`,
/// contributor `op-b` via `peer-b`) and returns its internal ID.
async fn community_decision(env: &Env, observe: u8) -> i64 {
    let now = env.clock.now_millis();
    env.store
        .add_community_decision(&NewCommunityDecision {
            observe_id: vec![observe; 16],
            block_id: vec![observe ^ 0x40; 16],
            target: format!("198.51.100.{observe}/32"),
            created_at: now,
            canary_until: now,
            expires_at: now + 86_400_000,
            score: 0.9,
            confidence: 0.8,
            scenarios: vec!["ssh".into()],
            contributors: vec!["op-b".into()],
            votes: vec![CommunityVote {
                operator: "op-b".into(),
                weight: 1.0,
                strong: true,
                sender: "peer-b".into(),
                origin: "peer-b".into(),
            }],
            covered: 1,
            signed_observe: Vec::new(),
        })
        .await
        .unwrap()
}

/// Admin withdrawal of a confirmed community decision with `review_needed`: only the
/// master admin may do it, contributors keep their trust, and exactly one withdrawal
/// audit entry is written.
#[tokio::test]
async fn community_decision_admin_withdraw_is_admin_only_keeps_trust_and_audits_once() {
    let env = Env::start_with(|c| c.community.enabled = true).await;
    let admin = env.token("adm", ApiRole::Admin, "master").await;
    let operator = env.token("ops", ApiRole::Operator, "master").await;
    let (s, v) = env
        .post(
            "/api/v1/peers",
            &admin,
            json!({"offer": foreign_offer(&env, "peer-b").await, "receive_mode": "apply", "operator_id": "op-b"}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let trust_before = env
        .store
        .get_peer("peer-b")
        .await
        .unwrap()
        .unwrap()
        .trust_score;

    let id = community_decision(&env, 0x11).await;
    assert!(env
        .store
        .confirm_community_decision(id, env.clock.now_millis())
        .await
        .unwrap());
    assert!(env.store.mark_community_review_needed(id).await.unwrap());
    let (_, list) = env.get("/api/v1/community", &admin).await;
    assert_eq!(list["decisions"][0]["review_needed"], true);
    let path = format!("/api/v1/community/decisions/{}/withdraw", "11".repeat(16));

    // Operator: 403. Unknown ID: 404. Invalid ID: 400.
    let (s, _) = env.post(&path, &operator, json!({"reason": "x"})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let unknown = format!("/api/v1/community/decisions/{}/withdraw", "ff".repeat(16));
    let (s, _) = env.post(&unknown, &admin, json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = env
        .post("/api/v1/community/decisions/zz/withdraw", &admin, json!({}))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(audit_events(&env, &admin, "community.withdraw_requested")
        .await
        .is_empty());

    // Admin: 204, the decision is gone and `review_needed` is cleared.
    let (s, v) = env
        .post(&path, &admin, json!({"reason": "reviewed: false positive"}))
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    let (_, list) = env.get("/api/v1/community", &admin).await;
    let d = &list["decisions"][0];
    assert_eq!(d["state"], "withdrawn");
    assert_eq!(d["withdrawn_reason"], "admin_withdraw");
    assert_eq!(d["review_needed"], false);
    assert!(env
        .store
        .active_community_decisions(env.clock.now_millis())
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        env.store
            .get_peer("peer-b")
            .await
            .unwrap()
            .unwrap()
            .trust_score,
        trust_before
    );

    // Already withdrawn: 409. Exactly one withdrawal audit entry, with the request reason.
    let (s, _) = env.post(&path, &admin, json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let done = audit_events(&env, &admin, "community.decision_withdrawn").await;
    assert_eq!(done.len(), 1);
    assert_eq!(done[0]["details"]["reason"], "admin_withdraw");
    let requested = audit_events(&env, &admin, "community.withdraw_requested").await;
    assert_eq!(requested.len(), 1);
    assert_eq!(
        requested[0]["details"]["reason"],
        "reviewed: false positive"
    );
    assert_eq!(requested[0]["details"]["result"], "intended");
}

/// Fail-closed: if the audit write fails, the decision stays active.
#[tokio::test]
async fn community_decision_withdraw_fails_closed_without_audit() {
    let env = Env::start_with(|c| c.community.enabled = true).await;
    let admin = env.token("adm", ApiRole::Admin, "master").await;
    community_decision(&env, 0x22).await;
    inject_sql(
        &env,
        "CREATE TRIGGER inject_audit_failure BEFORE INSERT ON audit_events \
         BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
    )
    .await;
    let path = format!("/api/v1/community/decisions/{}/withdraw", "22".repeat(16));
    let (s, _) = env.post(&path, &admin, json!({"reason": "x"})).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        env.store
            .active_community_decisions(env.clock.now_millis())
            .await
            .unwrap()
            .len(),
        1
    );
    inject_sql(&env, "DROP TRIGGER inject_audit_failure").await;
}

/// Without the community role the endpoint answers like it does for an unknown decision.
#[tokio::test]
async fn community_decision_withdraw_is_not_found_outside_community_mode() {
    let env = Env::start().await;
    let admin = env.token("adm", ApiRole::Admin, "master").await;
    let path = format!("/api/v1/community/decisions/{}/withdraw", "11".repeat(16));
    let (s, _) = env.post(&path, &admin, json!({})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
