//! Integration tests of the admin REST API (real TLS listener, pinned CA).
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
    CommunityStore, CommunityVote, DecisionStore, NewCommunityDecision, PeerStore, SqliteStore,
    StateStore, ZoneStore,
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
    // right ID, wrong secret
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

    // allowlist entry is cut out on block.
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

    // Completely protected: 422 with networks.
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

    // create zone with single-client mode switched on.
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

    // switch from off to one in zone-a.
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

    // restart: persisted lists are loaded.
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

    // clearing works as well.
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
    // Client dry run only by admin.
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
    // Unsuspend: a viewer is refused, the operator returns the client to pending once, and a
    // second call (now pending) is a conflict. The audit entry is written once.
    let un = format!("/api/v1/zones/zone-a/clients/{id}/unsuspend");
    let view = env.token("v2", ApiRole::Viewer, "zone:zone-a").await;
    assert_eq!(
        env.post(&un, &view, json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.post(&un, &op, json!({})).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(env.post(&un, &op, json!({})).await.0, StatusCode::CONFLICT);
    let c = env.store.get_client("zone-a", &id).await.unwrap().unwrap();
    assert_eq!(c.status, ClientStatus::Pending);
    assert_eq!(audit_events(&env, &adm, "client.unsuspend").await.len(), 1);
    assert_eq!(
        env.post(
            &format!("/api/v1/zones/zone-a/clients/{id}/suspend"),
            &op,
            json!({})
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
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
    // Even a valid token is no longer accepted from the blocked IP.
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
    // Reading remains unlimited.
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
    // Duplicate name and unknown zone fail.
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
    // Without peer.public_endpoint no offer.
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

// ------------------------------------------------ Trusted Proxies, source IP filter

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
    // Changing X-Forwarded-For values does not bypass the limit: the peer IP applies.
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

/// P-02: a broken `X-Forwarded-For` from a trusted proxy must not trigger the auth block of the
/// proxy address (it would hit all users behind the proxy).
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
        // Wrong token AND broken header: would be counted against the proxy IP.
        assert_eq!(
            env.get_xff("/api/v1/zones", "swbt1.abcdefghij.x", &["garbage"])
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    // Without header the proxy address (127.0.0.1) itself applies: it is not blocked.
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
        // Source filter: real addresses must be allowed.
        c.admin_allowed_sources = vec!["198.51.100.0/24".into(), "203.0.113.0/24".into()];
    })
    .await;
    let good = env.token("good", ApiRole::Viewer, "master").await;
    // Spoofing: the attacker prepends own entries; what counts is the
    // rightmost untrusted entry (here 198.51.100.9).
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
    // The same real IP stays blocked, no matter what is on the left ...
    assert_eq!(
        env.get_xff("/api/v1/zones", &good, &["203.0.113.50, 198.51.100.9"])
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    // ... another real IP is not affected.
    assert_eq!(
        env.get_xff("/api/v1/zones", &good, &["198.51.100.10"])
            .await
            .0,
        StatusCode::OK
    );
    // Invalid entry from a trusted proxy: 400, before filter or auth limit
    // count (otherwise the block of the proxy IP, and thus of all users behind it, could be
    // triggered).
    for _ in 0..6 {
        assert_eq!(
            env.get_xff("/api/v1/zones", &good, &["198.51.100.10, garbage"])
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    // The proxy remains usable: another real IP is still not blocked.
    assert_eq!(
        env.get_xff("/api/v1/zones", &good, &["198.51.100.11"])
            .await
            .0,
        StatusCode::OK
    );

    // Audit contains the real client IP.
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
    // Default: only loopback (+ admin_allowed_networks) -> test peer 127.0.0.1 is allowed.
    let env = Env::start().await;
    let t = env.token("t", ApiRole::Viewer, "master").await;
    assert_eq!(env.get("/api/v1/zones", &t).await.0, StatusCode::OK);

    // Own source list without loopback: the listener closes the connection before the
    // TLS handshake (peer is neither an allowed source nor a trusted proxy).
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

    // admin_allowed_networks extends the default.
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

/// Peer offer of a second, freshly initialized master.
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

    // Writing: only admin@master.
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

    // Import with restrictive default values; fingerprints in the response.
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
    // Pins are not delivered.
    assert!(v.get("public_key").is_none() && v.get("ca_cert_der").is_none());

    // Duplicate import: 409. Garbage: 400. Own offer: 400.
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

    // Reading: master-wide from viewer, not zone-bound tokens.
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

    // Changing: only admin@master; modes, role, policies.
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

    // Enable/disable.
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

    // Removing: only admin@master; afterwards 404, re-import refused (key blocked).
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

    // Audit: import (with fingerprints), change, disabling, removal.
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

    // OpenAPI knows the paths.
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
    // The key is not blocked: the re-import succeeds.
    let (s, v) = env.post("/api/v1/peers", &admin, body).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
}

// ------------------------------------------------------------ Security fixes

/// Executes SQL directly against the test master's database (fault injection).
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

    // Operator: two half networks (everything) -> below the hard floor: 422.
    let (s, _) = env
        .put(
            zone,
            &op,
            json!({"entries": ["0.0.0.0/1", "128.0.0.0/1"], "reason": "x"}),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    // Operator: broader than /24 but above the floor: 403 (admin only).
    for net in ["8.8.0.0/20", "2001:4860::/32"] {
        let (s, _) = env
            .put(zone, &op, json!({"entries": [net], "reason": "x"}))
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{net}");
    }
    // Operator: /24 and /64 are fine.
    let (s, _) = env
        .put(
            zone,
            &op,
            json!({"entries": ["8.8.8.0/24", "2001:4860::/64"]}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);

    // Admin: broad only with reason.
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
    // Admin: the hard floor applies to them as well.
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
    // Reason is in the audit.
    let (_, audit) = env.get("/api/v1/audit", &adm).await;
    assert!(audit["events"].as_array().unwrap().iter().any(|e| {
        e["action"] == "allowlist.set" && e["details"]["reason"] == "partner network"
    }));

    // Global allowlist: same floor.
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
    // Create API token
    let body = json!({"name": "ci", "role": "viewer", "scope": "master", "ttl_secs": 3600});
    let (s, _) = env.post("/api/v1/api-tokens", &adm, body).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        env.store.list_api_tokens().await.unwrap().len(),
        tokens_before
    );
    // Revoke API token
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
    // Create zone
    let (s, _) = env
        .post("/api/v1/zones", &adm, json!({"zone_id": "zone-c"}))
        .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(env.store.get_zone("zone-c").await.unwrap().is_none());

    // Approve / block / remove client and dry run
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

    // After removing the fault everything works again.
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

    // Import with apply without operator_id: warning in the response and audit hint.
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
    // The import is audited before the change (intended) and after it (applied).
    let imports = audit_events(&env, &admin, "peer.import").await;
    assert!(imports.iter().any(|e| e["details"]["result"] == "intended"));
    assert!(imports.iter().any(|e| e["details"]["result"] == "applied"));

    // Change: old/new values in the audit; with operator_id the warning disappears.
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

    // Removing operator_id with apply: warning and hint again.
    let (s, v) = env
        .put("/api/v1/peers/peer-b", &admin, json!({"operator_id": ""}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["warnings"].as_array().unwrap().len(), 1);
    assert_eq!(audit_events(&env, &admin, "peer.warning").await.len(), 2);

    // Fail-closed: if the audit fails, nothing changes.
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
    // Own CA and own key under a foreign master ID.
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

    // Writing only admin@master; reading from viewer (master-wide).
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

    // Token: cannot be issued without a community peer; afterwards limited and invalidatable.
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

    // Blocking and removal with block entry; unknown key -> 404.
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
    // Joining is also only for admin@master.
    assert_eq!(
        env.post("/api/v1/community/join", &operator, json!({ "token": "x" }))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    // An access master itself joins no other.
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

/// Active decisions of a zone from the store: (target, expiry).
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
    // Three entries in one admin_wide /16 result in more parts than allowed: the admin block
    // remains, the allowlist is not stored.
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
async fn allowlist_that_would_remove_an_admin_block_entirely_is_rejected_unchanged() {
    // Sixteen /24 entries cover the admin /20 completely: no part would remain, so the admin
    // block is not lifted by the allowlist; the change is rejected before anything is stored.
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "master").await;
    let admin = env.token("adm", ApiRole::Admin, "master").await;
    let (s, v) = env
        .post(
            "/api/v1/zones/zone-a/decisions/block",
            &admin,
            json!({"target": "46.9.0.0/20", "ttl_secs": 600, "reason": "campaign"}),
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

    let entries: Vec<String> = (0..16).map(|i| format!("46.9.{i}.0/24")).collect();
    let (s, v) = env
        .put(
            "/api/v1/zones/zone-a/allowlist",
            &op,
            json!({ "entries": entries }),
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
async fn repeated_allowlist_put_repairs_a_version_bump_that_failed() {
    // The list is applied, but the version bump failed (the stored fingerprint is stale).
    // A repeated PUT with the same entries sees that and bumps the version.
    let env = Env::start().await;
    let am = env.token("am", ApiRole::Admin, "master").await;
    let entries = json!({"entries": ["46.44.3.0/24"]});
    let (s, _) = env
        .put("/api/v1/zones/zone-a/allowlist", &am, entries.clone())
        .await;
    assert_eq!(s, StatusCode::OK);
    let v1 = zone_version(&env, "zone-a").await;

    env.store
        .set_state("allowlist_hash:zone-a", "stale-fingerprint")
        .await
        .unwrap();
    let (s, _) = env
        .put("/api/v1/zones/zone-a/allowlist", &am, entries.clone())
        .await;
    assert_eq!(s, StatusCode::OK);
    let v2 = zone_version(&env, "zone-a").await;
    assert!(v2 > v1, "repeated PUT repairs the missing version bump");

    // Fingerprint repaired: a further unchanged PUT bumps nothing.
    let (s, _) = env
        .put("/api/v1/zones/zone-a/allowlist", &am, entries)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(zone_version(&env, "zone-a").await, v2);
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

    // Operator: a zone allowlist entry may be named, the admin network may not.
    let body = json!({"target": "46.44.5.0/24", "ttl_secs": 600});
    let (s, v) = env
        .post("/api/v1/zones/zone-a/decisions/block", &op, body.clone())
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let cut = v["cut_out"].to_string();
    assert!(cut.contains("46.44.5.9/32"), "{cut}");
    assert!(cut.contains("protected"), "{cut}");
    assert!(!cut.contains("46.44.5.7"), "admin address leaked: {cut}");

    // Zone admin is not a master admin: same view as operator.
    let (s, v) = env
        .post(
            "/api/v1/zones/zone-a/decisions/block",
            &zone_admin,
            body.clone(),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert!(!v["cut_out"].to_string().contains("46.44.5.7"), "{v}");

    // Master admin sees everything.
    let (s, v) = env
        .post("/api/v1/zones/zone-a/decisions/block", &master_admin, body)
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let cut = v["cut_out"].to_string();
    assert!(cut.contains("46.44.5.7/32"), "{cut}");
    assert!(cut.contains("46.44.5.9/32"), "{cut}");

    // 422 target_protected: operator does not see an admin network, master admin does.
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

    // Block: create account and remove with block entry.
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

    // Lifting only by admin@master; without login 401, with another role 403.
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
    // Without block entry: 404 (also after lifting).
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

    // The address can be created again.
    let (s, v) = env
        .post(
            "/api/v1/access/accounts",
            &admin,
            json!({ "login_identity": "mallory@example.com" }),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // Audit: exactly one entry, without address.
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

// -------------------------------------------------- Community withdrawal (admin)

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

// ------------------------------------------- Approval with a starting trust

use swarmblock_master::store::{ClientKind, NewClient};

#[tokio::test]
async fn policy_set_audits_the_community_counts_as_quorum_switch() {
    let env = Env::start().await;
    let am = env.token("am", ApiRole::Admin, "master").await;
    let adm = env.token("adm", ApiRole::Admin, "zone:zone-a").await;
    let (s, mut policy) = env.get("/api/v1/zones/zone-a/policy", &adm).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(policy["peer"]["community_counts_as_quorum"], false);
    policy["peer"]["community_counts_as_quorum"] = json!(true);
    let (s, _) = env.put("/api/v1/zones/zone-a/policy", &adm, policy).await;
    assert_eq!(s, StatusCode::OK);
    let set = audit_events(&env, &am, "zone.policy_set").await;
    let entry = set
        .iter()
        .find(|e| e["target"] == "zone-a")
        .expect("zone.policy_set entry");
    assert_eq!(entry["details"]["peer.community_counts_as_quorum"], true);
    assert_eq!(
        entry["details"]["peer.community_counts_as_quorum_previous"],
        false
    );
}

#[tokio::test]
async fn protect_address_needs_operator_refuses_a_stale_address_and_confirms_the_current_one() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    let viewer = env.token("vw", ApiRole::Viewer, "zone:zone-a").await;
    let am = env.token("am", ApiRole::Admin, "master").await;
    let ip = |s: &str| -> std::net::IpAddr { s.parse().unwrap() };
    add_pending_participant(&env, "c-addr", ClientKind::Client).await;
    env.state
        .note_client_ip("zone-a", "c-addr", ip("203.0.113.7"));
    let (s, v) = env
        .post(&format!("{APPROVE_PATH}c-addr/approve"), &op, json!({}))
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    // A block over the client's network, stored directly (the API would refuse it).
    let now = swarmblock_master::util::now_millis();
    let mut id = vec![7u8; 16];
    id[15] = 1;
    env.store
        .put_decision(
            "zone-a",
            swarmblock_proto::v1::DecisionBody {
                decision_id: id,
                zone_id: "zone-a".into(),
                shareable: true,
                target: Some(swarmblock_proto::v1::IpPrefix {
                    addr: vec![203, 0, 113, 0],
                    prefix_len: 24,
                }),
                action: swarmblock_proto::v1::Action::Block.into(),
                source: swarmblock_proto::v1::DecisionSource::Local.into(),
                score: 3.0,
                confidence: 1.0,
                scenarios: vec!["ssh-bruteforce".into()],
                created_at_ms: now,
                expires_at_ms: now + 3_600_000,
                origin_master_id: "api".into(),
                ..swarmblock_proto::v1::DecisionBody::default()
            },
        )
        .await
        .unwrap();
    // The address changes: the block stays, the alarm is open.
    assert!(
        env.state
            .client_ip_seen("zone-a", "c-addr", ip("203.0.113.9"))
            .await
    );
    // The session path persists the address as well (see `service.rs`).
    env.store
        .set_client_last_addr("zone-a", "c-addr", "203.0.113.9")
        .await
        .unwrap();
    let (_, clients) = env.get("/api/v1/zones/zone-a/clients", &op).await;
    let view = clients
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == "c-addr")
        .unwrap();
    assert_eq!(view["address_alarm_open"], true);
    assert_eq!(view["last_addr"], "203.0.113.9");

    let path = format!("{APPROVE_PATH}c-addr/protect-address");
    let (s, v) = env
        .post(&path, &viewer, json!({"address": "203.0.113.9"}))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, v) = env.post(&path, &op, json!({"address": "not-an-ip"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, v) = env
        .post(&path, &op, json!({"address": "203.0.113.7"}))
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(
        audit_events(&env, &am, "client.confirm_address")
            .await
            .is_empty(),
        "a refused request is not audited as intended"
    );

    let (s, v) = env
        .post(&path, &op, json!({"address": "203.0.113.9"}))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // The /24 cannot be cut within the zone's max_block_parts here: it is withdrawn instead.
    assert_eq!(
        v["cut"].as_u64().unwrap() + v["revoked"].as_u64().unwrap(),
        1,
        "{v}"
    );
    let active = env
        .store
        .active_decisions("zone-a", swarmblock_master::util::now_millis())
        .await
        .unwrap();
    assert!(!active.iter().any(|d| d.target.as_ref().is_some_and(|t| {
        swarmblock_core::blocklist::ip_prefix_to_net(t)
            .is_ok_and(|n| n.contains(&ip("203.0.113.9")))
    })));
    let confirmed = audit_events(&env, &am, "client.confirm_address").await;
    assert_eq!(confirmed.len(), 1);
    assert_eq!(confirmed[0]["details"]["address"], "203.0.113.9");
    let (_, clients) = env.get("/api/v1/zones/zone-a/clients", &op).await;
    let view = clients
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == "c-addr")
        .unwrap();
    assert_eq!(view["address_alarm_open"], false);
}

#[tokio::test]
async fn approve_with_expected_address_is_refused_when_the_address_changed() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    add_pending_participant(&env, "c-exp", ClientKind::Client).await;
    env.state
        .note_client_ip("zone-a", "c-exp", "203.0.113.7".parse().unwrap());
    let path = format!("{APPROVE_PATH}c-exp/approve");

    let (s, v) = env
        .post(&path, &op, json!({"expected_address": "203.0.113.8"}))
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(matches!(
        status_and_trust(&env, "c-exp").await.0,
        ClientStatus::Pending
    ));
    let (s, v) = env
        .post(&path, &op, json!({"expected_address": "not-an-ip"}))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, v) = env
        .post(&path, &op, json!({"expected_address": "203.0.113.7"}))
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
}

#[tokio::test]
async fn client_list_survives_a_failed_block_count() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    add_pending_participant(&env, "c-list", ClientKind::Client).await;
    env.state
        .note_client_ip("zone-a", "c-list", "203.0.113.7".parse().unwrap());
    let (s, v) = env
        .post(&format!("{APPROVE_PATH}c-list/approve"), &op, json!({}))
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    // A block over the client's network, stored directly (the API would refuse it).
    let now = swarmblock_master::util::now_millis();
    env.store
        .put_decision(
            "zone-a",
            swarmblock_proto::v1::DecisionBody {
                decision_id: vec![9u8; 16],
                zone_id: "zone-a".into(),
                shareable: true,
                target: Some(swarmblock_proto::v1::IpPrefix {
                    addr: vec![203, 0, 113, 0],
                    prefix_len: 24,
                }),
                action: swarmblock_proto::v1::Action::Block.into(),
                source: swarmblock_proto::v1::DecisionSource::Local.into(),
                score: 3.0,
                confidence: 1.0,
                scenarios: vec!["ssh-bruteforce".into()],
                created_at_ms: now,
                expires_at_ms: now + 3_600_000,
                origin_master_id: "api".into(),
                ..swarmblock_proto::v1::DecisionBody::default()
            },
        )
        .await
        .unwrap();
    assert!(
        env.state
            .client_ip_seen("zone-a", "c-list", "203.0.113.9".parse().unwrap())
            .await
    );

    // The block count fails (the decisions table is hidden): the list still answers, the count
    // is left empty.
    inject_sql(&env, "ALTER TABLE decisions RENAME TO decisions_hidden").await;
    let (s, clients) = env.get("/api/v1/zones/zone-a/clients", &op).await;
    assert_eq!(s, StatusCode::OK, "{clients}");
    let view = clients
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == "c-list")
        .unwrap();
    assert_eq!(view["address_alarm_open"], true);
    assert!(view["covering_blocks"].is_null(), "{view}");

    inject_sql(&env, "ALTER TABLE decisions_hidden RENAME TO decisions").await;
    let (_, clients) = env.get("/api/v1/zones/zone-a/clients", &op).await;
    let view = clients
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client_id"] == "c-list")
        .unwrap();
    assert_eq!(view["covering_blocks"], 1, "{view}");
}

async fn add_pending_participant(env: &Env, client_id: &str, kind: ClientKind) {
    let kp = HybridKeyPair::generate().unwrap();
    env.store
        .add_client(&NewClient {
            zone_id: "zone-a".into(),
            client_id: client_id.into(),
            kind,
            hybrid_public_key: kp.public_key().to_bytes(),
            cert_serial: Some(vec![1]),
            enrolled_at: 1,
        })
        .await
        .unwrap();
}

async fn status_and_trust(env: &Env, client_id: &str) -> (ClientStatus, f64) {
    let rec = env
        .store
        .get_client("zone-a", client_id)
        .await
        .unwrap()
        .unwrap();
    (rec.status, rec.trust)
}

const APPROVE_PATH: &str = "/api/v1/zones/zone-a/clients/";

#[tokio::test]
async fn approve_without_trust_keeps_the_zone_default() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    let initial = env
        .state
        .zone_policy("zone-a")
        .await
        .unwrap()
        .trust
        .initial_trust;
    add_pending_participant(&env, "c-plain", ClientKind::Client).await;
    add_pending_participant(&env, "c-empty", ClientKind::Client).await;

    // No body at all (existing callers) and an empty JSON object both work.
    let path = format!("{APPROVE_PATH}c-plain/approve");
    let (s, v) = env.call(Method::POST, &path, Some(&op), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    assert_eq!(
        status_and_trust(&env, "c-plain").await,
        (ClientStatus::Active, initial)
    );
    let path = format!("{APPROVE_PATH}c-empty/approve");
    let (s, v) = env.post(&path, &op, json!({})).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    assert_eq!(
        status_and_trust(&env, "c-empty").await,
        (ClientStatus::Active, initial)
    );
}

#[tokio::test]
async fn explicit_start_trust_requires_admin_and_operator_gets_403() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    let adm = env.token("adm", ApiRole::Admin, "zone:zone-a").await;
    add_pending_participant(&env, "c-role", ClientKind::Client).await;
    let path = format!("{APPROVE_PATH}c-role/approve");

    // Role is checked before the value, so a bad value does not turn 403 into 422.
    for body in [json!({"trust": 0.5}), json!({"trust": "x"})] {
        let (s, v) = env.post(&path, &op, body).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
        assert_eq!(
            status_and_trust(&env, "c-role").await.0,
            ClientStatus::Pending
        );
    }

    let (s, v) = env.post(&path, &adm, json!({"trust": 0.5})).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    assert_eq!(
        status_and_trust(&env, "c-role").await,
        (ClientStatus::Active, 0.5)
    );
}

#[tokio::test]
async fn invalid_start_trust_is_422_and_leaves_client_pending() {
    let env = Env::start().await;
    let adm = env.token("adm", ApiRole::Admin, "zone:zone-a").await;
    let max = env.state.zone_policy("zone-a").await.unwrap().max_trust;
    add_pending_participant(&env, "c-bad", ClientKind::Client).await;
    let path = format!("{APPROVE_PATH}c-bad/approve");

    let invalid = [
        json!({"trust": max + 0.05}),
        json!({"trust": 0}),
        json!({"trust": -0.5}),
        json!({"trust": "0.5"}),
        json!({"trust": "NaN"}),
        json!({"trust": true}),
        json!({"trust": [0.5]}),
    ];
    for body in invalid {
        let (s, v) = env.post(&path, &adm, body.clone()).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {v}");
        assert_eq!(
            status_and_trust(&env, "c-bad").await.0,
            ClientStatus::Pending,
            "{body} changed the status"
        );
    }
    // A malformed JSON body is a plain 400.
    let s = env
        .http
        .post(format!("{}{path}", env.base))
        .bearer_auth(&adm)
        .header("Content-Type", "application/json")
        .body("{\"trust\": ")
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(
        status_and_trust(&env, "c-bad").await.0,
        ClientStatus::Pending
    );

    // The upper bound itself is allowed.
    let (s, v) = env.post(&path, &adm, json!({"trust": max})).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    assert_eq!(
        status_and_trust(&env, "c-bad").await,
        (ClientStatus::Active, max)
    );
}

#[tokio::test]
async fn explicit_start_trust_replaces_positive_trust_and_bouncers_reject_it() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    let adm = env.token("adm", ApiRole::Admin, "zone:zone-a").await;
    add_pending_participant(&env, "c-kept", ClientKind::Client).await;
    add_pending_participant(&env, "c-replaced", ClientKind::Client).await;
    add_pending_participant(&env, "b-bouncer", ClientKind::Bouncer).await;
    env.store
        .set_client_trust("zone-a", "c-kept", 0.4)
        .await
        .unwrap();
    env.store
        .set_client_trust("zone-a", "c-replaced", 0.4)
        .await
        .unwrap();

    // Without the field a positive trust stays.
    let (s, _) = env
        .call(
            Method::POST,
            &format!("{APPROVE_PATH}c-kept/approve"),
            Some(&op),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        status_and_trust(&env, "c-kept").await,
        (ClientStatus::Active, 0.4)
    );

    // With the field the explicit value replaces it.
    let (s, _) = env
        .post(
            &format!("{APPROVE_PATH}c-replaced/approve"),
            &adm,
            json!({"trust": 0.7}),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        status_and_trust(&env, "c-replaced").await,
        (ClientStatus::Active, 0.7)
    );

    // Bouncers have no starting trust: explicit trust is refused, the approval without it works.
    let bouncer = format!("{APPROVE_PATH}b-bouncer/approve");
    let (s, v) = env.post(&bouncer, &adm, json!({"trust": 0.5})).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(
        status_and_trust(&env, "b-bouncer").await.0,
        ClientStatus::Pending
    );
    let (s, _) = env.post(&bouncer, &op, json!({})).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        status_and_trust(&env, "b-bouncer").await.0,
        ClientStatus::Active
    );
}

#[tokio::test]
async fn approval_audit_records_start_trust_and_whether_it_was_explicit() {
    let env = Env::start().await;
    let op = env.token("op", ApiRole::Operator, "zone:zone-a").await;
    let adm = env.token("adm", ApiRole::Admin, "zone:zone-a").await;
    let am = env.token("am", ApiRole::Admin, "master").await;
    let initial = env
        .state
        .zone_policy("zone-a")
        .await
        .unwrap()
        .trust
        .initial_trust;
    add_pending_participant(&env, "c-explicit", ClientKind::Client).await;
    add_pending_participant(&env, "c-default", ClientKind::Client).await;

    let (s, _) = env
        .post(
            &format!("{APPROVE_PATH}c-explicit/approve"),
            &adm,
            json!({"trust": 0.7}),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = env
        .call(
            Method::POST,
            &format!("{APPROVE_PATH}c-default/approve"),
            Some(&op),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    let events = audit_events(&env, &am, "client.approve").await;
    let entry = |target: &str| {
        events
            .iter()
            .find(|e| e["target"] == target)
            .unwrap_or_else(|| panic!("no audit entry for {target}: {events:?}"))
            .clone()
    };
    let explicit = entry("zone-a/c-explicit");
    assert_eq!(explicit["details"]["start_trust"], json!(0.7));
    assert_eq!(explicit["details"]["start_trust_explicit"], json!(true));
    assert_eq!(explicit["actor"], "adm");
    let default = entry("zone-a/c-default");
    assert_eq!(default["details"]["start_trust"], json!(initial));
    assert_eq!(default["details"]["start_trust_explicit"], json!(false));
    assert_eq!(default["actor"], "op");
}

#[tokio::test]
async fn enforcer_report_is_shown_to_operator_and_above_only() {
    use swarmblock_master::store::NewClient;
    use swarmblock_proto::v1::{
        CaseKind, EnforcerCase, EnforcerCounters, EnforcerReport, EnforcerState, IpPrefix,
    };

    let env = Env::start().await;
    let viewer = env.token("viewer-r", ApiRole::Viewer, "zone:zone-a").await;
    let op = env.token("op-r", ApiRole::Operator, "zone:zone-a").await;
    let kp = HybridKeyPair::generate().unwrap();
    env.store
        .add_client(&NewClient {
            zone_id: "zone-a".into(),
            client_id: "client-r".into(),
            kind: swarmblock_master::store::ClientKind::Client,
            hybrid_public_key: kp.public_key().to_bytes(),
            cert_serial: Some(vec![2]),
            enrolled_at: 1,
        })
        .await
        .unwrap();
    let now = env.clock.now_millis();
    let report = EnforcerReport {
        report_time_ms: now,
        counters: Some(EnforcerCounters {
            immediate_blocked: 7,
            ..Default::default()
        }),
        state: Some(EnforcerState {
            backend: "nftables".into(),
            dry_run_active: false,
            list_version: 5,
            fallback_active: false,
            list_expired: false,
            dry_run_sources: vec![],
        }),
        cases: vec![EnforcerCase {
            kind: CaseKind::WouldBlock as i32,
            target: Some(IpPrefix {
                addr: vec![198, 51, 100, 0],
                prefix_len: 24,
            }),
            decision_id: vec![],
            time_ms: now,
        }],
    };
    env.state.enforcer_reports.record(
        "zone-a",
        "client-r",
        now,
        swarmblock_master::enforcer_report::Delivery {
            report: Some(report),
            unreachable: true,
            dry_run_requested: true,
            ..Default::default()
        },
    );

    let find = |v: &Value| {
        v.as_array()
            .unwrap()
            .iter()
            .find(|c| c["client_id"] == "client-r")
            .cloned()
            .unwrap()
    };

    // Viewer: no report, no cases.
    let (s, v) = env.get("/api/v1/zones/zone-a/clients", &viewer).await;
    assert_eq!(s, StatusCode::OK);
    let c = find(&v);
    assert!(c["enforcer_report"].is_null());
    assert!(c["enforcer_unreachable"].is_null());
    assert!(!v.to_string().contains("198.51.100.0"));

    // Operator: report with counters, state and the case.
    let (s, v) = env.get("/api/v1/zones/zone-a/clients", &op).await;
    assert_eq!(s, StatusCode::OK);
    let c = find(&v);
    assert_eq!(c["enforcer_unreachable"], true);
    let r = &c["enforcer_report"];
    assert_eq!(r["report_time_ms"], now);
    assert_eq!(r["counters"]["immediate_blocked"], 7);
    assert_eq!(r["state"]["backend"], "nftables");
    assert_eq!(r["state"]["list_version"], 5);
    assert_eq!(r["cases"][0]["kind"], "would_block");
    assert_eq!(r["cases"][0]["target"], "198.51.100.0/24");
    assert!(r["cases"][0]["decision_id"].is_null());
}
