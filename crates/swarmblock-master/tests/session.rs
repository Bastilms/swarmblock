//! Integrationstests: Panel-Benutzer, Browser-Sessions (Login, Cookie, CSRF, Ablauf),
//! `/me`, Master-Dry-Run (GET), Audit-Filter, Benutzerverwaltung und Panel-Auslieferung.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use swarmblock_core::tls;
use swarmblock_master::api::tokens::create_api_token;
use swarmblock_master::api::{admin_tls_config, bind_admin, serve_admin, ApiState};
use swarmblock_master::clock::{Clock, ManualClock};
use swarmblock_master::config::{LimitsConfig, MasterConfig};
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{
    ApiRole, ApiScope, AuditLog, NewAuditEvent, SqliteStore, UserStore, ZoneStore,
};
use swarmblock_master::totp;
use swarmblock_master::users::{create_user, UserKey};

const ORIGIN: &str = "https://panel.example.com";
const PASSWORD: &str = "correct horse battery staple";

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-sess-{hex}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Env {
    tmp: TempDir,
    cfg: MasterConfig,
    store: Arc<SqliteStore>,
    clock: Arc<ManualClock>,
    base: String,
    addr: SocketAddr,
    http: reqwest::Client,
    identity: Arc<MasterIdentity>,
}

fn base32_decode(text: &str) -> Vec<u8> {
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => panic!("bad base32"),
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).unwrap());
        }
    }
    out
}

/// Ein Benutzer mit bekanntem TOTP-Geheimnis.
struct TestUser {
    name: String,
    secret: Vec<u8>,
}

impl Env {
    async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    async fn start_with(f: impl FnOnce(&mut MasterConfig)) -> Self {
        let tmp = TempDir::new();
        let mut cfg = MasterConfig {
            admin_allowed_origins: vec![ORIGIN.into()],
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
        };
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
        let api_state = ApiState::new(state, &cfg).unwrap();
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
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(pinned_client_config(identity.ca.cert_der()))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        Self {
            tmp,
            cfg,
            store,
            clock,
            base: format!("https://127.0.0.1:{}", addr.port()),
            addr,
            http,
            identity,
        }
    }

    async fn user(&self, name: &str, role: ApiRole, scope: &str) -> TestUser {
        let key = UserKey::load_or_create(&open_keystore(&self.cfg))
            .await
            .unwrap();
        let e = create_user(
            self.store.as_ref(),
            &key,
            "swarmblock-m1",
            name,
            PASSWORD,
            role,
            &scope.parse::<ApiScope>().unwrap(),
            self.clock.now_millis(),
        )
        .await
        .unwrap();
        TestUser {
            name: name.into(),
            secret: base32_decode(&e.secret_base32),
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

    fn code(&self, u: &TestUser) -> String {
        totp::code_for_step(&u.secret, totp::step_for(self.clock.now_millis()))
    }

    /// Roh-Anfrage mit frei waehlbaren Headern.
    async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (StatusCode, reqwest::header::HeaderMap, Value) {
        let mut r = self.http.request(method, format!("{}{path}", self.base));
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        if let Some(b) = body {
            r = r.json(&b);
        }
        let resp = r.send().await.unwrap();
        let (status, h) = (resp.status(), resp.headers().clone());
        let bytes = resp.bytes().await.unwrap();
        (
            status,
            h,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn login_raw(
        &self,
        name: &str,
        password: &str,
        code: &str,
        origin: Option<&str>,
    ) -> (StatusCode, reqwest::header::HeaderMap, Value) {
        let mut h = vec![];
        if let Some(o) = origin {
            h.push(("origin", o));
        }
        self.send(
            Method::POST,
            "/api/v1/session/login",
            &h,
            Some(json!({"name": name, "password": password, "totp_code": code})),
        )
        .await
    }

    /// Meldet an und liefert die Session.
    async fn login(&self, u: &TestUser) -> Session {
        let (s, h, v) = self
            .login_raw(&u.name, PASSWORD, &self.code(u), Some(ORIGIN))
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let cookie = h
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        Session {
            cookie,
            csrf: v["csrf_token"].as_str().unwrap().to_owned(),
        }
    }

    async fn with(
        &self,
        s: &Session,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let write = method != Method::GET;
        let mut h = vec![("cookie", s.cookie.as_str())];
        if write {
            h.push(("origin", ORIGIN));
            h.push(("x-csrf-token", s.csrf.as_str()));
        }
        let (st, _, v) = self.send(method, path, &h, body).await;
        (st, v)
    }

    async fn tok(
        &self,
        t: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let auth = format!("Bearer {t}");
        let (st, _, v) = self
            .send(method, path, &[("authorization", auth.as_str())], body)
            .await;
        (st, v)
    }
}

struct Session {
    cookie: String,
    csrf: String,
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
async fn login_sets_hardened_cookie_and_me_reports_session() {
    let env = Env::start().await;
    let u = env.user("alice", ApiRole::Operator, "zone:zone-a").await;
    let (s, h, v) = env
        .login_raw("alice", PASSWORD, &env.code(&u), Some(ORIGIN))
        .await;
    assert_eq!(s, StatusCode::OK);
    let cookie = h.get("set-cookie").unwrap().to_str().unwrap().to_owned();
    assert!(cookie.starts_with("__Host-swb_session="), "{cookie}");
    for attr in [
        "HttpOnly",
        "Secure",
        "SameSite=Strict",
        "Path=/",
        "Max-Age=28800",
    ] {
        assert!(cookie.split("; ").any(|a| a == attr), "{attr} in {cookie}");
    }
    assert!(!cookie.to_lowercase().contains("domain"));
    // 256 Bit Zufall = 43 Zeichen Base64url.
    let id = cookie.split(';').next().unwrap().split('=').nth(1).unwrap();
    assert_eq!(id.len(), 43);
    assert!(!v["csrf_token"].as_str().unwrap().is_empty());
    assert_eq!(h.get("cache-control").unwrap(), "no-store");

    let session = Session {
        cookie: cookie.split(';').next().unwrap().to_owned(),
        csrf: v["csrf_token"].as_str().unwrap().to_owned(),
    };
    let (s, me) = env.with(&session, Method::GET, "/api/v1/me", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["kind"], "session");
    assert_eq!(me["name"], "alice");
    assert_eq!(me["role"], "operator");
    assert_eq!(me["scope"], "zone:zone-a");
    assert_eq!(me["csrf_token"], session.csrf.as_str());
    assert_eq!(me["idle_timeout_secs"], 1800);
    assert!(me["expires_at"].as_i64().unwrap() > env.clock.now_millis());

    // Nur der Hash der Session-ID liegt in der Datenbank.
    let hash = blake3::derive_key("swarmblock session v1", &{
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(id)
            .unwrap()
    });
    assert!(env.store.get_session(&hash).await.unwrap().is_some());

    // Audit-Eintrag fuer den Login.
    let events = env.store.list(50, None).await.unwrap();
    assert!(events
        .iter()
        .any(|e| e.action == "session.login" && e.actor == "alice"));

    // /me mit Token.
    let t = env.token("ci", ApiRole::Viewer, "master").await;
    let (s, me) = env.tok(&t, Method::GET, "/api/v1/me", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        (me["kind"].as_str(), me["name"].as_str()),
        (Some("token"), Some("ci"))
    );
    assert!(me["csrf_token"].is_null());
    assert_eq!(
        env.tok("bad", Method::GET, "/api/v1/me", None).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn failed_logins_are_generic_and_replay_is_rejected() {
    let env = Env::start().await;
    let u = env.user("alice", ApiRole::Viewer, "master").await;
    let off = env.user("bob", ApiRole::Viewer, "master").await;
    env.store
        .set_user_disabled("bob", true, false)
        .await
        .unwrap();
    let good = env.code(&u);
    let wrong_code = if good == "000000" { "000001" } else { "000000" };
    let cases = [
        env.login_raw("alice", "wrong password here", &good, Some(ORIGIN))
            .await,
        env.login_raw("alice", PASSWORD, wrong_code, Some(ORIGIN))
            .await,
        env.login_raw("nobody", PASSWORD, &good, Some(ORIGIN)).await,
        env.login_raw("Not A Name!", PASSWORD, &good, Some(ORIGIN))
            .await,
        env.login_raw("bob", PASSWORD, &env.code(&off), Some(ORIGIN))
            .await,
        env.login_raw("alice", PASSWORD, "12345", Some(ORIGIN))
            .await,
    ];
    for (s, h, v) in &cases {
        assert_eq!(*s, StatusCode::UNAUTHORIZED);
        assert_eq!(v, &json!({"error": "unauthorized"}));
        assert!(h.get("set-cookie").is_none());
    }
    // Fehlversuche sind im Audit (mit Grund, nur dort).
    let events = env.store.list(50, None).await.unwrap();
    let reasons: Vec<&str> = events
        .iter()
        .filter(|e| e.action == "session.login_failed")
        .filter_map(|e| e.details["reason"].as_str())
        .collect();
    for r in ["bad_password", "bad_totp", "unknown_user", "disabled"] {
        assert!(reasons.contains(&r), "{r} in {reasons:?}");
    }

    // Erfolg, dann derselbe Code erneut: Replay.
    let (s, ..) = env.login_raw("alice", PASSWORD, &good, Some(ORIGIN)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, v) = env.login_raw("alice", PASSWORD, &good, Some(ORIGIN)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(v, json!({"error": "unauthorized"}));
    // Naechster Zeitschritt: neuer Code geht.
    env.clock.advance(30_000);
    let (s, ..) = env
        .login_raw("alice", PASSWORD, &env.code(&u), Some(ORIGIN))
        .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn login_requires_allowed_origin() {
    let env = Env::start().await;
    let u = env.user("alice", ApiRole::Viewer, "master").await;
    for origin in [None, Some("https://evil.example.com")] {
        let (s, h, _) = env
            .login_raw("alice", PASSWORD, &env.code(&u), origin)
            .await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert!(h.get("set-cookie").is_none());
    }
}

#[tokio::test]
async fn csrf_and_origin_are_enforced_for_session_writes() {
    let env = Env::start().await;
    let u = env.user("op", ApiRole::Operator, "master").await;
    let s = env.login(&u).await;
    let path = "/api/v1/zones/zone-a/decisions/block";
    let body = json!({"target": "45.33.32.156", "ttl_secs": 3600, "reason": "t"});
    let cookie = s.cookie.as_str();
    let cases: [(&[(&str, &str)], StatusCode); 5] = [
        (
            &[("cookie", cookie), ("origin", ORIGIN)],
            StatusCode::FORBIDDEN,
        ),
        (
            &[
                ("cookie", cookie),
                ("origin", ORIGIN),
                ("x-csrf-token", "wrong"),
            ],
            StatusCode::FORBIDDEN,
        ),
        (
            &[
                ("cookie", cookie),
                ("origin", "https://evil.example.com"),
                ("x-csrf-token", s.csrf.as_str()),
            ],
            StatusCode::FORBIDDEN,
        ),
        (
            &[("cookie", cookie), ("x-csrf-token", s.csrf.as_str())],
            StatusCode::FORBIDDEN,
        ),
        (
            &[
                ("cookie", cookie),
                ("origin", ORIGIN),
                ("x-csrf-token", s.csrf.as_str()),
            ],
            StatusCode::OK,
        ),
    ];
    for (i, (h, expect)) in cases.iter().enumerate() {
        let (st, _, v) = env.send(Method::POST, path, h, Some(body.clone())).await;
        assert!(
            st == *expect || (*expect == StatusCode::OK && st == StatusCode::CREATED),
            "case {i}: {st} {v}"
        );
    }
    // Lesen braucht kein CSRF.
    let (st, ..) = env
        .send(Method::GET, "/api/v1/zones", &[("cookie", cookie)], None)
        .await;
    assert_eq!(st, StatusCode::OK);

    // Bearer und Cookie zugleich: 400.
    let t = env.token("ci", ApiRole::Viewer, "master").await;
    let auth = format!("Bearer {t}");
    let (st, ..) = env
        .send(
            Method::GET,
            "/api/v1/zones",
            &[("cookie", cookie), ("authorization", auth.as_str())],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Manipulierter/unbekannter Cookie: 401.
    for c in [
        "__Host-swb_session=AAAA",
        "__Host-swb_session=",
        &format!("__Host-swb_session={}", "A".repeat(43)),
    ] {
        let (st, ..) = env
            .send(Method::GET, "/api/v1/zones", &[("cookie", c)], None)
            .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{c}");
    }
}

#[tokio::test]
async fn sessions_expire_idle_and_absolute() {
    let env = Env::start().await;
    let u = env.user("alice", ApiRole::Viewer, "master").await;

    let s = env.login(&u).await;
    env.clock.advance(29 * 60_000);
    assert_eq!(
        env.with(&s, Method::GET, "/api/v1/me", None).await.0,
        StatusCode::OK
    );
    env.clock.advance(31 * 60_000);
    assert_eq!(
        env.with(&s, Method::GET, "/api/v1/me", None).await.0,
        StatusCode::UNAUTHORIZED
    );

    // Aktive Session: absolutes Ende nach 8 h.
    env.clock.advance(30_000);
    let s = env.login(&u).await;
    for _ in 0..23 {
        env.clock.advance(20 * 60_000);
        assert_eq!(
            env.with(&s, Method::GET, "/api/v1/me", None).await.0,
            StatusCode::OK
        );
    }
    env.clock.advance(20 * 60_000);
    assert_eq!(
        env.with(&s, Method::GET, "/api/v1/me", None).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn logout_invalidates_the_session() {
    let env = Env::start().await;
    let u = env.user("alice", ApiRole::Viewer, "master").await;
    let s = env.login(&u).await;
    // Ohne CSRF-Token: abgelehnt, Session bleibt.
    let (st, ..) = env
        .send(
            Method::POST,
            "/api/v1/session/logout",
            &[("cookie", s.cookie.as_str()), ("origin", ORIGIN)],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(
        env.with(&s, Method::GET, "/api/v1/me", None).await.0,
        StatusCode::OK
    );

    let (st, h, _) = env
        .send(
            Method::POST,
            "/api/v1/session/logout",
            &[
                ("cookie", s.cookie.as_str()),
                ("origin", ORIGIN),
                ("x-csrf-token", s.csrf.as_str()),
            ],
            None,
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let c = h.get("set-cookie").unwrap().to_str().unwrap();
    assert!(
        c.contains("Max-Age=0") && c.starts_with("__Host-swb_session=;"),
        "{c}"
    );
    assert_eq!(
        env.with(&s, Method::GET, "/api/v1/me", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let events = env.store.list(50, None).await.unwrap();
    assert!(events
        .iter()
        .any(|e| e.action == "session.logout" && e.actor == "alice"));

    // Mit Token ist Logout keine Session-Operation.
    let t = env.token("ci", ApiRole::Viewer, "master").await;
    assert_eq!(
        env.tok(&t, Method::POST, "/api/v1/session/logout", None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn roles_and_scopes_apply_to_sessions() {
    let env = Env::start().await;
    let viewer = env.user("view", ApiRole::Viewer, "master").await;
    let zone_op = env.user("zop", ApiRole::Operator, "zone:zone-a").await;
    let sv = env.login(&viewer).await;
    let body = json!({"target": "45.33.32.156", "ttl_secs": 3600, "reason": "t"});
    let (st, _) = env
        .with(
            &sv,
            Method::POST,
            "/api/v1/zones/zone-a/decisions/block",
            Some(body.clone()),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // viewer@master darf den Master-Dry-Run lesen, aber nicht schalten.
    assert_eq!(
        env.with(&sv, Method::GET, "/api/v1/master/dry-run", None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        env.with(
            &sv,
            Method::PUT,
            "/api/v1/master/dry-run",
            Some(json!({"enabled": true}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    // Benutzerverwaltung nur admin@master.
    assert_eq!(
        env.with(&sv, Method::GET, "/api/v1/users", None).await.0,
        StatusCode::FORBIDDEN
    );

    let sz = env.login(&zone_op).await;
    let (st, _) = env
        .with(
            &sz,
            Method::POST,
            "/api/v1/zones/zone-b/decisions/block",
            Some(body.clone()),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(
        env.with(&sz, Method::GET, "/api/v1/zones/zone-b/clients", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (st, _) = env
        .with(
            &sz,
            Method::POST,
            "/api/v1/zones/zone-a/decisions/block",
            Some(body),
        )
        .await;
    assert!(st.is_success(), "{st}");
    // zonengebundene Rolle: kein Master-Dry-Run.
    assert_eq!(
        env.with(&sz, Method::GET, "/api/v1/master/dry-run", None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    // Rollenaenderung wirkt sofort (Rolle wird je Anfrage aus dem Benutzer gelesen);
    // Sperren beendet die Session.
    env.store
        .set_user_disabled("zop", true, false)
        .await
        .unwrap();
    assert_eq!(
        env.with(&sz, Method::GET, "/api/v1/me", None).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn master_dry_run_can_be_read() {
    let env = Env::start().await;
    let viewer = env.token("v", ApiRole::Viewer, "master").await;
    let zone_viewer = env.token("zv", ApiRole::Viewer, "zone:zone-a").await;
    let admin = env.token("root", ApiRole::Admin, "master").await;
    let (s, v) = env
        .tok(&viewer, Method::GET, "/api/v1/master/dry-run", None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"enabled": false, "until_ms": null}));
    let until = env.clock.now_millis() + 3_600_000;
    let (s, _) = env
        .tok(
            &admin,
            Method::PUT,
            "/api/v1/master/dry-run",
            Some(json!({"enabled": true, "until_ms": until})),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, v) = env
        .tok(&viewer, Method::GET, "/api/v1/master/dry-run", None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v, json!({"enabled": true, "until_ms": until}));
    assert_eq!(
        env.tok(&zone_viewer, Method::GET, "/api/v1/master/dry-run", None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.send(Method::GET, "/api/v1/master/dry-run", &[], None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn audit_filters_are_applied_server_side() {
    let env = Env::start().await;
    let admin = env.token("root", ApiRole::Admin, "master").await;
    let zone_admin = env.token("zadm", ApiRole::Admin, "zone:zone-a").await;
    let base = env.clock.now_millis();
    for (i, (actor, action, target)) in [
        ("alice", "decision.block", Some("zone-a")),
        ("bob", "decision.block", Some("zone-b/203.0.113.1")),
        ("alice", "decision.allow", Some("zone-a/198.51.100.1")),
        ("bob", "zone.create", Some("zone-ab")),
        ("alice", "master.init", None),
    ]
    .into_iter()
    .enumerate()
    {
        env.store
            .append(&NewAuditEvent {
                at: base + i64::try_from(i).unwrap() * 1000,
                actor: actor.into(),
                action: action.into(),
                target: target.map(str::to_owned),
                details: json!({}),
            })
            .await
            .unwrap();
    }
    let q = |query: &str| format!("/api/v1/audit?limit=100&{query}");
    let events = |v: &Value| -> Vec<(String, String)> {
        v["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["actor"] != "cli" && e["actor"] != "root")
            .map(|e| {
                (
                    e["actor"].as_str().unwrap().into(),
                    e["action"].as_str().unwrap().into(),
                )
            })
            .collect()
    };
    let (s, v) = env
        .tok(&admin, Method::GET, &q("action=decision.block"), None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(events(&v).len(), 2);
    let (_, v) = env.tok(&admin, Method::GET, &q("actor=bob"), None).await;
    assert_eq!(events(&v).len(), 2);
    let (_, v) = env
        .tok(
            &admin,
            Method::GET,
            &q("actor=alice&action=decision.allow"),
            None,
        )
        .await;
    assert_eq!(
        events(&v),
        vec![("alice".to_owned(), "decision.allow".to_owned())]
    );
    // Zone: die Zone selbst und alles darunter, nicht `zone-ab`.
    let (_, v) = env.tok(&admin, Method::GET, &q("zone=zone-a"), None).await;
    assert_eq!(events(&v).len(), 2);
    let (_, v) = env
        .tok(
            &admin,
            Method::GET,
            &q(&format!("since={}&until={}", base + 1000, base + 3000)),
            None,
        )
        .await;
    assert_eq!(events(&v).len(), 3);
    // Zonengebundener Admin: nur die eigene Zone, fremde Zone 404, kein Filter = eigene Zone.
    let (s, v) = env.tok(&zone_admin, Method::GET, &q(""), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(events(&v).len(), 2);
    assert_eq!(
        env.tok(&zone_admin, Method::GET, &q("zone=zone-b"), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        env.tok(&admin, Method::GET, &q("action="), None).await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn login_lockout_blocks_even_valid_credentials() {
    let env = Env::start_with(|c| {
        c.limits.api_auth_fail_burst = 2;
        c.limits.api_auth_fail_per_minute = 2;
    })
    .await;
    let u = env.user("alice", ApiRole::Viewer, "master").await;
    let mut statuses = vec![];
    for _ in 0..4 {
        let (s, ..) = env
            .login_raw("alice", "wrong password here", "000000", Some(ORIGIN))
            .await;
        statuses.push(s);
    }
    assert_eq!(statuses[0], StatusCode::UNAUTHORIZED);
    assert_eq!(statuses[3], StatusCode::TOO_MANY_REQUESTS, "{statuses:?}");
    let (s, h, _) = env
        .login_raw("alice", PASSWORD, &env.code(&u), Some(ORIGIN))
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert!(h.get("set-cookie").is_none());
}

#[tokio::test]
async fn user_management_api() {
    let env = Env::start().await;
    let admin = env.token("root", ApiRole::Admin, "master").await;
    let op = env.token("op", ApiRole::Operator, "master").await;
    let new =
        json!({"name": "carol", "password": PASSWORD, "role": "operator", "scope": "zone:zone-a"});

    assert_eq!(
        env.tok(&op, Method::GET, "/api/v1/users", None).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.tok(&op, Method::POST, "/api/v1/users", Some(new.clone()))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    for bad in [
        json!({"name": "carol", "password": "short", "role": "viewer", "scope": "master"}),
        json!({"name": "Carol X", "password": PASSWORD, "role": "viewer", "scope": "master"}),
        json!({"name": "carol", "password": PASSWORD, "role": "root", "scope": "master"}),
        json!({"name": "carol", "password": PASSWORD, "role": "viewer", "scope": "zone:nope"}),
    ] {
        assert_eq!(
            env.tok(&admin, Method::POST, "/api/v1/users", Some(bad))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    let (s, v) = env
        .tok(&admin, Method::POST, "/api/v1/users", Some(new.clone()))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert!(v["totp_uri"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/swarmblock-m1:carol?secret="));
    assert_eq!(v["user"]["name"], "carol");
    assert!(v["user"].get("password_hash").is_none());
    assert_eq!(
        env.tok(&admin, Method::POST, "/api/v1/users", Some(new))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let (_, list) = env.tok(&admin, Method::GET, "/api/v1/users", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert!(!list.to_string().contains("secret"));

    // Der neue Benutzer kann sich mit dem ausgegebenen Geheimnis anmelden.
    let carol = TestUser {
        name: "carol".into(),
        secret: base32_decode(v["totp_secret"].as_str().unwrap()),
    };
    let s = env.login(&carol).await;
    assert_eq!(
        env.with(&s, Method::GET, "/api/v1/me", None).await.0,
        StatusCode::OK
    );
    assert!(env
        .store
        .get_user("carol")
        .await
        .unwrap()
        .unwrap()
        .last_login
        .is_some());

    // Sperren beendet die Session und verhindert neue Logins.
    let (st, _) = env
        .tok(
            &admin,
            Method::PUT,
            "/api/v1/users/carol/disabled",
            Some(json!({"disabled": true})),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(
        env.with(&s, Method::GET, "/api/v1/me", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    env.clock.advance(30_000);
    let (st, ..) = env
        .login_raw("carol", PASSWORD, &env.code(&carol), Some(ORIGIN))
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = env
        .tok(
            &admin,
            Method::PUT,
            "/api/v1/users/carol/disabled",
            Some(json!({"disabled": false})),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    env.clock.advance(30_000);
    let s2 = env.login(&carol).await;

    // Ein admin@master-Benutzer verwaltet per Session; Loeschen beendet Sessions.
    let (st, _) = env.with(&s2, Method::GET, "/api/v1/users", None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(
        env.tok(&admin, Method::DELETE, "/api/v1/users/carol", None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        env.tok(&admin, Method::DELETE, "/api/v1/users/carol", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        env.tok(&admin, Method::DELETE, "/api/v1/users/Bad%20Name", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        env.with(&s2, Method::GET, "/api/v1/me", None).await.0,
        StatusCode::UNAUTHORIZED
    );

    let events = env.store.list(100, None).await.unwrap();
    for a in ["user.create", "user.disable", "user.enable", "user.delete"] {
        assert!(
            events.iter().any(|e| e.action == a && e.actor == "root"),
            "{a}"
        );
    }
    // TOTP-Geheimnis liegt nicht im Klartext in der Datenbank.
    let admin_session_user = env.user("adm", ApiRole::Admin, "master").await;
    let rec = env.store.get_user("adm").await.unwrap().unwrap();
    assert_ne!(rec.totp_secret, admin_session_user.secret);
    assert!(rec.totp_secret.len() > admin_session_user.secret.len());
    let sa = env.login(&admin_session_user).await;
    let (st, _) = env.with(&sa, Method::GET, "/api/v1/users", None).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn cli_functions_create_reset_and_disable_users() {
    use swarmblock_master::users::{create_user_cli, disable_user_cli, reset_totp_cli};
    let env = Env::start().await;
    let e = create_user_cli(
        &env.cfg,
        "dave",
        PASSWORD,
        ApiRole::Viewer,
        &ApiScope::Master,
    )
    .await
    .unwrap();
    assert!(e
        .uri
        .starts_with("otpauth://totp/swarmblock-m1:dave?secret="));
    let dave = TestUser {
        name: "dave".into(),
        secret: base32_decode(&e.secret_base32),
    };
    assert!(create_user_cli(
        &env.cfg,
        "dave",
        PASSWORD,
        ApiRole::Viewer,
        &ApiScope::Master
    )
    .await
    .is_err());
    assert!(
        create_user_cli(&env.cfg, "erin", "kurz", ApiRole::Viewer, &ApiScope::Master)
            .await
            .is_err()
    );
    let s = env.login(&dave).await;

    // Reset: altes Geheimnis ungueltig, Sessions beendet, neues Geheimnis gilt.
    let e2 = reset_totp_cli(&env.cfg, "dave").await.unwrap();
    assert_ne!(e.secret_base32, e2.secret_base32);
    assert_eq!(
        env.with(&s, Method::GET, "/api/v1/me", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    env.clock.advance(30_000);
    let (st, ..) = env
        .login_raw("dave", PASSWORD, &env.code(&dave), Some(ORIGIN))
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let dave2 = TestUser {
        name: "dave".into(),
        secret: base32_decode(&e2.secret_base32),
    };
    let s = env.login(&dave2).await;
    assert!(reset_totp_cli(&env.cfg, "nobody").await.is_err());

    disable_user_cli(&env.cfg, "dave", false).await.unwrap();
    assert_eq!(
        env.with(&s, Method::GET, "/api/v1/me", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert!(disable_user_cli(&env.cfg, "nobody", false).await.is_err());
    let events = env.store.list(100, None).await.unwrap();
    for a in ["user.create", "user.reset_totp", "user.disable"] {
        assert!(
            events.iter().any(|e| e.action == a && e.actor == "cli"),
            "{a}"
        );
    }
}

#[tokio::test]
async fn master_binary_creates_user_with_password_from_stdin() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let env = Env::start().await;
    let cfg_path = env.tmp.0.join("master.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "master_id = \"m1\"\ndata_dir = {:?}\ngrpc_listen = \"127.0.0.1:7443\"\nenroll_listen = \"127.0.0.1:7444\"\n\
             enroll_public_endpoint = \"localhost:7444\"\nserver_names = [\"localhost\"]\n[keystore]\npassphrase_file = {:?}\n",
            env.cfg.data_dir.display().to_string(),
            env.cfg.keystore.passphrase_file.as_ref().unwrap().display().to_string(),
        ),
    )
    .unwrap();
    let run = |args: &[&str], stdin: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_swarmblock-master"))
            .args(args)
            .arg("--config")
            .arg(&cfg_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let out = run(
        &[
            "user", "create", "--name", "frank", "--role", "viewer", "--scope", "master",
        ],
        &format!("{PASSWORD}\n"),
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let secret = stdout
        .lines()
        .find_map(|l| l.strip_prefix("totp_secret: "))
        .unwrap();
    assert!(stdout.contains("otpauth_uri: otpauth://totp/swarmblock-m1:frank?secret="));
    // Das Passwort taucht nirgends in der Ausgabe auf.
    assert!(!stdout.contains(PASSWORD) && !String::from_utf8_lossy(&out.stderr).contains(PASSWORD));
    let frank = TestUser {
        name: "frank".into(),
        secret: base32_decode(secret),
    };
    let s = env.login(&frank).await;
    assert_eq!(
        env.with(&s, Method::GET, "/api/v1/me", None).await.0,
        StatusCode::OK
    );

    let out = run(
        &[
            "user", "create", "--name", "gina", "--role", "viewer", "--scope", "master",
        ],
        "zu kurz\n",
    );
    assert!(!out.status.success());
    let out = run(&["user", "disable", "--name", "frank"], "");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(env.store.get_user("frank").await.unwrap().unwrap().disabled);
    let out = run(&["user", "reset-totp", "--name", "frank"], "");
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("totp_secret: "));
}

// ------------------------------------------------------------ Panel-Auslieferung

/// Rohes HTTP/1.1 ueber TLS (damit der Pfad unveraendert uebertragen wird).
async fn raw_get(env: &Env, request_target: &str) -> (u16, String, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(env.identity.ca.cert_der().to_vec()))
        .unwrap();
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(tls::crypto_provider()))
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = tokio::net::TcpStream::connect(env.addr).await.unwrap();
    let mut conn = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    conn.write_all(
        format!("GET {request_target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut raw = Vec::new();
    let _ = conn.read_to_end(&mut raw).await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, head.to_lowercase(), body.to_owned())
}

async fn panel_env() -> Env {
    Env::start_with(|c| {
        let root = c.data_dir.parent().unwrap().to_path_buf();
        let panel = root.join("panel");
        std::fs::create_dir_all(panel.join("assets")).unwrap();
        std::fs::write(
            panel.join("index.html"),
            "<!doctype html><title>panel</title>",
        )
        .unwrap();
        std::fs::write(panel.join("assets/app-abc123.js"), "console.log(1)").unwrap();
        std::fs::write(panel.join("favicon.ico"), "ico").unwrap();
        std::fs::write(root.join("outside.txt"), "TOP-SECRET").unwrap();
        std::os::unix::fs::symlink(root.join("outside.txt"), panel.join("assets/link.txt"))
            .unwrap();
        c.admin_panel_dir = Some(panel);
    })
    .await
}

#[tokio::test]
async fn panel_is_served_with_security_headers_and_spa_fallback() {
    let env = panel_env().await;
    for path in ["/", "/index.html", "/dashboard", "/zones/zone-a/clients"] {
        let (s, head, body) = raw_get(&env, path).await;
        assert_eq!(s, 200, "{path}");
        assert!(body.contains("<title>panel</title>"), "{path}");
        assert!(head.contains("content-type: text/html"), "{head}");
        assert!(head.contains("cache-control: no-store"), "{head}");
        for h in [
            "content-security-policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            "x-content-type-options: nosniff",
            "referrer-policy: no-referrer",
            "strict-transport-security: max-age=",
            "cross-origin-opener-policy: same-origin",
        ] {
            assert!(head.contains(h), "{path}: missing {h} in {head}");
        }
    }
    let (s, head, body) = raw_get(&env, "/assets/app-abc123.js").await;
    assert_eq!(s, 200);
    assert_eq!(body, "console.log(1)");
    assert!(head.contains("content-type: text/javascript"));
    assert!(
        head.contains("cache-control: public, max-age=31536000, immutable"),
        "{head}"
    );
    assert!(head.contains("content-security-policy"));
    let (s, head, _) = raw_get(&env, "/favicon.ico").await;
    assert_eq!(s, 200);
    assert!(head.contains("cache-control: no-store"));

    // Fehlende Datei mit Endung: 404, kein SPA-Fallback; API-Pfade bleiben API.
    assert_eq!(raw_get(&env, "/assets/missing.js").await.0, 404);
    let (s, head, body) = raw_get(&env, "/api/v1/nope").await;
    assert_eq!(s, 404);
    assert!(
        head.contains("application/json") && body.contains("not_found"),
        "{head}"
    );
    // API unveraendert erreichbar.
    let (s, _, v) = env
        .send(Method::GET, "/api/v1/openapi.json", &[], None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(v["paths"]["/api/v1/session/login"].is_object());
    // Schreibende Methoden auf Panel-Pfaden: 404.
    assert_eq!(
        env.send(Method::POST, "/", &[], None).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn panel_rejects_path_traversal_and_symlink_escape() {
    let env = panel_env().await;
    for path in [
        "/../outside.txt",
        "/%2e%2e/outside.txt",
        "/%2E%2E%2Foutside.txt",
        "/assets/../../outside.txt",
        "/..%2foutside.txt",
        "/assets/..%5c..%5coutside.txt",
        "/..\\outside.txt",
        "//outside.txt",
        "/assets/link.txt",
        "/%00",
    ] {
        let (s, head, body) = raw_get(&env, path).await;
        assert!(!body.contains("TOP-SECRET"), "{path}: leaked");
        assert!(
            s == 404 || s == 400 || s == 200 && body.contains("<title>panel</title>"),
            "{path}: {s} {head}"
        );
    }
    // Ohne Panel-Verzeichnis liefert der Listener nichts aus.
    let plain = Env::start().await;
    assert_eq!(
        plain.send(Method::GET, "/", &[], None).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn panel_dir_must_exist() {
    let tmp = TempDir::new();
    let cfg = MasterConfig {
        admin_panel_dir: Some(tmp.0.join("does-not-exist")),
        ..MasterConfig::for_tests("m1", tmp.0.join("data"))
    };
    init(&cfg).await.unwrap();
    let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
    let identity = Arc::new(
        MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
            .await
            .unwrap(),
    );
    let state = MasterState::new(store, identity, &cfg, Arc::new(ManualClock::new(1))).unwrap();
    assert!(ApiState::new(state, &cfg).is_err());
}

// ------------------------------------------------- Haertung (Benutzer/Sessions)

const ATTACKER: &str = "203.0.113.9";
const LEGIT: &str = "198.51.100.7";

/// Env mit vertrauenswuerdigem Loopback-Proxy: `X-Forwarded-For` waehlt die Quell-IP.
async fn proxy_env(f: impl FnOnce(&mut MasterConfig)) -> Env {
    Env::start_with(|c| {
        c.admin_trusted_proxies = vec!["127.0.0.1/32".into()];
        c.admin_allowed_sources = vec![
            "127.0.0.0/8".into(),
            "203.0.113.0/24".into(),
            "198.51.100.0/24".into(),
        ];
        f(c);
    })
    .await
}

impl Env {
    async fn login_from(
        &self,
        ip: &str,
        name: &str,
        password: &str,
        code: &str,
    ) -> (StatusCode, reqwest::header::HeaderMap, Value) {
        self.send(
            Method::POST,
            "/api/v1/session/login",
            &[("origin", ORIGIN), ("x-forwarded-for", ip)],
            Some(json!({"name": name, "password": password, "totp_code": code})),
        )
        .await
    }
}

#[tokio::test]
async fn attacker_cannot_lock_out_a_user_from_another_address() {
    let env = proxy_env(|c| {
        c.limits.api_auth_fail_burst = 2;
        c.limits.api_auth_fail_per_minute = 2;
    })
    .await;
    let u = env.user("admin", ApiRole::Admin, "master").await;
    let mut statuses = vec![];
    for _ in 0..4 {
        let (s, ..) = env
            .login_from(ATTACKER, "admin", "wrong password here", "000000")
            .await;
        statuses.push(s);
    }
    assert_eq!(statuses[0], StatusCode::UNAUTHORIZED);
    assert_eq!(statuses[3], StatusCode::TOO_MANY_REQUESTS, "{statuses:?}");
    // Der Angreifer ist auch mit korrekten Zugangsdaten gesperrt.
    let (s, ..) = env
        .login_from(ATTACKER, "admin", PASSWORD, &env.code(&u))
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    // Der Benutzer von einer anderen Adresse nicht.
    let (s, h, v) = env
        .login_from(LEGIT, "admin", PASSWORD, &env.code(&u))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(h.get("set-cookie").is_some());
}

#[tokio::test]
async fn name_brake_applies_to_new_addresses_only() {
    let env = proxy_env(|c| {
        c.limits.api_auth_name_fail_burst = 3;
        c.limits.api_auth_name_fail_per_minute = 1;
    })
    .await;
    let u = env.user("admin", ApiRole::Admin, "master").await;
    // Bekannte Adresse durch erfolgreichen Login.
    let (s, ..) = env
        .login_from(LEGIT, "admin", PASSWORD, &env.code(&u))
        .await;
    assert_eq!(s, StatusCode::OK);
    env.clock.advance(31_000);
    // Verteilter Angriff von neuen Adressen.
    for i in 1..=3 {
        let (s, ..) = env
            .login_from(
                &format!("203.0.113.{i}"),
                "admin",
                "wrong password here",
                "000000",
            )
            .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "attempt {i}");
    }
    let (s, ..) = env
        .login_from("203.0.113.4", "admin", "wrong password here", "000000")
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    // Neue Adresse: auch mit korrekten Daten gebremst.
    let (s, ..) = env
        .login_from("203.0.113.5", "admin", PASSWORD, &env.code(&u))
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    // Bekannte Adresse: weiter moeglich.
    let (s, _, v) = env
        .login_from(LEGIT, "admin", PASSWORD, &env.code(&u))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Andere Benutzernamen sind nicht betroffen (nur IP-/Paar-Budget).
    let (s, ..) = env
        .login_from(
            "203.0.113.6",
            "someone-else",
            "wrong password here",
            "000000",
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn anonymous_and_expired_requests_do_not_count_as_failures() {
    let env = Env::start_with(|c| {
        c.limits.api_auth_fail_burst = 2;
        c.limits.api_auth_fail_per_minute = 2;
    })
    .await;
    let admin = env.token("root", ApiRole::Admin, "master").await;
    // Panel-Start ohne Credentials, mehrfach: immer 401, nie 429.
    for _ in 0..10 {
        assert_eq!(
            env.send(Method::GET, "/api/v1/me", &[], None).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    // Abgelaufene Session (formal gueltiger Cookie).
    let u = env.user("alice", ApiRole::Viewer, "master").await;
    let sess = env.login(&u).await;
    env.clock.advance(SESSION_IDLE_PLUS);
    for _ in 0..10 {
        assert_eq!(
            env.with(&sess, Method::GET, "/api/v1/me", None).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    // Unbekannte, formal gueltige Session-ID (32 Byte base64url).
    let unknown = format!("__Host-swb_session={}", "A".repeat(43));
    for _ in 0..5 {
        assert_eq!(
            env.send(Method::GET, "/api/v1/me", &[("cookie", &unknown)], None)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
    // Die IP ist weiterhin nutzbar.
    assert_eq!(
        env.tok(&admin, Method::GET, "/api/v1/me", None).await.0,
        StatusCode::OK
    );
    // Formal kaputte Cookies und falsche Token zaehlen weiterhin.
    let broken = "__Host-swb_session=not-a-session";
    let mut last = StatusCode::OK;
    for _ in 0..3 {
        last = env
            .send(Method::GET, "/api/v1/me", &[("cookie", broken)], None)
            .await
            .0;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

const SESSION_IDLE_PLUS: i64 = 31 * 60 * 1000;

#[tokio::test]
async fn parallel_failed_logins_cannot_exceed_the_budget() {
    let env = proxy_env(|c| {
        c.limits.api_auth_fail_burst = 3;
        c.limits.api_auth_fail_per_minute = 3;
    })
    .await;
    env.user("admin", ApiRole::Admin, "master").await;
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let (http, base) = (env.http.clone(), env.base.clone());
        tasks.push(tokio::spawn(async move {
            http.post(format!("{base}/api/v1/session/login"))
                .header("origin", ORIGIN)
                .header("x-forwarded-for", ATTACKER)
                .json(&json!({"name": "admin", "password": "wrong password here", "totp_code": "000000"}))
                .send()
                .await
                .unwrap()
                .status()
        }));
    }
    let mut unauthorized = 0;
    for t in tasks {
        if t.await.unwrap() == StatusCode::UNAUTHORIZED {
            unauthorized += 1;
        }
    }
    assert_eq!(unauthorized, 3, "only the budget may be spent on hashing");
}

#[tokio::test]
async fn own_account_and_last_admin_are_protected() {
    let env = Env::start().await;
    let boss = env.user("boss", ApiRole::Admin, "master").await;
    env.user("viewer1", ApiRole::Viewer, "master").await;
    let sess = env.login(&boss).await;
    let token = env.token("root", ApiRole::Admin, "master").await;

    // Eigener Benutzer: weder loeschen noch sperren.
    let (s, v) = env
        .with(&sess, Method::DELETE, "/api/v1/users/boss", None)
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v["message"].as_str().unwrap().contains("delete"), "{v}");
    let (s, _) = env
        .with(
            &sess,
            Method::PUT,
            "/api/v1/users/boss/disabled",
            Some(json!({"disabled": true})),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    // Letzter aktiver admin@master (auch fuer Tokens).
    let (s, v) = env
        .tok(&token, Method::DELETE, "/api/v1/users/boss", None)
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v["message"].as_str().unwrap().contains("last"), "{v}");
    let (s, _) = env
        .tok(
            &token,
            Method::PUT,
            "/api/v1/users/boss/disabled",
            Some(json!({"disabled": true})),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(!env.store.get_user("boss").await.unwrap().unwrap().disabled);
    // Andere Benutzer lassen sich verwalten.
    let (s, _) = env
        .tok(&token, Method::DELETE, "/api/v1/users/viewer1", None)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    // Mit einem zweiten Admin ist Sperren/Loeschen des ersten moeglich, nicht beider.
    env.user("boss2", ApiRole::Admin, "master").await;
    let (s, _) = env
        .tok(
            &token,
            Method::PUT,
            "/api/v1/users/boss/disabled",
            Some(json!({"disabled": true})),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = env
        .tok(&token, Method::DELETE, "/api/v1/users/boss2", None)
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    // Entsperren ist immer erlaubt.
    let (s, _) = env
        .tok(
            &token,
            Method::PUT,
            "/api/v1/users/boss/disabled",
            Some(json!({"disabled": false})),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = env
        .tok(&token, Method::DELETE, "/api/v1/users/boss", None)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn cli_disable_protects_the_last_admin_unless_forced() {
    use swarmblock_master::users::disable_user_cli;
    let env = Env::start().await;
    env.user("boss", ApiRole::Admin, "master").await;
    env.user("zoner", ApiRole::Admin, "zone:zone-a").await;
    let err = disable_user_cli(&env.cfg, "boss", false).await.unwrap_err();
    assert!(err.to_string().contains("--force"), "{err}");
    assert!(!env.store.get_user("boss").await.unwrap().unwrap().disabled);
    // Ein zonengebundener Admin zaehlt nicht als admin@master und ist sperrbar.
    disable_user_cli(&env.cfg, "zoner", false).await.unwrap();
    disable_user_cli(&env.cfg, "boss", true).await.unwrap();
    assert!(env.store.get_user("boss").await.unwrap().unwrap().disabled);
}

#[tokio::test]
async fn store_guards_the_last_admin_atomically() {
    use swarmblock_master::store::StoreError;
    let env = Env::start().await;
    env.user("a1", ApiRole::Admin, "master").await;
    env.user("a2", ApiRole::Admin, "master").await;
    let (r1, r2) = tokio::join!(
        env.store.delete_user("a1", true),
        env.store.delete_user("a2", true)
    );
    let ok = [&r1, &r2].iter().filter(|r| matches!(r, Ok(true))).count();
    assert_eq!(ok, 1, "{r1:?} {r2:?}");
    assert_eq!(
        [&r1, &r2]
            .iter()
            .filter(|r| matches!(r, Err(StoreError::LastAdmin) | Err(StoreError::Db(_))))
            .count(),
        1
    );
    let left = env.store.list_users().await.unwrap();
    assert_eq!(left.len(), 1);
}

#[tokio::test]
async fn user_events_use_their_own_target_namespace_and_stay_out_of_zone_audit() {
    let env = Env::start().await;
    let master = env.token("root", ApiRole::Admin, "master").await;
    let zone_admin = env.token("za", ApiRole::Admin, "zone:zone-a").await;
    // Benutzer mit einem Zonen-ID-Namen; Fehlversuch und Erfolg erzeugen Events.
    let u = env.user("zone-a", ApiRole::Viewer, "master").await;
    env.login_raw("zone-a", "wrong password here", "000000", Some(ORIGIN))
        .await;
    env.clock.advance(31_000);
    env.login(&u).await;
    // Altes Format (ohne Praefix) wie in Bestandsdaten.
    env.store
        .append(&NewAuditEvent {
            at: env.clock.now_millis(),
            actor: "anonymous".into(),
            action: "session.login_failed".into(),
            target: Some("zone-a".into()),
            details: json!({}),
        })
        .await
        .unwrap();
    env.store
        .append(&NewAuditEvent {
            at: env.clock.now_millis(),
            actor: "cli".into(),
            action: "user.disable".into(),
            target: Some("zone-a".into()),
            details: json!({}),
        })
        .await
        .unwrap();

    let (s, v) = env
        .tok(&master, Method::GET, "/api/v1/audit?limit=100", None)
        .await;
    assert_eq!(s, StatusCode::OK);
    let events = v["events"].as_array().unwrap();
    let targets: Vec<(&str, &str)> = events
        .iter()
        .filter(|e| e["action"].as_str().unwrap().starts_with("session."))
        .map(|e| {
            (
                e["action"].as_str().unwrap(),
                e["target"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert!(
        targets.contains(&("session.login_failed", "user:zone-a")),
        "{targets:?}"
    );
    assert!(
        targets.contains(&("session.login", "user:zone-a")),
        "{targets:?}"
    );

    for q in [
        "/api/v1/audit?limit=100",
        "/api/v1/audit?limit=100&zone=zone-a",
    ] {
        let (s, v) = env.tok(&zone_admin, Method::GET, q, None).await;
        assert_eq!(s, StatusCode::OK, "{q}");
        for e in v["events"].as_array().unwrap() {
            let a = e["action"].as_str().unwrap();
            assert!(
                !a.starts_with("session.") && !a.starts_with("user."),
                "{q}: {e}"
            );
        }
    }
    // Master-Filter nach Zone schliesst Benutzerereignisse ebenfalls aus (SQL-Ebene).
    let (_, v) = env
        .tok(
            &master,
            Method::GET,
            "/api/v1/audit?limit=100&zone=zone-a",
            None,
        )
        .await;
    for e in v["events"].as_array().unwrap() {
        let a = e["action"].as_str().unwrap();
        assert!(!a.starts_with("session.") && !a.starts_with("user."), "{e}");
    }
}

#[tokio::test]
async fn api_responses_carry_hardening_headers() {
    let env = Env::start().await;
    let admin = env.token("root", ApiRole::Admin, "master").await;
    let auth = format!("Bearer {admin}");
    for (path, hdrs) in [
        ("/api/v1/me", vec![]),
        ("/api/v1/me", vec![("authorization", auth.as_str())]),
        ("/api/v1/openapi.json", vec![]),
        ("/api/v1/nope", vec![]),
    ] {
        let (_, h, _) = env.send(Method::GET, path, &hdrs, None).await;
        assert_eq!(
            h.get("x-content-type-options").unwrap(),
            "nosniff",
            "{path}"
        );
        assert_eq!(h.get("referrer-policy").unwrap(), "no-referrer", "{path}");
    }
}

#[tokio::test]
async fn panel_does_not_serve_dotfiles() {
    let env = panel_env().await;
    let panel = env.cfg.admin_panel_dir.clone().unwrap();
    std::fs::write(panel.join(".env"), "DOTFILE-SECRET").unwrap();
    std::fs::create_dir_all(panel.join(".git")).unwrap();
    std::fs::write(panel.join(".git/config"), "DOTFILE-SECRET").unwrap();
    std::fs::write(panel.join("assets/.hidden"), "DOTFILE-SECRET").unwrap();
    for path in ["/.env", "/.git/config", "/assets/.hidden", "/.well-known/x"] {
        let (s, _, body) = raw_get(&env, path).await;
        assert_eq!(s, 404, "{path}");
        assert!(!body.contains("DOTFILE-SECRET"), "{path}");
    }
}
