//! Integrationstests des oeffentlichen Access-Portals (Meilenstein 7c3b, TECH_STACK 2.12):
//! echter HTTPS-Listener mit Test-CA, In-Memory-Postfach, echte Master (`com-c` Community,
//! `acc-a` Access-Master mit Portal, kleine Master `sm-*`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{redirect, Client, StatusCode};
use swarmblock_core::pki::{CertificateAuthority, Identity};
use swarmblock_core::scoring::ZonePolicy;
use swarmblock_master::access::client::{spawn_access_dialer, JoinParams};
use swarmblock_master::access::portal::disposable::DisposableDomains;
use swarmblock_master::access::portal::listener::{serve_portal_with, PortalCertFiles};
use swarmblock_master::access::portal::mail::{Mail, MailQueue, Mailer, MemoryMailer, SmtpMailer};
use swarmblock_master::access::portal::PortalState;
use swarmblock_master::access::small_peer_id;
use swarmblock_master::admin::Actor;
use swarmblock_master::api::AdminListenerOptions;
use swarmblock_master::clock::{Clock, ManualClock, SystemClock};
use swarmblock_master::config::{MasterConfig, PortalConfig, SmtpConfig, SmtpTls, DB_FILE_NAME};
use swarmblock_master::error::MasterError;
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::peer::{
    export_peer_offer, serve_peer, spawn_dialers, FederationInbox, ImportParams, InboundMessage,
    PeerInbox,
};
use swarmblock_master::serve::{serve_client, serve_enrollment_access_until};
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{
    AccessStatus, AccessStore, AuditFilter, AuditLog, DecisionStore, PeerRole, ReceiveMode,
    RevocationKind, RevocationStore, SqliteStore, TrustLevel, ZoneStore,
};
use swarmblock_proto::v1::{Action, DecisionBody, DecisionSource, IpPrefix};
use tokio::net::TcpListener;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};

// ------------------------------------------------------------------ Hilfen

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-portal-{hex}"));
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

fn admin() -> Actor {
    Actor::admin("tester")
}

/// Sammelt alle Log-Zeilen des Testprozesses (um zu pruefen, dass nichts Geheimes drinsteht).
static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct LogWriter;
impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut l = LOGS.lock().unwrap();
        if l.len() < 64 * 1024 * 1024 {
            l.extend_from_slice(buf);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn init_logs() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_writer(|| LogWriter)
            .with_ansi(false)
            .with_env_filter(tracing_subscriber::EnvFilter::new(
                "swarmblock_master=debug,warn",
            ))
            .try_init();
    });
}

fn logs() -> String {
    String::from_utf8_lossy(&LOGS.lock().unwrap()).into_owned()
}

fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn write_secret(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Serverzertifikat fuer `localhost` aus einer frischen Test-CA, als PEM-Dateien.
fn write_web_pki(dir: &Path, name: &str) -> Vec<u8> {
    let ca = CertificateAuthority::generate("portal-test-ca").unwrap();
    let (cert, key) = ca
        .issue_server_cert(
            &Identity::Master {
                master_id: "portal-web".into(),
            },
            &["localhost".into()],
            &[],
            Duration::from_secs(86_400),
        )
        .unwrap();
    std::fs::write(dir.join(format!("{name}.crt")), pem("CERTIFICATE", &cert)).unwrap();
    write_secret(&dir.join(format!("{name}.key")), &pem("PRIVATE KEY", &key));
    ca.cert_der().to_vec()
}

fn client_config(ca: &[u8], classical_only: bool) -> tokio_rustls::rustls::ClientConfig {
    use tokio_rustls::rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.to_vec())).unwrap();
    let mut provider = default_provider();
    provider.kx_groups = if classical_only {
        vec![kx_group::X25519]
    } else {
        vec![kx_group::X25519MLKEM768]
    };
    let mut c = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    c.resumption = tokio_rustls::rustls::client::Resumption::disabled();
    c
}

struct PortalOpts {
    tune: Box<dyn FnOnce(&mut PortalConfig)>,
    disposable: Option<String>,
    clock: Option<Arc<ManualClock>>,
}

fn portal() -> PortalOpts {
    PortalOpts {
        tune: Box::new(|_| {}),
        disposable: None,
        clock: None,
    }
}

struct PortalHandle {
    addr: SocketAddr,
    url: String,
    mailer: Arc<MemoryMailer>,
    state: Arc<PortalState>,
    certs: Arc<PortalCertFiles>,
    dir: PathBuf,
    ca: Vec<u8>,
}

/// Speichert alle eingehenden Nachrichten und reicht sie an die Bewertung weiter.
struct Capture {
    inner: FederationInbox<SqliteStore>,
}

#[async_trait]
impl PeerInbox for Capture {
    async fn deliver(&self, msg: InboundMessage) -> Result<(), MasterError> {
        self.inner.deliver(msg).await
    }
}

struct Node {
    _tmp: TempDir,
    cfg: MasterConfig,
    store: Arc<SqliteStore>,
    state: Arc<MasterState<SqliteStore>>,
    portal: Option<PortalHandle>,
}

struct Opts {
    community: bool,
    access: bool,
    portal: Option<PortalOpts>,
    tune: Box<dyn FnOnce(&mut MasterConfig)>,
}

fn plain() -> Opts {
    Opts {
        community: false,
        access: false,
        portal: None,
        tune: Box::new(|_| {}),
    }
}

impl Node {
    async fn start(id: &str, o: Opts) -> Self {
        init_logs();
        let tmp = TempDir::new();
        let peer_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let enroll_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let portal_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = MasterConfig::for_tests(id, tmp.0.join("data"));
        cfg.peer.public_endpoint =
            Some(format!("127.0.0.1:{}", peer_l.local_addr().unwrap().port()));
        cfg.peer.tls_server_name = Some("localhost".into());
        cfg.peer.dial_backoff_min = Duration::from_millis(50);
        cfg.peer.dial_backoff_max = Duration::from_millis(200);
        cfg.peer.hop_limit = 3;
        cfg.enroll_public_endpoint = format!("127.0.0.1:{}", enroll_l.local_addr().unwrap().port());
        if o.community {
            cfg.community.enabled = true;
            cfg.community.canary_period_min = Duration::from_secs(1);
        }
        if o.access {
            cfg.peer_listen = Some(peer_l.local_addr().unwrap());
            cfg.access.token_ttl_min = Duration::from_millis(100);
            cfg.access.enabled = true;
            cfg.access.data_endpoint = format!("127.0.0.1:{}", grpc_l.local_addr().unwrap().port());
            cfg.access.key_grace = Duration::from_millis(1);
        }
        (o.tune)(&mut cfg);
        init(&cfg).await.unwrap();

        // Portal-Konfiguration nach `init` (die Tests setzen auch Werte unterhalb der
        // Validierungsgrenzen, z. B. sehr kurze Link-Laufzeiten).
        let mut pdata = None;
        if let (true, Some(p)) = (o.access, o.portal) {
            let dir = tmp.0.clone();
            let ca = write_web_pki(&dir, "portal");
            let port = portal_l.local_addr().unwrap().port();
            let url = format!("https://localhost:{port}");
            let disposable_file = p.disposable.map(|text| {
                let f = dir.join("disposable.txt");
                std::fs::write(&f, text).unwrap();
                f
            });
            cfg.access.portal = PortalConfig {
                enabled: true,
                listen: portal_l.local_addr().unwrap(),
                public_url: url.clone(),
                cert_file: Some(dir.join("portal.crt")),
                key_file: Some(dir.join("portal.key")),
                disposable_domains_file: disposable_file,
                reload_interval: Duration::from_millis(200),
                smtp: Some(SmtpConfig {
                    host: "localhost".into(),
                    port: 25,
                    tls: SmtpTls::Starttls,
                    username: None,
                    password_file: None,
                    from: "swarmblock <noreply@localhost>".into(),
                    ca_file: None,
                    timeout: Duration::from_secs(5),
                }),
                // Kein Limit soll die Tests stoeren, die es nicht pruefen.
                link_ip_per_hour: 1_000,
                link_address_per_hour: 1_000,
                link_domain_per_hour: 1_000,
                link_net_per_hour: 1_000,
                mail_per_hour: 100_000,
                token_account_per_hour: 1_000,
                token_ip_per_hour: 1_000,
                request_ip_per_minute: 6_000,
                ..PortalConfig::default()
            };
            (p.tune)(&mut cfg.access.portal);
            pdata = Some((dir, ca, url, p.clock));
        }

        let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
        let identity = Arc::new(
            MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
                .await
                .unwrap(),
        );
        let clock: Arc<dyn Clock> = match pdata.as_ref().and_then(|d| d.3.clone()) {
            Some(c) => c,
            None => Arc::new(SystemClock),
        };
        let state = MasterState::new(store.clone(), identity, &cfg, clock).unwrap();
        let mut policy = ZonePolicy::default();
        policy.peer.k_peer = 1;
        policy.peer.t_peer = 0.2;
        let json = serde_json::to_string(&policy).unwrap();
        for zone in ["z", "y"] {
            store.create_zone(zone, &json, now_ms()).await.unwrap();
        }
        let inbox: Arc<dyn PeerInbox> = Arc::new(Capture {
            inner: FederationInbox::new(state.clone()),
        });
        {
            let (state, inbox, cfg) = (state.clone(), inbox.clone(), cfg.clone());
            tokio::spawn(async move {
                serve_peer(peer_l, state, inbox, &cfg, std::future::pending())
                    .await
                    .unwrap();
            });
        }
        spawn_dialers(state.clone(), inbox.clone());
        if o.access {
            let (st, c) = (state.clone(), cfg.clone());
            tokio::spawn(async move {
                serve_enrollment_access_until(enroll_l, st, &c, std::future::pending())
                    .await
                    .unwrap();
            });
            let (st, c) = (state.clone(), cfg.clone());
            tokio::spawn(async move {
                serve_client(grpc_l, st, &c, std::future::pending())
                    .await
                    .unwrap();
            });
        } else {
            spawn_access_dialer(state.clone(), inbox);
        }
        let portal = match pdata {
            Some((dir, ca, url, _)) => {
                let mailer = MemoryMailer::new();
                let queue = MailQueue::spawn(mailer.clone(), 64, cfg.access.portal.mail_per_hour);
                let pstate = PortalState::new(state.clone(), &cfg.access.portal, queue).unwrap();
                let certs = PortalCertFiles::load(&dir.join("portal.crt"), &dir.join("portal.key"))
                    .unwrap();
                let addr = portal_l.local_addr().unwrap();
                let (ps, cs) = (pstate.clone(), certs.clone());
                tokio::spawn(async move {
                    serve_portal_with(
                        portal_l,
                        ps,
                        cs,
                        AdminListenerOptions::default(),
                        std::future::pending(),
                    )
                    .await
                    .unwrap();
                });
                Some(PortalHandle {
                    addr,
                    url,
                    mailer,
                    state: pstate,
                    certs,
                    dir,
                    ca,
                })
            }
            None => None,
        };
        Self {
            _tmp: tmp,
            cfg,
            store,
            state,
            portal,
        }
    }

    fn id(&self) -> &str {
        &self.cfg.master_id
    }

    fn key_id(&self) -> [u8; 32] {
        *self.state.identity.signing_key.key_id().as_bytes()
    }

    fn small_peer(&self) -> String {
        small_peer_id(&self.key_id())
    }

    fn p(&self) -> &PortalHandle {
        self.portal.as_ref().unwrap()
    }

    async fn import(&self, other: &Node, p: ImportParams) {
        let offer = export_peer_offer(&other.cfg)
            .await
            .unwrap()
            .encode()
            .unwrap();
        self.state.import_peer(&offer, p).await.unwrap();
    }

    /// Eigene Beobachtung als lokale Decision, die an den Access-Master weitergegeben wird.
    async fn contribute(&self, ip: [u8; 4]) {
        let mut id = [0u8; 16];
        aws_lc_rs::rand::fill(&mut id).unwrap();
        let b = DecisionBody {
            decision_id: id.to_vec(),
            zone_id: "y".into(),
            shareable: true,
            single_source: false,
            target: Some(IpPrefix {
                addr: ip.to_vec(),
                prefix_len: 32,
            }),
            action: Action::Block.into(),
            source: DecisionSource::Local.into(),
            score: 3.0,
            confidence: 1.0,
            scenarios: vec!["ssh-bruteforce".into()],
            created_at_ms: now_ms(),
            expires_at_ms: now_ms() + 3_600_000,
            origin_master_id: self.id().into(),
            ..DecisionBody::default()
        };
        let saved = self.store.put_decision("y", b).await.unwrap();
        self.state.publish_upsert("y", saved).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            if self.state.run_peer_forward().await.unwrap() > 0 {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "forward timed out");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

async fn wait_until<F, Fut>(what: &str, f: F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if f().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for: {what}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

/// Community `com-c` und Access-Master `acc-a` mit Portal.
struct Base {
    c: Node,
    a: Node,
}

async fn base(p: PortalOpts) -> Base {
    let c = Node::start(
        "com-c",
        Opts {
            community: true,
            ..plain()
        },
    )
    .await;
    let a = Node::start(
        "acc-a",
        Opts {
            access: true,
            portal: Some(p),
            ..plain()
        },
    )
    .await;
    c.import(
        &a,
        ImportParams {
            role: PeerRole::DownstreamSubmaster,
            trust_level: TrustLevel::Trusted,
            trust_score: 0.5,
            send_enabled: true,
            receive_mode: ReceiveMode::Apply,
            operator_id: Some("op-acc".into()),
            accept_policy_json:
                r#"{"scenarios":["ssh-bruteforce","http-scan"],"target_zones":["z"]}"#.into(),
            ..ImportParams::default()
        },
    )
    .await;
    a.import(
        &c,
        ImportParams {
            role: PeerRole::UpstreamCommunity,
            trust_level: TrustLevel::Trusted,
            trust_score: 0.5,
            send_enabled: true,
            receive_mode: ReceiveMode::Apply,
            accept_policy_json:
                r#"{"scenarios":["ssh-bruteforce","http-scan"],"target_zones":["access"]}"#.into(),
            ..ImportParams::default()
        },
    )
    .await;
    a.state.ensure_access_zone().await.unwrap();
    wait_until("community link", || async {
        c.state.peers.is_connected("acc-a") && a.state.peers.is_connected("com-c")
    })
    .await;
    Base { c, a }
}

/// Nur ein Access-Master mit Portal (ohne Community: keine Tokens, alles andere geht).
async fn solo(p: PortalOpts) -> Node {
    Node::start(
        "acc-a",
        Opts {
            access: true,
            portal: Some(p),
            ..plain()
        },
    )
    .await
}

fn join_params() -> JoinParams {
    JoinParams {
        send_enabled: true,
        receive_mode: ReceiveMode::Apply,
        accept_policy_json: r#"{"scenarios":["ssh-bruteforce","http-scan"],"target_zones":["z"]}"#
            .into(),
    }
}

// ------------------------------------------------------------- Web-Client

struct Web {
    http: Client,
    base: String,
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Resp {
    /// `name=wert` aus dem ersten `Set-Cookie`.
    fn cookie(&self) -> Option<String> {
        let h = self.headers.get("set-cookie")?.to_str().ok()?;
        Some(h.split(';').next()?.to_owned())
    }

    fn set_cookie(&self) -> String {
        self.headers
            .get("set-cookie")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default()
    }

    fn location(&self) -> Option<&str> {
        self.headers.get("location")?.to_str().ok()
    }
}

impl Web {
    fn new(p: &PortalHandle) -> Self {
        Self::with_config(p, client_config(&p.ca, false))
    }

    fn with_config(p: &PortalHandle, cfg: tokio_rustls::rustls::ClientConfig) -> Self {
        let http = Client::builder()
            .use_preconfigured_tls(cfg)
            .redirect(redirect::Policy::none())
            .resolve("localhost", p.addr)
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        Self {
            http,
            base: p.url.clone(),
        }
    }

    async fn send(&self, rb: reqwest::RequestBuilder) -> Resp {
        let r = rb.send().await.unwrap();
        let (status, headers) = (r.status(), r.headers().clone());
        Resp {
            status,
            headers,
            body: r.text().await.unwrap(),
        }
    }

    async fn get(&self, path: &str, cookie: Option<&str>) -> Resp {
        let mut rb = self.http.get(format!("{}{path}", self.base));
        if let Some(c) = cookie {
            rb = rb.header("cookie", c);
        }
        self.send(rb).await
    }

    /// POST mit dem richtigen `Origin`.
    async fn post(&self, path: &str, form: &[(&str, &str)], cookie: Option<&str>) -> Resp {
        let origin = self.base.clone();
        self.post_with_origin(path, form, cookie, Some(&origin))
            .await
    }

    async fn post_with_origin(
        &self,
        path: &str,
        form: &[(&str, &str)],
        cookie: Option<&str>,
        origin: Option<&str>,
    ) -> Resp {
        let mut rb = self
            .http
            .post(format!("{}{path}", self.base))
            .form(&form.to_vec());
        if let Some(c) = cookie {
            rb = rb.header("cookie", c);
        }
        if let Some(o) = origin {
            rb = rb.header("origin", HeaderValue::from_str(o).unwrap());
        }
        self.send(rb).await
    }
}

fn csrf_of(body: &str) -> String {
    let marker = "name=\"csrf\" value=\"";
    let start = body.find(marker).expect("csrf field") + marker.len();
    body[start..start + body[start..].find('"').unwrap()].to_owned()
}

fn link_token(mail: &Mail) -> String {
    let marker = "/confirm?t=";
    let start = mail.body.find(marker).expect("link in mail") + marker.len();
    let rest = &mail.body[start..];
    rest[..rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len())].to_owned()
}

/// Wartet, bis die Anzahl der gesendeten Mails `n` erreicht.
async fn mails(p: &PortalHandle, n: usize) -> Vec<Mail> {
    wait_until("mails", || async { p.mailer.sent().len() >= n }).await;
    p.mailer.sent()
}

fn link_mails(p: &PortalHandle) -> Vec<Mail> {
    p.mailer
        .sent()
        .into_iter()
        .filter(|m| m.body.contains("/confirm?t="))
        .collect()
}

async fn quiet_period() {
    tokio::time::sleep(Duration::from_millis(300)).await;
}

/// Fordert einen Anmelde-Link an (neutrale Antwort) und liefert das Token aus der Mail.
async fn request_link(n: &Node, web: &Web, email: &str, cookie: Option<&str>) -> String {
    let p = n.p();
    let before = link_mails(p).len();
    let r = web.post("/login", &[("email", email)], cookie).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    wait_until("link mail", || async { link_mails(p).len() > before }).await;
    link_token(&link_mails(p)[before])
}

/// Link anfordern, bestaetigen: liefert Cookie und Kontoseite.
async fn sign_in(n: &Node, web: &Web, email: &str) -> (String, String) {
    let token = request_link(n, web, email, None).await;
    let r = web.post("/confirm", &[("t", &token)], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), Some("/account"));
    let cookie = r.cookie().expect("session cookie");
    let acct = web.get("/account", Some(&cookie)).await;
    assert_eq!(acct.status, StatusCode::OK);
    (cookie, acct.body)
}

async fn accounts(n: &Node) -> Vec<swarmblock_master::store::AccessAccount> {
    n.store.list_access_accounts().await.unwrap()
}

async fn audit(n: &Node, action: &str) -> Vec<swarmblock_master::store::AuditEvent> {
    n.store
        .list_filtered(
            &AuditFilter {
                action: Some(action.to_owned()),
                ..AuditFilter::default()
            },
            100,
            None,
        )
        .await
        .unwrap()
}

// ------------------------------------------------------------------ Tests

#[tokio::test]
async fn registration_to_token_and_join_of_a_small_master_end_to_end() {
    let w = base(portal()).await;
    let web = Web::new(w.a.p());

    // Registrierung per Link.
    let (cookie, page) = sign_in(&w.a, &web, "Zebra.Owner+shop@Example.org").await;
    assert!(page.contains("z***@e***.org"), "{page}");
    let list = accounts(&w.a).await;
    assert_eq!(list.len(), 1);
    let account_id = list[0].account_id.clone();
    assert_eq!(list[0].status, AccessStatus::Active);
    assert!(page.contains("Account angelegt"));

    // Token ausstellen: Klartext nur in dieser Antwort.
    let csrf = csrf_of(&page);
    let r = web
        .post("/account/token", &[("csrf", &csrf)], Some(&cookie))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r
        .headers
        .get("cache-control")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));
    let start = r.body.find("swba1.").expect("token shown");
    let token: String = r.body[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
        .collect();
    let again = web.get("/account", Some(&cookie)).await;
    assert!(!again.body.contains(&token), "the token is shown only once");
    assert!(again.body.contains("Offene Tokens: <strong>1</strong>"));

    // Einloesen durch einen kleinen Master (echter Join).
    let sm = Node::start("sm-1", plain()).await;
    sm.state
        .join_community(&admin(), &token, join_params())
        .await
        .unwrap();
    let id = sm.small_peer();
    wait_until("small master connected", || async {
        w.a.state.peers.is_connected(&id) && sm.state.peers.is_connected("acc-a")
    })
    .await;
    assert_eq!(
        w.a.store.list_access_keys(&account_id).await.unwrap().len(),
        1
    );

    // Benachrichtigungen: Ausstellung, Einloesung, Schluesselregistrierung (Mail + Portal).
    let all = mails(w.a.p(), 4).await;
    let subjects: Vec<_> = all[1..].iter().map(|m| m.subject.clone()).collect();
    assert_eq!(subjects.len(), 3, "{subjects:?}");
    assert!(subjects[0].contains("Token ausgestellt"));
    assert!(subjects[1].contains("eingelöst"));
    assert!(subjects[2].contains("Schlüssel registriert"));
    // Die Mails gehen an die zuletzt bestaetigte Zustelladresse und enthalten kein Token.
    for m in &all[1..] {
        assert_eq!(m.to, "Zebra.Owner+shop@example.org");
        assert!(!m.body.contains("swba1."));
    }
    assert!(all[1].body.contains("durch Sie"));
    let page = web.get("/account", Some(&cookie)).await.body;
    for text in [
        "Enrollment-Token ausgestellt",
        "Enrollment-Token eingelöst",
        "Master-Schlüssel registriert",
    ] {
        assert!(page.contains(text), "{text}");
    }
    assert!(page.contains("<td>ja</td>"), "the key shows as connected");

    // Ein vom Admin ausgestelltes Token benachrichtigt den Inhaber ebenfalls.
    w.a.state
        .access_issue_token(&admin(), &account_id)
        .await
        .unwrap();
    let all = mails(w.a.p(), 5).await;
    assert!(all[4].subject.contains("Token ausgestellt"));
    assert!(all[4].body.contains("durch einen Administrator"));

    // Offene Tokens ungueltig machen (Formular).
    let csrf = csrf_of(&page);
    let r = web
        .post(
            "/account/tokens/invalidate",
            &[("csrf", &csrf)],
            Some(&cookie),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.body.contains("1 offene(s) Token(s) ungültig gemacht."),
        "{}",
        r.body
    );
    assert_eq!(
        w.a.store
            .count_open_access_tokens(&account_id, now_ms())
            .await
            .unwrap(),
        0
    );

    // Schluessel widerrufen: Sperrliste und Verbindung.
    let key =
        w.a.store
            .list_access_keys(&account_id)
            .await
            .unwrap()
            .remove(0);
    let key_hex: String = key.key_id.iter().map(|b| format!("{b:02x}")).collect();
    let r = web
        .post(
            "/account/keys/revoke",
            &[("csrf", &csrf), ("key_id", &key_hex)],
            Some(&cookie),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(w
        .a
        .store
        .is_revoked(RevocationKind::KeyId, &key.key_id)
        .await
        .unwrap());
    wait_until("small master disconnected", || async {
        !w.a.state.peers.is_connected(&id)
    })
    .await;
    // Ein fremder oder unbekannter Schluessel wird abgelehnt.
    let r = web
        .post(
            "/account/keys/revoke",
            &[("csrf", &csrf), ("key_id", &"00".repeat(32))],
            Some(&cookie),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);

    // Audit: Registrierung, Login, Token, Invalidierung, Widerruf (ohne Adresse, ohne Token).
    for action in [
        "access.portal_registered",
        "access.portal_login",
        "access.token_issued",
        "access.tokens_invalidated",
        "access.key_revoked",
    ] {
        assert!(!audit(&w.a, action).await.is_empty(), "{action}");
    }
    drop(w.c);
}

#[tokio::test]
async fn new_and_known_addresses_get_the_same_answer() {
    let n = solo(portal()).await;
    let web = Web::new(n.p());
    let fresh = web
        .post("/login", &[("email", "fresh@example.org")], None)
        .await;
    // Bekannt: Account anlegen, dann erneut anfordern.
    sign_in(&n, &web, "known@example.org").await;
    let known = web
        .post("/login", &[("email", "known@example.org")], None)
        .await;
    assert_eq!(fresh.status, StatusCode::OK);
    assert_eq!(fresh.status, known.status);
    assert_eq!(fresh.body, known.body, "no account enumeration");
    // Auch gesperrte Adressen: gleiche Antwort UND gleicher Weg (auch hier geht eine Mail
    // raus, der Link ist beim Bestaetigen wirkungslos), damit kein Zeitunterschied den
    // Sperrstatus verraet.
    let id = n
        .state
        .access_create_account(&admin(), Some("banned@example.org"), false)
        .await
        .unwrap()
        .account_id;
    n.state.access_remove(&admin(), &id, true).await.unwrap();
    let before = n.p().mailer.sent().len();
    let banned = web
        .post("/login", &[("email", "banned@example.org")], None)
        .await;
    assert_eq!(banned.body, fresh.body);
    mails(n.p(), before + 1).await;
    assert!(
        audit(&n, "access.portal_banned_attempt").await.is_empty(),
        "the ban is not looked at when the link is requested"
    );
}

#[tokio::test]
async fn the_link_is_inert_on_get_single_use_and_expires() {
    let clock = Arc::new(ManualClock::new(now_ms()));
    let n = solo(PortalOpts {
        clock: Some(clock.clone()),
        ..portal()
    })
    .await;
    let web = Web::new(n.p());
    web.post("/login", &[("email", "link@example.org")], None)
        .await;
    let mail = mails(n.p(), 1).await.remove(0);
    assert!(mail.body.contains(&format!("{}/confirm?t=", n.p().url)));
    assert!(mail.body.contains("15 Minuten"));
    let token = link_token(&mail);
    // GET (Mail-Scanner) loest nichts aus und verbraucht nichts.
    for _ in 0..3 {
        let r = web.get(&format!("/confirm?t={token}"), None).await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(r
            .body
            .contains("<form method=\"post\" action=\"/confirm\">"));
        assert!(r.headers.get("set-cookie").is_none());
    }
    assert!(accounts(&n).await.is_empty(), "GET created no account");
    // Eine kaputte Form wird abgelehnt, ohne die Datenbank zu fragen.
    assert_eq!(
        web.get("/confirm?t=zzz", None).await.status,
        StatusCode::BAD_REQUEST
    );
    // POST: einmalig.
    let ok = web.post("/confirm", &[("t", &token)], None).await;
    assert_eq!(ok.status, StatusCode::SEE_OTHER);
    assert_eq!(accounts(&n).await.len(), 1);
    let again = web.post("/confirm", &[("t", &token)], None).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert!(again.body.contains("ungültig, abgelaufen oder"));
    // Abgelaufen: 15 Minuten + 1 s.
    web.post("/login", &[("email", "link@example.org")], None)
        .await;
    let mail = mails(n.p(), 2).await.remove(1);
    clock.set(now_ms() + 15 * 60 * 1000 + 1_000);
    let r = web
        .post("/confirm", &[("t", &link_token(&mail))], None)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // P-03: ein weiterer Link derselben Adresse verdraengt den alten NICHT (ein Dritter
    // koennte sonst mit Anfragen das Anmelden der fremden Adresse verhindern).
    web.post("/login", &[("email", "link@example.org")], None)
        .await;
    web.post("/login", &[("email", "link@example.org")], None)
        .await;
    let all = mails(n.p(), 4).await;
    let (old, new) = (link_token(&all[2]), link_token(&all[3]));
    assert_eq!(
        web.post("/confirm", &[("t", &old)], None).await.status,
        StatusCode::SEE_OTHER,
        "the older link stays valid until it expires"
    );
    assert_eq!(
        web.post("/confirm", &[("t", &new)], None).await.status,
        StatusCode::SEE_OTHER
    );
}

/// P-03: je Adresse bleiben hoechstens drei offene Links, der aelteste weicht.
#[tokio::test]
async fn at_most_three_links_stay_open_per_address_and_the_oldest_gives_way() {
    let n = solo(portal()).await;
    let web = Web::new(n.p());
    let mut tokens = Vec::new();
    for _ in 0..5 {
        tokens.push(request_link(&n, &web, "many@example.org", None).await);
    }
    for (i, t) in tokens.iter().enumerate() {
        let r = web.post("/confirm", &[("t", t)], None).await;
        let expected = if i < 2 {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::SEE_OTHER
        };
        assert_eq!(r.status, expected, "link {i}");
    }
}

/// P-06: eine volle Link-Tabelle blockiert die Anmeldung nicht; abgelaufene Links gehen
/// zuerst, dann weichen die aeltesten.
#[tokio::test]
async fn a_full_link_table_evicts_expired_then_oldest_links_instead_of_blocking() {
    use swarmblock_master::store::PortalLink;
    // Die Uhr des Portals steht still bei 0: die Wartung (`prune_portal_links(now)`) loescht
    // damit keine der Zeilen unter dem Test weg; "abgelaufen" entscheidet nur der Store.
    let n = solo(PortalOpts {
        clock: Some(Arc::new(ManualClock::new(0))),
        ..portal()
    })
    .await;
    let link = |i: u8, email: u8, created: i64, expires: i64| PortalLink {
        token_hash: [i; 32],
        email_hash: [email; 32],
        email_sealed: vec![1, 2, 3],
        created_at: created,
        expires_at: expires,
    };
    let store = &n.store;
    // Tabelle mit Grenze 3: zwei abgelaufene, ein gueltiger.
    assert_eq!(
        store
            .put_portal_link(&link(1, 1, 1, 10), 3, 3)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .put_portal_link(&link(2, 2, 2, 11), 3, 3)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .put_portal_link(&link(3, 3, 3, 10_000), 3, 3)
            .await
            .unwrap(),
        0
    );
    // Voll: die abgelaufenen weichen, kein gueltiger Link wird verdraengt.
    assert_eq!(
        store
            .put_portal_link(&link(4, 4, 100, 10_000), 3, 3)
            .await
            .unwrap(),
        0
    );
    assert!(store
        .take_portal_link(&[3; 32], 100)
        .await
        .unwrap()
        .is_some());
    assert!(store
        .take_portal_link(&[4; 32], 100)
        .await
        .unwrap()
        .is_some());
    // Voll mit lauter gueltigen Links: der aelteste weicht, der neue wird angelegt.
    for i in 10..13u8 {
        store
            .put_portal_link(&link(i, i, i64::from(i), 10_000), 3, 3)
            .await
            .unwrap();
    }
    let evicted = store
        .put_portal_link(&link(20, 20, 200, 10_000), 3, 3)
        .await
        .unwrap();
    assert_eq!(evicted, 1);
    assert!(store
        .take_portal_link(&[10; 32], 300)
        .await
        .unwrap()
        .is_none());
    assert!(store
        .take_portal_link(&[20; 32], 300)
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn banned_identities_cannot_register_and_the_hint_is_only_in_the_audit() {
    let n = solo(portal()).await;
    let web = Web::new(n.p());
    let id = n
        .state
        .access_create_account(&admin(), Some("Evil+x@Example.org"), false)
        .await
        .unwrap()
        .account_id;
    n.state.access_remove(&admin(), &id, true).await.unwrap();
    let before = n.p().mailer.sent().len();
    let r = web
        .post("/login", &[("email", "evil@example.org")], None)
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.body.to_lowercase().contains("gesperrt") && !r.body.contains("ban"));
    // Gleicher Weg wie bei jeder Adresse: die Mail geht raus, der Link ist wirkungslos.
    let mail = mails(n.p(), before + 1).await.pop().unwrap();
    assert!(audit(&n, "access.portal_banned_attempt").await.is_empty());
    for _ in 0..3 {
        let r = web
            .post("/confirm", &[("t", &link_token(&mail))], None)
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
    }
    // Weitere Versuche derselben Identitaet werden im Audit gedrosselt (hoechstens einer je Stunde).
    for _ in 0..2 {
        let m = request_link(&n, &web, "evil@example.org", None).await;
        let r = web.post("/confirm", &[("t", &m)], None).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
    }
    let ev = audit(&n, "access.portal_banned_attempt").await;
    assert_eq!(ev.len(), 1, "throttled per identity");
    let before = n.p().mailer.sent().len();
    assert!(ev[0].details["hint"]
        .as_str()
        .unwrap()
        .contains("approve_banned"));
    assert!(!ev[0].target.clone().unwrap().contains('@'));

    // Ein Link, der vor der Sperre ausgestellt wurde, ist beim Bestaetigen wirkungslos.
    web.post("/login", &[("email", "late@example.org")], None)
        .await;
    let mail = mails(n.p(), before + 1).await.pop().unwrap();
    let late = n
        .state
        .access_create_account(&admin(), Some("late@example.org"), false)
        .await
        .unwrap()
        .account_id;
    n.state.access_remove(&admin(), &late, true).await.unwrap();
    let r = web
        .post("/confirm", &[("t", &link_token(&mail))], None)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.headers.get("set-cookie").is_none());
    assert_eq!(
        accounts(&n)
            .await
            .iter()
            .filter(|a| a.status != AccessStatus::Removed)
            .count(),
        0
    );
    // Mit Freigabe durch einen Admin ist die Anlage moeglich.
    n.state
        .access_create_account(&admin(), Some("evil@example.org"), true)
        .await
        .unwrap();
}

#[tokio::test]
async fn disposable_domains_and_their_subdomains_are_rejected() {
    let n = solo(PortalOpts {
        disposable: Some(
            "# Beispieldatei\nmailinator.example  # Kommentar\n\n*.wegwerf.test\n".into(),
        ),
        ..portal()
    })
    .await;
    let web = Web::new(n.p());
    for addr in [
        "a@mailinator.example",
        "a@sub.mailinator.example",
        "a@deep.sub.WEGWERF.test",
        "a@wegwerf.test.",
    ] {
        let r = web.post("/login", &[("email", addr)], None).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{addr}");
        assert!(r.body.contains("Wegwerf-Adressen"), "{addr}");
    }
    quiet_period().await;
    assert!(n.p().mailer.sent().is_empty());
    let ok = web
        .post("/login", &[("email", "a@notmailinator.example")], None)
        .await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(mails(n.p(), 1).await.len(), 1);
    // Fehlende Datei -> Startfehler; geaenderte Datei wird neu geladen.
    let cfg = PortalConfig {
        disposable_domains_file: Some("/nonexistent/swb-disposable".into()),
        ..n.cfg.access.portal.clone()
    };
    let queue = MailQueue::spawn(MemoryMailer::new(), 4, 0);
    assert!(PortalState::new(n.state.clone(), &cfg, queue).is_err());
    let file = n.p().dir.join("disposable.txt");
    let list = DisposableDomains::from_file(&file).unwrap();
    assert!(list.contains("x.mailinator.example") && !list.contains("other.example"));
    std::thread::sleep(Duration::from_millis(20));
    std::fs::write(
        &file,
        "other.example\nlonger-content-so-the-size-differs.test\n",
    )
    .unwrap();
    assert!(list.reload_if_changed());
    assert!(list.contains("a.other.example") && !list.contains("mailinator.example"));
}

#[tokio::test]
async fn variants_of_one_mailbox_map_to_one_account() {
    let n = solo(portal()).await;
    let web = Web::new(n.p());
    // Gmail: Punkte, Plus-Suffix, googlemail.com als Alias.
    sign_in(&n, &web, "A.l.i.c.e+one@Gmail.com").await;
    sign_in(&n, &web, "alice@googlemail.com").await;
    sign_in(&n, &web, "ＡＬＩＣＥ+x@gmail.com.").await;
    assert_eq!(accounts(&n).await.len(), 1);
    // Andere Anbieter: Punkte zaehlen; NFKC, IDNA und der Punkt der Domain nicht.
    sign_in(&n, &web, "bob@b\u{fc}cher.example").await;
    assert_eq!(accounts(&n).await.len(), 2);
    sign_in(&n, &web, "BOB+tag@xn--bcher-kva.example.").await;
    assert_eq!(accounts(&n).await.len(), 2);
    sign_in(&n, &web, "b.ob@xn--bcher-kva.example").await;
    assert_eq!(accounts(&n).await.len(), 3);
    // Dieselbe Identitaet ueber die Admin-API ist derselbe Account (gleiche Funktion).
    let err = n
        .state
        .access_create_account(&admin(), Some("a.lice@gmail.com"), false)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("already exists"), "{err}");
}

#[tokio::test]
async fn the_identity_hash_is_keyed_per_keystore() {
    let (a, b) = (
        solo(portal()).await,
        Node::start(
            "acc-b",
            Opts {
                access: true,
                portal: Some(portal()),
                ..plain()
            },
        )
        .await,
    );
    let h1 = a
        .state
        .access_identity_hash("alice@example.org")
        .await
        .unwrap();
    let h2 = b
        .state
        .access_identity_hash("alice@example.org")
        .await
        .unwrap();
    assert_ne!(
        h1, h2,
        "a leaked database does not give a dictionary of addresses"
    );
    assert_eq!(
        h1,
        a.state
            .access_identity_hash("alice@example.org")
            .await
            .unwrap()
    );
    // Das Klartext-Blake3 der Adresse ist nicht der gespeicherte Hash.
    assert_ne!(h1, *blake3::hash(b"alice@example.org").as_bytes());
    assert_ne!(
        h1,
        blake3::derive_key("swarmblock access login-identity v1", b"alice@example.org")
    );
}

#[tokio::test]
async fn rate_limits_apply_per_ip_address_and_domain_without_a_visible_difference() {
    // Je Adresse: 2 Links.
    let n = solo(PortalOpts {
        tune: Box::new(|p| p.link_address_per_hour = 2),
        ..portal()
    })
    .await;
    let web = Web::new(n.p());
    let mut bodies = Vec::new();
    for _ in 0..4 {
        let r = web
            .post("/login", &[("email", "same@example.org")], None)
            .await;
        assert_eq!(r.status, StatusCode::OK);
        bodies.push(r.body);
    }
    assert!(bodies.windows(2).all(|w| w[0] == w[1]), "neutral answers");
    quiet_period().await;
    assert_eq!(
        n.p().mailer.sent().len(),
        2,
        "no mail beyond the address limit"
    );
    // Andere Adresse derselben Domain/IP bleibt moeglich.
    web.post("/login", &[("email", "other@example.org")], None)
        .await;
    assert_eq!(mails(n.p(), 3).await.len(), 3);

    // Je Domain: nur Alarmschwelle (P-03), sie sperrt nie: alle Nutzer einer grossen Domain
    // bekommen ihren Link.
    let n = solo(PortalOpts {
        tune: Box::new(|p| p.link_domain_per_hour = 2),
        ..portal()
    })
    .await;
    let web = Web::new(n.p());
    for i in 0..4 {
        web.post("/login", &[("email", &format!("u{i}@example.org"))], None)
            .await;
    }
    web.post("/login", &[("email", "u@other.example")], None)
        .await;
    assert_eq!(mails(n.p(), 5).await.len(), 5, "nobody is blocked");
    assert!(
        logs().contains("sign-in links for one target domain exceed the alert threshold"),
        "the alert is logged"
    );

    // Je Client-Netz (IPv4 /24): zusaetzlich zum Limit je IP.
    let n = solo(PortalOpts {
        tune: Box::new(|p| p.link_net_per_hour = 2),
        ..portal()
    })
    .await;
    let web = Web::new(n.p());
    for i in 0..4 {
        web.post("/login", &[("email", &format!("n{i}@d{i}.example"))], None)
            .await;
    }
    quiet_period().await;
    assert_eq!(n.p().mailer.sent().len(), 2, "the /24 limit applies");

    // Je IP: 3 Links ueber verschiedene Adressen und Domains.
    let n = solo(PortalOpts {
        tune: Box::new(|p| p.link_ip_per_hour = 3),
        ..portal()
    })
    .await;
    let web = Web::new(n.p());
    for i in 0..6 {
        web.post("/login", &[("email", &format!("u@d{i}.example"))], None)
            .await;
    }
    quiet_period().await;
    assert_eq!(n.p().mailer.sent().len(), 3);

    // Token-Ausgabe je Account (die Community fehlt hier: das Limit greift vorher).
    let n = solo(PortalOpts {
        tune: Box::new(|p| p.token_account_per_hour = 2),
        ..portal()
    })
    .await;
    let web = Web::new(n.p());
    let (cookie, page) = sign_in(&n, &web, "tok@example.org").await;
    let csrf = csrf_of(&page);
    let mut bodies = Vec::new();
    for _ in 0..3 {
        let r = web
            .post("/account/token", &[("csrf", &csrf)], Some(&cookie))
            .await;
        bodies.push(r.body);
    }
    assert!(
        bodies[2].contains("Zu viele Tokens in kurzer Zeit"),
        "{}",
        bodies[2]
    );
    assert!(!bodies[1].contains("Zu viele Tokens in kurzer Zeit"));
}

/// Ein Client, der sein Limit je IP schon ueberschreitet, verbraucht das Adress-Limit einer
/// fremden Adresse nicht: sonst liesse sich jede Adresse von aussen sperren.
#[tokio::test]
async fn a_rate_limited_client_does_not_use_up_a_victim_addresses_budget() {
    let n = solo(PortalOpts {
        tune: Box::new(|p| {
            p.trusted_proxies = vec!["127.0.0.0/8".into()];
            p.link_ip_per_hour = 1;
            p.link_address_per_hour = 1;
        }),
        ..portal()
    })
    .await;
    let web = Web::new(n.p());
    async fn login_from(web: &Web, client_ip: &str, email: &str) -> Resp {
        let origin = web.base.clone();
        web.send(
            web.http
                .post(format!("{}/login", web.base))
                .header("origin", origin)
                .header("x-forwarded-for", client_ip)
                .form(&[("email", email)]),
        )
        .await
    }

    // Der Angreifer verbraucht sein Limit je IP mit einer eigenen Adresse ...
    let r = login_from(&web, "198.51.100.1", "own@example.org").await;
    assert_eq!(r.status, StatusCode::OK);
    // ... und fragt danach die Adresse des Opfers an: abgelehnt, aber neutral.
    let r = login_from(&web, "198.51.100.1", "victim@example.org").await;
    assert_eq!(r.status, StatusCode::OK);
    quiet_period().await;
    assert_eq!(
        n.p().mailer.sent().len(),
        1,
        "only the attacker's own link so far"
    );

    // Das Opfer fordert aus einem anderen Netz an: sein Link kommt an.
    let r = login_from(&web, "203.0.113.9", "victim@example.org").await;
    assert_eq!(r.status, StatusCode::OK);
    let sent = mails(n.p(), 2).await;
    assert!(
        sent.iter()
            .any(|m| m.to == "victim@example.org" && m.body.contains("/confirm?t=")),
        "the victim gets a sign-in link"
    );
}

#[tokio::test]
async fn csrf_origin_cookie_attributes_and_security_headers() {
    let n = solo(portal()).await;
    let web = Web::new(n.p());
    // Security-Header auf allen Seiten, auch auf Fehlern.
    for path in ["/", "/portal.css", "/does-not-exist", "/confirm?t=bad"] {
        let r = web.get(path, None).await;
        let h = |name: &str| r.headers.get(name).map(|v| v.to_str().unwrap().to_owned());
        assert_eq!(
            h("content-security-policy").as_deref(),
            Some("default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
            "{path}"
        );
        assert_eq!(h("x-content-type-options").as_deref(), Some("nosniff"));
        assert_eq!(h("referrer-policy").as_deref(), Some("no-referrer"));
        assert_eq!(h("x-frame-options").as_deref(), Some("DENY"));
        assert!(h("strict-transport-security").unwrap().contains("max-age="));
        assert!(h("cache-control").is_some());
    }
    let page = web.get("/", None).await;
    assert!(page.headers["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/html; charset=utf-8"));
    assert!(!page.body.contains("<script") && !page.body.contains("http://"));
    assert!(!page.body.contains("https://"), "no external resources");

    // Origin: fehlend oder fremd -> 403, ohne Wirkung.
    for origin in [None, Some("https://evil.example"), Some("null")] {
        let r = web
            .post_with_origin("/login", &[("email", "o@example.org")], None, origin)
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{origin:?}");
    }
    quiet_period().await;
    assert!(n.p().mailer.sent().is_empty());
    let r = web
        .http
        .post(format!("{}/login", web.base))
        .header("origin", &web.base)
        .header("sec-fetch-site", "cross-site")
        .form(&[("email", "o@example.org")])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // Cookie-Attribute.
    let (cookie, page) = sign_in(&n, &web, "cookie@example.org").await;
    let token = request_link(&n, &web, "cookie@example.org", None).await;
    let r = web.post("/confirm", &[("t", &token)], None).await;
    let sc = r.set_cookie();
    assert!(sc.starts_with("__Host-swb_portal="), "{sc}");
    for attr in [
        "HttpOnly",
        "Secure",
        "SameSite=Strict",
        "Path=/",
        "Max-Age=",
    ] {
        assert!(sc.contains(attr), "{attr} in {sc}");
    }
    assert!(!sc.contains("Domain"));
    let value = cookie.split_once('=').unwrap().1;
    assert!(value.len() >= 43, "256 bit session id");

    // CSRF: fehlendes oder falsches Token, fremder Origin, ohne Session.
    let csrf = csrf_of(&page);
    let action = "/account/tokens/invalidate";
    for bad in [None, Some("wrong")] {
        let form: Vec<(&str, &str)> = bad.map(|b| ("csrf", b)).into_iter().collect();
        let r = web.post(action, &form, Some(&cookie)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{bad:?}");
    }
    let r = web
        .post_with_origin(
            action,
            &[("csrf", &csrf)],
            Some(&cookie),
            Some("https://evil.example"),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = web.post(action, &[("csrf", &csrf)], None).await;
    assert_eq!(
        r.status,
        StatusCode::SEE_OTHER,
        "no session -> back to the start page"
    );
    assert_eq!(r.location(), Some("/"));
    let r = web.post(action, &[("csrf", &csrf)], Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::OK);
    // Ohne Session ist die Kontoseite nicht erreichbar.
    let r = web.get("/account", None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    // Logout beendet die Session serverseitig.
    let r = web.post("/logout", &[("csrf", &csrf)], Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.set_cookie().contains("Max-Age=0"));
    assert_eq!(
        web.get("/account", Some(&cookie)).await.status,
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn sessions_expire_when_idle_and_after_the_absolute_lifetime() {
    let clock = Arc::new(ManualClock::new(now_ms()));
    let n = solo(PortalOpts {
        clock: Some(clock.clone()),
        tune: Box::new(|p| {
            p.session_idle = Duration::from_secs(600);
            p.session_ttl = Duration::from_secs(1_800);
        }),
        ..portal()
    })
    .await;
    let web = Web::new(n.p());
    let (cookie, _) = sign_in(&n, &web, "idle@example.org").await;
    let t0 = now_ms();
    clock.set(t0 + 500_000);
    assert_eq!(
        web.get("/account", Some(&cookie)).await.status,
        StatusCode::OK
    );
    clock.set(t0 + 1_000_000);
    assert_eq!(
        web.get("/account", Some(&cookie)).await.status,
        StatusCode::OK
    );
    clock.set(t0 + 1_500_000);
    assert_eq!(
        web.get("/account", Some(&cookie)).await.status,
        StatusCode::OK
    );
    // Absolute Dauer (30 min) trotz Aktivitaet.
    clock.set(t0 + 1_900_000);
    assert_eq!(
        web.get("/account", Some(&cookie)).await.status,
        StatusCode::SEE_OTHER
    );
    // Leerlauf (10 min).
    let (cookie, _) = sign_in(&n, &web, "idle@example.org").await;
    clock.set(clock.now_millis() + 700_000);
    assert_eq!(
        web.get("/account", Some(&cookie)).await.status,
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn html_output_is_escaped() {
    let n = solo(portal()).await;
    let web = Web::new(n.p());
    for evil in [
        "<script>alert(1)</script>@example.org",
        "a\"><img src=x onerror=alert(1)>@example.org",
        "'><svg/onload=alert(1)>",
    ] {
        let r = web.post("/login", &[("email", evil)], None).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(
            !r.body.contains("<script>alert") && !r.body.contains("<img src=x"),
            "{}",
            r.body
        );
        assert!(!r.body.contains("<svg"), "{}", r.body);
        assert!(r.body.contains("&lt;") || r.body.contains("&quot;") || r.body.contains("&#39;"));
    }
    // Manipulierter Token im Link wird nie ungefiltert ausgegeben.
    let r = web.get("/confirm?t=%22%3E%3Cscript%3E", None).await;
    assert!(!r.body.contains("<script>"));
    // Auch die Kontoseite: alles Dynamische stammt aus escapten Quellen.
    let (_, page) = sign_in(&n, &web, "ok@example.org").await;
    assert!(!page.contains("<script"));
}

#[tokio::test]
async fn a_new_session_id_is_issued_at_login_and_chosen_ids_are_never_adopted() {
    let n = solo(portal()).await;
    let web = Web::new(n.p());
    let (first, _) = sign_in(&n, &web, "fix@example.org").await;
    // Der Angreifer kennt/waehlt einen Wert und schickt ihn beim Bestaetigen mit.
    for presented in ["__Host-swb_portal=attacker-chosen-value", first.as_str()] {
        let token = request_link(&n, &web, "fix@example.org", Some(presented)).await;
        let r = web
            .post("/confirm", &[("t", &token)], Some(presented))
            .await;
        let fresh = r.cookie().unwrap();
        assert_ne!(fresh, presented, "a fresh id, not the presented one");
        assert_eq!(
            web.get("/account", Some(&fresh)).await.status,
            StatusCode::OK
        );
        assert_eq!(
            web.get("/account", Some(presented)).await.status,
            StatusCode::SEE_OTHER,
            "the presented id does not give access"
        );
    }
}

#[tokio::test]
async fn a_suspended_account_can_sign_in_but_gets_no_token() {
    let w = base(portal()).await;
    let web = Web::new(w.a.p());
    let (cookie, page) = sign_in(&w.a, &web, "susp@example.org").await;
    let id = accounts(&w.a).await[0].account_id.clone();
    w.a.state.access_suspend(&admin(), &id).await.unwrap();
    // Login funktioniert weiter und zeigt den Hinweis.
    let (cookie2, page2) = sign_in(&w.a, &web, "susp@example.org").await;
    assert!(page2.contains("Ihr Account ist gesperrt"));
    assert!(!page2.contains("Neues Token ausstellen"));
    // P-12: die Session von vor der Sperre wurde mit der Sperre beendet.
    let old = web.get("/account", Some(&cookie)).await;
    assert_eq!(old.status, StatusCode::SEE_OTHER);
    assert_eq!(old.location(), Some("/"));
    let _ = &page;
    for (c, p) in [(&cookie2, &page2)] {
        let r = web
            .post("/account/token", &[("csrf", &csrf_of(p))], Some(c))
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT);
        assert!(r.body.contains("Ihr Account ist gesperrt"));
        assert!(!r.body.contains("swba1."));
    }
    assert_eq!(
        w.a.store
            .count_open_access_tokens(&id, now_ms())
            .await
            .unwrap(),
        0
    );
    // Nach der Freigabe geht es wieder.
    w.a.state.access_resume(&admin(), &id).await.unwrap();
    let r = web
        .post(
            "/account/token",
            &[("csrf", &csrf_of(&page2))],
            Some(&cookie2),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("swba1."));
    drop(w.c);
}

#[tokio::test]
async fn self_deletion_removes_everything_without_a_ban_and_withdraws_decisions() {
    // Ohne Wartezeit: dieser Test prueft die erneute Registrierung (die Wartezeit hat einen
    // eigenen Test).
    let w = base(PortalOpts {
        tune: Box::new(|p| p.reregister_cooldown = Duration::ZERO),
        ..portal()
    })
    .await;
    let web = Web::new(w.a.p());
    let (cookie, page) = sign_in(&w.a, &web, "gone@example.org").await;
    let id = accounts(&w.a).await[0].account_id.clone();
    w.a.store.set_access_account_trust(&id, 0.5).await.unwrap();
    let hash =
        w.a.state
            .access_identity_hash("gone@example.org")
            .await
            .unwrap();
    // Ein kleiner Master mit Beitrag.
    let t = web
        .post(
            "/account/token",
            &[("csrf", &csrf_of(&page))],
            Some(&cookie),
        )
        .await;
    let token: String = t.body[t.body.find("swba1.").unwrap()..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || ".-_".contains(*c))
        .collect();
    let sm = Node::start("sm-1", plain()).await;
    sm.state
        .join_community(&admin(), &token, join_params())
        .await
        .unwrap();
    let peer = sm.small_peer();
    wait_until("connected", || async {
        w.a.state.peers.is_connected(&peer) && sm.state.peers.is_connected("acc-a")
    })
    .await;
    let ip = [45, 67, 89, 90];
    sm.contribute(ip).await;
    wait_until("decision", || async {
        w.a.store
            .active_decisions("access", now_ms())
            .await
            .unwrap()
            .iter()
            .any(|d| d.target.as_ref().is_some_and(|t| t.addr == ip.to_vec()))
    })
    .await;
    let key = w.a.store.list_access_keys(&id).await.unwrap().remove(0);
    let page = web.get("/account", Some(&cookie)).await.body;
    let csrf = csrf_of(&page);

    // Die Bestaetigungsseite loest nichts aus; ohne Haken passiert nichts.
    let r = web.get("/account/delete", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("name=\"confirm\""));
    let r = web
        .post("/account/delete", &[("csrf", &csrf)], Some(&cookie))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(accounts(&w.a).await[0].status, AccessStatus::Active);

    let r = web
        .post(
            "/account/delete",
            &[("csrf", &csrf), ("confirm", "yes")],
            Some(&cookie),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.set_cookie().contains("Max-Age=0"));
    assert!(r.body.contains("gelöscht"));
    // Account: entfernt, Identitaet und Kontakt weg, KEIN Sperreintrag.
    let acc = w.a.store.get_access_account(&id).await.unwrap().unwrap();
    assert_eq!(acc.status, AccessStatus::Removed);
    assert!(acc.identity_hash.is_none() && acc.identity_masked.is_none());
    assert!(!w.a.store.is_access_banned(&hash, now_ms()).await.unwrap());
    assert!(w.a.store.get_access_contact(&id).await.unwrap().is_none());
    assert!(w
        .a
        .store
        .list_portal_events(&id, 50)
        .await
        .unwrap()
        .is_empty());
    // Schluessel und Zertifikate auf der Sperrliste, Verbindung getrennt, Decision zurueck.
    assert!(w
        .a
        .store
        .is_revoked(RevocationKind::KeyId, &key.key_id)
        .await
        .unwrap());
    let serial = key.cert_serial.clone().unwrap();
    assert!(w
        .a
        .store
        .is_revoked(RevocationKind::CertSerial, &serial)
        .await
        .unwrap());
    wait_until("disconnected", || async {
        !w.a.state.peers.is_connected(&peer)
    })
    .await;
    assert!(w
        .a
        .store
        .active_decisions("access", now_ms())
        .await
        .unwrap()
        .iter()
        .all(|d| !d.target.as_ref().is_some_and(|t| t.addr == ip.to_vec())));
    // Die Session ist weg; die Person kann sich spaeter neu registrieren.
    assert_eq!(
        web.get("/account", Some(&cookie)).await.status,
        StatusCode::SEE_OTHER
    );
    let (_, page) = sign_in(&w.a, &web, "gone@example.org").await;
    assert!(page.contains("Account angelegt"));
    let live: Vec<_> = accounts(&w.a)
        .await
        .into_iter()
        .filter(|a| a.status == AccessStatus::Active)
        .collect();
    assert_eq!(live.len(), 1);
    assert_ne!(live[0].account_id, id);
    assert!(!audit(&w.a, "access.account_self_deleted").await.is_empty());
    drop(w.c);
}

#[tokio::test]
async fn no_plaintext_address_in_audit_database_api_views_or_logs() {
    let w = base(portal()).await;
    let web = Web::new(w.a.p());
    let secret_email = "zebra.uniqueaddr+tag@example.org";
    let (cookie, page) = sign_in(&w.a, &web, secret_email).await;
    let t = web
        .post(
            "/account/token",
            &[("csrf", &csrf_of(&page))],
            Some(&cookie),
        )
        .await;
    let token: String = t.body[t.body.find("swba1.").unwrap()..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || ".-_".contains(*c))
        .collect();
    let sm = Node::start("sm-1", plain()).await;
    sm.state
        .join_community(&admin(), &token, join_params())
        .await
        .unwrap();
    let link_mail = w.a.p().mailer.sent().remove(0);
    let link = link_token(&link_mail);
    // Admin-Sicht: nur die Maske.
    let list = accounts(&w.a).await;
    assert_eq!(list[0].identity_masked.as_deref(), Some("z***@e***.org"));
    let admin_view = format!("{list:?}");
    // Audit, Datenbank (inkl. WAL), Admin-Sicht und Logs.
    let events =
        w.a.store
            .list_filtered(&AuditFilter::default(), 10_000, None)
            .await
            .unwrap();
    let audit_dump = format!("{events:?}");
    let db = std::fs::read(w.a.cfg.data_dir.join(DB_FILE_NAME)).unwrap();
    let wal =
        std::fs::read(w.a.cfg.data_dir.join(format!("{DB_FILE_NAME}-wal"))).unwrap_or_default();
    let contains =
        |hay: &[u8], needle: &str| hay.windows(needle.len()).any(|w| w == needle.as_bytes());
    let log = logs();
    assert!(
        log.contains("access portal") || log.len() > 100,
        "the log capture works"
    );
    for needle in ["zebra.uniqueaddr", "zebra", "uniqueaddr", "example.org"] {
        assert!(!audit_dump.contains(needle), "audit: {needle}");
        assert!(!admin_view.contains(needle), "admin view: {needle}");
        assert!(!contains(&db, needle), "db: {needle}");
        assert!(!contains(&wal, needle), "wal: {needle}");
        assert!(!log.contains(needle), "log: {needle}");
    }
    // Weder Tokens noch Link-Token noch Session-IDs stehen in Audit, Logs oder der Datenbank.
    let session = cookie.split_once('=').unwrap().1;
    for secret in [token.as_str(), link.as_str(), session] {
        assert!(!audit_dump.contains(secret) && !log.contains(secret));
        assert!(!contains(&db, secret) && !contains(&wal, secret));
    }
    drop(w.c);
}

#[tokio::test]
async fn admin_routes_are_not_reachable_through_the_portal_listener() {
    let n = solo(portal()).await;
    let web = Web::new(n.p());
    for path in [
        "/api/v1/health",
        "/api/v1/me",
        "/api/v1/access/accounts",
        "/api/v1/openapi.json",
        "/api/v1/session/login",
        "/metrics",
        "/healthz",
        "/index.html",
        "/assets/app.js",
    ] {
        let r = web.get(path, None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
        assert!(r.body.contains("Diese Seite gibt es nicht."), "{path}");
        assert!(!r.headers["content-type"].to_str().unwrap().contains("json"));
    }
    let r = web
        .post(
            "/api/v1/access/accounts",
            &[("login_identity", "x@example.org")],
            None,
        )
        .await;
    assert!(r.status == StatusCode::NOT_FOUND || r.status == StatusCode::METHOD_NOT_ALLOWED);
    assert!(accounts(&n).await.is_empty());
}

#[tokio::test]
async fn tls_prefers_the_pq_hybrid_with_a_classical_fallback_and_reloads_the_certificate() {
    let n = solo(portal()).await;
    let p = n.p();
    let connect = |cfg: tokio_rustls::rustls::ClientConfig| async move {
        let tcp = tokio::net::TcpStream::connect(p.addr).await.unwrap();
        tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
    };
    let pq = connect(client_config(&p.ca, false)).await.unwrap();
    assert_eq!(
        pq.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        tokio_rustls::rustls::NamedGroup::X25519MLKEM768
    );
    let classical = connect(client_config(&p.ca, true)).await.unwrap();
    assert_eq!(
        classical
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        tokio_rustls::rustls::NamedGroup::X25519
    );
    // Die strikten Listener (hier die Admin-TLS-Konfiguration) lehnen den Fallback weiter ab.
    let strict = swarmblock_master::api::admin_tls_config(&n.state.identity).unwrap();
    let mut conn = tokio_rustls::rustls::ServerConnection::new(strict).unwrap();
    let mut client = tokio_rustls::rustls::ClientConnection::new(
        Arc::new(client_config(n.state.identity.ca.cert_der(), true)),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut buf = Vec::new();
    client.write_tls(&mut buf).unwrap();
    conn.read_tls(&mut &buf[..]).unwrap();
    assert!(
        conn.process_new_packets().is_err(),
        "strict listeners keep refusing the fallback"
    );

    // Zertifikatsdateien werden bei Aenderung neu geladen (neue CA, neues Leaf).
    let old_leaf = p.certs.leaf_der();
    let seen = |conn: &tokio_rustls::client::TlsStream<tokio::net::TcpStream>| {
        conn.get_ref().1.peer_certificates().unwrap()[0]
            .as_ref()
            .to_vec()
    };
    assert_eq!(seen(&pq), old_leaf);
    std::thread::sleep(Duration::from_millis(20));
    let new_ca = write_web_pki(&p.dir, "portal");
    wait_until("certificate reloaded", || async {
        p.certs.leaf_der() != old_leaf
    })
    .await;
    // Neue Handshakes nutzen das neue Zertifikat; die alte CA vertraut ihm nicht mehr.
    assert!(connect(client_config(&p.ca, false)).await.is_err());
    let fresh = connect(client_config(&new_ca, false)).await.unwrap();
    assert_eq!(seen(&fresh), p.certs.leaf_der());
    // Ein kaputter Austausch (Schluessel passt nicht) behaelt das gueltige Zertifikat.
    let good = p.certs.leaf_der();
    let other = p.dir.join("other");
    std::fs::create_dir_all(&other).unwrap();
    write_web_pki(&other, "portal");
    std::fs::copy(other.join("portal.key"), p.dir.join("portal.key")).unwrap();
    quiet_period().await;
    assert_eq!(p.certs.leaf_der(), good);
    let web = Web::with_config(p, client_config(&new_ca, false));
    assert_eq!(web.get("/", None).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_failing_mail_relay_never_blocks_actions() {
    let w = base(portal()).await;
    let web = Web::new(w.a.p());
    let (cookie, page) = sign_in(&w.a, &web, "fail@example.org").await;
    w.a.p().mailer.set_failing(true);
    let r = web
        .post(
            "/account/token",
            &[("csrf", &csrf_of(&page))],
            Some(&cookie),
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "the token is issued even if the notification fails"
    );
    assert!(r.body.contains("swba1."));
    let r = web
        .post("/login", &[("email", "next@example.org")], None)
        .await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "neutral answer even if the mail cannot be sent"
    );
    quiet_period().await;
    assert!(
        !logs().contains("next@example.org"),
        "no address in the log"
    );
    drop(w.c);
}

async fn closed_within<R: tokio::io::AsyncRead + Unpin>(r: &mut R, wait: Duration) -> bool {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 64];
    match tokio::time::timeout(wait, r.read(&mut buf)).await {
        Ok(Ok(0) | Err(_)) => true,
        Ok(Ok(_)) | Err(_) => false,
    }
}

#[tokio::test]
async fn connections_per_ip_are_limited_and_idle_ones_are_closed() {
    let n = solo(portal()).await;
    // Das Limit je IP gilt auf dem Listener (hier ein eigener mit 2 Verbindungen).
    let p = n.p();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let opts = AdminListenerOptions {
        max_connections_per_ip: 2,
        idle_timeout: Duration::from_millis(400),
        header_read_timeout: Duration::from_millis(400),
        ..AdminListenerOptions::default()
    };
    let (ps, cs) = (p.state.clone(), p.certs.clone());
    tokio::spawn(async move {
        serve_portal_with(listener, ps, cs, opts, std::future::pending())
            .await
            .unwrap();
    });
    let a = tokio::net::TcpStream::connect(addr).await.unwrap();
    let b = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    assert!(
        closed_within(&mut c, Duration::from_secs(2)).await,
        "third connection refused"
    );
    drop((a, b));
    // Eine Verbindung ohne Anfrage wird nach dem Leerlauf-Timeout geschlossen.
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut conn = tokio_rustls::TlsConnector::from(Arc::new(client_config(&p.ca, false)))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    assert!(closed_within(&mut conn, Duration::from_secs(5)).await);
}

// ------------------------------------------------------------------ SMTP

/// Der SMTP-Dialog des Test-Servers. Liefert den Strom zurueck, wenn der Client `STARTTLS`
/// verlangt hat (der Aufrufer fuehrt dann den TLS-Handshake aus und setzt fort).
async fn smtp_dialog<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: S,
    captured: Arc<Mutex<Vec<String>>>,
    offer_starttls: bool,
    greet: bool,
) -> Option<S> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut r = BufReader::new(stream);
    if greet {
        let _ = r.get_mut().write_all(b"220 fake ESMTP\r\n").await;
    }
    let mut in_data = false;
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line).await.unwrap_or(0) == 0 {
            return None;
        }
        let l = line.trim_end().to_owned();
        captured.lock().unwrap().push(l.clone());
        if in_data {
            if l == "." {
                in_data = false;
                let _ = r.get_mut().write_all(b"250 queued\r\n").await;
            }
            continue;
        }
        let up = l.to_uppercase();
        let reply: &[u8] = if up.starts_with("EHLO") {
            if offer_starttls {
                b"250-fake\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n"
            } else {
                b"250-fake\r\n250 AUTH PLAIN LOGIN\r\n"
            }
        } else if up.starts_with("STARTTLS") {
            let _ = r.get_mut().write_all(b"220 go ahead\r\n").await;
            return Some(r.into_inner());
        } else if up.starts_with("AUTH") {
            b"235 ok\r\n"
        } else if up.starts_with("DATA") {
            in_data = true;
            b"354 go\r\n"
        } else if up.starts_with("QUIT") {
            let _ = r.get_mut().write_all(b"221 bye\r\n").await;
            return None;
        } else {
            b"250 ok\r\n"
        };
        let _ = r.get_mut().write_all(reply).await;
    }
}

/// Minimaler SMTP-Server (implizites TLS oder `STARTTLS`); liefert alle empfangenen Zeilen.
async fn fake_smtp(cert: &[u8], key: &[u8], starttls: bool) -> (u16, Arc<Mutex<Vec<String>>>) {
    let chain = swarmblock_core::tls::ReloadableChainCert::new(&[cert.to_vec()], key).unwrap();
    let acceptor =
        tokio_rustls::TlsAcceptor::from(swarmblock_core::tls::portal_server_config(chain).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let captured = lines.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, captured) = (acceptor.clone(), captured.clone());
            tokio::spawn(async move {
                if starttls {
                    if let Some(tcp) = smtp_dialog(tcp, captured.clone(), true, true).await {
                        if let Ok(tls) = acceptor.accept(tcp).await {
                            smtp_dialog(tls, captured, false, false).await;
                        }
                    }
                } else if let Ok(tls) = acceptor.accept(tcp).await {
                    smtp_dialog(tls, captured, false, true).await;
                }
            });
        }
    });
    (port, lines)
}

#[tokio::test]
async fn the_smtp_mailer_delivers_over_verified_tls_with_credentials() {
    let tmp = TempDir::new();
    let ca = CertificateAuthority::generate("smtp-test-ca").unwrap();
    let (cert, key) = ca
        .issue_server_cert(
            &Identity::Master {
                master_id: "relay".into(),
            },
            &["localhost".into()],
            &[],
            Duration::from_secs(3_600),
        )
        .unwrap();
    let (port, lines) = fake_smtp(&cert, &key, false).await;
    let (st_port, st_lines) = fake_smtp(&cert, &key, true).await;
    let ca_file = tmp.0.join("ca.pem");
    std::fs::write(&ca_file, pem("CERTIFICATE", ca.cert_der())).unwrap();
    let pw = tmp.0.join("smtp-password");
    write_secret(&pw, "s3cret-pass\n");
    let cfg = SmtpConfig {
        host: "localhost".into(),
        port,
        tls: SmtpTls::Implicit,
        username: Some("portal".into()),
        password_file: Some(pw.clone()),
        from: "swarmblock <noreply@localhost>".into(),
        ca_file: Some(ca_file.clone()),
        timeout: Duration::from_secs(10),
    };
    let mailer = SmtpMailer::new(&cfg).unwrap();
    let mail = Mail {
        to: "owner@example.org".into(),
        subject: "Test".into(),
        body: "Hallo\nzweite Zeile\n".into(),
    };
    mailer.send(&mail).await.unwrap();
    let got = lines.lock().unwrap().join("\n");
    assert!(got.contains("RCPT TO:<owner@example.org>"), "{got}");
    assert!(got.contains("MAIL FROM:<noreply@localhost>"), "{got}");
    assert!(got.contains("Subject: Test"), "{got}");
    use base64::Engine;
    let plain = base64::engine::general_purpose::STANDARD.encode(b"\0portal\0s3cret-pass");
    assert!(
        got.contains(&plain),
        "AUTH PLAIN with the password from the file"
    );

    // STARTTLS: der Server bietet es an, die Verbindung wird vor dem Passwort verschluesselt.
    let starttls = SmtpConfig {
        port: st_port,
        tls: SmtpTls::Starttls,
        ..cfg.clone()
    };
    SmtpMailer::new(&starttls)
        .unwrap()
        .send(&mail)
        .await
        .unwrap();
    let got = st_lines.lock().unwrap().clone();
    let at = |what: &str| {
        got.iter()
            .position(|l| l.contains(what))
            .unwrap_or(usize::MAX)
    };
    assert!(
        at("STARTTLS") < at("AUTH") && at("AUTH") < at("RCPT TO"),
        "{got:?}"
    );
    assert!(got
        .iter()
        .any(|l| l.contains("RCPT TO:<owner@example.org>")));
    // Ohne vertrauenswuerdiges Zertifikat wird auch bei STARTTLS nichts uebertragen.
    let untrusted = SmtpConfig {
        ca_file: None,
        ..starttls
    };
    let before = st_lines.lock().unwrap().len();
    assert!(SmtpMailer::new(&untrusted)
        .unwrap()
        .send(&mail)
        .await
        .is_err());
    assert!(
        !st_lines.lock().unwrap()[before..]
            .iter()
            .any(|l| l.contains("AUTH") || l.contains("RCPT")),
        "no credentials over an unverified channel"
    );

    // Die Zertifikatspruefung ist Pflicht: ohne passende CA scheitert der Versand.
    let strict = SmtpConfig {
        ca_file: None,
        ..cfg.clone()
    };
    let before = lines.lock().unwrap().len();
    assert!(SmtpMailer::new(&strict).unwrap().send(&mail).await.is_err());
    assert_eq!(
        lines.lock().unwrap().len(),
        before,
        "nothing was sent over the untrusted channel"
    );

    // Das Passwort liegt in einer Datei ohne Rechte fuer Gruppe/Andere.
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    assert!(SmtpMailer::new(&cfg).is_err());
    let link = tmp.0.join("link");
    std::os::unix::fs::symlink(&pw, &link).unwrap();
    write_secret(&pw, "x\n");
    assert!(SmtpMailer::new(&SmtpConfig {
        password_file: Some(link),
        ..cfg
    })
    .is_err());
}

#[tokio::test]
async fn an_admin_removal_ends_the_portal_session() {
    let n = solo(portal()).await;
    let web = Web::new(n.p());
    let (cookie, _) = sign_in(&n, &web, "removed@example.org").await;
    let id = accounts(&n).await[0].account_id.clone();
    n.state.access_remove(&admin(), &id, false).await.unwrap();
    let r = web.get("/account", Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), Some("/"));
    // P-12: die Session wurde mit der Entfernung beendet (nicht erst bei der naechsten Nutzung).
    assert_eq!(
        web.get("/account", Some(&cookie)).await.status,
        StatusCode::SEE_OTHER
    );
}

/// Die Migration 0014 macht alte (ungesalzene) Identitaets-Hashes unbrauchbar, kennzeichnet
/// die betroffenen Konten und schreibt einen Audit-Eintrag; sonst bleibt alles unberuehrt.
#[tokio::test]
async fn migration_0014_clears_legacy_identity_hashes_marks_accounts_and_audits_it() {
    use sqlx::migrate::Migrator;
    use sqlx::Row;
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let migrator = Migrator::new(std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/migrations/sqlite"
    )))
    .await
    .unwrap();
    // Zuerst nur die Migrationen bis 0013 (der Stand vor dem Portal).
    let mut before = Migrator::new(std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/migrations/sqlite"
    )))
    .await
    .unwrap();
    before.migrations = std::borrow::Cow::Owned(
        migrator
            .migrations
            .iter()
            .filter(|m| m.version <= 13)
            .cloned()
            .collect(),
    );
    before.run(&pool).await.unwrap();
    let old = blake3::derive_key("swarmblock access login-identity v1", b"alice@example.org");
    for (id, hash) in [("a-1", Some(old.to_vec())), ("a-2", None)] {
        sqlx::query(
            "INSERT INTO access_accounts (account_id, login_identity_hash, login_identity_masked, \
             trust, status, created_at) VALUES (?1, ?2, 'a***@e***.org', 0.1, 'active', 1)",
        )
        .bind(id)
        .bind(hash)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query("INSERT INTO access_bans (identity_hash, created_at, reason) VALUES (?1, 1, 'x')")
        .bind(old.to_vec())
        .execute(&pool)
        .await
        .unwrap();
    migrator.run(&pool).await.unwrap();
    let rows = sqlx::query(
        "SELECT account_id, login_identity_hash IS NULL AS no_hash, identity_hash_legacy AS legacy, \
         login_identity_masked AS masked FROM access_accounts ORDER BY account_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let got: Vec<(String, i64, i64)> = rows
        .iter()
        .map(|r| (r.get("account_id"), r.get("no_hash"), r.get("legacy")))
        .collect();
    assert_eq!(got, vec![("a-1".into(), 1, 1), ("a-2".into(), 1, 0)]);
    assert_eq!(rows[0].get::<String, _>("masked"), "a***@e***.org");
    let bans: i64 = sqlx::query("SELECT COUNT(*) AS n FROM access_bans")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(bans, 0);
    let ev = sqlx::query("SELECT actor, action, details_json FROM audit_events")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(ev.len(), 1);
    assert_eq!(
        ev[0].get::<String, _>("action"),
        "access.identity_hash_migrated"
    );
    let d: serde_json::Value =
        serde_json::from_str(&ev[0].get::<String, _>("details_json")).unwrap();
    assert_eq!(
        (d["accounts_cleared"].as_i64(), d["bans_removed"].as_i64()),
        (Some(1), Some(1))
    );
    // Eine leere Datenbank bekommt keinen Audit-Eintrag.
    let empty = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    migrator.run(&empty).await.unwrap();
    let n: i64 = sqlx::query("SELECT COUNT(*) AS n FROM audit_events")
        .fetch_one(&empty)
        .await
        .unwrap()
        .get("n");
    assert_eq!(n, 0);
}

// ------------------------------------------------------- Haertung (P-01 .. P-14)

/// P-01: ein gesperrter Account kann sich nicht selbst loeschen; nach der Selbstloeschung
/// gilt eine Wartezeit (kein Sperreintrag), danach ist die Registrierung normal.
#[tokio::test]
async fn suspended_accounts_cannot_delete_themselves_and_deleted_identities_wait() {
    let clock = Arc::new(ManualClock::new(now_ms()));
    let n = solo(PortalOpts {
        clock: Some(clock.clone()),
        tune: Box::new(|p| p.reregister_cooldown = Duration::from_secs(3_600)),
        ..portal()
    })
    .await;
    let web = Web::new(n.p());
    let (_, _) = sign_in(&n, &web, "wait@example.org").await;
    let id = accounts(&n).await[0].account_id.clone();
    n.state.access_suspend(&admin(), &id).await.unwrap();
    let (cookie, page) = sign_in(&n, &web, "wait@example.org").await;
    let r = web
        .post(
            "/account/delete",
            &[("csrf", &csrf_of(&page)), ("confirm", "yes")],
            Some(&cookie),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert!(r.body.contains("Betreiber"), "{}", r.body);
    assert_eq!(accounts(&n).await[0].status, AccessStatus::Suspended);
    assert!(n.state.access_self_delete(&id).await.is_err());
    assert!(audit(&n, "access.account_self_deleted").await.is_empty());

    // Nach der Freigabe kann der Inhaber loeschen.
    n.state.access_resume(&admin(), &id).await.unwrap();
    let page = web.get("/account", Some(&cookie)).await.body;
    let r = web
        .post(
            "/account/delete",
            &[("csrf", &csrf_of(&page)), ("confirm", "yes")],
            Some(&cookie),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let hash = n
        .state
        .access_identity_hash("wait@example.org")
        .await
        .unwrap();
    assert!(
        !n.store
            .is_access_banned(&hash, clock.now_millis())
            .await
            .unwrap(),
        "a cooldown is not a ban"
    );
    assert!(n
        .store
        .access_cooldown_until(&hash, clock.now_millis())
        .await
        .unwrap()
        .is_some());
    // Im Audit nur ein Hash-Praefix.
    let ev = audit(&n, "access.account_self_deleted").await;
    assert_eq!(ev.len(), 1);
    assert!(!ev[0].details.to_string().contains('@'));
    assert!(ev[0].details["identity_ref"].as_str().is_some());

    // Waehrend der Wartezeit: auch Varianten derselben Mailbox kommen nicht durch.
    for email in ["wait@example.org", "Wait+again@example.org"] {
        let token = request_link(&n, &web, email, None).await;
        let r = web.post("/confirm", &[("t", &token)], None).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{email}: {}", r.body);
        assert!(r.body.contains("Wartezeit"));
        assert!(r.headers.get("set-cookie").is_none());
    }
    assert!(accounts(&n)
        .await
        .iter()
        .all(|a| a.status == AccessStatus::Removed));

    // Nach Ablauf: normale Registrierung; der Eintrag wird aufgeraeumt.
    clock.advance(3_601_000);
    let (_, page) = sign_in(&n, &web, "wait@example.org").await;
    assert!(page.contains("Account angelegt"));
    assert_eq!(
        n.store
            .prune_access_cooldowns(clock.now_millis())
            .await
            .unwrap(),
        1
    );
}

/// P-02: ein kaputter `X-Forwarded-For` von einem vertrauten Proxy wird mit 400 abgelehnt,
/// bevor ein Limiter zaehlt (er verbrauchte sonst das Limit der Proxy-Adresse).
#[tokio::test]
async fn an_invalid_forwarded_for_is_rejected_before_any_limiter_counts() {
    let n = solo(PortalOpts {
        tune: Box::new(|p| {
            p.trusted_proxies = vec!["127.0.0.0/8".into()];
            p.request_ip_per_minute = 3;
        }),
        ..portal()
    })
    .await;
    let web = Web::new(n.p());
    for bad in ["garbage", "198.51.100.1, nope"] {
        for _ in 0..8 {
            let r = web
                .send(
                    web.http
                        .get(format!("{}/", web.base))
                        .header("x-forwarded-for", bad),
                )
                .await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}");
        }
    }
    // Die Proxy-Adresse selbst (ohne Header) ist nicht verbraucht.
    assert_eq!(web.get("/", None).await.status, StatusCode::OK);
    // Ein gueltiger Header wird weiter ausgewertet.
    let r = web
        .send(
            web.http
                .get(format!("{}/", web.base))
                .header("x-forwarded-for", "198.51.100.7"),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
}

/// P-09: `+tag` ist nur ein Alias, wenn `plus_insensitive` gilt (Standard).
#[tokio::test]
async fn the_plus_suffix_alias_is_configurable() {
    let n = solo(PortalOpts {
        tune: Box::new(|p| p.plus_insensitive = false),
        ..portal()
    })
    .await;
    let web = Web::new(n.p());
    sign_in(&n, &web, "tagged+one@example.org").await;
    sign_in(&n, &web, "tagged@example.org").await;
    assert_eq!(accounts(&n).await.len(), 2, "plus is significant when off");
    assert!(PortalConfig::default().plus_insensitive);
}

/// P-10: Kontaktadressen sind mit einem eigenen abgeleiteten Schluessel und AAD-Praefix
/// versiegelt, nicht mit dem Wurzelschluessel (TOTP-Kontext).
#[tokio::test]
async fn portal_data_is_sealed_with_a_dedicated_key_not_the_root_key() {
    use swarmblock_master::users::UserKey;
    let n = solo(portal()).await;
    let web = Web::new(n.p());
    sign_in(&n, &web, "sealed@example.org").await;
    let id = accounts(&n).await[0].account_id.clone();
    let sealed = n.store.get_access_contact(&id).await.unwrap().unwrap();
    let root = UserKey::load_or_create(&open_keystore(&n.cfg))
        .await
        .unwrap();
    assert!(
        root.open(&format!("portal-contact:{id}"), &sealed)
            .is_none(),
        "the root key does not open portal data"
    );
    // Benachrichtigungen funktionieren weiterhin (der Inhaber wird per Mail informiert).
    let before = n.p().mailer.sent().len();
    n.state
        .access_notify(&id, "key_registered", "admin", true)
        .await;
    let sent = mails(n.p(), before + 1).await;
    assert_eq!(sent.last().unwrap().to, "sealed@example.org");
}

/// P-11: Admin-Entfernung mit Sperre fuer Accounts ohne Hash (Altaccounts) per Adresse;
/// Identitaet nachtragen.
#[tokio::test]
async fn accounts_without_a_hash_can_be_banned_and_given_an_identity_by_an_admin() {
    let n = solo(portal()).await;
    let web = Web::new(n.p());
    let a = n
        .state
        .access_create_account(&admin(), None, false)
        .await
        .unwrap()
        .account_id;
    let err = n.state.access_remove(&admin(), &a, true).await.unwrap_err();
    assert!(err.to_string().contains("pass the login identity"), "{err}");
    // Die Adresse ist nur mit Sperre zulaessig.
    assert!(n
        .state
        .access_remove_with_identity(&admin(), &a, false, Some("x@example.org"))
        .await
        .is_err());
    assert!(n
        .state
        .access_remove_with_identity(&admin(), &a, true, Some("not an address"))
        .await
        .is_err());
    n.state
        .access_remove_with_identity(&admin(), &a, true, Some("Legacy+x@Example.org"))
        .await
        .unwrap();
    let hash = n
        .state
        .access_identity_hash("legacy@example.org")
        .await
        .unwrap();
    assert!(n.store.is_access_banned(&hash, now_ms()).await.unwrap());
    let ev = audit(&n, "access.account_removed").await;
    assert!(!ev[0].details.to_string().contains("legacy@"));

    // Nachtragen: danach findet der Portal-Login den Account.
    let b = n
        .state
        .access_create_account(&admin(), None, false)
        .await
        .unwrap()
        .account_id;
    let acc = n
        .state
        .access_set_identity(&admin(), &b, "Owner.B+x@example.org")
        .await
        .unwrap();
    assert!(acc.identity_hash.is_some() && !acc.identity_hash_legacy);
    assert_eq!(acc.identity_masked.as_deref(), Some("o***@e***.org"));
    assert!(n
        .state
        .access_set_identity(&admin(), &b, "again@example.org")
        .await
        .is_err());
    sign_in(&n, &web, "owner.b@example.org").await;
    assert_eq!(
        accounts(&n)
            .await
            .iter()
            .filter(|x| x.status == AccessStatus::Active)
            .count(),
        1,
        "the login found the account"
    );
    // Bei gesetztem Hash muss die Adresse passen.
    let err = n
        .state
        .access_remove_with_identity(&admin(), &b, true, Some("someone.else@example.org"))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("does not match"), "{err}");
}

/// P-12: Sessions enden bei Admin-Sperre; der Status wird bei jeder Nutzung geprueft.
#[tokio::test]
async fn sessions_end_on_admin_actions_and_the_account_status_is_checked_on_use() {
    let n = solo(portal()).await;
    let web = Web::new(n.p());
    let (cookie, page) = sign_in(&n, &web, "sess@example.org").await;
    let id = accounts(&n).await[0].account_id.clone();
    // Verpasste Abmeldung: der Account wird am Master vorbei entfernt.
    n.store
        .set_access_account_status(&id, AccessStatus::Removed, now_ms())
        .await
        .unwrap();
    let r = web
        .post(
            "/account/tokens/invalidate",
            &[("csrf", &csrf_of(&page))],
            Some(&cookie),
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), Some("/"));
    assert!(
        audit(&n, "access.tokens_invalidated").await.is_empty(),
        "no action ran for the removed account"
    );
    assert_eq!(
        web.get("/account", Some(&cookie)).await.status,
        StatusCode::SEE_OTHER
    );
}

/// P-12: Schluesselwiderruf durch einen Admin beendet die Session, der durch den Inhaber nicht.
#[tokio::test]
async fn an_admin_key_revocation_ends_the_session_but_the_owners_own_does_not() {
    let w = base(portal()).await;
    let web = Web::new(w.a.p());
    let (cookie, page) = sign_in(&w.a, &web, "keys@example.org").await;
    let id = accounts(&w.a).await[0].account_id.clone();
    let mut keys = Vec::new();
    let mut sms = Vec::new();
    for i in 0..2 {
        let page = web.get("/account", Some(&cookie)).await.body;
        let t = web
            .post(
                "/account/token",
                &[("csrf", &csrf_of(&page))],
                Some(&cookie),
            )
            .await;
        let token: String = t.body[t.body.find("swba1.").unwrap()..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || ".-_".contains(*c))
            .collect();
        let sm = Node::start(&format!("sm-k{i}"), plain()).await;
        sm.state
            .join_community(&admin(), &token, join_params())
            .await
            .unwrap();
        keys.push(hex_of(&sm.key_id()));
        sms.push(sm);
    }
    // Der Inhaber widerruft den ersten Schluessel: die Session bleibt.
    let r = web
        .post(
            "/account/keys/revoke",
            &[("csrf", &csrf_of(&page)), ("key_id", &keys[0])],
            Some(&cookie),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        web.get("/account", Some(&cookie)).await.status,
        StatusCode::OK
    );
    // Ein Admin widerruft den zweiten: die Session endet.
    let key2: [u8; 32] = sms[1].key_id();
    w.a.state
        .access_revoke_key(&admin(), &id, &key2)
        .await
        .unwrap();
    assert_eq!(
        web.get("/account", Some(&cookie)).await.status,
        StatusCode::SEE_OTHER
    );
    drop(w.c);
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// P-13: Eine FIFO als Wegwerf-Datei blockiert weder die Annahmeschleife noch die Wartung: sie
/// wird abgelehnt (die bisherige Liste bleibt), und nach dem Ersetzen durch eine regulaere
/// Datei laedt ein spaeterer Lauf sie.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hanging_reload_does_not_block_the_accept_loop() {
    let n = solo(PortalOpts {
        disposable: Some("mailinator.com\n".into()),
        ..portal()
    })
    .await;
    let web = Web::new(n.p());
    let rejected = |r: &Resp| r.status == StatusCode::BAD_REQUEST;
    assert!(rejected(
        &web.post("/login", &[("email", "a@mailinator.com")], None)
            .await
    ));
    let file = n.p().dir.join("disposable.txt");
    std::fs::remove_file(&file).unwrap();
    let ok = std::process::Command::new("mkfifo")
        .arg(&file)
        .status()
        .unwrap()
        .success();
    assert!(ok, "mkfifo");
    // Mehrere Wartungslaeufe (reload_interval = 200 ms) sehen die FIFO; nichts haengt.
    tokio::time::timeout(Duration::from_secs(20), async {
        tokio::time::sleep(Duration::from_millis(900)).await;
        for _ in 0..3 {
            assert_eq!(web.get("/", None).await.status, StatusCode::OK);
        }
        // Die bisherige Liste gilt weiter.
        assert!(rejected(
            &web.post("/login", &[("email", "a@mailinator.com")], None)
                .await
        ));
    })
    .await
    .expect("the portal must keep answering while the list is a FIFO");
    // FIFO weg, regulaere Datei zurueck: ein spaeterer Wartungslauf laedt sie (die Wartung
    // laeuft also weiter).
    std::fs::remove_file(&file).unwrap();
    std::fs::write(&file, "other.example\nsecond-entry-for-another-size.test\n").unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let r = web
                .post("/login", &[("email", "a@other.example")], None)
                .await;
            if rejected(&r) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("maintenance must reload the list once it is a regular file again");
}

/// P-14: Zeitueberschreitungen (408) tragen dieselben Sicherheits-Header; alle Antworten
/// tragen `Cross-Origin-Resource-Policy`.
#[tokio::test]
async fn timeout_responses_carry_the_security_headers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let n = solo(portal()).await;
    let web = Web::new(n.p());
    let r = web.get("/", None).await;
    assert_eq!(
        r.headers.get("cross-origin-resource-policy").unwrap(),
        "same-origin"
    );
    let app = swarmblock_master::access::portal::http::router_with_timeout(
        n.p().state.clone(),
        Duration::from_millis(300),
    );
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(l, app).await.unwrap();
    });
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    c.write_all(
        b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\n\
          Content-Length: 50\r\n\r\nemail=",
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        let mut chunk = [0u8; 4096];
        loop {
            match c.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(k) => {
                    buf.extend_from_slice(&chunk[..k]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
    })
    .await;
    let head = String::from_utf8_lossy(&buf).to_lowercase();
    assert!(head.starts_with("http/1.1 408"), "{head}");
    for h in [
        "content-security-policy:",
        "x-content-type-options: nosniff",
        "cross-origin-resource-policy: same-origin",
        "cross-origin-opener-policy: same-origin",
        "strict-transport-security: max-age=63072000\r\n",
        "x-frame-options: deny",
        "referrer-policy: no-referrer",
    ] {
        assert!(head.contains(h), "{h} missing in {head}");
    }
}

/// Die Migration 0015 verwirft unter dem alten Schluessel versiegelte Portal-Daten (P-10),
/// legt die Tabelle der Wartezeiten an (P-01) und schreibt einen Audit-Eintrag nur, wenn
/// etwas betroffen ist.
#[tokio::test]
async fn migration_0015_drops_old_sealed_data_audits_it_and_adds_the_cooldown_table() {
    use sqlx::migrate::Migrator;
    use sqlx::Row;
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations/sqlite");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let full = Migrator::new(std::path::Path::new(dir)).await.unwrap();
    let mut before = Migrator::new(std::path::Path::new(dir)).await.unwrap();
    before.migrations = std::borrow::Cow::Owned(
        full.migrations
            .iter()
            .filter(|m| m.version <= 14)
            .cloned()
            .collect(),
    );
    before.run(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO access_accounts (account_id, trust, status, created_at, contact_sealed) \
         VALUES ('a-1', 0.1, 'active', 1, x'0102')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO access_portal_links (token_hash, email_hash, email_sealed, created_at, \
         expires_at) VALUES (zeroblob(32), zeroblob(32), x'01', 1, 2)",
    )
    .execute(&pool)
    .await
    .unwrap();
    full.run(&pool).await.unwrap();
    let c: Option<Vec<u8>> = sqlx::query("SELECT contact_sealed FROM access_accounts")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("contact_sealed");
    assert!(c.is_none());
    let n: i64 = sqlx::query("SELECT COUNT(*) AS n FROM access_portal_links")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(n, 0);
    let d: String = sqlx::query(
        "SELECT details_json FROM audit_events WHERE action = 'access.portal_seal_key_migrated'",
    )
    .fetch_one(&pool)
    .await
    .unwrap()
    .get("details_json");
    let d: serde_json::Value = serde_json::from_str(&d).unwrap();
    assert_eq!(
        (d["contacts_cleared"].as_i64(), d["links_removed"].as_i64()),
        (Some(1), Some(1))
    );
    sqlx::query("SELECT COUNT(*) FROM access_reregister_cooldowns")
        .fetch_one(&pool)
        .await
        .unwrap();
}

/// Sperre und Selbstloeschung laufen gleichzeitig: hoechstens eine der beiden Aktionen
/// gelingt, und der gespeicherte Status gehoert zu genau dieser Aktion (kein Umgehen einer
/// Sperre durch Loeschen).
#[tokio::test]
async fn a_suspension_and_a_self_deletion_at_once_never_both_succeed() {
    let n = solo(portal()).await;
    let web = Web::new(n.p());
    let (_, _) = sign_in(&n, &web, "race@example.org").await;
    let id = accounts(&n).await[0].account_id.clone();
    let actor = admin();
    let (suspend, delete) = tokio::join!(
        n.state.access_suspend(&actor, &id),
        n.state.access_self_delete(&id),
    );
    let (suspend_ok, delete_ok) = (suspend.is_ok(), delete.is_ok());
    assert!(
        suspend_ok ^ delete_ok,
        "exactly one of suspend and self-deletion may succeed"
    );
    let expected = if suspend_ok {
        AccessStatus::Suspended
    } else {
        AccessStatus::Removed
    };
    assert_eq!(accounts(&n).await[0].status, expected);
}

#[tokio::test]
async fn new_registrations_share_only_half_of_the_sign_in_mail_budget_and_dropped_mails_leave_no_link(
) {
    // Stundenlimit 4: Registrierungen duerfen 2, bestehende Accounts das volle Limit nutzen.
    let n = solo(PortalOpts {
        tune: Box::new(|p| p.mail_per_hour = 4),
        ..portal()
    })
    .await;
    let web = Web::new(n.p());
    // Der bestehende Account entsteht per Registrierung (zaehlt zum Anteil fuer neue Adressen).
    sign_in(&n, &web, "known@example.org").await;
    let fresh1 = web
        .post("/login", &[("email", "fresh1@example.org")], None)
        .await;
    mails(n.p(), 2).await;
    // Der Anteil fuer Registrierungen ist aufgebraucht: die Mail entfaellt, die Antwort bleibt
    // neutral und es entsteht kein Link.
    let fresh2 = web
        .post("/login", &[("email", "fresh2@example.org")], None)
        .await;
    assert_eq!(fresh2.status, StatusCode::OK);
    assert_eq!(fresh2.body, fresh1.body, "neutral answer");
    quiet_period().await;
    assert_eq!(
        n.p().mailer.sent().len(),
        2,
        "no registration mail beyond half of the hourly limit"
    );
    let fresh2_hash = n
        .state
        .access_identity_hash("fresh2@example.org")
        .await
        .unwrap();
    assert_eq!(
        n.store.delete_portal_links(&fresh2_hash).await.unwrap(),
        0,
        "a dropped mail leaves no link row behind"
    );
    // Bestehende Accounts nutzen den restlichen Teil des Limits (insgesamt 4 Mails).
    let known = web
        .post("/login", &[("email", "known@example.org")], None)
        .await;
    assert_eq!(known.status, StatusCode::OK);
    web.post("/login", &[("email", "known@example.org")], None)
        .await;
    mails(n.p(), 4).await;
    // Das Gesamtlimit ist danach erreicht: auch eine bekannte Adresse bekommt keine Mail mehr.
    let over = web
        .post("/login", &[("email", "known@example.org")], None)
        .await;
    assert_eq!(over.body, known.body, "neutral answer");
    quiet_period().await;
    assert_eq!(
        n.p().mailer.sent().len(),
        4,
        "the global limit still caps the total"
    );
    let known_hash = n
        .state
        .access_identity_hash("known@example.org")
        .await
        .unwrap();
    assert_eq!(
        n.store.delete_portal_links(&known_hash).await.unwrap(),
        2,
        "only the two accepted mails left link rows (the sign-in link was consumed)"
    );
}

/// Die Migration 0017 uebernimmt die OIDC-Hashes bestehender Sperreintraege in die neue
/// Zuordnungstabelle und entfernt die alte Spalte. Danach wirken beide Sperren wie vorher,
/// und der OIDC-Hash bleibt gesperrt.
#[tokio::test]
async fn migration_0017_keeps_existing_bans_and_their_oidc_hashes_working() {
    use sqlx::migrate::Migrator;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use sqlx::Row;
    use swarmblock_master::store::{SqliteOptions, SqliteStore};
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations/sqlite");
    let path = std::env::temp_dir().join(format!(
        "swb-migration-0017-{}-{}.db",
        std::process::id(),
        now_ms()
    ));
    let full = Migrator::new(Path::new(dir)).await.unwrap();
    let mut before = Migrator::new(Path::new(dir)).await.unwrap();
    before.migrations = std::borrow::Cow::Owned(
        full.migrations
            .iter()
            .filter(|m| m.version <= 16)
            .cloned()
            .collect(),
    );
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true),
        )
        .await
        .unwrap();
    before.run(&pool).await.unwrap();
    // Zwei Bestandssperren: eine mit OIDC-Hash, eine ohne.
    for (identity, oidc) in [(vec![1u8; 32], Some(vec![2u8; 32])), (vec![3u8; 32], None)] {
        sqlx::query(
            "INSERT INTO access_bans (identity_hash, created_at, reason, oidc_identity_hash) \
             VALUES (?1, 1, 'abuse', ?2)",
        )
        .bind(identity)
        .bind(oidc)
        .execute(&pool)
        .await
        .unwrap();
    }
    pool.close().await;

    // Das Oeffnen des Stores fuehrt die restlichen Migrationen aus.
    let store = SqliteStore::open(&path, SqliteOptions::default())
        .await
        .unwrap();
    let now = now_ms();
    assert!(store.is_access_banned(&[1u8; 32], now).await.unwrap());
    assert!(store.is_access_banned(&[3u8; 32], now).await.unwrap());
    assert!(store.is_access_oidc_banned(&[2u8; 32], now).await.unwrap());
    assert!(!store.is_access_oidc_banned(&[4u8; 32], now).await.unwrap());

    let check = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(&path))
        .await
        .unwrap();
    let mapped: i64 = sqlx::query(
        "SELECT COUNT(*) AS n FROM access_ban_oidc WHERE ban_key = ?1 AND oidc_identity_hash = ?2",
    )
    .bind(vec![1u8; 32])
    .bind(vec![2u8; 32])
    .fetch_one(&check)
    .await
    .unwrap()
    .get("n");
    assert_eq!(mapped, 1);
    let all: i64 = sqlx::query("SELECT COUNT(*) AS n FROM access_ban_oidc")
        .fetch_one(&check)
        .await
        .unwrap()
        .get("n");
    assert_eq!(all, 1, "the ban without OIDC hash gets no mapping");
    let column: i64 = sqlx::query(
        "SELECT COUNT(*) AS n FROM pragma_table_info('access_bans') WHERE name = 'oidc_identity_hash'",
    )
    .fetch_one(&check)
    .await
    .unwrap()
    .get("n");
    assert_eq!(column, 0, "the old column is dropped");
    check.close().await;
    drop(store);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

/// Stimmt der gespeicherte Stand der E-Mail-Kanonisierung nicht, startet das Portal nicht.
/// Der Master laeuft weiter, und die Abweisung steht im Audit.
#[tokio::test]
async fn a_changed_canonical_email_state_keeps_the_portal_from_starting_and_is_audited() {
    use swarmblock_master::access::portal::portal_may_start;
    use swarmblock_master::store::StateStore;
    let n = solo(portal()).await;
    // Der erste Start speichert den aktuellen Stand und gibt das Portal frei.
    assert!(portal_may_start(&n.state).await);
    assert!(audit(&n, "access.portal_refused").await.is_empty());
    // Ein manipulierter gespeicherter Wert: das Portal startet nicht, die Abweisung wird auditiert.
    n.store
        .set_state("access.canonical_email", "v0:manipulated")
        .await
        .unwrap();
    assert!(!portal_may_start(&n.state).await);
    let refused = audit(&n, "access.portal_refused").await;
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].actor, "portal");
    assert_eq!(
        refused[0].details["reason"],
        "canonical_email_changed_or_unverified"
    );
    // Der Rest des Masters bleibt benutzbar.
    n.state
        .access_create_account(&admin(), None, false)
        .await
        .unwrap();
}
