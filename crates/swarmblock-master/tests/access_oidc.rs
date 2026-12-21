//! Integrationstests des OIDC-Logins am Access-Portal (Meilenstein 7c3b Teil 2, TECH_STACK 2.12,
//! 5.10, 6.7). Ein lokaler Fake-Anbieter (TLS mit Test-CA, JWKS mit ES256, Token-Endpunkt mit
//! PKCE-Pruefung) spricht per echtem HTTPS mit dem Portal; die Konten liegen in einer echten
//! SQLite-Datenbank.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use openidconnect::url::Url;
use reqwest::header::{HeaderMap, CONTENT_TYPE, COOKIE, ORIGIN, SET_COOKIE};
use reqwest::{redirect, Client, StatusCode};
use swarmblock_core::pki::{CertificateAuthority, Identity};
use swarmblock_master::access::portal::listener::{serve_portal_with, PortalCertFiles};
use swarmblock_master::access::portal::mail::{MailQueue, MemoryMailer};
use swarmblock_master::access::portal::PortalState;
use swarmblock_master::api::AdminListenerOptions;
use swarmblock_master::clock::{Clock, SystemClock};
use swarmblock_master::config::{
    MasterConfig, OidcProviderConfig, PortalConfig, SmtpConfig, SmtpTls,
};
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{AccessStore, AuditFilter, AuditLog, SqliteStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::rustls::crypto::aws_lc_rs::default_provider;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

/// Name des Pre-Session-Cookies (siehe `access::portal::oidc`).
const OIDC_COOKIE: &str = "__Host-swb_oidc";
const SESSION_COOKIE: &str = "__Host-swb_portal";
const CLIENT_ID: &str = "swb-test-client";
const CLIENT_SECRET: &str = "oidc-test-secret-value-never-log";
const PROVIDER: &str = "swb-test";

// ------------------------------------------------------------------ Hilfen

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("swb-oidc-{}", random_hex()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn random_hex() -> String {
    let mut r = [0u8; 8];
    aws_lc_rs::rand::fill(&mut r).unwrap();
    r.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_b64() -> String {
    let mut r = [0u8; 32];
    aws_lc_rs::rand::fill(&mut r).unwrap();
    URL_SAFE_NO_PAD.encode(r)
}

fn now_secs() -> i64 {
    swarmblock_master::util::now_millis() / 1_000
}

fn now_ms() -> i64 {
    swarmblock_master::util::now_millis()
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
    let b64 = STANDARD.encode(der);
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

/// Serverzertifikat des Portals (`localhost`) aus einer frischen Test-CA, als PEM-Dateien.
/// Liefert die CA (DER) fuer den Test-Client.
fn write_portal_cert(dir: &Path) -> Vec<u8> {
    let ca = CertificateAuthority::generate("portal-test-ca").unwrap();
    let (cert, key) = ca
        .issue_server_cert(
            &Identity::Master {
                master_id: "oidc-portal".into(),
            },
            &["localhost".into()],
            &[],
            Duration::from_secs(86_400),
        )
        .unwrap();
    std::fs::write(dir.join("portal.crt"), pem("CERTIFICATE", &cert)).unwrap();
    write_secret(&dir.join("portal.key"), &pem("PRIVATE KEY", &key));
    ca.cert_der().to_vec()
}

/// TLS-Client, der nur die Test-CA akzeptiert.
fn client_config(ca: &[u8]) -> tokio_rustls::rustls::ClientConfig {
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.to_vec())).unwrap();
    let mut c = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    c
}

// ------------------------------------------------------------ Fake-Anbieter

/// Welches Token der Anbieter als Naechstes ausstellt.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Token {
    /// Korrekt signiert (ES256), passende Nonce, gueltig.
    Good,
    /// Falsche Nonce.
    WrongNonce,
    /// Abgelaufen.
    Expired,
    /// `alg: none` ohne Signatur.
    AlgNone,
    /// HMAC mit dem Client-Secret (symmetrisch: darf nie akzeptiert werden).
    Hs256,
}

/// Wer sich am Anbieter anmeldet.
#[derive(Clone, Debug)]
struct Who {
    email: String,
    /// `None`: der Claim `email_verified` fehlt im Token.
    verified: Option<bool>,
    sub: String,
    token: Token,
}

fn who(email: &str, verified: bool, sub: &str) -> Who {
    Who {
        email: email.into(),
        verified: Some(verified),
        sub: sub.into(),
        token: Token::Good,
    }
}

/// Wie [`who`], aber ohne den Claim `email_verified` im ID-Token.
fn who_without_email_verified(email: &str, sub: &str) -> Who {
    Who {
        verified: None,
        ..who(email, false, sub)
    }
}

struct Issued {
    nonce: String,
    challenge: String,
}

struct IdpInner {
    issuer: String,
    key: EcdsaKeyPair,
    who: Mutex<Who>,
    codes: Mutex<HashMap<String, Issued>>,
    token_calls: AtomicUsize,
}

/// Lokaler Anbieter: Discovery, JWKS, Autorisierung (Weiterleitung mit Code), Token.
struct Idp {
    addr: SocketAddr,
    issuer: String,
    /// Vertrauensanker des Anbieters (DER), fuer das Portal.
    ca: Vec<u8>,
    inner: Arc<IdpInner>,
}

impl Idp {
    async fn start() -> Self {
        let ca = CertificateAuthority::generate("oidc-test-ca").unwrap();
        let (cert, key) = ca
            .issue_server_cert(
                &Identity::Master {
                    master_id: "oidc-idp".into(),
                },
                &["localhost".into()],
                &[],
                Duration::from_secs(86_400),
            )
            .unwrap();
        let doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .unwrap();
        let signing =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("https://localhost:{}", addr.port());
        let inner = Arc::new(IdpInner {
            issuer: issuer.clone(),
            key: signing,
            who: Mutex::new(who("ana@example.com", true, "sub-ana")),
            codes: Mutex::new(HashMap::new()),
            token_calls: AtomicUsize::new(0),
        });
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
        let serve_inner = inner.clone();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let (acc, inner) = (acceptor.clone(), serve_inner.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    if let Some((method, target, headers, body)) = read_request(&mut tls).await {
                        let out = route(&inner, &method, &target, &headers, &body);
                        let _ = tls.write_all(&out).await;
                    }
                    let _ = tls.shutdown().await;
                });
            }
        });
        Self {
            addr,
            issuer,
            ca: ca.cert_der().to_vec(),
            inner,
        }
    }

    fn set(&self, w: Who) {
        *self.inner.who.lock().unwrap() = w;
    }

    fn token_calls(&self) -> usize {
        self.inner.token_calls.load(Ordering::SeqCst)
    }
}

/// Minimaler HTTP/1.1-Leser (eine Anfrage je Verbindung).
async fn read_request<S: AsyncReadExt + Unpin>(
    s: &mut S,
) -> Option<(String, String, Vec<(String, String)>, Vec<u8>)> {
    let mut buf = Vec::new();
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let mut chunk = [0u8; 1024];
        let n = s.read(&mut chunk).await.ok()?;
        if n == 0 || buf.len() > 64 * 1024 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut start = lines.next()?.split(' ');
    let method = start.next()?.to_owned();
    let target = start.next()?.to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let mut chunk = [0u8; 1024];
        let n = s.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(len);
    Some((method, target, headers, body))
}

fn respond(status: &str, headers: &[(&str, String)], body: &str) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    out.push_str(body);
    out.into_bytes()
}

fn json_response(status: &str, value: &serde_json::Value) -> Vec<u8> {
    respond(
        status,
        &[("Content-Type", "application/json".into())],
        &value.to_string(),
    )
}

fn route(
    inner: &IdpInner,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    let url = Url::parse(&format!("https://localhost{target}")).unwrap();
    let issuer = &inner.issuer;
    match (method, url.path()) {
        ("GET", "/.well-known/openid-configuration") => json_response(
            "200 OK",
            &serde_json::json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/authorize"),
                "token_endpoint": format!("{issuer}/token"),
                "jwks_uri": format!("{issuer}/jwks"),
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["ES256"],
            }),
        ),
        ("GET", "/jwks") => {
            let public = inner.key.public_key();
            let raw = public.as_ref();
            json_response(
                "200 OK",
                &serde_json::json!({ "keys": [{
                    "kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig",
                    "x": URL_SAFE_NO_PAD.encode(&raw[1..33]),
                    "y": URL_SAFE_NO_PAD.encode(&raw[33..65]),
                }]}),
            )
        }
        ("GET", "/authorize") => {
            let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
            let code = random_b64();
            inner.codes.lock().unwrap().insert(
                code.clone(),
                Issued {
                    nonce: q.get("nonce").cloned().unwrap_or_default(),
                    challenge: q.get("code_challenge").cloned().unwrap_or_default(),
                },
            );
            let mut back = Url::parse(q.get("redirect_uri").map_or("", String::as_str)).unwrap();
            back.query_pairs_mut()
                .append_pair("code", &code)
                .append_pair("state", q.get("state").map_or("", String::as_str));
            respond("302 Found", &[("Location", back.to_string())], "")
        }
        ("POST", "/token") => {
            inner.token_calls.fetch_add(1, Ordering::SeqCst);
            let basic = format!(
                "Basic {}",
                STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
            );
            let auth = headers
                .iter()
                .find(|(k, _)| k == "authorization")
                .map(|(_, v)| v.as_str());
            if auth != Some(basic.as_str()) {
                return json_response(
                    "401 Unauthorized",
                    &serde_json::json!({ "error": "invalid_client" }),
                );
            }
            let form =
                Url::parse(&format!("https://x/?{}", String::from_utf8_lossy(body))).unwrap();
            let f: HashMap<String, String> = form.query_pairs().into_owned().collect();
            let issued = f
                .get("code")
                .and_then(|c| inner.codes.lock().unwrap().remove(c));
            let Some(issued) = issued else {
                return json_response(
                    "400 Bad Request",
                    &serde_json::json!({ "error": "invalid_grant" }),
                );
            };
            // PKCE: der Verifier muss zur Challenge der Autorisierung passen (S256).
            let verifier = f.get("code_verifier").cloned().unwrap_or_default();
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes());
            if URL_SAFE_NO_PAD.encode(digest.as_ref()) != issued.challenge {
                return json_response(
                    "400 Bad Request",
                    &serde_json::json!({ "error": "invalid_grant" }),
                );
            }
            let who = inner.who.lock().unwrap().clone();
            let id_token = id_token(inner, &who, &issued.nonce);
            json_response(
                "200 OK",
                &serde_json::json!({
                    "access_token": "at-test",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "id_token": id_token,
                }),
            )
        }
        _ => respond("404 Not Found", &[], ""),
    }
}

/// Stellt ein ID-Token aus, je nach `who.token` korrekt oder fehlerhaft.
fn id_token(inner: &IdpInner, who: &Who, nonce: &str) -> String {
    let now = now_secs();
    let exp = if who.token == Token::Expired {
        now - 3_600
    } else {
        now + 3_600
    };
    let nonce = if who.token == Token::WrongNonce {
        "not-the-nonce".to_owned()
    } else {
        nonce.to_owned()
    };
    let mut payload = serde_json::json!({
        "iss": inner.issuer,
        "sub": who.sub,
        "aud": CLIENT_ID,
        "exp": exp,
        "iat": now,
        "nonce": nonce,
        "email": who.email,
    });
    if let Some(verified) = who.verified {
        payload["email_verified"] = serde_json::json!(verified);
    }
    let p = URL_SAFE_NO_PAD.encode(payload.to_string());
    match who.token {
        Token::AlgNone => {
            let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#);
            format!("{h}.{p}.")
        }
        Token::Hs256 => {
            let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
            let msg = format!("{h}.{p}");
            let key = hmac::Key::new(hmac::HMAC_SHA256, CLIENT_SECRET.as_bytes());
            let sig = hmac::sign(&key, msg.as_bytes());
            format!("{msg}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
        }
        Token::Good | Token::WrongNonce | Token::Expired => {
            let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","kid":"k1","typ":"JWT"}"#);
            let msg = format!("{h}.{p}");
            let sig = inner
                .key
                .sign(&SystemRandom::new(), msg.as_bytes())
                .unwrap();
            format!("{msg}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
        }
    }
}

// ------------------------------------------------------------- Portal

struct Portal {
    addr: SocketAddr,
    url: String,
    /// Vertrauensanker des Portal-Zertifikats (DER) fuer Test-Clients.
    ca: Vec<u8>,
    store: Arc<SqliteStore>,
    state: Arc<PortalState>,
    mailer: Arc<MemoryMailer>,
    _tmp: TempDir,
}

/// Startet einen Access-Master mit Portal und den angegebenen OIDC-Anbietern
/// (`name`, Issuer-URL). `idp_ca` ist der Vertrauensanker der Anbieter.
async fn start_portal(
    providers: &[(&str, String)],
    idp_ca: Vec<u8>,
    tune: impl FnOnce(&mut PortalConfig),
) -> Portal {
    let all: Vec<(&str, String, &[&str])> = providers
        .iter()
        .map(|(name, issuer)| (*name, issuer.clone(), &["*"][..]))
        .collect();
    start_portal_with_domains(&all, idp_ca, tune).await
}

/// Wie [`start_portal`], mit je Anbieter erlaubten E-Mail-Domains (`allowed_email_domains`).
async fn start_portal_with_domains(
    providers: &[(&str, String, &[&str])],
    idp_ca: Vec<u8>,
    tune: impl FnOnce(&mut PortalConfig),
) -> Portal {
    let trusting: Vec<(&str, String, &[&str], bool)> = providers
        .iter()
        .map(|(name, issuer, domains)| (*name, issuer.clone(), *domains, false))
        .collect();
    start_portal_with_trust(&trusting, idp_ca, tune).await
}

/// Wie [`start_portal_with_domains`], zusätzlich mit `trust_unverified_email` je Anbieter.
async fn start_portal_with_trust(
    providers: &[(&str, String, &[&str], bool)],
    idp_ca: Vec<u8>,
    tune: impl FnOnce(&mut PortalConfig),
) -> Portal {
    init_logs();
    let tmp = TempDir::new();
    let dir = tmp.0.clone();
    let peer_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let enroll_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let portal_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = MasterConfig::for_tests("acc-oidc", dir.join("data"));
    cfg.peer.public_endpoint = Some(format!("127.0.0.1:{}", peer_l.local_addr().unwrap().port()));
    cfg.peer.tls_server_name = Some("localhost".into());
    cfg.enroll_public_endpoint = format!("127.0.0.1:{}", enroll_l.local_addr().unwrap().port());
    cfg.peer_listen = Some(peer_l.local_addr().unwrap());
    cfg.access.token_ttl_min = Duration::from_millis(100);
    cfg.access.enabled = true;
    cfg.access.data_endpoint = format!("127.0.0.1:{}", grpc_l.local_addr().unwrap().port());
    cfg.access.key_grace = Duration::from_millis(1);
    init(&cfg).await.unwrap();

    let ca = write_portal_cert(&dir);
    let url = format!(
        "https://localhost:{}",
        portal_l.local_addr().unwrap().port()
    );
    let oidc: Vec<OidcProviderConfig> = providers
        .iter()
        .map(|(name, issuer, domains, trust)| {
            let secret = dir.join(format!("secret-{name}"));
            write_secret(&secret, CLIENT_SECRET);
            OidcProviderConfig {
                name: (*name).to_owned(),
                issuer_url: issuer.clone(),
                client_id: CLIENT_ID.into(),
                client_secret_file: secret,
                scopes: vec!["openid".into(), "email".into()],
                allowed_email_domains: domains.iter().map(|d| (*d).to_owned()).collect(),
                trust_unverified_email: *trust,
                use_proxy: false,
            }
        })
        .collect();
    let disposable = dir.join("disposable.txt");
    std::fs::write(&disposable, "wegwerf.test\n").unwrap();
    cfg.access.portal = PortalConfig {
        enabled: true,
        listen: portal_l.local_addr().unwrap(),
        public_url: url.clone(),
        cert_file: Some(dir.join("portal.crt")),
        key_file: Some(dir.join("portal.key")),
        disposable_domains_file: Some(disposable),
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
        oidc,
        // Kein Limit soll die Tests stoeren, ausser sie pruefen es.
        link_ip_per_hour: 1_000,
        link_address_per_hour: 1_000,
        link_domain_per_hour: 1_000,
        link_net_per_hour: 1_000,
        mail_per_hour: 100_000,
        token_account_per_hour: 1_000,
        token_ip_per_hour: 1_000,
        request_ip_per_minute: 1_000_000,
        ..PortalConfig::default()
    };
    tune(&mut cfg.access.portal);

    let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
    let identity = Arc::new(
        MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
            .await
            .unwrap(),
    );
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let master = MasterState::new(store.clone(), identity, &cfg, clock).unwrap();
    let mailer = MemoryMailer::new();
    let queue = MailQueue::spawn(mailer.clone(), 64, cfg.access.portal.mail_per_hour);
    let extra: Vec<CertificateDer<'static>> = if idp_ca.is_empty() {
        Vec::new()
    } else {
        vec![CertificateDer::from(idp_ca)]
    };
    let state =
        PortalState::new_with_oidc_roots(master, &cfg.access.portal, queue, &extra).unwrap();
    let certs = PortalCertFiles::load(&dir.join("portal.crt"), &dir.join("portal.key")).unwrap();
    let addr = portal_l.local_addr().unwrap();
    let serve_state = state.clone();
    tokio::spawn(async move {
        serve_portal_with(
            portal_l,
            serve_state,
            certs,
            AdminListenerOptions::default(),
            std::future::pending(),
        )
        .await
        .unwrap();
    });
    Portal {
        addr,
        url,
        ca,
        store,
        state,
        mailer,
        _tmp: tmp,
    }
}

// ----------------------------------------------------------- HTTP-Hilfen

fn portal_client(p: &Portal) -> Client {
    Client::builder()
        .use_preconfigured_tls(client_config(&p.ca))
        .redirect(redirect::Policy::none())
        .resolve("localhost", p.addr)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

fn idp_client(idp: &Idp) -> Client {
    Client::builder()
        .use_preconfigured_tls(client_config(&idp.ca))
        .redirect(redirect::Policy::none())
        .resolve("localhost", idp.addr)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

/// Antwort einer Anfrage.
struct Got {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Got {
    fn location(&self) -> String {
        self.headers
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    }

    fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect()
    }

    /// Wert des Cookies `name` aus dem Set-Cookie (ohne Attribute).
    fn cookie_value(&self, name: &str) -> Option<String> {
        self.set_cookies().into_iter().find_map(|c| {
            let pair = c.split(';').next()?.to_owned();
            let (k, v) = pair.split_once('=')?;
            (k == name).then(|| v.to_owned())
        })
    }

    fn session_cookie(&self) -> Option<String> {
        self.cookie_value(SESSION_COOKIE).filter(|v| !v.is_empty())
    }
}

async fn get(c: &Client, url: &str, cookie: Option<&str>) -> Got {
    let mut rb = c.get(url);
    if let Some(cookie) = cookie {
        rb = rb.header(COOKIE, cookie);
    }
    let r = rb.send().await.unwrap();
    let (status, headers) = (r.status(), r.headers().clone());
    Got {
        status,
        headers,
        body: r.text().await.unwrap(),
    }
}

/// Wie [`get`], mit `X-Forwarded-For` (der Test-Proxy ist vertrauenswuerdig).
async fn get_via(c: &Client, url: &str, client_ip: &str) -> Got {
    let r = c
        .get(url)
        .header("x-forwarded-for", client_ip)
        .send()
        .await
        .unwrap();
    let (status, headers) = (r.status(), r.headers().clone());
    Got {
        status,
        headers,
        body: r.text().await.unwrap(),
    }
}

async fn post_form(p: &Portal, path: &str, pairs: &[(&str, &str)]) -> Got {
    let mut u = Url::parse("https://x/").unwrap();
    u.query_pairs_mut().extend_pairs(pairs.iter().copied());
    let body = u.query().unwrap_or_default().to_owned();
    let r = portal_client(p)
        .post(format!("{}{path}", p.url))
        .header(ORIGIN, p.url.as_str())
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .unwrap();
    let (status, headers) = (r.status(), r.headers().clone());
    Got {
        status,
        headers,
        body: r.text().await.unwrap(),
    }
}

/// Setzt einen Query-Parameter einer URL.
fn with_query(url: &str, key: &str, value: &str) -> String {
    let mut u = Url::parse(url).unwrap();
    let kept: Vec<(String, String)> = u
        .query_pairs()
        .filter(|(k, _)| k != key)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    u.query_pairs_mut()
        .clear()
        .extend_pairs(kept)
        .append_pair(key, value);
    u.to_string()
}

/// Startet den Login bei `name`: liefert das Bindungs-Cookie des Versuchs und die
/// Rueckruf-URL, die der Anbieter nach der Zustimmung schickt.
async fn begin(p: &Portal, idp: &Idp, name: &str) -> (String, String) {
    let start = get(
        &portal_client(p),
        &format!("{}/oidc/{name}/start", p.url),
        None,
    )
    .await;
    assert_eq!(start.status, StatusCode::SEE_OTHER, "start must redirect");
    let binding = start
        .cookie_value(OIDC_COOKIE)
        .expect("the start sets the pre-session cookie");
    let authorize = start.location();
    assert!(
        authorize.starts_with(&format!("{}/authorize?", idp.issuer)),
        "start redirects to the provider: {authorize}"
    );
    let at_idp = get(&idp_client(idp), &authorize, None).await;
    assert_eq!(at_idp.status, StatusCode::FOUND, "provider redirects back");
    (format!("{OIDC_COOKIE}={binding}"), at_idp.location())
}

/// Ein kompletter Login ueber den Anbieter; liefert die Antwort des Rueckrufs am Portal.
async fn oidc_login(p: &Portal, idp: &Idp, name: &str) -> Got {
    let (binding, callback) = begin(p, idp, name).await;
    get(&portal_client(p), &callback, Some(&binding)).await
}

/// Die Anmeldung scheitert neutral (kein Konto, keine Session).
fn assert_failed(r: &Got) {
    assert_eq!(
        r.status,
        StatusCode::BAD_REQUEST,
        "neutral failure: {}",
        r.body
    );
    assert!(r.session_cookie().is_none(), "no session on failure");
    assert!(r.body.contains("Anmeldung nicht möglich"));
}

async fn accounts(p: &Portal) -> Vec<swarmblock_master::store::AccessAccount> {
    p.store.list_access_accounts().await.unwrap()
}

/// Alle Audit-Ereignisse als Text (fuer Pruefungen auf Klartext).
async fn audit_text(p: &Portal) -> String {
    let events = p
        .store
        .list_filtered(&AuditFilter::default(), 1_000, None)
        .await
        .unwrap();
    events
        .iter()
        .map(|e| format!("{} {} {:?} {}", e.actor, e.action, e.target, e.details))
        .collect::<Vec<_>>()
        .join("\n")
}

async fn audit_rejections(p: &Portal, reason: &str) -> usize {
    let events = p
        .store
        .list_filtered(
            &AuditFilter {
                action: Some("access.oidc_rejected".into()),
                ..AuditFilter::default()
            },
            1_000,
            None,
        )
        .await
        .unwrap();
    events
        .iter()
        .filter(|e| e.details["reason"] == reason)
        .count()
}

// ------------------------------------------------------------------ Tests

#[tokio::test]
async fn a_verified_login_creates_one_account_and_the_next_login_lands_in_it() {
    let idp = Idp::start().await;
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |_| {}).await;

    let home = get(&portal_client(&p), &format!("{}/", p.url), None).await;
    assert!(
        home.body
            .contains(&format!("href=\"/oidc/{PROVIDER}/start\"")),
        "the login page offers the provider"
    );

    let first = oidc_login(&p, &idp, PROVIDER).await;
    assert_eq!(first.status, StatusCode::SEE_OTHER);
    assert_eq!(first.location(), "/account");
    let session = first.set_cookies();
    assert!(session
        .iter()
        .any(|c| c.starts_with(&format!("{SESSION_COOKIE}="))
            && c.contains("HttpOnly; Secure; SameSite=Strict")));
    assert!(
        session
            .iter()
            .any(|c| c.starts_with(&format!("{OIDC_COOKIE}=;")) && c.contains("Max-Age=0")),
        "the pre-session cookie is cleared"
    );
    assert_eq!(accounts(&p).await.len(), 1);

    let second = oidc_login(&p, &idp, PROVIDER).await;
    assert_eq!(second.status, StatusCode::SEE_OTHER);
    let all = accounts(&p).await;
    assert_eq!(all.len(), 1, "the second login lands in the same account");
    assert!(
        all[0].oidc_identity_hash.is_some(),
        "the OIDC identity is bound"
    );

    // Das Pre-Session-Cookie: nur Bindung, HttpOnly, Secure, Lax (Top-Level-Rueckkehr).
    let start = get(
        &portal_client(&p),
        &format!("{}/oidc/{PROVIDER}/start", p.url),
        None,
    )
    .await;
    let c = start
        .set_cookies()
        .into_iter()
        .find(|c| c.starts_with(&format!("{OIDC_COOKIE}=")))
        .unwrap();
    assert!(c.contains("HttpOnly; Secure; SameSite=Lax"), "{c}");
    assert!(c.contains("Max-Age=600"), "{c}");

    // Kein Klartext: weder Adresse noch Secret in Audit oder Log.
    assert!(!audit_text(&p).await.contains("ana@example.com"));
    assert!(
        !logs().contains(CLIENT_SECRET),
        "the client secret never reaches the logs"
    );
}

#[tokio::test]
async fn a_verified_address_with_an_email_link_account_logs_into_that_account() {
    let idp = Idp::start().await;
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |_| {}).await;

    // Registrierung per Anmelde-Link.
    let sent = post_form(&p, "/login", &[("email", "ana@example.com")]).await;
    assert_eq!(sent.status, StatusCode::OK);
    let mail = wait_for_mail(&p).await;
    let at = mail.body.find("/confirm?t=").unwrap() + "/confirm?t=".len();
    let token: String = mail.body[at..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let confirmed = post_form(&p, "/confirm", &[("t", token.as_str())]).await;
    assert_eq!(confirmed.status, StatusCode::SEE_OTHER);
    let before = accounts(&p).await;
    assert_eq!(before.len(), 1);
    assert!(before[0].oidc_identity_hash.is_none());

    // Derselbe Account per OIDC.
    let login = oidc_login(&p, &idp, PROVIDER).await;
    assert_eq!(login.status, StatusCode::SEE_OTHER);
    let after = accounts(&p).await;
    assert_eq!(after.len(), 1, "no second account");
    assert_eq!(after[0].account_id, before[0].account_id);
    assert!(
        after[0].oidc_identity_hash.is_some(),
        "the subject is bound afterwards"
    );
}

async fn wait_for_mail(p: &Portal) -> swarmblock_master::access::portal::mail::Mail {
    for _ in 0..500 {
        if let Some(m) = p.mailer.sent().last().cloned() {
            return m;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no sign-in mail was sent");
}

#[tokio::test]
async fn an_unverified_email_is_rejected_and_creates_nothing() {
    let idp = Idp::start().await;
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |_| {}).await;
    idp.set(who("ana@example.com", false, "sub-ana"));
    let r = oidc_login(&p, &idp, PROVIDER).await;
    assert_failed(&r);
    assert!(accounts(&p).await.is_empty());
    assert_eq!(audit_rejections(&p, "email_unverified").await, 1);
}

#[tokio::test]
async fn a_disposable_domain_is_rejected_for_oidc_too() {
    let idp = Idp::start().await;
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |_| {}).await;
    idp.set(who("kurz@wegwerf.test", true, "sub-kurz"));
    let r = oidc_login(&p, &idp, PROVIDER).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body.contains("Wegwerf-Adressen werden nicht akzeptiert"));
    assert!(accounts(&p).await.is_empty());
    assert_eq!(audit_rejections(&p, "disposable").await, 1);
}

#[tokio::test]
async fn a_banned_email_identity_blocks_the_oidc_login() {
    let idp = Idp::start().await;
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |_| {}).await;
    let hash = p
        .state
        .master
        .access_identity_hash("ana@example.com")
        .await
        .unwrap();
    p.store
        .add_access_ban(&hash, None, now_ms(), None, "test")
        .await
        .unwrap();
    let r = oidc_login(&p, &idp, PROVIDER).await;
    assert_failed(&r);
    assert!(accounts(&p).await.is_empty());
}

#[tokio::test]
async fn a_banned_provider_subject_blocks_the_login_even_with_another_address() {
    let idp = Idp::start().await;
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |_| {}).await;
    // Eine frueher entfernte Anmeldung: Sperreintrag mit dem Anbieter-Konto, anderer Adresse.
    let keys = p.state.master.access_keys().await.unwrap();
    let sub_hash = keys.oidc.hash(&format!("{}\n{}", idp.issuer, "sub-ben"));
    let old = p
        .state
        .master
        .access_identity_hash("alt@example.com")
        .await
        .unwrap();
    p.store
        .add_access_ban(&old, Some(&sub_hash), now_ms(), None, "test")
        .await
        .unwrap();
    idp.set(who("ben@example.com", true, "sub-ben"));
    let r = oidc_login(&p, &idp, PROVIDER).await;
    assert_failed(&r);
    assert!(
        accounts(&p).await.is_empty(),
        "no account for the new address"
    );
}

#[tokio::test]
async fn the_same_subject_with_another_address_is_rejected_without_a_second_account() {
    let idp = Idp::start().await;
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |_| {}).await;
    assert_eq!(
        oidc_login(&p, &idp, PROVIDER).await.status,
        StatusCode::SEE_OTHER
    );
    idp.set(who("bob@example.com", true, "sub-ana"));
    let r = oidc_login(&p, &idp, PROVIDER).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(
        r.body.contains("an eine andere Adresse gebunden"),
        "{}",
        r.body
    );
    assert!(r.session_cookie().is_none());
    assert_eq!(accounts(&p).await.len(), 1, "no second account");
    assert_eq!(audit_rejections(&p, "subject_bound_elsewhere").await, 1);
    assert!(!audit_text(&p).await.contains("bob@example.com"));
}

#[tokio::test]
async fn callback_protocol_errors_are_rejected() {
    let idp = Idp::start().await;
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |_| {}).await;
    let client = portal_client(&p);

    // Falscher state.
    let (binding, callback) = begin(&p, &idp, PROVIDER).await;
    let forged = with_query(&callback, "state", "forged-state");
    assert_failed(&get(&client, &forged, Some(&binding)).await);

    // Wiederverwendeter state (ein Versuch gilt einmal).
    let (binding, callback) = begin(&p, &idp, PROVIDER).await;
    assert_eq!(
        get(&client, &callback, Some(&binding)).await.status,
        StatusCode::SEE_OTHER
    );
    assert_failed(&get(&client, &callback, Some(&binding)).await);

    // Fehlendes Cookie.
    let (_binding, callback) = begin(&p, &idp, PROVIDER).await;
    assert_failed(&get(&client, &callback, None).await);

    // Cookie eines anderen Versuchs.
    let (binding_a, callback_a) = begin(&p, &idp, PROVIDER).await;
    let (binding_b, _callback_b) = begin(&p, &idp, PROVIDER).await;
    assert_ne!(binding_a, binding_b);
    assert_failed(&get(&client, &callback_a, Some(&binding_b)).await);

    // Der Anbieter meldet einen Abbruch.
    let abort = get(
        &client,
        &format!("{}/oidc/{PROVIDER}/callback?error=access_denied", p.url),
        None,
    )
    .await;
    assert_failed(&abort);

    assert_eq!(
        accounts(&p).await.len(),
        1,
        "only the first, successful callback created the account"
    );
    assert!(audit_rejections(&p, "state_unknown").await >= 2);
    assert!(audit_rejections(&p, "binding_missing").await >= 1);
    assert!(audit_rejections(&p, "binding_mismatch").await >= 1);
    assert!(audit_rejections(&p, "provider_error").await >= 1);
}

#[tokio::test]
async fn forged_or_unsafe_id_tokens_are_rejected_and_a_good_one_still_works() {
    let idp = Idp::start().await;
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |_| {}).await;
    for token in [
        Token::WrongNonce,
        Token::Expired,
        Token::AlgNone,
        Token::Hs256,
    ] {
        idp.set(Who {
            token,
            ..who("ana@example.com", true, "sub-ana")
        });
        let r = oidc_login(&p, &idp, PROVIDER).await;
        assert_failed(&r);
    }
    assert!(
        accounts(&p).await.is_empty(),
        "no account from a rejected token"
    );
    assert!(
        idp.token_calls() >= 4,
        "the provider was asked for every token"
    );

    idp.set(who("ana@example.com", true, "sub-ana"));
    assert_eq!(
        oidc_login(&p, &idp, PROVIDER).await.status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(accounts(&p).await.len(), 1);
}

#[tokio::test]
async fn an_unknown_provider_name_is_not_found() {
    let idp = Idp::start().await;
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |_| {}).await;
    let client = portal_client(&p);
    let start = get(&client, &format!("{}/oidc/nope/start", p.url), None).await;
    assert_eq!(start.status, StatusCode::NOT_FOUND);
    let cb = get(
        &client,
        &format!("{}/oidc/nope/callback?code=x&state=y", p.url),
        None,
    )
    .await;
    assert_eq!(cb.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_state_store_is_capped_and_refuses_new_attempts_when_full() {
    let idp = Idp::start().await;
    // Je Client-IP sind nur zehn offene Versuche erlaubt: die Versuche kommen von 1000 IPs.
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |c| {
        c.trusted_proxies = vec!["127.0.0.0/8".into()];
    })
    .await;
    let client = portal_client(&p);
    let start = format!("{}/oidc/{PROVIDER}/start", p.url);
    for i in 0..10_000 {
        let ip = format!("10.0.{}.{}", (i / 10) / 256, (i / 10) % 256);
        let r = get_via(&client, &start, &ip).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "attempt {i}");
    }
    let full = get_via(&client, &start, "10.0.99.99").await;
    assert_eq!(
        full.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "the 10001st attempt is refused"
    );
    assert!(full.session_cookie().is_none());
}

#[tokio::test]
async fn config_validation_rejects_http_issuers_and_duplicate_names() {
    let tmp = TempDir::new();
    let base = || {
        let mut cfg = MasterConfig::for_tests("v-oidc", tmp.0.join("data"));
        cfg.access.enabled = true;
        cfg.access.data_endpoint = "127.0.0.1:9443".into();
        cfg.peer_listen = Some("127.0.0.1:9444".parse().unwrap());
        cfg.access.portal = PortalConfig {
            enabled: true,
            public_url: "https://portal.example.org".into(),
            cert_file: Some(tmp.0.join("c.pem")),
            key_file: Some(tmp.0.join("k.pem")),
            smtp: Some(SmtpConfig {
                host: "smtp.example.org".into(),
                port: 587,
                tls: SmtpTls::Starttls,
                username: None,
                password_file: None,
                from: "noreply@example.org".into(),
                ca_file: None,
                timeout: Duration::from_secs(5),
            }),
            ..PortalConfig::default()
        };
        cfg
    };
    let provider = |name: &str, issuer: &str| OidcProviderConfig {
        name: name.into(),
        issuer_url: issuer.into(),
        client_id: CLIENT_ID.into(),
        client_secret_file: tmp.0.join("secret"),
        scopes: vec!["openid".into(), "email".into()],
        allowed_email_domains: vec!["*".into()],
        trust_unverified_email: false,
        use_proxy: false,
    };

    let mut ok = base();
    ok.access.portal.oidc = vec![
        provider("google", "https://accounts.google.com"),
        provider("keycloak-1", "https://sso.example.org/realms/main"),
    ];
    ok.validate().expect("valid providers are accepted");

    let mut http = base();
    http.access.portal.oidc = vec![provider("plain", "http://idp.example.org")];
    assert!(http.validate().is_err(), "an http issuer is rejected");

    let mut dup = base();
    dup.access.portal.oidc = vec![
        provider("same", "https://a.example.org"),
        provider("same", "https://b.example.org"),
    ];
    assert!(dup.validate().is_err(), "a duplicate name is rejected");

    let mut bad_name = base();
    bad_name.access.portal.oidc = vec![provider("Bad_Name", "https://a.example.org")];
    assert!(bad_name.validate().is_err(), "the name must be a slug");

    let mut no_openid = base();
    let mut scopes = provider("nope", "https://a.example.org");
    scopes.scopes = vec!["email".into()];
    no_openid.access.portal.oidc = vec![scopes];
    assert!(no_openid.validate().is_err(), "openid is required");
}

#[tokio::test]
async fn a_failing_discovery_keeps_the_provider_unavailable_and_the_portal_running() {
    let idp = Idp::start().await;
    // Ein Port ohne Anbieter: die Discovery schlaegt fehl (Startlauf ist kein Startfehler).
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = closed.local_addr().unwrap().port();
    drop(closed);
    let p = start_portal(
        &[(PROVIDER, format!("https://localhost:{dead_port}"))],
        idp.ca.clone(),
        |_| {},
    )
    .await;
    let client = portal_client(&p);
    let home = get(&client, &format!("{}/", p.url), None).await;
    assert_eq!(
        home.status,
        StatusCode::OK,
        "the portal still serves its pages"
    );
    let start = get(&client, &format!("{}/oidc/{PROVIDER}/start", p.url), None).await;
    assert_eq!(start.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(start.session_cookie().is_none());
}

#[tokio::test]
async fn no_provider_configured_means_no_oidc_button_and_no_oidc_routes() {
    let p = start_portal(&[], Vec::new(), |_| {}).await;
    let client = portal_client(&p);
    let home = get(&client, &format!("{}/", p.url), None).await;
    assert!(!home.body.contains("/oidc/"), "no provider, no button");
    let start = get(&client, &format!("{}/oidc/{PROVIDER}/start", p.url), None).await;
    assert_eq!(start.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_failed_callback_keeps_the_existing_portal_session() {
    let idp = Idp::start().await;
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |_| {}).await;
    let client = portal_client(&p);

    // Angemeldete Sitzung.
    let login = oidc_login(&p, &idp, PROVIDER).await;
    assert_eq!(login.status, StatusCode::SEE_OTHER);
    let session = login.session_cookie().expect("the login sets a session");
    let session_header = format!("{SESSION_COOKIE}={session}");
    let before = get(
        &client,
        &format!("{}/account", p.url),
        Some(&session_header),
    )
    .await;
    assert_eq!(before.status, StatusCode::OK, "the session works before");

    // Rueckruf mit falschem state, die alte Sitzung ist mitgesendet.
    let (binding, callback) = begin(&p, &idp, PROVIDER).await;
    let forged = with_query(&callback, "state", "forged-state");
    let cookies = format!("{session_header}; {binding}");
    assert_failed(&get(&client, &forged, Some(&cookies)).await);

    // Die alte Sitzung lebt weiter.
    let after = get(
        &client,
        &format!("{}/account", p.url),
        Some(&session_header),
    )
    .await;
    assert_eq!(
        after.status,
        StatusCode::OK,
        "a failed callback must not end the existing session"
    );
}

#[tokio::test]
async fn a_subject_in_cooldown_cannot_be_bound_to_another_account() {
    let idp = Idp::start().await;
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |_| {}).await;

    // OIDC-Konto mit Subject S und Adresse A.
    idp.set(who("ana@example.com", true, "sub-ana"));
    assert_eq!(
        oidc_login(&p, &idp, PROVIDER).await.status,
        StatusCode::SEE_OTHER
    );
    let first = accounts(&p).await;
    assert_eq!(first.len(), 1);
    let account_id = first[0].account_id.clone();

    // Der Inhaber loescht sein Konto: S geht in die Wartezeit.
    p.state
        .master
        .access_self_delete(&account_id)
        .await
        .unwrap();

    // Konto per Anmelde-Link fuer eine andere Adresse B.
    let sent = post_form(&p, "/login", &[("email", "bo@example.com")]).await;
    assert_eq!(sent.status, StatusCode::OK);
    let mail = wait_for_mail(&p).await;
    let at = mail.body.find("/confirm?t=").unwrap() + "/confirm?t=".len();
    let token: String = mail.body[at..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let confirmed = post_form(&p, "/confirm", &[("t", token.as_str())]).await;
    assert_eq!(confirmed.status, StatusCode::SEE_OTHER);
    let hash_b = p
        .state
        .master
        .access_identity_hash("bo@example.com")
        .await
        .unwrap();
    let b_account = accounts(&p)
        .await
        .into_iter()
        .find(|a| a.identity_hash == Some(hash_b))
        .expect("the email-link account for B exists");
    assert!(b_account.oidc_identity_hash.is_none());

    // OIDC mit S und Adresse B: abgelehnt, S wird nicht an das Konto von B gebunden.
    idp.set(who("bo@example.com", true, "sub-ana"));
    let r = oidc_login(&p, &idp, PROVIDER).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert!(r.body.contains("Wartezeit"), "{}", r.body);
    assert!(r.session_cookie().is_none());
    assert_eq!(audit_rejections(&p, "cooldown").await, 1);
    let b_after = accounts(&p)
        .await
        .into_iter()
        .find(|a| a.account_id == b_account.account_id)
        .expect("the account for B is still there");
    assert!(
        b_after.oidc_identity_hash.is_none(),
        "the subject in cooldown stays unbound"
    );
}

/// Lokaler Anbieter: die Discovery ist gueltig, aber durch ein Auffuellfeld knapp 2 MiB gross;
/// die JWKS ist klein. Ohne Groessenbegrenzung wuerde die Discovery also gelingen.
/// Liefert Port und Vertrauensanker (DER) fuer das Portal.
async fn oversized_discovery_server() -> (u16, Vec<u8>) {
    let ca = CertificateAuthority::generate("oidc-oversized-ca").unwrap();
    let (cert, key) = ca
        .issue_server_cert(
            &Identity::Master {
                master_id: "oidc-oversized".into(),
            },
            &["localhost".into()],
            &[],
            Duration::from_secs(86_400),
        )
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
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
    let issuer = format!("https://localhost:{port}");
    let discovery = serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "padding": "a".repeat(2 * 1024 * 1024),
    })
    .to_string();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acc = acceptor.clone();
            let discovery = discovery.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let Some((_, target, _, _)) = read_request(&mut tls).await else {
                    return;
                };
                let out = if target.contains("openid-configuration") {
                    respond(
                        "200 OK",
                        &[("Content-Type", "application/json".into())],
                        &discovery,
                    )
                } else {
                    respond(
                        "200 OK",
                        &[("Content-Type", "application/json".into())],
                        "{\"keys\":[]}",
                    )
                };
                let _ = tls.write_all(&out).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (port, ca.cert_der().to_vec())
}

#[tokio::test]
async fn an_oversized_provider_response_fails_discovery_and_the_portal_keeps_running() {
    let (port, ca) = oversized_discovery_server().await;
    let p = start_portal(
        &[(PROVIDER, format!("https://localhost:{port}"))],
        ca,
        |_| {},
    )
    .await;
    let client = portal_client(&p);
    let home = get(&client, &format!("{}/", p.url), None).await;
    assert_eq!(
        home.status,
        StatusCode::OK,
        "the portal still serves its pages"
    );
    let start = get(&client, &format!("{}/oidc/{PROVIDER}/start", p.url), None).await;
    assert_eq!(start.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(start.session_cookie().is_none());
}

#[tokio::test]
async fn a_self_delete_racing_an_oidc_bind_never_leaves_the_subject_unbanned() {
    let idp = Idp::start().await;
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |_| {}).await;

    // Konto per Anmelde-Link fuer ana@example.com (noch ohne Anbieter-Subject).
    let sent = post_form(&p, "/login", &[("email", "ana@example.com")]).await;
    assert_eq!(sent.status, StatusCode::OK);
    let mail = wait_for_mail(&p).await;
    let at = mail.body.find("/confirm?t=").unwrap() + "/confirm?t=".len();
    let token: String = mail.body[at..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let confirmed = post_form(&p, "/confirm", &[("t", token.as_str())]).await;
    assert_eq!(confirmed.status, StatusCode::SEE_OTHER);
    let before = accounts(&p).await;
    assert_eq!(before.len(), 1);
    let account_id = before[0].account_id.clone();

    // OIDC-Anmeldung mit verifizierter Adresse, neuem Subject, parallel zur Selbstloeschung.
    let keys = p.state.master.access_keys().await.unwrap();
    let sub_hash = keys
        .oidc
        .hash(&format!("{}\n{}", idp.issuer, "sub-ana-race"));
    idp.set(who("ana@example.com", true, "sub-ana-race"));
    let (login, removed) = tokio::join!(
        oidc_login(&p, &idp, PROVIDER),
        p.state.master.access_self_delete(&account_id)
    );
    removed.unwrap();

    // Invariante: Ist das Subject an das Konto gebunden, muss der Sperr-/Wartezeiteintrag
    // das Subject enthalten. Sonst darf die Anmeldung nicht gelungen sein.
    let now = now_ms();
    let row = p
        .store
        .get_access_account(&account_id)
        .await
        .unwrap()
        .expect("the removed account is still stored");
    let cooled = p
        .store
        .access_cooldown_until(&sub_hash, now)
        .await
        .unwrap()
        .is_some();
    if row.oidc_identity_hash == Some(sub_hash) {
        assert!(
            cooled || p.store.is_access_oidc_banned(&sub_hash, now).await.unwrap(),
            "a bound subject must be in cooldown or banned after the removal"
        );
    } else {
        assert!(
            login.session_cookie().is_none(),
            "no session without a bound subject: {}",
            login.body
        );
    }
}

#[tokio::test]
async fn new_oidc_accounts_from_one_ip_are_limited_but_logins_of_known_accounts_are_not() {
    let idp = Idp::start().await;
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |c| {
        c.link_ip_per_hour = 2;
    })
    .await;

    // Zwei neue Konten (je eigenes Subject und eigene Adresse) aus derselben Quelle.
    idp.set(who("ana@example.com", true, "sub-ana"));
    assert_eq!(
        oidc_login(&p, &idp, PROVIDER).await.status,
        StatusCode::SEE_OTHER
    );
    idp.set(who("bo@example.com", true, "sub-bo"));
    assert_eq!(
        oidc_login(&p, &idp, PROVIDER).await.status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(accounts(&p).await.len(), 2);

    // Das dritte neue Konto aus derselben Quelle ist abgelehnt; es entsteht nichts.
    idp.set(who("cy@example.com", true, "sub-cy"));
    let r = oidc_login(&p, &idp, PROVIDER).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.body);
    assert!(r.body.contains("Zu viele Versuche"), "{}", r.body);
    assert!(r.session_cookie().is_none());
    assert_eq!(audit_rejections(&p, "rate_limited").await, 1);
    assert_eq!(accounts(&p).await.len(), 2);

    // Ein bestehendes OIDC-Konto meldet sich aus derselben Quelle weiterhin an.
    idp.set(who("ana@example.com", true, "sub-ana"));
    let login = oidc_login(&p, &idp, PROVIDER).await;
    assert_eq!(login.status, StatusCode::SEE_OTHER, "{}", login.body);
    assert!(login.session_cookie().is_some());
    assert_eq!(accounts(&p).await.len(), 2);
}

#[tokio::test]
async fn a_domain_outside_the_provider_allowlist_is_rejected_and_creates_nothing() {
    let idp = Idp::start().await;
    let p = start_portal_with_domains(
        &[(PROVIDER, idp.issuer.clone(), &["example.com"])],
        idp.ca.clone(),
        |_| {},
    )
    .await;
    idp.set(who("user@other.org", true, "sub-other"));
    let r = oidc_login(&p, &idp, PROVIDER).await;
    assert_failed(&r);
    assert!(accounts(&p).await.is_empty());
    assert_eq!(audit_rejections(&p, "domain_not_allowed").await, 1);
    assert!(
        !audit_text(&p).await.contains("user@other.org"),
        "no address in the audit"
    );
}

#[tokio::test]
async fn a_domain_on_the_provider_allowlist_is_accepted() {
    let idp = Idp::start().await;
    let p = start_portal_with_domains(
        &[(PROVIDER, idp.issuer.clone(), &["example.com"])],
        idp.ca.clone(),
        |_| {},
    )
    .await;
    idp.set(who("user@example.com", true, "sub-user"));
    let r = oidc_login(&p, &idp, PROVIDER).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(accounts(&p).await.len(), 1);
    assert_eq!(audit_rejections(&p, "domain_not_allowed").await, 0);
}

async fn wait_for_mails(p: &Portal, n: usize) {
    for _ in 0..500 {
        if p.mailer.sent().len() >= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("expected {n} mails, got {}", p.mailer.sent().len());
}

#[tokio::test]
async fn binding_a_subject_to_an_existing_account_sends_one_notice_and_later_logins_none() {
    let idp = Idp::start().await;
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |_| {}).await;

    // Registrierung per Anmelde-Link: die erste Mail ist der Link selbst.
    let sent = post_form(&p, "/login", &[("email", "ana@example.com")]).await;
    assert_eq!(sent.status, StatusCode::OK);
    let mail = wait_for_mail(&p).await;
    let at = mail.body.find("/confirm?t=").unwrap() + "/confirm?t=".len();
    let token: String = mail.body[at..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let confirmed = post_form(&p, "/confirm", &[("t", token.as_str())]).await;
    assert_eq!(confirmed.status, StatusCode::SEE_OTHER);
    wait_for_mails(&p, 1).await;
    assert_eq!(p.mailer.sent().len(), 1);

    // Erste OIDC-Anmeldung: bindet das Subject und schickt genau einen Hinweis.
    let first = oidc_login(&p, &idp, PROVIDER).await;
    assert_eq!(first.status, StatusCode::SEE_OTHER);
    wait_for_mails(&p, 2).await;
    let mails = p.mailer.sent();
    assert_eq!(mails.len(), 2, "exactly one binding notice");
    let notice = &mails[1];
    assert_eq!(notice.to, "ana@example.com");
    assert!(notice.body.contains(&format!("\"{PROVIDER}\"")));
    assert!(!notice.body.contains("sub-ana"), "no subject in the mail");
    assert!(!notice.body.contains("/confirm?t="), "no token in the mail");

    // Zweite Anmeldung (schon gebunden): keine weitere Mail.
    let second = oidc_login(&p, &idp, PROVIDER).await;
    assert_eq!(second.status, StatusCode::SEE_OTHER);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(p.mailer.sent().len(), 2, "a bound subject sends no mail");
}

// ------------------------------------------ Ziele des Anbieters (SSRF-Schutz)

/// Anbieter mit frei waehlbaren `jwks_uri` und `token_endpoint` (Funktion des Ausstellers).
/// Liefert Discovery und eine leere JWKS; die Zieladressen selbst beantwortet er nie.
/// Liefert Port und Vertrauensanker (DER) fuer das Portal.
async fn provider_with_endpoints(endpoints: fn(&str) -> (String, String)) -> (u16, Vec<u8>) {
    let ca = CertificateAuthority::generate("oidc-targets-ca").unwrap();
    let (cert, key) = ca
        .issue_server_cert(
            &Identity::Master {
                master_id: "oidc-targets".into(),
            },
            &["localhost".into()],
            &[],
            Duration::from_secs(86_400),
        )
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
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
    let issuer = format!("https://localhost:{port}");
    let (jwks_uri, token_endpoint) = endpoints(&issuer);
    let discovery = serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": token_endpoint,
        "jwks_uri": jwks_uri,
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
    });
    let jwks = serde_json::json!({ "keys": [] });
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (acc, discovery, jwks) = (acceptor.clone(), discovery.clone(), jwks.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                if let Some((method, target, _headers, _body)) = read_request(&mut tls).await {
                    let path = Url::parse(&format!("https://localhost{target}"))
                        .unwrap()
                        .path()
                        .to_owned();
                    let out = match (method.as_str(), path.as_str()) {
                        ("GET", "/.well-known/openid-configuration") => {
                            json_response("200 OK", &discovery)
                        }
                        ("GET", "/jwks") => json_response("200 OK", &jwks),
                        _ => respond("404 Not Found", &[], ""),
                    };
                    let _ = tls.write_all(&out).await;
                }
                let _ = tls.shutdown().await;
            });
        }
    });
    (port, ca.cert_der().to_vec())
}

/// Wartet (begrenzt), bis ein Teiltext in den Logs steht.
async fn wait_for_log(text: &str) -> bool {
    for _ in 0..100 {
        if logs().contains(text) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
async fn a_jwks_uri_on_link_local_metadata_is_refused_and_discovery_fails() {
    let (port, ca) = provider_with_endpoints(|issuer: &str| {
        (
            "https://169.254.169.254/latest/meta-data/".to_owned(),
            format!("{issuer}/token"),
        )
    })
    .await;
    let p = start_portal(
        &[(PROVIDER, format!("https://localhost:{port}"))],
        ca,
        |_| {},
    )
    .await;
    assert!(
        wait_for_log("forbidden address").await,
        "the JWKS fetch to the metadata address is refused"
    );
    let start = get(
        &portal_client(&p),
        &format!("{}/oidc/{PROVIDER}/start", p.url),
        None,
    )
    .await;
    assert_eq!(
        start.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "discovery failed, so the provider stays unavailable"
    );
    assert!(start.session_cookie().is_none());
    assert!(
        !logs().contains("169.254.169.254"),
        "the refused address is not logged"
    );
}

#[tokio::test]
async fn a_token_endpoint_on_link_local_metadata_is_never_contacted() {
    let (port, ca) = provider_with_endpoints(|issuer: &str| {
        (
            format!("{issuer}/jwks"),
            "https://169.254.169.254/latest/api/token".to_owned(),
        )
    })
    .await;
    let p = start_portal(
        &[(PROVIDER, format!("https://localhost:{port}"))],
        ca,
        |_| {},
    )
    .await;
    let client = portal_client(&p);
    // Die Discovery gelingt (JWKS erreichbar), also startet der Login.
    let start = get(&client, &format!("{}/oidc/{PROVIDER}/start", p.url), None).await;
    assert_eq!(start.status, StatusCode::SEE_OTHER, "start redirects");
    let binding = start
        .cookie_value(OIDC_COOKIE)
        .expect("the start sets the pre-session cookie");
    let state = Url::parse(&start.location())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .expect("the authorization URL carries a state");
    let callback = format!(
        "{}/oidc/{PROVIDER}/callback?code=test-code&state={state}",
        p.url
    );
    let r = get(
        &client,
        &callback,
        Some(&format!("{OIDC_COOKIE}={binding}")),
    )
    .await;
    assert_failed(&r);
    assert!(accounts(&p).await.is_empty(), "no account is created");
    assert_eq!(
        audit_rejections(&p, "token_exchange").await,
        1,
        "the token request failed at the address check"
    );
    assert!(
        logs().contains("forbidden address"),
        "the refusal is logged with the provider name"
    );
    assert!(
        !logs().contains("169.254.169.254"),
        "the refused address is not logged"
    );
}

#[tokio::test]
async fn a_missing_email_verified_claim_is_rejected_by_default() {
    let idp = Idp::start().await;
    let p = start_portal(&[(PROVIDER, idp.issuer.clone())], idp.ca.clone(), |_| {}).await;
    idp.set(who_without_email_verified("ana@example.com", "sub-ana"));
    let r = oidc_login(&p, &idp, PROVIDER).await;
    assert_failed(&r);
    assert!(accounts(&p).await.is_empty());
    assert_eq!(audit_rejections(&p, "email_unverified").await, 1);
}

#[tokio::test]
async fn a_trusted_provider_accepts_a_missing_email_verified_claim_on_its_domains() {
    let idp = Idp::start().await;
    let p = start_portal_with_trust(
        &[(PROVIDER, idp.issuer.clone(), &["example.com"], true)],
        idp.ca.clone(),
        |_| {},
    )
    .await;
    idp.set(who_without_email_verified("user@example.com", "sub-user"));
    let r = oidc_login(&p, &idp, PROVIDER).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(accounts(&p).await.len(), 1);
    assert_eq!(audit_rejections(&p, "email_unverified").await, 0);
    assert!(
        audit_text(&p).await.contains("provider_policy"),
        "the login audit names the provider trust policy"
    );
}

#[tokio::test]
async fn a_trusted_provider_still_rejects_domains_outside_its_list() {
    let idp = Idp::start().await;
    let p = start_portal_with_trust(
        &[(PROVIDER, idp.issuer.clone(), &["example.com"], true)],
        idp.ca.clone(),
        |_| {},
    )
    .await;
    idp.set(who_without_email_verified("user@other.org", "sub-other"));
    let r = oidc_login(&p, &idp, PROVIDER).await;
    assert_failed(&r);
    assert!(accounts(&p).await.is_empty());
    assert_eq!(audit_rejections(&p, "domain_not_allowed").await, 1);
}
