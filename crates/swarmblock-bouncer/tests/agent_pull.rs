//! Bouncer-Agent gegen den echten Agent-Listener des Remote-Bouncers:
//! Enrollment (Einmal-Token, Proof, Pins), Pull per mTLS plus hybrider
//! Kanalbindung, fremder Schlüssel, Widerruf, abgelaufenes Zertifikat,
//! Erneuerung, nur X25519MLKEM768; dazu die Verwaltungs-CLI-Funktionen.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use prost::Message;
use swarmblock_bouncer::admin;
use swarmblock_bouncer::agent_pull::AgentPullServer;
use swarmblock_bouncer::agents::{now_ms, AgentPki, Registry};
use swarmblock_bouncer::config::{AgentPullSection, BouncerConfig};
use swarmblock_bouncer::engine::Published;
use swarmblock_bouncer::metrics::Metrics;
use swarmblock_bouncer::pull::Publisher;
use swarmblock_bouncer_agent::config::AgentConfig;
use swarmblock_bouncer_agent::fetch::{Fetcher, Source};
use swarmblock_bouncer_agent::http::exchange;
use swarmblock_bouncer_agent::identity::{enroll, AgentIdentity};
use swarmblock_core::crypto::{HybridKeyPair, CTX_AGENT_ENROLL};
use swarmblock_core::enroll_token::EnrollmentToken;
use swarmblock_core::pull_transport::{
    connect_pull, AgentRenewRequest, PullExpected, PATH_AGENT_RENEW,
};
use swarmblock_core::renewal::renew_proof_message;
use swarmblock_proto::v1::{BlocklistDelta, BlocklistSnapshot, Signed};

const ZONE: &str = "zone-1";

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let d = std::env::temp_dir().join(format!("swb-agentpull-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&d).unwrap();
        Self(d)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn signed(version: u64) -> Signed {
    Signed {
        payload: BlocklistSnapshot {
            version,
            ..Default::default()
        }
        .encode_to_vec(),
        key_id: vec![1; 32],
        signature: vec![2; 10],
    }
}

fn live(version: u64) -> Published {
    Published {
        snapshot: Some((version, signed(version))),
        deltas: VecDeque::from([(
            version,
            version + 1,
            Signed {
                payload: BlocklistDelta {
                    from_version: version,
                    to_version: version + 1,
                    ..Default::default()
                }
                .encode_to_vec(),
                ..Default::default()
            },
        )]),
    }
}

struct Fx {
    dir: TempDir,
    cfg: BouncerConfig,
    addr: SocketAddr,
    publisher: Arc<Publisher>,
    metrics: Arc<Metrics>,
    registry: Arc<Registry>,
    pki: Arc<AgentPki>,
    _stop: tokio::sync::oneshot::Sender<()>,
}

async fn start_with(cert_validity_secs: u64, rate: u32) -> Fx {
    start_full(cert_validity_secs, rate, "").await
}

async fn start_full(cert_validity_secs: u64, rate: u32, extra: &str) -> Fx {
    let dir = TempDir::new();
    let cfg = BouncerConfig::parse(&format!(
        r#"
state_dir = "{d}"
[master]
url = "http://master.example.org:7443"
addr = "master.example.org:7443"
[agent_pull]
listen = "127.0.0.1:0"
server_names = ["127.0.0.1"]
endpoint = "127.0.0.1:1"
cert_validity_secs = {cert_validity_secs}
rate_limit_per_min = {rate}
{extra}
"#,
        d = dir.0.display()
    ))
    .unwrap();
    let a: AgentPullSection = cfg.agent_pull.clone().unwrap();
    let pki = Arc::new(AgentPki::load_or_create(&cfg.state_dir, &a.server_names).unwrap());
    let registry = Arc::new(Registry::open(&cfg.state_dir).unwrap());
    let publisher = Publisher::new();
    let metrics = Metrics::new();
    let server = AgentPullServer::bind(
        &a,
        ZONE.into(),
        pki.clone(),
        registry.clone(),
        publisher.clone(),
        metrics.clone(),
    )
    .await
    .unwrap();
    let addr = server.local_addr().unwrap();
    let (stop, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    Fx {
        dir,
        cfg,
        addr,
        publisher,
        metrics,
        registry,
        pki,
        _stop: stop,
    }
}

async fn start() -> Fx {
    start_with(3600, 1000).await
}

impl Fx {
    /// Enrollment-Token mit dem tatsächlichen Port; Name `name`.
    fn token(&self, name: &str) -> String {
        let secret = self
            .registry
            .create_enroll_token(name, ZONE, Duration::from_secs(60), now_ms())
            .unwrap();
        self.token_from(secret, self.pki.ca_fingerprint(), self.pki.key_id())
    }

    fn token_from(
        &self,
        secret: [u8; 32],
        ca_fp: [u8; 32],
        key_id: swarmblock_core::crypto::KeyId,
    ) -> String {
        EnrollmentToken {
            version: swarmblock_core::enroll_token::TOKEN_VERSION,
            secret: zeroize::Zeroizing::new(secret),
            zone_id: ZONE.into(),
            master_ca_fingerprint: ca_fp,
            master_key_id: key_id,
            endpoint: self.addr.to_string(),
        }
        .encode()
        .unwrap()
    }

    fn agent_cfg(&self, state: &str) -> AgentConfig {
        AgentConfig::parse(&format!(
            r#"
zone_id = "{ZONE}"
state_dir = "{d}/{state}"
master_public_key_file = "{d}/master.pub"
[pull]
url = "https://127.0.0.1:{port}"
[backend]
type = "pf"
"#,
            d = self.dir.0.display(),
            port = self.addr.port()
        ))
        .unwrap()
    }

    async fn enroll_agent(&self, name: &str) -> (AgentConfig, AgentIdentity) {
        let cfg = self.agent_cfg(name);
        let id = enroll(&cfg.state_dir, ZONE, &self.token(name), None)
            .await
            .unwrap();
        (cfg, id)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn enrolls_pulls_over_mtls_with_channel_binding_and_reports_metrics() {
    let fx = start().await;
    let (cfg, id) = fx.enroll_agent("web-1").await;
    assert!(id.agent_id.starts_with("ag-"));
    // Identität wurde mit 0600 gespeichert und lässt sich laden.
    use std::os::unix::fs::PermissionsExt;
    let f = cfg.state_dir.join("identity.bin");
    assert_eq!(
        std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let loaded = AgentIdentity::load(&cfg.state_dir).unwrap();
    assert_eq!(loaded.agent_id, id.agent_id);

    let fetcher = Fetcher::new(&cfg).unwrap();
    // Vor dem ersten gültigen Stand: 503.
    assert!(fetcher.snapshot().await.is_err());
    fx.publisher
        .update(&live(5), &Default::default(), false, true);
    let s = fetcher.snapshot().await.unwrap();
    assert_eq!(s, signed(5));
    let d = fetcher.deltas(5).await.unwrap();
    assert_eq!(d.len(), 1);
    assert!(fetcher.deltas(6).await.unwrap().is_empty());

    // Metrik je Agent: letzter erfolgreicher Pull.
    let text = fx.metrics.render();
    assert!(
        text.contains(&format!(
            "swarmblock_bouncer_agent_last_pull_timestamp_seconds{{agent=\"{}\",name=\"web-1\"}}",
            id.agent_id
        )),
        "{text}"
    );
    let g = fx
        .metrics
        .gauge(
            "agent_last_pull_timestamp_seconds",
            &[("agent", id.agent_id.as_str()), ("name", "web-1")],
        )
        .unwrap();
    assert!(g > 1_000_000_000.0);
    assert_eq!(fx.metrics.gauge("agents_active", &[]), Some(1.0));
}

#[tokio::test(flavor = "multi_thread")]
async fn enrollment_token_is_single_use_zone_and_pin_bound() {
    let fx = start().await;
    // Einmal-Token
    let tok = fx.token("a");
    let cfg = fx.agent_cfg("a");
    enroll(&cfg.state_dir, ZONE, &tok, None).await.unwrap();
    let cfg2 = fx.agent_cfg("a2");
    assert!(enroll(&cfg2.state_dir, ZONE, &tok, None).await.is_err());
    // Bereits enrollt
    assert!(enroll(&cfg.state_dir, ZONE, &fx.token("a-again"), None)
        .await
        .is_err());
    // Falsche Zone in der Konfiguration
    let cfg3 = fx.agent_cfg("a3");
    assert!(enroll(&cfg3.state_dir, "other-zone", &fx.token("z"), None)
        .await
        .is_err());
    // Falscher CA-Fingerprint im Token (MITM-Schutz)
    let secret = fx
        .registry
        .create_enroll_token("p1", ZONE, Duration::from_secs(60), now_ms())
        .unwrap();
    let bad_ca = fx.token_from(secret, [9; 32], fx.pki.key_id());
    let cfg4 = fx.agent_cfg("a4");
    assert!(enroll(&cfg4.state_dir, ZONE, &bad_ca, None).await.is_err());
    // Falsche hybride Key-ID im Token
    let other = HybridKeyPair::generate().unwrap();
    let bad_key = fx.token_from(secret, fx.pki.ca_fingerprint(), other.key_id());
    assert!(enroll(&cfg4.state_dir, ZONE, &bad_key, None).await.is_err());
    // Die Pins waren der Grund, das Token ist unverbraucht und gilt mit den
    // richtigen Pins.
    let good = fx.token_from(secret, fx.pki.ca_fingerprint(), fx.pki.key_id());
    enroll(&cfg4.state_dir, ZONE, &good, None).await.unwrap();
    // Abgelaufen
    let old = fx
        .registry
        .create_enroll_token("old", ZONE, Duration::from_millis(1), now_ms() - 10_000)
        .unwrap();
    let t = fx.token_from(old, fx.pki.ca_fingerprint(), fx.pki.key_id());
    let cfg5 = fx.agent_cfg("a5");
    assert!(enroll(&cfg5.state_dir, ZONE, &t, None).await.is_err());
    assert!(!cfg5.state_dir.join("identity.bin").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_foreign_hybrid_key_fails_the_channel_binding() {
    let fx = start().await;
    let (cfg, id) = fx.enroll_agent("web-1").await;
    fx.publisher
        .update(&live(1), &Default::default(), false, true);
    // Gültiges Zertifikat, aber ein anderer hybrider Schlüssel (z. B. gestohlenes
    // Zertifikat samt TLS-Schlüssel): die Bindung gegen den registrierten
    // Schlüssel scheitert, bevor ein HTTP-Byte fließt.
    let intruder = Arc::new(HybridKeyPair::generate().unwrap());
    let tls = id.tls_config().unwrap();
    let res = connect_pull(
        fx.addr,
        "127.0.0.1",
        tls.clone(),
        &intruder,
        Some(&id.tls_cert),
        PullExpected::Key(Box::new(id.server_key.clone())),
    )
    .await;
    assert!(res.is_err(), "a foreign hybrid key must be refused");
    // Der echte Schlüssel funktioniert.
    let ok = connect_pull(
        fx.addr,
        "127.0.0.1",
        tls,
        &id.hybrid,
        Some(&id.tls_cert),
        PullExpected::Key(Box::new(id.server_key.clone())),
    )
    .await
    .unwrap();
    let (status, _) = exchange(
        ok.tls,
        "127.0.0.1",
        "GET",
        "/v1/snapshot",
        None,
        1 << 20,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    // Falscher erwarteter Server-Schlüssel (Pinning auf der Agent-Seite).
    let wrong = HybridKeyPair::generate().unwrap();
    assert!(connect_pull(
        fx.addr,
        "127.0.0.1",
        id.tls_config().unwrap(),
        &id.hybrid,
        Some(&id.tls_cert),
        PullExpected::Key(Box::new(wrong.public_key().clone())),
    )
    .await
    .is_err());
    let _ = cfg;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_agent_is_refused_immediately_including_open_connections() {
    let fx = start().await;
    let (cfg, id) = fx.enroll_agent("web-1").await;
    fx.publisher
        .update(&live(1), &Default::default(), false, true);
    let fetcher = Fetcher::new(&cfg).unwrap();
    fetcher.snapshot().await.unwrap();
    // Offene (keep-alive) Verbindung vor dem Widerruf.
    let conn = connect_pull(
        fx.addr,
        "127.0.0.1",
        id.tls_config().unwrap(),
        &id.hybrid,
        Some(&id.tls_cert),
        PullExpected::Key(Box::new(id.server_key.clone())),
    )
    .await
    .unwrap();
    let io = hyper_util::rt::TokioIo::new(conn.tls);
    let (mut sender, c) =
        hyper::client::conn::http1::handshake::<_, http_body_util::Empty<bytes::Bytes>>(io)
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = c.await;
    });
    let get = || {
        hyper::Request::builder()
            .uri("/v1/snapshot")
            .header("host", "127.0.0.1")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap()
    };
    assert_eq!(sender.send_request(get()).await.unwrap().status(), 200);
    // Widerruf per CLI-Funktion (anderer Registry-Handle als der Daemon).
    let msg = admin::agent_revoke(&fx.cfg, "web-1").unwrap();
    assert!(msg.contains("revoked"));
    // Die offene Verbindung wird bei der nächsten Anfrage abgewiesen ...
    assert_eq!(sender.send_request(get()).await.unwrap().status(), 401);
    // ... neue Verbindungen scheitern schon im Handshake.
    assert!(fetcher.snapshot().await.is_err());
    assert!(connect_pull(
        fx.addr,
        "127.0.0.1",
        id.tls_config().unwrap(),
        &id.hybrid,
        Some(&id.tls_cert),
        PullExpected::Key(Box::new(id.server_key.clone())),
    )
    .await
    .is_err());
    // Erneuerung ist nicht mehr möglich.
    assert!(fetcher.renew_for_test().await.is_err());
    // Die Metrik führt den widerrufenen Agent nicht mehr.
    let text = fx.metrics.render();
    assert!(!text.contains(&id.agent_id), "{text}");
    let list = admin::agent_list(&fx.cfg).unwrap();
    assert!(list.contains("revoked"), "{list}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_certificate_is_refused_and_renewal_before_expiry_works() {
    // Kurzlebige Zertifikate: 4 s.
    let fx = start_with(4, 1000).await;
    let (cfg, id) = fx.enroll_agent("web-1").await;
    fx.publisher
        .update(&live(1), &Default::default(), false, true);
    let fetcher = Fetcher::new(&cfg).unwrap();
    fetcher.snapshot().await.unwrap();
    // Erneuerung vor Ablauf: neues Zertifikat, neuer TLS-Schlüssel, gleicher
    // hybrider Schlüssel und gleiche Identität.
    let before = fetcher.current_identity();
    fetcher.renew_for_test().await.unwrap();
    let after = fetcher.current_identity();
    assert_ne!(before.tls_cert, after.tls_cert);
    assert_eq!(before.agent_id, after.agent_id);
    assert_eq!(before.hybrid.key_id(), after.hybrid.key_id());
    // Gespeichert: ein Neustart liest das neue Zertifikat.
    let reloaded = AgentIdentity::load(&cfg.state_dir).unwrap();
    assert_eq!(reloaded.tls_cert, after.tls_cert);
    fetcher.snapshot().await.unwrap();
    // Nach Ablauf (alle Zertifikate) wird die Verbindung abgewiesen; auch die
    // Erneuerung braucht ein gültiges Zertifikat.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(fetcher.snapshot().await.is_err());
    assert!(fetcher.renew_for_test().await.is_err());
    let _ = id;
}

#[tokio::test(flavor = "multi_thread")]
async fn renewal_needs_a_valid_proof_and_enrollment_state_cannot_pull() {
    let fx = start().await;
    let (_cfg, id) = fx.enroll_agent("web-1").await;
    fx.publisher
        .update(&live(1), &Default::default(), false, true);
    // Erneuerung mit falschem Proof (falscher Kontext) → 401.
    let conn = connect_pull(
        fx.addr,
        "127.0.0.1",
        id.tls_config().unwrap(),
        &id.hybrid,
        Some(&id.tls_cert),
        PullExpected::Key(Box::new(id.server_key.clone())),
    )
    .await
    .unwrap();
    let (csr, _key) =
        swarmblock_core::pki::generate_csr(&swarmblock_core::pki::Identity::Bouncer {
            zone_id: ZONE.into(),
            bouncer_id: id.agent_id.clone(),
        })
        .unwrap();
    let wrong_ctx = id
        .hybrid
        .sign(CTX_AGENT_ENROLL, &renew_proof_message(&csr, &conn.exporter))
        .unwrap()
        .to_bytes();
    let body = AgentRenewRequest {
        csr_der: csr,
        proof: wrong_ctx,
    }
    .encode_to_vec();
    let (status, _) = exchange(
        conn.tls,
        "127.0.0.1",
        "POST",
        PATH_AGENT_RENEW,
        Some(body),
        1 << 16,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(status, 401);

    // Eine Enrollment-Verbindung (ohne Zertifikat) darf nichts abrufen.
    let key = HybridKeyPair::generate().unwrap();
    let tls = swarmblock_core::tls::pull_enrollment_client_config_pinned(fx.pki.ca_fingerprint())
        .unwrap();
    let c = connect_pull(
        fx.addr,
        "127.0.0.1",
        tls,
        &key,
        None,
        PullExpected::KeyId(fx.pki.key_id()),
    )
    .await
    .unwrap();
    let (status, _) = exchange(
        c.tls,
        "127.0.0.1",
        "GET",
        "/v1/snapshot",
        None,
        1 << 16,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(status, 401);
}

/// `true`, wenn der Server die Verbindung ohne ein Byte zu senden schließt
/// (kein Handshake).
async fn closed_by_server(addr: SocketAddr) -> bool {
    use tokio::io::AsyncReadExt;
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 16];
    match tokio::time::timeout(Duration::from_millis(500), s.read(&mut buf)).await {
        Ok(Ok(0) | Err(_)) => true,
        Ok(Ok(_)) | Err(_) => false,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_from_networks_that_are_not_allowed_are_closed_before_the_handshake() {
    // Loopback ist ausgeschlossen: kein Handshake, kein Enrollment.
    let fx = start_full(3600, 1000, "allowed_networks = [\"192.0.2.0/24\"]").await;
    assert!(closed_by_server(fx.addr).await);
    assert!(
        fx.metrics
            .counter("pull_connections_refused_total", &[("reason", "network")])
            >= 1
    );
    let cfg = fx.agent_cfg("a");
    assert!(enroll(&cfg.state_dir, ZONE, &fx.token("a"), None)
        .await
        .is_err());
    assert_eq!(
        fx.metrics.counter("agent_handshake_failures_total", &[]),
        0,
        "the handshake must not even start"
    );
    // Loopback erlaubt: normaler Ablauf.
    let ok = start_full(3600, 1000, "allowed_networks = [\"127.0.0.0/8\"]").await;
    assert!(!closed_by_server(ok.addr).await);
    ok.enroll_agent("b").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn accept_rate_per_ip_is_limited_before_the_handshake() {
    let fx = start_with(3600, 2).await;
    let mut closed = 0;
    for _ in 0..5 {
        if closed_by_server(fx.addr).await {
            closed += 1;
        }
    }
    assert_eq!(closed, 3);
    assert_eq!(
        fx.metrics.counter(
            "pull_connections_refused_total",
            &[("reason", "accept_rate")]
        ),
        3
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_x25519mlkem768_is_accepted() {
    let fx = start().await;
    let (_cfg, id) = fx.enroll_agent("web-1").await;
    let mut classic = rustls::crypto::aws_lc_rs::default_provider();
    classic.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(id.ca_der.clone()))
        .unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(classic))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![rustls::pki_types::CertificateDer::from(id.tls_cert.clone())],
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                id.tls_key.to_vec(),
            )),
        )
        .unwrap();
    let tcp = tokio::net::TcpStream::connect(fx.addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
    let r = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await;
    assert!(r.is_err(), "a classical key exchange must be refused");
}

#[tokio::test(flavor = "multi_thread")]
async fn request_rate_is_limited_per_agent() {
    let fx = start_with(3600, 4).await;
    let (cfg, _id) = fx.enroll_agent("web-1").await;
    fx.publisher
        .update(&live(1), &Default::default(), false, true);
    let fetcher = Fetcher::new(&cfg).unwrap();
    let mut ok = 0;
    for _ in 0..8 {
        if fetcher.snapshot().await.is_ok() {
            ok += 1;
        }
    }
    assert!((1..8).contains(&ok), "{ok}");
}

// --------------------------------------------------------------- CLI

fn cli_config(dir: &TempDir) -> BouncerConfig {
    let pinned = dir.0.join("pinned");
    std::fs::create_dir_all(&pinned).unwrap();
    std::fs::write(pinned.join("zone"), ZONE).unwrap();
    BouncerConfig::parse(&format!(
        r#"
state_dir = "{d}"
[master]
url = "http://master.example.org:7443"
addr = "master.example.org:7443"
[agent_pull]
listen = "127.0.0.1:0"
server_names = ["bouncer.example.org"]
endpoint = "bouncer.example.org:8444"
"#,
        d = dir.0.display()
    ))
    .unwrap()
}

#[test]
fn agent_token_cli_creates_a_parseable_one_time_token_with_the_pins() {
    let dir = TempDir::new();
    let cfg = cli_config(&dir);
    let text = admin::agent_token_create(&cfg, "web-9", Duration::from_secs(600)).unwrap();
    let t = EnrollmentToken::parse(&text).unwrap();
    assert_eq!(t.zone_id, ZONE);
    assert_eq!(t.endpoint, "bouncer.example.org:8444");
    let pki = AgentPki::load_or_create(&cfg.state_dir, &["bouncer.example.org".into()]).unwrap();
    assert_eq!(t.master_ca_fingerprint, pki.ca_fingerprint());
    assert_eq!(t.master_key_id, pki.key_id());
    // Standard-Gültigkeit und Höchstdauer
    assert!(admin::agent_token_create(&cfg, "x", Duration::from_secs(8 * 86_400)).is_err());
    let list = admin::agent_list(&cfg).unwrap();
    assert!(list.contains("web-9"), "{list}");
    assert!(admin::agent_revoke(&cfg, "unknown").is_err());
    // ohne [agent_pull] gibt es keine Agent-Tokens
    let dir2 = TempDir::new();
    let mut cfg2 = cli_config(&dir2);
    cfg2.agent_pull = None;
    assert!(admin::agent_token_create(&cfg2, "x", Duration::from_secs(60)).is_err());
}

#[test]
fn pull_token_cli_creates_lists_and_revokes() {
    let dir = TempDir::new();
    let cfg = cli_config(&dir);
    let nets = vec!["10.0.0.0/8".to_owned(), "192.0.2.0/24".to_owned()];
    let (tok, info) =
        admin::pull_token_create(&cfg, "nginx", &nets, Duration::from_secs(3600), None).unwrap();
    assert!(tok.starts_with("swpt1."));
    assert!(
        info.contains("zone-1") && info.contains("10.0.0.0/8"),
        "{info}"
    );
    let list = admin::pull_token_list(&cfg).unwrap();
    assert!(list.contains("nginx") && list.contains("active"), "{list}");
    assert!(!list.contains(&tok));
    assert!(admin::pull_token_create(&cfg, "nginx", &nets, Duration::from_secs(60), None).is_err());
    assert!(admin::pull_token_create(&cfg, "n2", &[], Duration::from_secs(60), None).is_err());
    assert!(
        admin::pull_token_create(&cfg, "n3", &nets, Duration::from_secs(400 * 86_400), None)
            .is_err()
    );
    admin::pull_token_revoke(&cfg, "nginx").unwrap();
    assert!(admin::pull_token_list(&cfg).unwrap().contains("revoked"));
    assert!(admin::pull_token_revoke(&cfg, "nginx").is_err());
}

#[test]
fn the_old_static_token_file_setting_is_refused_with_a_hint() {
    let err = BouncerConfig::parse(
        r#"
state_dir = "/x"
[master]
url = "http://m:1"
addr = "m:1"
[pull]
listen = "127.0.0.1:1"
cert_file = "/c"
key_file = "/k"
token_file = "/t"
"#,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("pull-token"), "{err}");
}
