#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use swarmblock_core::channel_binding::cert_fingerprint;
use swarmblock_core::crypto::{HybridKeyPair, KeyId, CTX_ENROLL};
use swarmblock_core::enroll_token::{EnrollmentToken, TOKEN_VERSION};
use swarmblock_core::pki::{cert_serial, generate_csr, identity_from_cert_der, Identity};
use swarmblock_core::tls;
use swarmblock_core::transport::{connect, connect_enrollment, incoming};
use swarmblock_master::config::{LimitsConfig, MasterConfig};
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{
    init, init_with, open_initialized_store, open_keystore, INIT_MARKER,
};
use swarmblock_master::keystore::KeyStore;
use swarmblock_master::resolver::StoreResolver;
use swarmblock_master::serve::serve_enrollment;
use swarmblock_master::store::{
    AuditLog, ClientKind, ClientStatus, ClientStore, RedeemedToken, RevocationKind,
    RevocationStore, SqliteStore, StateStore, TokenStore, ZoneStore,
};
use swarmblock_master::token::create_enrollment_token;
use swarmblock_proto::v1::client_service_client::ClientServiceClient;
use swarmblock_proto::v1::client_service_server::{ClientService, ClientServiceServer};
use swarmblock_proto::v1::enrollment_service_client::EnrollmentServiceClient;
use swarmblock_proto::v1::{
    EnrollRequest, EnrollResponse, EnrollStatus, HeartbeatRequest, HeartbeatResponse, PushAck,
    Signed, SubscribeRequest, SyncMessage,
};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tonic::transport::Channel;
use tonic::{Code, Request, Response, Status};

const PASSPHRASE: &str = "correct horse battery staple";

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-master-{hex}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn test_config(tmp: &TempDir, limits: LimitsConfig) -> MasterConfig {
    MasterConfig {
        limits,
        ..MasterConfig::for_tests("m1", tmp.0.join("data"))
    }
}

fn relaxed_limits() -> LimitsConfig {
    LimitsConfig {
        enroll_per_minute: 600,
        enroll_burst: 100,
        ..LimitsConfig::default()
    }
}

struct TestMaster {
    _tmp: TempDir,
    cfg: MasterConfig,
    store: Arc<SqliteStore>,
    identity: Arc<MasterIdentity>,
    enroll_addr: SocketAddr,
}

impl TestMaster {
    async fn start() -> Self {
        Self::start_with(relaxed_limits()).await
    }

    async fn start_with(limits: LimitsConfig) -> Self {
        let tmp = TempDir::new();
        let cfg = test_config(&tmp, limits);
        init(&cfg).await.unwrap();
        let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
        let identity = Arc::new(
            MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
                .await
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let enroll_addr = listener.local_addr().unwrap();
        {
            let (identity, store, cfg) = (identity.clone(), store.clone(), cfg.clone());
            tokio::spawn(async move {
                serve_enrollment(listener, &identity, store, &cfg)
                    .await
                    .unwrap();
            });
        }
        Self {
            _tmp: tmp,
            cfg,
            store,
            identity,
            enroll_addr,
        }
    }

    async fn token(&self, zone: &str, kind: ClientKind) -> EnrollmentToken {
        let text = create_enrollment_token(&self.cfg, zone, kind, Duration::from_secs(600))
            .await
            .unwrap();
        EnrollmentToken::parse(&text).unwrap()
    }

    fn ca_der(&self) -> &[u8] {
        self.identity.ca.cert_der()
    }
}

/// Client-seitiger Enrollment-Handshake ueber den echten `connect_enrollment`
/// (CA-Pinning per Fingerprint aus dem Token).
struct EnrollConn {
    channel: Channel,
    exporter: [u8; 32],
}

async fn enroll_connect(
    m: &TestMaster,
    t: &EnrollmentToken,
    key: &Arc<HybridKeyPair>,
) -> EnrollConn {
    let cfg = tls::enrollment_client_config_pinned(t.master_ca_fingerprint).unwrap();
    let (channel, master_key, exporter) = connect_enrollment(
        &format!("http://localhost:{}", m.enroll_addr.port()),
        m.enroll_addr,
        cfg,
        key.clone(),
        t.master_key_id,
    )
    .await
    .unwrap();
    assert_eq!(master_key, *m.identity.public_key());
    EnrollConn { channel, exporter }
}

fn proof(key: &HybridKeyPair, secret: &[u8], csr: &[u8], pk: &[u8], exporter: &[u8]) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(blake3::hash(secret).as_bytes());
    msg.extend_from_slice(blake3::hash(csr).as_bytes());
    msg.extend_from_slice(pk);
    msg.extend_from_slice(exporter);
    key.sign(CTX_ENROLL, &msg).unwrap().to_bytes()
}

struct ClientSide {
    key: Arc<HybridKeyPair>,
    csr: Vec<u8>,
    cert_key: Vec<u8>,
}

fn client_side() -> ClientSide {
    let (csr, cert_key) = generate_csr(&Identity::Client {
        zone_id: "hint".into(),
        client_id: "hint".into(),
    })
    .unwrap();
    ClientSide {
        key: Arc::new(HybridKeyPair::generate().unwrap()),
        csr,
        cert_key: cert_key.to_vec(),
    }
}

fn valid_request(t: &EnrollmentToken, c: &ClientSide, exporter: &[u8; 32]) -> EnrollRequest {
    let pk = c.key.public_key().to_bytes();
    EnrollRequest {
        token: t.secret.to_vec(),
        csr_der: c.csr.clone(),
        proof: proof(&c.key, &*t.secret, &c.csr, &pk, exporter),
        hybrid_public_key: pk,
    }
}

async fn enroll_once(
    m: &TestMaster,
    t: &EnrollmentToken,
    c: &ClientSide,
    tweak: impl FnOnce(&mut EnrollRequest, &[u8; 32]),
) -> Result<EnrollResponse, Status> {
    let conn = enroll_connect(m, t, &c.key).await;
    let mut req = valid_request(t, c, &conn.exporter);
    tweak(&mut req, &conn.exporter);
    EnrollmentServiceClient::new(conn.channel)
        .enroll(req)
        .await
        .map(Response::into_inner)
}

fn code_of(r: Result<EnrollResponse, Status>) -> Code {
    r.unwrap_err().code()
}

// ------------------------------------------------------------------ init

#[tokio::test]
async fn init_creates_everything_and_cannot_run_twice() {
    let tmp = TempDir::new();
    let cfg = test_config(&tmp, relaxed_limits());
    let report = init(&cfg).await.unwrap();
    assert_eq!(report.master_id, "m1");

    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&cfg.data_dir)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
    assert!(cfg.db_path().is_file());

    let ks = open_keystore(&cfg);
    let ca = ks.load_ca().await.unwrap().unwrap();
    assert_eq!(
        cert_fingerprint(ca.cert_der()),
        report.ca_fingerprint,
        "report fingerprint matches stored CA"
    );
    let signing = ks.load_signing_key().await.unwrap().unwrap();
    assert_eq!(signing.key_id(), report.master_key_id);
    assert!(ks.load_tls_key().await.unwrap().is_some());

    let store = open_initialized_store(&cfg).await.unwrap();
    assert_eq!(
        store.get_state("master_id").await.unwrap().as_deref(),
        Some("m1")
    );
    let zone = store.get_zone("default").await.unwrap().unwrap();
    assert_eq!(zone.version, 0);
    let audit = store.list(10, None).await.unwrap();
    assert!(audit.iter().any(|e| e.action == "master.init"));

    let identity = MasterIdentity::load(&ks, &store).await.unwrap();
    assert_eq!(
        identity_from_cert_der(&identity.server_cert_der()).unwrap(),
        Identity::Master {
            master_id: "m1".into()
        }
    );

    assert!(matches!(
        init(&cfg).await,
        Err(swarmblock_master::error::MasterError::AlreadyInitialized)
    ));
}

#[tokio::test]
async fn init_failure_leaves_marker_and_force_cleanup_restarts() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new();
    let cfg = test_config(&tmp, relaxed_limits());
    // Sabotage: "signing.enc" ist ein Verzeichnis -> store_signing_key scheitert
    // nachdem die CA schon gespeichert wurde.
    let keys = cfg.keystore_dir();
    std::fs::create_dir_all(keys.join("signing.enc")).unwrap();
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(init(&cfg).await.is_err());
    let marker = cfg.data_dir.join(INIT_MARKER);
    assert!(marker.is_file());
    assert!(open_keystore(&cfg).load_ca().await.unwrap().is_some());

    // Ohne --force-cleanup: kein Neustart, nichts wird geloescht.
    assert!(init(&cfg).await.is_err());
    assert!(marker.is_file());
    assert!(open_keystore(&cfg).load_ca().await.unwrap().is_some());

    // Mit --force-cleanup scheitert der Neustart an der Sabotage (Eintrag kann
    // nicht entfernt werden); nach Beheben klappt er.
    assert!(init_with(&cfg, true).await.is_err());
    std::fs::remove_dir_all(keys.join("signing.enc")).unwrap();
    let report = init_with(&cfg, true).await.unwrap();
    assert!(!marker.exists());
    let ca = open_keystore(&cfg).load_ca().await.unwrap().unwrap();
    assert_eq!(cert_fingerprint(ca.cert_der()), report.ca_fingerprint);
    assert!(open_initialized_store(&cfg).await.is_ok());
    assert!(matches!(
        init(&cfg).await,
        Err(swarmblock_master::error::MasterError::AlreadyInitialized)
    ));
}

#[tokio::test]
async fn init_force_cleanup_without_marker_stays_already_initialized() {
    let tmp = TempDir::new();
    let cfg = test_config(&tmp, relaxed_limits());
    let first = init(&cfg).await.unwrap();
    assert!(!cfg.data_dir.join(INIT_MARKER).exists());
    assert!(matches!(
        init_with(&cfg, true).await,
        Err(swarmblock_master::error::MasterError::AlreadyInitialized)
    ));
    // nichts wurde geloescht
    let ca = open_keystore(&cfg).load_ca().await.unwrap().unwrap();
    assert_eq!(cert_fingerprint(ca.cert_der()), first.ca_fingerprint);
    assert!(open_initialized_store(&cfg).await.is_ok());
}

#[tokio::test]
async fn token_create_stores_hash_and_validates_input() {
    let tmp = TempDir::new();
    let cfg = test_config(&tmp, relaxed_limits());
    // vor init
    assert!(
        create_enrollment_token(&cfg, "default", ClientKind::Client, Duration::from_secs(60))
            .await
            .is_err()
    );
    init(&cfg).await.unwrap();

    let text = create_enrollment_token(
        &cfg,
        "default",
        ClientKind::Bouncer,
        Duration::from_secs(60),
    )
    .await
    .unwrap();
    let token = EnrollmentToken::parse(&text).unwrap();
    assert_eq!(token.zone_id, "default");
    assert_eq!(token.endpoint, "localhost:7444");
    let ks = open_keystore(&cfg);
    let ca = ks.load_ca().await.unwrap().unwrap();
    assert_eq!(token.master_ca_fingerprint, cert_fingerprint(ca.cert_der()));
    assert_eq!(
        token.master_key_id,
        ks.load_signing_key().await.unwrap().unwrap().key_id()
    );

    let store = open_initialized_store(&cfg).await.unwrap();
    // Nur der Hash ist gespeichert: Einloesung ueber token_hash liefert Zone/Art.
    assert_eq!(
        store
            .redeem_token(&token.token_hash(), swarmblock_master::util::now_millis())
            .await
            .unwrap(),
        RedeemedToken {
            zone_id: "default".into(),
            kind: ClientKind::Bouncer
        }
    );
    assert!(store
        .redeem_token(blake3::hash(&*token.secret).as_bytes(), 0)
        .await
        .is_err());
    assert!(store
        .list(10, None)
        .await
        .unwrap()
        .iter()
        .any(|e| e.action == "token.create"));
    store.close().await;

    assert!(
        create_enrollment_token(&cfg, "nope", ClientKind::Client, Duration::from_secs(60))
            .await
            .is_err()
    );
    assert!(
        create_enrollment_token(&cfg, "default", ClientKind::Client, Duration::ZERO)
            .await
            .is_err()
    );
    assert!(
        create_enrollment_token(&cfg, "Bad Zone", ClientKind::Client, Duration::from_secs(1))
            .await
            .is_err()
    );
}

#[test]
fn cli_init_and_token_create() {
    use std::process::Command;
    let tmp = TempDir::new();
    let data = tmp.0.join("data");
    let config = tmp.0.join("master.toml");
    std::fs::write(
        &config,
        format!(
            r#"
master_id = "cli-master"
data_dir = "{}"
grpc_listen = "127.0.0.1:17443"
enroll_listen = "127.0.0.1:17444"
enroll_public_endpoint = "localhost:17444"
server_names = ["localhost"]
[keystore]
passphrase_env = "SWB_TEST_PASSPHRASE"
"#,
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
    let cfg_arg = config.to_str().unwrap();

    let out = run(&["init", "--config", cfg_arg]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    assert!(!run(&["init", "--config", cfg_arg]).status.success());

    let out = run(&[
        "token", "create", "--config", cfg_arg, "--zone", "default", "--kind", "client", "--ttl",
        "15m",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1);
    let token = EnrollmentToken::parse(stdout.trim()).unwrap();
    assert_eq!(token.zone_id, "default");
    assert_eq!(token.version, TOKEN_VERSION);
    assert!(!String::from_utf8_lossy(&out.stderr).contains(stdout.trim()));

    let bad = run(&[
        "token", "create", "--config", cfg_arg, "--zone", "default", "--kind", "client", "--ttl",
        "soon",
    ]);
    assert!(!bad.status.success());
    assert!(bad.stdout.is_empty());
}

// ------------------------------------------------------------ enrollment

#[tokio::test]
async fn enrollment_end_to_end_client() {
    let m = TestMaster::start().await;
    m.store.create_zone("zone-a", "{}", 1).await.unwrap();
    let t = m.token("zone-a", ClientKind::Client).await;
    assert_eq!(t.master_ca_fingerprint, cert_fingerprint(m.ca_der()));
    let c = client_side();

    let resp = enroll_once(&m, &t, &c, |_, _| {}).await.unwrap();
    assert_eq!(resp.status, EnrollStatus::Pending as i32);
    assert_eq!(resp.ca_chain_der, vec![m.ca_der().to_vec()]);
    assert_eq!(
        cert_fingerprint(&resp.ca_chain_der[0]),
        t.master_ca_fingerprint
    );
    assert_eq!(
        resp.master_hybrid_public_key,
        m.identity.public_key().to_bytes()
    );

    let identity = identity_from_cert_der(&resp.client_cert_der).unwrap();
    let Identity::Client { zone_id, client_id } = identity else {
        panic!("expected client identity");
    };
    assert_eq!(zone_id, "zone-a");
    assert!(client_id.starts_with("c-") && client_id.len() == 18);

    let rec = m
        .store
        .get_client(&zone_id, &client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.status, ClientStatus::Pending);
    assert_eq!(rec.kind, ClientKind::Client);
    assert_eq!(rec.hybrid_public_key, c.key.public_key().to_bytes());
    assert_eq!(
        rec.cert_serial,
        Some(cert_serial(&resp.client_cert_der).unwrap())
    );
    let audit = m.store.list(10, None).await.unwrap();
    assert!(audit.iter().any(|e| e.action == "client.enroll"
        && e.target.as_deref() == Some(&format!("zone-a/{client_id}"))));
    assert!(!audit
        .iter()
        .any(|e| e.details.to_string().contains(&hex(&*t.secret))));

    // Token genau einmal: zweiter Versuch (anderer Schluessel) scheitert
    let c2 = client_side();
    assert_eq!(
        code_of(enroll_once(&m, &t, &c2, |_, _| {}).await),
        Code::PermissionDenied
    );
    assert_eq!(m.store.list_clients("zone-a").await.unwrap().len(), 1);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[tokio::test]
async fn enrollment_bouncer_gets_bouncer_identity() {
    let m = TestMaster::start().await;
    let t = m.token("default", ClientKind::Bouncer).await;
    let resp = enroll_once(&m, &t, &client_side(), |_, _| {})
        .await
        .unwrap();
    let Identity::Bouncer {
        zone_id,
        bouncer_id,
    } = identity_from_cert_der(&resp.client_cert_der).unwrap()
    else {
        panic!("expected bouncer identity");
    };
    assert_eq!(zone_id, "default");
    assert!(bouncer_id.starts_with("b-"));
    let rec = m
        .store
        .get_client("default", &bouncer_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.kind, ClientKind::Bouncer);
    assert_eq!(rec.status, ClientStatus::Pending);
}

#[tokio::test]
async fn enrollment_rejections_do_not_consume_token() {
    let m = TestMaster::start().await;
    let t = m.token("default", ClientKind::Client).await;
    let c = client_side();
    let other = HybridKeyPair::generate().unwrap();

    // falscher Proof: anderer Exporter
    assert_eq!(
        code_of(
            enroll_once(&m, &t, &c, |r, _| {
                r.proof = proof(&c.key, &*t.secret, &c.csr, &r.hybrid_public_key, &[7u8; 32]);
            })
            .await
        ),
        Code::PermissionDenied
    );
    // Proof ueber anderes Token
    assert_eq!(
        code_of(
            enroll_once(&m, &t, &c, |r, ex| {
                r.proof = proof(&c.key, &[9u8; 32], &c.csr, &r.hybrid_public_key, ex);
            })
            .await
        ),
        Code::PermissionDenied
    );
    // Proof von fremdem Schluessel
    assert_eq!(
        code_of(
            enroll_once(&m, &t, &c, |r, ex| {
                r.proof = proof(&other, &*t.secret, &c.csr, &r.hybrid_public_key, ex);
            })
            .await
        ),
        Code::PermissionDenied
    );
    // Proof ueber andere CSR
    assert_eq!(
        code_of(
            enroll_once(&m, &t, &c, |r, ex| {
                r.proof = proof(&c.key, &*t.secret, b"other csr", &r.hybrid_public_key, ex);
            })
            .await
        ),
        Code::PermissionDenied
    );
    // Public Key im Request != Schluessel der Kanalbindung
    assert_eq!(
        code_of(
            enroll_once(&m, &t, &c, |r, ex| {
                let pk = other.public_key().to_bytes();
                r.proof = proof(&other, &*t.secret, &c.csr, &pk, ex);
                r.hybrid_public_key = pk;
            })
            .await
        ),
        Code::PermissionDenied
    );
    // Groessen
    for tweak in [
        (|r: &mut EnrollRequest| r.token.truncate(31)) as fn(&mut EnrollRequest),
        |r| r.csr_der = vec![1u8; 8 * 1024 + 1],
        |r| r.csr_der.clear(),
        |r| r.hybrid_public_key.pop().map(drop).unwrap_or(()),
        |r| r.proof.push(0),
        |r| r.proof.clear(),
    ] {
        assert_eq!(
            code_of(enroll_once(&m, &t, &c, |r, _| tweak(r)).await),
            Code::InvalidArgument
        );
    }
    // Falsches Token (unbekannt)
    assert_eq!(
        code_of(
            enroll_once(&m, &t, &c, |r, ex| {
                r.token = vec![5u8; 32];
                r.proof = proof(&c.key, &r.token, &c.csr, &r.hybrid_public_key, ex);
            })
            .await
        ),
        Code::PermissionDenied
    );
    // Ungueltige CSR (Proof korrekt) -> InvalidArgument
    assert_eq!(
        code_of(
            enroll_once(&m, &t, &c, |r, ex| {
                r.csr_der = vec![0x30, 0x03, 0x02, 0x01, 0x00];
                r.proof = proof(&c.key, &*t.secret, &r.csr_der, &r.hybrid_public_key, ex);
            })
            .await
        ),
        Code::InvalidArgument
    );
    assert!(m.store.list_clients("default").await.unwrap().is_empty());
}

#[tokio::test]
async fn enrollment_with_untouched_token_still_works_after_rejections() {
    // Fehlgeschlagene Pruefungen vor der Einloesung verbrauchen das Token nicht.
    let m = TestMaster::start().await;
    let t = m.token("default", ClientKind::Client).await;
    let c = client_side();
    assert!(enroll_once(&m, &t, &c, |r, _| r.proof.clear())
        .await
        .is_err());
    assert!(enroll_once(&m, &t, &c, |_, _| {}).await.is_ok());
}

#[tokio::test]
async fn enrollment_expired_or_revoked_token_and_key_fail() {
    let m = TestMaster::start().await;

    // abgelaufenes Token
    let mut t = m.token("default", ClientKind::Client).await;
    t.secret = zeroize::Zeroizing::new([42u8; 32]);
    m.store
        .create_token(
            &t.token_hash(),
            "default",
            ClientKind::Client,
            swarmblock_master::util::now_millis() - 1,
            "test",
        )
        .await
        .unwrap();
    let c = client_side();
    assert_eq!(
        code_of(enroll_once(&m, &t, &c, |_, _| {}).await),
        Code::PermissionDenied
    );

    // widerrufenes Token
    let t2 = m.token("default", ClientKind::Client).await;
    m.store
        .revoke(RevocationKind::TokenHash, &t2.token_hash(), "leaked", 1)
        .await
        .unwrap();
    assert_eq!(
        code_of(enroll_once(&m, &t2, &c, |_, _| {}).await),
        Code::PermissionDenied
    );

    // widerrufener Schluessel
    let t3 = m.token("default", ClientKind::Client).await;
    m.store
        .revoke(RevocationKind::KeyId, c.key.key_id().as_bytes(), "bad", 1)
        .await
        .unwrap();
    assert_eq!(
        code_of(enroll_once(&m, &t3, &c, |_, _| {}).await),
        Code::PermissionDenied
    );
    assert!(m.store.list_clients("default").await.unwrap().is_empty());

    // bereits registrierter Schluessel
    let c2 = client_side();
    let t4 = m.token("default", ClientKind::Client).await;
    enroll_once(&m, &t4, &c2, |_, _| {}).await.unwrap();
    let t5 = m.token("default", ClientKind::Client).await;
    assert_eq!(
        code_of(enroll_once(&m, &t5, &c2, |_, _| {}).await),
        Code::PermissionDenied
    );
}

#[tokio::test]
async fn enrollment_unknown_master_key_id_in_token_fails() {
    let m = TestMaster::start().await;
    let t = m.token("default", ClientKind::Client).await;
    let c = client_side();
    let cfg = tls::enrollment_client_config_pinned(t.master_ca_fingerprint).unwrap();
    let wrong = KeyId::from_bytes([9u8; 32]);
    assert_ne!(wrong, t.master_key_id);
    let res = connect_enrollment(
        &format!("http://localhost:{}", m.enroll_addr.port()),
        m.enroll_addr,
        cfg.clone(),
        c.key.clone(),
        wrong,
    )
    .await;
    assert!(res.is_err());
    // mit der richtigen Key-ID klappt der Verbindungsaufbau
    let (_, master_key, _) = connect_enrollment(
        &format!("http://localhost:{}", m.enroll_addr.port()),
        m.enroll_addr,
        cfg,
        c.key.clone(),
        t.master_key_id,
    )
    .await
    .unwrap();
    assert_eq!(master_key, *m.identity.public_key());
    assert!(m.store.list_clients("default").await.unwrap().is_empty());
}

#[tokio::test]
async fn enrollment_wrong_ca_fingerprint_in_token_aborts() {
    let m = TestMaster::start().await;
    let t = m.token("default", ClientKind::Client).await;
    let c = client_side();
    let mut wrong = t.master_ca_fingerprint;
    wrong[0] ^= 1;
    let cfg = tls::enrollment_client_config_pinned(wrong).unwrap();
    let res = connect_enrollment(
        &format!("http://localhost:{}", m.enroll_addr.port()),
        m.enroll_addr,
        cfg,
        c.key.clone(),
        t.master_key_id,
    )
    .await;
    assert!(res.is_err());
}

#[tokio::test]
async fn enrollment_invalid_csr_does_not_consume_token() {
    let m = TestMaster::start().await;
    let t = m.token("default", ClientKind::Client).await;
    let c = client_side();
    // Echter Pfad: gueltiger Proof ueber eine kaputte CSR.
    assert_eq!(
        code_of(
            enroll_once(&m, &t, &c, |r, ex| {
                r.csr_der = vec![0x30, 0x03, 0x02, 0x01, 0x00];
                r.proof = proof(&c.key, &*t.secret, &r.csr_der, &r.hybrid_public_key, ex);
            })
            .await
        ),
        Code::InvalidArgument
    );
    assert!(m.store.list_clients("default").await.unwrap().is_empty());
    // Das Token ist weiter einloesbar.
    enroll_once(&m, &t, &c, |_, _| {}).await.unwrap();
    assert_eq!(m.store.list_clients("default").await.unwrap().len(), 1);
}

#[tokio::test]
async fn enrollment_pre_handshake_limit_closes_connections() {
    // Handler-Limit 1/min, Burst 1 -> Vor-Handshake-Burst 4.
    let m = TestMaster::start_with(LimitsConfig {
        enroll_per_minute: 1,
        enroll_burst: 1,
        ..LimitsConfig::default()
    })
    .await;
    let mut open = Vec::new();
    for _ in 0..4 {
        let mut tcp = TcpStream::connect(m.enroll_addr).await.unwrap();
        let mut buf = [0u8; 1];
        // Der Server wartet auf das ClientHello und schliesst nicht.
        assert!(
            tokio::time::timeout(Duration::from_millis(300), tcp.read(&mut buf))
                .await
                .is_err()
        );
        open.push(tcp);
    }
    let mut tcp = TcpStream::connect(m.enroll_addr).await.unwrap();
    let mut buf = [0u8; 1];
    let r = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut buf))
        .await
        .expect("connection was not closed before the handshake");
    assert!(matches!(r, Ok(0) | Err(_)));
}

#[tokio::test]
async fn enrollment_is_rate_limited_per_ip() {
    let m = TestMaster::start_with(LimitsConfig {
        enroll_per_minute: 1,
        enroll_burst: 2,
        ..LimitsConfig::default()
    })
    .await;
    let t = m.token("default", ClientKind::Client).await;
    let c = client_side();
    let mut codes = Vec::new();
    for _ in 0..4 {
        codes.push(code_of(
            enroll_once(&m, &t, &c, |r, _| r.proof.clear()).await,
        ));
    }
    assert_eq!(codes[0], Code::InvalidArgument);
    assert_eq!(codes[1], Code::InvalidArgument);
    assert_eq!(codes[2], Code::ResourceExhausted);
    assert_eq!(codes[3], Code::ResourceExhausted);
}

// ---------------------------------------------- Strict-Listener (Resolver)

type SyncStream = Pin<Box<dyn tokio_stream::Stream<Item = Result<SyncMessage, Status>> + Send>>;

struct Stub;

#[tonic::async_trait]
impl ClientService for Stub {
    async fn push_signals(&self, _: Request<Signed>) -> Result<Response<PushAck>, Status> {
        Err(Status::unimplemented("n/a"))
    }
    type SubscribeStream = SyncStream;
    async fn subscribe(
        &self,
        _: Request<SubscribeRequest>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        Err(Status::unimplemented("n/a"))
    }
    async fn renew(
        &self,
        _: Request<swarmblock_proto::v1::RenewRequest>,
    ) -> Result<Response<swarmblock_proto::v1::RenewResponse>, Status> {
        Err(Status::unimplemented("n/a"))
    }
    async fn heartbeat(
        &self,
        _: Request<HeartbeatRequest>,
    ) -> Result<Response<HeartbeatResponse>, Status> {
        Ok(Response::new(HeartbeatResponse { server_time_ms: 1 }))
    }
}

#[tokio::test]
async fn strict_listener_follows_client_status_and_revocation() {
    let m = TestMaster::start().await;
    let t = m.token("default", ClientKind::Client).await;
    let c = client_side();
    let resp = enroll_once(&m, &t, &c, |_, _| {}).await.unwrap();
    let Identity::Client { zone_id, client_id } =
        identity_from_cert_der(&resp.client_cert_der).unwrap()
    else {
        panic!()
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = m
        .identity
        .strict_acceptor(
            Arc::new(StoreResolver::new(
                m.store.clone(),
                Arc::new(swarmblock_master::clock::SystemClock),
                m.cfg.service.prev_cert_grace,
            )),
            &m.cfg,
        )
        .unwrap();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(ClientServiceServer::new(Stub))
            .serve_with_incoming(incoming(listener, acceptor, 8, None))
            .await
            .unwrap();
    });

    let client_cfg = tls::client_config(
        m.ca_der(),
        std::slice::from_ref(&resp.client_cert_der),
        &c.cert_key,
    )
    .unwrap();
    let try_heartbeat = || {
        let cfg = client_cfg.clone();
        let key = c.key.clone();
        let cert = resp.client_cert_der.clone();
        let master_key = m.identity.public_key().clone();
        async move {
            let ch = connect(
                &format!("http://localhost:{}", addr.port()),
                addr,
                cfg,
                key,
                &cert,
                master_key,
            )
            .await
            .map_err(|e| e.to_string())?;
            ClientServiceClient::new(ch)
                .heartbeat(HeartbeatRequest {})
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
    };

    // pending -> abgelehnt
    assert!(try_heartbeat().await.is_err());
    // active -> ok
    m.store
        .set_client_status(&zone_id, &client_id, ClientStatus::Active)
        .await
        .unwrap();
    try_heartbeat().await.unwrap();
    // suspended -> abgelehnt
    m.store
        .set_client_status(&zone_id, &client_id, ClientStatus::Suspended)
        .await
        .unwrap();
    assert!(try_heartbeat().await.is_err());
    // wieder active, dann Seriennummer widerrufen -> abgelehnt
    m.store
        .set_client_status(&zone_id, &client_id, ClientStatus::Active)
        .await
        .unwrap();
    try_heartbeat().await.unwrap();
    m.store
        .revoke(
            RevocationKind::CertSerial,
            &cert_serial(&resp.client_cert_der).unwrap(),
            "test",
            1,
        )
        .await
        .unwrap();
    assert!(try_heartbeat().await.is_err());
}
