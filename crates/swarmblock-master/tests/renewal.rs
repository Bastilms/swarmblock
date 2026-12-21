//! Integrationstests: Zertifikatserneuerung von Clients/Bouncern (`ClientService.Renew`)
//! und des Master-Serverzertifikats (echte TCP-Verbindungen, mTLS, Temp-Verzeichnis).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use swarmblock_core::channel_binding::cert_fingerprint;
use swarmblock_core::crypto::{HybridKeyPair, CTX_ENROLL, CTX_RENEW, CTX_SIGNAL_BATCH};
use swarmblock_core::pki::{
    cert_serial, cert_validity, generate_csr, identity_from_cert_der, Identity,
};
use swarmblock_core::renewal::renew_proof_message;
use swarmblock_core::tls;
use swarmblock_core::transport::{connect, connect_enrollment, connect_with_exporter};
use swarmblock_master::admin::{Actor, Admin};
use swarmblock_master::clock::{Clock, ManualClock};
use swarmblock_master::config::{MasterConfig, ServiceConfig};
use swarmblock_master::identity::{renew_server_cert_if_due, MasterIdentity};
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::keystore::KeyStore;
use swarmblock_master::serve::{serve_client, serve_enrollment};
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{
    AuditFilter, AuditLog, ClientKind, ClientStatus, ClientStore, SqliteStore, StateStore,
    ZoneStore,
};
use swarmblock_master::token::create_enrollment_token;
use swarmblock_proto::v1::client_service_client::ClientServiceClient;
use swarmblock_proto::v1::enrollment_service_client::EnrollmentServiceClient;
use swarmblock_proto::v1::{EnrollRequest, HeartbeatRequest, RenewRequest, RenewResponse};
use tokio::net::{TcpListener, TcpStream};
use tonic::transport::Channel;
use tonic::Code;

const ZONE: &str = "test";

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-renew-{hex}"));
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
    _tmp: TempDir,
    cfg: MasterConfig,
    store: Arc<SqliteStore>,
    identity: Arc<MasterIdentity>,
    state: Arc<MasterState<SqliteStore>>,
    clock: Arc<ManualClock>,
    admin: Admin<SqliteStore>,
    enroll_addr: SocketAddr,
    grpc_addr: SocketAddr,
}

struct TestClient {
    key: Arc<HybridKeyPair>,
    cert: Vec<u8>,
    cert_key: Vec<u8>,
    zone_id: String,
    client_id: String,
}

impl Env {
    async fn start() -> Self {
        let tmp = TempDir::new();
        let cfg = MasterConfig {
            service: ServiceConfig::default(),
            ..MasterConfig::for_tests("m1", tmp.0.join("data"))
        };
        init(&cfg).await.unwrap();
        let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
        let identity = Arc::new(
            MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
                .await
                .unwrap(),
        );
        let clock = Arc::new(ManualClock::new(swarmblock_master::util::now_millis()));
        store
            .create_zone(ZONE, "{}", clock.now_millis())
            .await
            .unwrap();
        let state = MasterState::new(store.clone(), identity.clone(), &cfg, clock.clone()).unwrap();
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
        let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_addr = grpc_listener.local_addr().unwrap();
        {
            let (state, cfg) = (state.clone(), cfg.clone());
            tokio::spawn(async move {
                serve_client(grpc_listener, state, &cfg, std::future::pending())
                    .await
                    .unwrap();
            });
        }
        Self {
            _tmp: tmp,
            cfg,
            store,
            identity,
            admin: Admin::new(state.clone()),
            state,
            clock,
            enroll_addr,
            grpc_addr,
        }
    }

    async fn enroll(&self, kind: ClientKind) -> TestClient {
        let text = create_enrollment_token(&self.cfg, ZONE, kind, Duration::from_secs(600))
            .await
            .unwrap();
        let token = swarmblock_core::enroll_token::EnrollmentToken::parse(&text).unwrap();
        let key = Arc::new(HybridKeyPair::generate().unwrap());
        let (csr, cert_key) = generate_csr(&Identity::Client {
            zone_id: "hint".into(),
            client_id: "hint".into(),
        })
        .unwrap();
        let cfg = tls::enrollment_client_config_pinned(token.master_ca_fingerprint).unwrap();
        let (channel, _, exporter) = connect_enrollment(
            &format!("http://localhost:{}", self.enroll_addr.port()),
            self.enroll_addr,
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
        let resp = EnrollmentServiceClient::new(channel)
            .enroll(EnrollRequest {
                token: token.secret.to_vec(),
                csr_der: csr,
                proof,
                hybrid_public_key: pk,
            })
            .await
            .unwrap()
            .into_inner();
        let (zone_id, client_id) = match identity_from_cert_der(&resp.client_cert_der).unwrap() {
            Identity::Client { zone_id, client_id } => (zone_id, client_id),
            Identity::Bouncer {
                zone_id,
                bouncer_id,
            } => (zone_id, bouncer_id),
            _ => panic!("unexpected identity"),
        };
        TestClient {
            key,
            cert: resp.client_cert_der,
            cert_key: cert_key.to_vec(),
            zone_id,
            client_id,
        }
    }

    async fn active(&self, kind: ClientKind) -> TestClient {
        let c = self.enroll(kind).await;
        self.admin
            .approve_client(&c.zone_id, &c.client_id, &Actor::operator("op"))
            .await
            .unwrap();
        c
    }

    fn tls_for(&self, c: &TestClient) -> Arc<tokio_rustls::rustls::ClientConfig> {
        tls::client_config(
            self.identity.ca.cert_der(),
            std::slice::from_ref(&c.cert),
            &c.cert_key,
        )
        .unwrap()
    }

    async fn channel(&self, c: &TestClient) -> Result<(Channel, [u8; 32]), String> {
        connect_with_exporter(
            &format!("http://localhost:{}", self.grpc_addr.port()),
            self.grpc_addr,
            self.tls_for(c),
            c.key.clone(),
            &c.cert,
            self.identity.public_key().clone(),
        )
        .await
        .map_err(|e| e.to_string())
    }

    /// Verbindung samt Kanalbindung moeglich (Resolver akzeptiert das Zertifikat)?
    async fn heartbeat_ok(&self, c: &TestClient) -> bool {
        connect(
            &format!("http://localhost:{}", self.grpc_addr.port()),
            self.grpc_addr,
            self.tls_for(c),
            c.key.clone(),
            &c.cert,
            self.identity.public_key().clone(),
        )
        .await
        .is_ok()
    }

    /// Fuehrt eine Erneuerung mit eigenem CSR und Proof durch.
    async fn renew(
        &self,
        c: &TestClient,
        hint: &Identity,
    ) -> Result<(RenewResponse, Vec<u8>), tonic::Status> {
        let (ch, exporter) = self.channel(c).await.unwrap();
        let (csr, key) = generate_csr(hint).unwrap();
        let proof = c
            .key
            .sign(CTX_RENEW, &renew_proof_message(&csr, &exporter))
            .unwrap()
            .to_bytes();
        let resp = ClientServiceClient::new(ch)
            .renew(RenewRequest {
                csr_der: csr,
                proof,
            })
            .await?
            .into_inner();
        Ok((resp, key.to_vec()))
    }

    async fn record(&self, c: &TestClient) -> swarmblock_master::store::ClientRecord {
        self.store
            .get_client(&c.zone_id, &c.client_id)
            .await
            .unwrap()
            .unwrap()
    }
}

/// Die Zertifikatsfelder und der Status sind unveraendert (`last_addr` darf sich aendern).
fn assert_unchanged(
    now: &swarmblock_master::store::ClientRecord,
    before: &swarmblock_master::store::ClientRecord,
) {
    assert_eq!(now.cert_serial, before.cert_serial);
    assert_eq!(now.prev_cert_serial, before.prev_cert_serial);
    assert_eq!(now.cert_renewed_at, before.cert_renewed_at);
    assert_eq!(now.status, before.status);
}

fn own(c: &TestClient) -> Identity {
    Identity::Client {
        zone_id: c.zone_id.clone(),
        client_id: c.client_id.clone(),
    }
}

fn updated(c: &TestClient, resp: RenewResponse, key: Vec<u8>) -> TestClient {
    TestClient {
        key: c.key.clone(),
        cert: resp.cert_der,
        cert_key: key,
        zone_id: c.zone_id.clone(),
        client_id: c.client_id.clone(),
    }
}

#[tokio::test]
async fn renewal_swaps_serial_keeps_identity_and_old_serial_works_until_replaced() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let old_serial = cert_serial(&a.cert).unwrap();
    assert!(env.heartbeat_ok(&a).await);
    let (ch, _) = env.channel(&a).await.unwrap();
    ClientServiceClient::new(ch)
        .heartbeat(HeartbeatRequest {})
        .await
        .unwrap();

    let (resp, key) = env.renew(&a, &own(&a)).await.unwrap();
    assert_eq!(identity_from_cert_der(&resp.cert_der).unwrap(), own(&a));
    assert_eq!(resp.ca_chain_der, vec![env.identity.ca.cert_der().to_vec()]);
    assert_eq!(
        resp.not_after_ms,
        cert_validity(&resp.cert_der).unwrap().not_after_ms
    );
    let new_serial = cert_serial(&resp.cert_der).unwrap();
    assert_ne!(new_serial, old_serial);
    let rec = env.record(&a).await;
    assert_eq!(rec.cert_serial, Some(new_serial.clone()));
    assert_eq!(rec.prev_cert_serial, Some(old_serial.clone()));
    assert!(rec.cert_renewed_at.is_some());
    assert_eq!(rec.status, ClientStatus::Active);
    // Der hybride Identitaetsschluessel bleibt gleich.
    assert_eq!(rec.key_id, *a.key.key_id().as_bytes());

    // Altes Zertifikat (Uebergang) und neues (neuer TLS-Schluessel) funktionieren; die
    // erste Verbindung mit dem neuen Zertifikat beendet den Uebergang.
    let b = updated(&a, resp, key);
    assert!(env.heartbeat_ok(&a).await);
    assert!(env.heartbeat_ok(&b).await);
    assert_eq!(env.record(&a).await.prev_cert_serial, None);
    assert!(
        !env.heartbeat_ok(&a).await,
        "old serial ends with first use of the new one"
    );

    // Audit-Eintraege: Absicht vor Ergebnis.
    let intended = env
        .store
        .list_filtered(
            &AuditFilter {
                action: Some("client.cert_renew_intended".into()),
                ..AuditFilter::default()
            },
            10,
            None,
        )
        .await
        .unwrap();
    assert_eq!(intended.len(), 1);
    let events = env
        .store
        .list_filtered(
            &AuditFilter {
                action: Some("client.cert_renewed".into()),
                ..AuditFilter::default()
            },
            10,
            None,
        )
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert!(intended[0].id < events[0].id);
    assert_eq!(
        events[0].target.as_deref(),
        Some(format!("{ZONE}/{}", a.client_id).as_str())
    );
    assert_eq!(
        events[0].details["new_serial"],
        swarmblock_master::util::hex(&new_serial)
    );

    // Zweite Erneuerung nach dem Mindestabstand: Das urspruengliche Zertifikat ist
    // dann weder aktuell noch vorherig und wird abgelehnt.
    env.clock.advance(11 * 60 * 1000);
    let (resp2, key2) = env.renew(&b, &own(&a)).await.unwrap();
    let c = updated(&a, resp2, key2);
    assert!(env.heartbeat_ok(&b).await, "previous serial stays valid");
    assert!(env.heartbeat_ok(&c).await);
    assert!(
        !env.heartbeat_ok(&b).await,
        "ended with first use of the new one"
    );
    assert!(!env.heartbeat_ok(&a).await, "twice superseded serial");
}

#[tokio::test]
async fn previous_serial_stops_working_when_the_old_certificate_expires() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    // Kurzlebiges aktuelles Zertifikat (gleicher TLS-Schluessel-Typ, gleiche Identitaet).
    let (csr, key) = generate_csr(&own(&a)).unwrap();
    let short = env
        .identity
        .ca
        .issue_from_csr(&csr, &own(&a), Duration::from_secs(3))
        .unwrap();
    env.store
        .set_client_cert_serial(&a.zone_id, &a.client_id, &cert_serial(&short).unwrap())
        .await
        .unwrap();
    let a = TestClient {
        cert: short,
        cert_key: key.to_vec(),
        ..a
    };
    assert!(env.heartbeat_ok(&a).await);

    let (resp, key) = env.renew(&a, &own(&a)).await.unwrap();
    let b = updated(&a, resp, key);
    assert!(
        env.heartbeat_ok(&a).await,
        "old certificate valid until expiry"
    );
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(!env.heartbeat_ok(&a).await, "expired certificate rejected");
    assert!(env.heartbeat_ok(&b).await);
}

#[tokio::test]
async fn identity_comes_from_the_certificate_not_the_csr() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let foreign = Identity::Client {
        zone_id: "other-zone".into(),
        client_id: "c-0000000000000001".into(),
    };
    let (resp, _) = env.renew(&a, &foreign).await.unwrap();
    assert_eq!(identity_from_cert_der(&resp.cert_der).unwrap(), own(&a));
    // Auch als Bouncer-Hinweis im CSR bleibt es die Client-Identitaet.
    env.clock.advance(11 * 60 * 1000);
    let hint = Identity::Bouncer {
        zone_id: ZONE.into(),
        bouncer_id: "b-0000000000000001".into(),
    };
    let (resp, _) = env.renew(&a, &hint).await.unwrap();
    assert_eq!(identity_from_cert_der(&resp.cert_der).unwrap(), own(&a));
}

#[tokio::test]
async fn wrong_proof_is_rejected_and_changes_nothing() {
    let env = Env::start().await;
    // Je Variante ein eigener Client (die Versuche pro Client sind begrenzt).
    for variant in 0..4 {
        let a = env.active(ClientKind::Client).await;
        let before = env.record(&a).await;
        let (ch, exporter) = env.channel(&a).await.unwrap();
        let (csr, _) = generate_csr(&own(&a)).unwrap();
        let msg = renew_proof_message(&csr, &exporter);
        let proof = match variant {
            // fremder hybrider Schluessel
            0 => HybridKeyPair::generate()
                .unwrap()
                .sign(CTX_RENEW, &msg)
                .unwrap(),
            // falscher Kontext
            1 => a.key.sign(CTX_SIGNAL_BATCH, &msg).unwrap(),
            // Exporter eines anderen Kanals
            2 => a
                .key
                .sign(CTX_RENEW, &renew_proof_message(&csr, &[7; 32]))
                .unwrap(),
            // Proof fuer einen anderen CSR
            _ => a
                .key
                .sign(
                    CTX_RENEW,
                    &renew_proof_message(&generate_csr(&own(&a)).unwrap().0, &exporter),
                )
                .unwrap(),
        }
        .to_bytes();
        let err = ClientServiceClient::new(ch)
            .renew(RenewRequest {
                csr_der: csr,
                proof,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated, "variant {variant}");
        assert_unchanged(&env.record(&a).await, &before);
    }

    // Falsche Proof-Laenge und kaputter CSR.
    let a = env.active(ClientKind::Client).await;
    let before = env.record(&a).await;
    let (ch, exporter) = env.channel(&a).await.unwrap();
    let mut api = ClientServiceClient::new(ch);
    let (csr, _) = generate_csr(&own(&a)).unwrap();
    let err = api
        .renew(RenewRequest {
            csr_der: csr,
            proof: vec![1, 2, 3],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    let junk = vec![0x30, 0x03, 0x02, 0x01, 0x00];
    let proof = a
        .key
        .sign(CTX_RENEW, &renew_proof_message(&junk, &exporter))
        .unwrap()
        .to_bytes();
    let err = api
        .renew(RenewRequest {
            csr_der: junk,
            proof,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    assert_unchanged(&env.record(&a).await, &before);
}

#[tokio::test]
async fn renewal_is_rate_limited_per_client() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let (resp, key) = env.renew(&a, &own(&a)).await.unwrap();
    let b = updated(&a, resp, key);
    let err = env.renew(&b, &own(&a)).await.unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);
    // Ein anderer Client ist nicht betroffen.
    let other = env.active(ClientKind::Client).await;
    env.renew(&other, &own(&other)).await.unwrap();
    // Nach dem Mindestabstand geht es wieder.
    env.clock.advance(10 * 60 * 1000 + 1);
    env.renew(&b, &own(&a)).await.unwrap();
}

#[tokio::test]
async fn suspended_removed_or_pending_clients_cannot_renew() {
    let env = Env::start().await;
    let op = Actor::operator("op");

    // Suspendiert: bestehende Verbindung und neue Verbindung.
    let a = env.active(ClientKind::Client).await;
    let (ch, exporter) = env.channel(&a).await.unwrap();
    env.admin
        .suspend_client(&a.zone_id, &a.client_id, &op)
        .await
        .unwrap();
    let (csr, _) = generate_csr(&own(&a)).unwrap();
    let proof = a
        .key
        .sign(CTX_RENEW, &renew_proof_message(&csr, &exporter))
        .unwrap()
        .to_bytes();
    let err = ClientServiceClient::new(ch)
        .renew(RenewRequest {
            csr_der: csr,
            proof,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
    assert!(env.channel(&a).await.is_err());
    assert_eq!(env.record(&a).await.cert_renewed_at, None);

    // Entfernt (Seriennummer auf der Sperrliste).
    let r = env.active(ClientKind::Client).await;
    let (ch, exporter) = env.channel(&r).await.unwrap();
    env.admin
        .remove_client(&r.zone_id, &r.client_id, &Actor::admin("admin-1"))
        .await
        .unwrap();
    let (csr, _) = generate_csr(&own(&r)).unwrap();
    let proof = r
        .key
        .sign(CTX_RENEW, &renew_proof_message(&csr, &exporter))
        .unwrap()
        .to_bytes();
    let err = ClientServiceClient::new(ch)
        .renew(RenewRequest {
            csr_der: csr,
            proof,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);

    // Pending (nie freigegeben): schon die Verbindung scheitert.
    let p = env.enroll(ClientKind::Client).await;
    assert!(env.channel(&p).await.is_err());
}

#[tokio::test]
async fn revoked_previous_serial_is_removed_with_the_client() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let old_serial = cert_serial(&a.cert).unwrap();
    env.renew(&a, &own(&a)).await.unwrap();
    env.admin
        .remove_client(&a.zone_id, &a.client_id, &Actor::admin("admin-1"))
        .await
        .unwrap();
    use swarmblock_master::store::{RevocationKind, RevocationStore};
    assert!(env
        .store
        .is_revoked(RevocationKind::CertSerial, &old_serial)
        .await
        .unwrap());
}

#[tokio::test]
async fn bouncer_can_renew() {
    let env = Env::start().await;
    let b = env.active(ClientKind::Bouncer).await;
    let hint = Identity::Bouncer {
        zone_id: b.zone_id.clone(),
        bouncer_id: b.client_id.clone(),
    };
    let (resp, key) = env.renew(&b, &hint).await.unwrap();
    assert_eq!(identity_from_cert_der(&resp.cert_der).unwrap(), hint);
    let nb = updated(&b, resp, key);
    assert!(env.heartbeat_ok(&nb).await);
    assert_eq!(
        env.record(&b).await.cert_serial,
        Some(cert_serial(&nb.cert).unwrap())
    );
}

#[tokio::test]
async fn server_certificate_is_renewed_and_new_handshakes_use_it() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let issuer = &env.state.server_cert_issuer;
    let old_cert = env.identity.server_cert_der();

    // Eine bestehende Verbindung ueberlebt den Austausch.
    let (existing, _) = env.channel(&a).await.unwrap();
    let mut existing = ClientServiceClient::new(existing);
    existing.heartbeat(HeartbeatRequest {}).await.unwrap();

    // Standard (30 Tage): noch nicht faellig.
    assert!(!env.state.run_server_cert_check().await.unwrap());
    assert_eq!(env.identity.server_cert_der(), old_cert);

    // Fuer das Zertifikat mit 365 Tagen Restlaufzeit ist 400 Tage "faellig".
    assert!(renew_server_cert_if_due(
        &env.identity,
        issuer,
        env.store.as_ref(),
        env.clock.now_millis(),
        Duration::from_secs(400 * 86_400),
    )
    .await
    .unwrap());
    let new_cert = env.identity.server_cert_der();
    assert_ne!(new_cert, old_cert);
    assert_eq!(
        identity_from_cert_der(&new_cert).unwrap(),
        Identity::Master {
            master_id: "m1".into()
        }
    );
    // Persistiert (DB und Keystore) und beim Neustart wieder geladen.
    let reloaded = MasterIdentity::load(&open_keystore(&env.cfg), env.store.as_ref())
        .await
        .unwrap();
    assert_eq!(reloaded.server_cert_der(), new_cert);
    assert_eq!(
        open_keystore(&env.cfg)
            .load_tls_key()
            .await
            .unwrap()
            .unwrap()
            .as_slice(),
        env.identity.tls_key().as_slice()
    );
    assert!(env
        .store
        .get_state("server_cert_der_b64")
        .await
        .unwrap()
        .is_some());
    let events = env
        .store
        .list_filtered(
            &AuditFilter {
                action: Some("master.server_cert_renewed".into()),
                ..AuditFilter::default()
            },
            10,
            None,
        )
        .await
        .unwrap();
    assert_eq!(events.len(), 1);

    // Neue TLS-Handshakes auf dem Client-Listener liefern das neue Zertifikat.
    let connector = tokio_rustls::TlsConnector::from(env.tls_for(&a));
    let tcp = TcpStream::connect(env.grpc_addr).await.unwrap();
    let tls = connector
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let seen = tls.get_ref().1.peer_certificates().unwrap()[0]
        .as_ref()
        .to_vec();
    assert_eq!(cert_fingerprint(&seen), cert_fingerprint(&new_cert));
    drop(tls);
    // ... und die volle Verbindung samt Kanalbindung klappt mit dem neuen Zertifikat.
    assert!(env.heartbeat_ok(&a).await);
    // Die bestehende Verbindung laeuft weiter.
    existing.heartbeat(HeartbeatRequest {}).await.unwrap();

    // Enrollment-Listener: Kette enthaelt das neue Leaf und die CA.
    let token = swarmblock_core::enroll_token::EnrollmentToken::parse(
        &create_enrollment_token(&env.cfg, ZONE, ClientKind::Client, Duration::from_secs(600))
            .await
            .unwrap(),
    )
    .unwrap();
    let cfg = tls::enrollment_client_config_pinned(token.master_ca_fingerprint).unwrap();
    connect_enrollment(
        &format!("http://localhost:{}", env.enroll_addr.port()),
        env.enroll_addr,
        cfg,
        Arc::new(HybridKeyPair::generate().unwrap()),
        token.master_key_id,
    )
    .await
    .unwrap();

    // Ein zweiter Lauf mit Standardfrist erneuert nicht erneut.
    assert!(!env.state.run_server_cert_check().await.unwrap());
}

#[tokio::test]
async fn already_expired_server_certificate_is_replaced_at_the_check() {
    let env = Env::start().await;
    let before = env.identity.server_cert_der();
    // Uhr ein Jahr und einen Tag vor: Restlaufzeit negativ.
    env.clock.advance(366 * 86_400_000);
    assert!(env.state.run_server_cert_check().await.unwrap());
    assert_ne!(env.identity.server_cert_der(), before);
}

#[tokio::test]
async fn previous_serial_expires_after_the_grace_period() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    env.renew(&a, &own(&a)).await.unwrap();
    // Innerhalb der Frist gilt das alte Zertifikat (auch zum Erneuern).
    env.clock.advance(23 * 3_600 * 1000);
    assert!(env.heartbeat_ok(&a).await);
    // Danach nicht mehr.
    env.clock.advance(2 * 3_600 * 1000);
    assert!(!env.heartbeat_ok(&a).await, "grace period elapsed");
}

#[tokio::test]
async fn previous_serial_is_dead_when_the_current_one_is_revoked() {
    use swarmblock_master::store::{RevocationKind, RevocationStore};
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let (resp, _) = env.renew(&a, &own(&a)).await.unwrap();
    assert!(env.heartbeat_ok(&a).await);
    env.store
        .revoke(
            RevocationKind::CertSerial,
            &cert_serial(&resp.cert_der).unwrap(),
            "compromised",
            env.clock.now_millis(),
        )
        .await
        .unwrap();
    assert!(
        !env.heartbeat_ok(&a).await,
        "previous follows the revoked current"
    );
}

#[tokio::test]
async fn retry_with_previous_certificate_after_a_lost_response_is_not_rate_limited() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    // Die Antwort der ersten Erneuerung geht verloren; das alte Zertifikat gilt weiter.
    let (lost, _) = env.renew(&a, &own(&a)).await.unwrap();
    let lost_serial = cert_serial(&lost.cert_der).unwrap();
    let (resp, key) = env.renew(&a, &own(&a)).await.unwrap();
    let new_serial = cert_serial(&resp.cert_der).unwrap();
    assert_ne!(lost_serial, new_serial);
    let rec = env.record(&a).await;
    assert_eq!(rec.cert_serial, Some(new_serial));
    // Mit dem ausgelieferten (aktuellen) Zertifikat gilt das Mindestintervall.
    let b = updated(&a, resp, key);
    let err = env.renew(&b, &own(&a)).await.unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);
}
