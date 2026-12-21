use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use swarmblock_core::crypto::{HybridKeyPair, HybridPublicKey, KeyId};
use swarmblock_core::pki::{generate_csr, CertificateAuthority, Identity};
use swarmblock_core::tls;
use swarmblock_core::transport::{
    connect, connect_enrollment, incoming, BindingAcceptor, BindingMode, PeerInfo, PeerResolver,
    PreHandshakeCheck, ResolvedPeer, TransportError,
};
use swarmblock_proto::v1::client_service_client::ClientServiceClient;
use swarmblock_proto::v1::client_service_server::{ClientService, ClientServiceServer};
use swarmblock_proto::v1::{
    HeartbeatRequest, HeartbeatResponse, PushAck, Signed, SubscribeRequest, SyncMessage,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tonic::{Request, Response, Status};

const DAY: Duration = Duration::from_secs(86_400);

fn client_id() -> Identity {
    Identity::Client {
        zone_id: "z1".into(),
        client_id: "c1".into(),
    }
}

struct Pki {
    ca: CertificateAuthority,
    server_cert: Vec<u8>,
    server_key: Vec<u8>,
    client_cert: Vec<u8>,
    client_key: Vec<u8>,
}

fn make_pki() -> Pki {
    let ca = CertificateAuthority::generate("m1").unwrap();
    let (server_cert, server_key) = ca
        .issue_server_cert(
            &Identity::Master {
                master_id: "m1".into(),
            },
            &["localhost".into()],
            &[],
            DAY,
        )
        .unwrap();
    let (csr, client_key) = generate_csr(&client_id()).unwrap();
    let client_cert = ca.issue_from_csr(&csr, &client_id(), DAY).unwrap();
    Pki {
        ca,
        server_cert,
        server_key: server_key.to_vec(),
        client_cert,
        client_key: client_key.to_vec(),
    }
}

struct FixedResolver(HybridPublicKey);

#[async_trait]
impl PeerResolver for FixedResolver {
    async fn resolve(&self, cert: &[u8]) -> Result<ResolvedPeer, TransportError> {
        Ok(ResolvedPeer {
            identity: swarmblock_core::pki::identity_from_cert_der(cert)?,
            expected_key: self.0.clone(),
        })
    }
}

struct DenyResolver;

#[async_trait]
impl PeerResolver for DenyResolver {
    async fn resolve(&self, _: &[u8]) -> Result<ResolvedPeer, TransportError> {
        Err(TransportError::UnknownPeer)
    }
}

type Seen = Arc<Mutex<Vec<PeerInfo>>>;

struct Stub(Seen);

type SyncStream = Pin<Box<dyn tokio_stream::Stream<Item = Result<SyncMessage, Status>> + Send>>;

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
        req: Request<HeartbeatRequest>,
    ) -> Result<Response<HeartbeatResponse>, Status> {
        let info = req
            .extensions()
            .get::<PeerInfo>()
            .cloned()
            .ok_or_else(|| Status::internal("no peer info"))?;
        self.0.lock().unwrap().push(info);
        Ok(Response::new(HeartbeatResponse { server_time_ms: 42 }))
    }
}

struct Server {
    addr: SocketAddr,
    seen: Seen,
}

async fn start_server(
    p: &Pki,
    own_key: Arc<HybridKeyPair>,
    resolver: Arc<dyn PeerResolver>,
    mode: BindingMode,
    timeout: Duration,
) -> Server {
    start_server_with(p, own_key, resolver, mode, timeout, None).await
}

async fn start_server_with(
    p: &Pki,
    own_key: Arc<HybridKeyPair>,
    resolver: Arc<dyn PeerResolver>,
    mode: BindingMode,
    timeout: Duration,
    pre_handshake: Option<PreHandshakeCheck>,
) -> Server {
    let cert = tls::ReloadableServerCert::new(&p.server_cert, &p.server_key, Vec::new()).unwrap();
    let cfg = match mode {
        BindingMode::Strict => tls::server_config_reloadable(p.ca.cert_der(), cert.clone()),
        BindingMode::Enrollment => {
            tls::enrollment_server_config_reloadable(p.ca.cert_der(), cert.clone())
        }
    }
    .unwrap();
    let acceptor = BindingAcceptor {
        tls_acceptor: tokio_rustls::TlsAcceptor::from(cfg),
        own_key,
        own_cert: cert,
        resolver,
        handshake_timeout: timeout,
        mode,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Seen = Arc::default();
    let svc = ClientServiceServer::new(Stub(seen.clone()));
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(svc)
            .serve_with_incoming(incoming(listener, acceptor, 8, pre_handshake))
            .await
            .unwrap();
    });
    Server { addr, seen }
}

fn uri(addr: SocketAddr) -> String {
    format!("http://localhost:{}", addr.port())
}

fn strict_client_cfg(p: &Pki) -> Arc<tokio_rustls::rustls::ClientConfig> {
    tls::client_config(
        p.ca.cert_der(),
        std::slice::from_ref(&p.client_cert),
        &p.client_key,
    )
    .unwrap()
}

async fn heartbeat(ch: tonic::transport::Channel) -> Result<Response<HeartbeatResponse>, Status> {
    ClientServiceClient::new(ch)
        .heartbeat(HeartbeatRequest {})
        .await
}

struct Setup {
    p: Pki,
    master: Arc<HybridKeyPair>,
    client: Arc<HybridKeyPair>,
}

fn setup() -> Setup {
    Setup {
        p: make_pki(),
        master: Arc::new(HybridKeyPair::generate().unwrap()),
        client: Arc::new(HybridKeyPair::generate().unwrap()),
    }
}

async fn strict_connect(
    s: &Setup,
    addr: SocketAddr,
    expected: HybridPublicKey,
) -> Result<tonic::transport::Channel, TransportError> {
    connect(
        &uri(addr),
        addr,
        strict_client_cfg(&s.p),
        s.client.clone(),
        &s.p.client_cert,
        expected,
    )
    .await
}

#[tokio::test]
async fn heartbeat_succeeds_with_identity() {
    let s = setup();
    let srv = start_server(
        &s.p,
        s.master.clone(),
        Arc::new(FixedResolver(s.client.public_key().clone())),
        BindingMode::Strict,
        Duration::from_secs(5),
    )
    .await;
    let ch = strict_connect(&s, srv.addr, s.master.public_key().clone())
        .await
        .unwrap();
    let r = heartbeat(ch).await.unwrap();
    assert_eq!(r.into_inner().server_time_ms, 42);
    let seen = srv.seen.lock().unwrap();
    assert_eq!(seen[0].identity, Some(client_id()));
    assert_eq!(seen[0].key_id, s.client.key_id());
    assert!(seen[0].remote_addr.ip().is_loopback());
}

#[tokio::test]
async fn wrong_server_key_fails() {
    let s = setup();
    let srv = start_server(
        &s.p,
        s.master.clone(),
        Arc::new(FixedResolver(s.client.public_key().clone())),
        BindingMode::Strict,
        Duration::from_secs(5),
    )
    .await;
    let other = HybridKeyPair::generate().unwrap();
    assert!(strict_connect(&s, srv.addr, other.public_key().clone())
        .await
        .is_err());
}

#[tokio::test]
async fn resolver_key_mismatch_fails_and_server_keeps_running() {
    let s = setup();
    let other = HybridKeyPair::generate().unwrap();
    // Server kennt für dieses Zertifikat einen anderen Schlüssel.
    let srv = start_server(
        &s.p,
        s.master.clone(),
        Arc::new(FixedResolver(other.public_key().clone())),
        BindingMode::Strict,
        Duration::from_secs(5),
    )
    .await;
    assert!(strict_connect(&s, srv.addr, s.master.public_key().clone())
        .await
        .is_err());
    // Mit dem registrierten Schlüssel gelingt es.
    let good = Setup {
        p: make_pki_with(&s.p),
        master: s.master.clone(),
        client: Arc::new(other),
    };
    let ch = strict_connect(&good, srv.addr, s.master.public_key().clone())
        .await
        .unwrap();
    heartbeat(ch).await.unwrap();
}

fn make_pki_with(p: &Pki) -> Pki {
    Pki {
        ca: CertificateAuthority::from_der(p.ca.cert_der(), p.ca.key_pkcs8()).unwrap(),
        server_cert: p.server_cert.clone(),
        server_key: p.server_key.clone(),
        client_cert: p.client_cert.clone(),
        client_key: p.client_key.clone(),
    }
}

#[tokio::test]
async fn unknown_peer_is_rejected() {
    let s = setup();
    let srv = start_server(
        &s.p,
        s.master.clone(),
        Arc::new(DenyResolver),
        BindingMode::Strict,
        Duration::from_secs(5),
    )
    .await;
    assert!(strict_connect(&s, srv.addr, s.master.public_key().clone())
        .await
        .is_err());
}

async fn raw_tls(s: &Setup, addr: SocketAddr) -> tokio_rustls::client::TlsStream<TcpStream> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    TlsConnector::from(strict_client_cfg(&s.p))
        .connect(name, tcp)
        .await
        .unwrap()
}

#[tokio::test]
async fn missing_binding_times_out_without_affecting_others() {
    let s = setup();
    let srv = start_server(
        &s.p,
        s.master.clone(),
        Arc::new(FixedResolver(s.client.public_key().clone())),
        BindingMode::Strict,
        Duration::from_millis(500),
    )
    .await;
    let mut raw = raw_tls(&s, srv.addr).await;
    // Währenddessen funktionieren andere Verbindungen.
    let ch = strict_connect(&s, srv.addr, s.master.public_key().clone())
        .await
        .unwrap();
    heartbeat(ch).await.unwrap();
    // Der stumme Client wird nach dem Timeout getrennt.
    let mut buf = [0u8; 16];
    let r = tokio::time::timeout(Duration::from_secs(5), raw.read(&mut buf))
        .await
        .expect("server did not close");
    assert!(matches!(r, Ok(0) | Err(_)));
}

#[tokio::test]
async fn oversized_frame_aborts() {
    let s = setup();
    let srv = start_server(
        &s.p,
        s.master.clone(),
        Arc::new(FixedResolver(s.client.public_key().clone())),
        BindingMode::Strict,
        Duration::from_secs(30),
    )
    .await;
    let mut raw = raw_tls(&s, srv.addr).await;
    raw.write_all(&(16 * 1024u32 + 1).to_be_bytes())
        .await
        .unwrap();
    raw.flush().await.unwrap();
    let mut buf = [0u8; 16];
    // Weit vor dem Handshake-Timeout wird getrennt.
    let r = tokio::time::timeout(Duration::from_secs(5), raw.read(&mut buf))
        .await
        .expect("server did not close");
    assert!(matches!(r, Ok(0) | Err(_)));
    let ch = strict_connect(&s, srv.addr, s.master.public_key().clone())
        .await
        .unwrap();
    heartbeat(ch).await.unwrap();
}

#[tokio::test]
async fn enrollment_succeeds_without_client_certificate() {
    let s = setup();
    let srv = start_server(
        &s.p,
        s.master.clone(),
        Arc::new(DenyResolver),
        BindingMode::Enrollment,
        Duration::from_secs(5),
    )
    .await;
    let cfg = tls::enrollment_client_config(s.p.ca.cert_der()).unwrap();
    let (ch, master_key, _exporter) = connect_enrollment(
        &uri(srv.addr),
        srv.addr,
        cfg,
        s.client.clone(),
        s.master.key_id(),
    )
    .await
    .unwrap();
    assert_eq!(master_key, *s.master.public_key());
    heartbeat(ch).await.unwrap();
    let seen = srv.seen.lock().unwrap();
    assert_eq!(seen[0].identity, None);
    assert_eq!(seen[0].public_key, *s.client.public_key());
}

#[tokio::test]
async fn enrollment_wrong_key_id_aborts() {
    let s = setup();
    let srv = start_server(
        &s.p,
        s.master.clone(),
        Arc::new(DenyResolver),
        BindingMode::Enrollment,
        Duration::from_secs(5),
    )
    .await;
    let cfg = tls::enrollment_client_config(s.p.ca.cert_der()).unwrap();
    let wrong = KeyId::from_bytes([9u8; 32]);
    assert!(
        connect_enrollment(&uri(srv.addr), srv.addr, cfg, s.client.clone(), wrong)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn pre_handshake_check_closes_connection_before_tls() {
    let s = setup();
    let allow = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = allow.clone();
    let check: PreHandshakeCheck =
        Arc::new(move |ip| ip.is_loopback() && flag.load(std::sync::atomic::Ordering::SeqCst));
    let srv = start_server_with(
        &s.p,
        s.master.clone(),
        Arc::new(FixedResolver(s.client.public_key().clone())),
        BindingMode::Strict,
        Duration::from_secs(5),
        Some(check),
    )
    .await;
    // Abgelehnt: TCP wird sofort geschlossen, ohne dass der Server TLS spricht.
    let mut raw = TcpStream::connect(srv.addr).await.unwrap();
    let mut buf = [0u8; 16];
    let r = tokio::time::timeout(Duration::from_secs(2), raw.read(&mut buf))
        .await
        .expect("server did not close");
    assert!(matches!(r, Ok(0) | Err(_)));
    assert!(strict_connect(&s, srv.addr, s.master.public_key().clone())
        .await
        .is_err());
    // Erlaubt: Verbindung funktioniert, der Server laeuft weiter.
    allow.store(true, std::sync::atomic::Ordering::SeqCst);
    let ch = strict_connect(&s, srv.addr, s.master.public_key().clone())
        .await
        .unwrap();
    heartbeat(ch).await.unwrap();
}
