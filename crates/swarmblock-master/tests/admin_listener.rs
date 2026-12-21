//! Admin-Listener: Quell-IP-Vorpruefung vor dem TLS-Handshake, Leerlauf-Timeout und
//! Limit je Peer-IP.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use swarmblock_core::tls;
use swarmblock_master::api::{
    admin_tls_config, bind_admin, serve_admin_with, AdminListenerOptions, ApiState,
};
use swarmblock_master::clock::ManualClock;
use swarmblock_master::config::MasterConfig;
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::state::MasterState;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-adml-{hex}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Listener {
    _tmp: TempDir,
    addr: SocketAddr,
    identity: Arc<MasterIdentity>,
}

async fn start(sources: &[&str], opts: AdminListenerOptions) -> Listener {
    let tmp = TempDir::new();
    let cfg = MasterConfig {
        admin_allowed_sources: sources.iter().map(|s| (*s).to_owned()).collect(),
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
    let state = MasterState::new(store, identity.clone(), &cfg, clock).unwrap();
    let api_state = ApiState::new(state, &cfg).unwrap();
    let listener = bind_admin("127.0.0.1:0".parse().unwrap(), &[])
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let tls_cfg = admin_tls_config(&identity).unwrap();
    tokio::spawn(async move {
        serve_admin_with(listener, api_state, tls_cfg, opts, std::future::pending())
            .await
            .unwrap();
    });
    Listener {
        _tmp: tmp,
        addr,
        identity,
    }
}

/// `true`, wenn die Gegenseite die Verbindung innerhalb von `wait` schliesst.
async fn closed_within<R: tokio::io::AsyncRead + Unpin>(r: &mut R, wait: Duration) -> bool {
    let mut buf = [0u8; 64];
    match tokio::time::timeout(wait, r.read(&mut buf)).await {
        Ok(Ok(0) | Err(_)) => true,
        Ok(Ok(_)) | Err(_) => false,
    }
}

fn tls_client(ca: &[u8]) -> tokio_rustls::TlsConnector {
    use tokio_rustls::rustls::pki_types::CertificateDer;
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.to_vec())).unwrap();
    let mut c = ClientConfig::builder_with_provider(Arc::new(tls::crypto_provider()))
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    tokio_rustls::TlsConnector::from(Arc::new(c))
}

#[tokio::test]
async fn disallowed_source_is_closed_before_the_tls_handshake() {
    // 127.0.0.1 ist nicht erlaubt: der Server schliesst, ohne ein Wort zu lesen.
    let l = start(&["10.99.0.0/16"], AdminListenerOptions::default()).await;
    let mut tcp = TcpStream::connect(l.addr).await.unwrap();
    assert!(closed_within(&mut tcp, Duration::from_secs(2)).await);

    // Gegenprobe: erlaubte Quelle wird nicht geschlossen (der Server wartet auf das
    // ClientHello).
    let l = start(&["127.0.0.0/8"], AdminListenerOptions::default()).await;
    let mut tcp = TcpStream::connect(l.addr).await.unwrap();
    assert!(!closed_within(&mut tcp, Duration::from_millis(500)).await);
}

#[tokio::test]
async fn idle_connection_is_closed_after_the_timeout() {
    let opts = AdminListenerOptions {
        header_read_timeout: Duration::from_millis(400),
        idle_timeout: Duration::from_millis(400),
        ..AdminListenerOptions::default()
    };
    let l = start(&["127.0.0.0/8"], opts).await;
    let tcp = TcpStream::connect(l.addr).await.unwrap();
    let mut conn = tls_client(l.identity.ca.cert_der())
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    // Nach dem Handshake kommt keine Anfrage: die Verbindung wird geschlossen.
    assert!(closed_within(&mut conn, Duration::from_secs(5)).await);
}

#[tokio::test]
async fn connections_per_peer_ip_are_limited() {
    let opts = AdminListenerOptions {
        max_connections_per_ip: 2,
        ..AdminListenerOptions::default()
    };
    let l = start(&["127.0.0.0/8"], opts).await;
    let mut a = TcpStream::connect(l.addr).await.unwrap();
    let mut b = TcpStream::connect(l.addr).await.unwrap();
    assert!(!closed_within(&mut a, Duration::from_millis(300)).await);
    assert!(!closed_within(&mut b, Duration::from_millis(300)).await);
    // Die dritte Verbindung derselben IP wird sofort geschlossen.
    let mut c = TcpStream::connect(l.addr).await.unwrap();
    assert!(closed_within(&mut c, Duration::from_secs(2)).await);
    // Wird ein Platz frei, geht es wieder.
    drop(a);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut d = TcpStream::connect(l.addr).await.unwrap();
    assert!(!closed_within(&mut d, Duration::from_millis(300)).await);
}
