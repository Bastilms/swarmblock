//! Transportschicht: mTLS (tokio-rustls) plus hybride Kanalbindung auf dem
//! rohen TLS-Stream, vor dem HTTP/2-Start (TECH_STACK Abschnitte 3, 5.2, 5.11).
//!
//! Rahmen: u32 big-endian Länge + prost-kodierte `ChannelBindingMessage`
//! (max. 16 KiB). Der Initiator (TCP-Client) sendet zuerst, der Responder
//! prüft und antwortet, der Initiator prüft. Geprüft wird immer gegen den
//! erwarteten, registrierten bzw. gepinnten Schlüssel; einzige Ausnahme ist
//! das Enrollment (siehe [`BindingMode::Enrollment`], [`connect_enrollment`]).
//!
//! Im Enrollment gibt es kein Client-Zertifikat; als Fingerprint der
//! fehlenden Zertifikatsseite geht der BLAKE3-Hash der leeren Eingabe in die
//! Bindung ein.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use hyper_util::rt::TokioIo;
use prost::Message;
use swarmblock_proto::v1::ChannelBindingMessage;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, ConnectionCommon};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tonic::codegen::http::Uri;
use tonic::transport::server::Connected;
use tonic::transport::{Channel, Endpoint};

use crate::channel_binding::{
    cert_fingerprint, sign_binding, verify_binding, ChannelBindingError, ChannelView, Role,
    CERT_FINGERPRINT_LEN, EXPORTER_LEN,
};
use crate::crypto::{CryptoError, HybridKeyPair, HybridPublicKey, HybridSignature, KeyId};
use crate::pki::{identity_from_cert_der, Identity, PkiError};
use crate::tls::{export_binding_material, ReloadableServerCert, TlsError};

/// Maximale Größe eines Kanalbindungs-Rahmens (ohne Längenpräfix).
pub const MAX_FRAME_LEN: usize = 16 * 1024;
/// Protokollversion der Kanalbindung.
pub const PROTOCOL_VERSION: u32 = 1;
/// Timeout für TLS- und Bindungs-Handshake auf Client-Seite.
pub const CLIENT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// HTTP/2-Keepalive der ausgehenden Verbindungen (erkennt tote Gegenstellen).
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// Wartezeit auf die Antwort eines Keepalive-Pings.
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);

/// Fehler der Transportschicht.
#[derive(Debug, Error)]
pub enum TransportError {
    /// I/O-Fehler (inkl. TLS-Handshake).
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    /// Handshake-Timeout.
    #[error("handshake timed out")]
    Timeout,
    /// Rahmen größer als erlaubt.
    #[error("binding frame too large: {0} bytes")]
    FrameTooLarge(usize),
    /// Rahmen nicht dekodierbar oder inhaltlich ungültig.
    #[error("invalid binding frame")]
    InvalidFrame,
    /// Gegenseite nutzt eine andere Protokollversion.
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u32),
    /// Peer-Zertifikat fehlt.
    #[error("peer certificate missing")]
    MissingPeerCertificate,
    /// Peer ist nicht bekannt/zugelassen.
    #[error("unknown or inactive peer")]
    UnknownPeer,
    /// Resolver-Identität passt nicht zum Zertifikat.
    #[error("resolved identity does not match certificate")]
    IdentityMismatch,
    /// Key-ID im Rahmen passt nicht zum erwarteten Schlüssel.
    #[error("key id does not match the expected key")]
    KeyIdMismatch,
    /// Ungültige URI.
    #[error("invalid uri")]
    InvalidUri,
    /// Zertifikat/Identität.
    #[error(transparent)]
    Pki(#[from] PkiError),
    /// Krypto-Fehler.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Kanalbindung ungültig.
    #[error(transparent)]
    ChannelBinding(#[from] ChannelBindingError),
    /// TLS-Fehler (Exporter).
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// tonic-Transportfehler.
    #[error("transport error: {0}")]
    Tonic(#[from] tonic::transport::Error),
}

/// Aufgelöster Peer: Identität und erwarteter (registrierter) Schlüssel.
#[derive(Debug, Clone)]
pub struct ResolvedPeer {
    /// Identität (muss zum Zertifikat passen).
    pub identity: Identity,
    /// Registrierter hybrider Public Key.
    pub expected_key: HybridPublicKey,
}

/// Löst ein Peer-Zertifikat zu Identität und erwartetem Schlüssel auf.
#[async_trait]
pub trait PeerResolver: Send + Sync {
    /// Unbekannte/inaktive Peers liefern `Err`.
    async fn resolve(&self, peer_cert_der: &[u8]) -> Result<ResolvedPeer, TransportError>;
}

/// Betriebsmodus des Servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingMode {
    /// Pflicht-mTLS, Client-Schlüssel kommt vom Resolver.
    Strict,
    /// Enrollment: kein Client-Zertifikat, Client-Schlüssel kommt aus dem Rahmen.
    Enrollment,
}

/// Geprüfte Informationen über die Gegenseite, als Request-Extension.
#[derive(Debug, Clone)]
pub struct PeerInfo {
    /// Identität aus dem Zertifikat; `None` im Enrollment.
    pub identity: Option<Identity>,
    /// Key-ID des Peers.
    pub key_id: KeyId,
    /// Hybrider Public Key des Peers.
    pub public_key: HybridPublicKey,
    /// Adresse des Peers.
    pub remote_addr: SocketAddr,
    /// TLS-Exporter-Wert des Kanals (für kanalgebundene Beweise, z. B. Enrollment-Proof).
    pub exporter: [u8; EXPORTER_LEN],
    /// Leaf-Zertifikat des Peers (DER); `None`, wenn keines präsentiert wurde (Enrollment).
    pub peer_cert_der: Option<Vec<u8>>,
}

/// Server-Stream nach erfolgreicher Kanalbindung.
pub struct BoundStream {
    inner: tokio_rustls::server::TlsStream<TcpStream>,
    info: PeerInfo,
}

impl BoundStream {
    /// Geprüfte Peer-Informationen.
    #[must_use]
    pub fn peer_info(&self) -> &PeerInfo {
        &self.info
    }
}

impl AsyncRead for BoundStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoundStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Connected for BoundStream {
    type ConnectInfo = PeerInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.info.clone()
    }
}

pub(crate) fn view(
    own_role: Role,
    own_key_id: KeyId,
    peer_key_id: KeyId,
    own_fp: [u8; CERT_FINGERPRINT_LEN],
    peer_fp: [u8; CERT_FINGERPRINT_LEN],
    exporter: [u8; EXPORTER_LEN],
) -> Result<ChannelView, TransportError> {
    ChannelView::new(
        own_role,
        own_key_id,
        peer_key_id,
        own_fp,
        peer_fp,
        PROTOCOL_VERSION,
        exporter,
    )
    .map_err(TransportError::from)
}

pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    msg: &ChannelBindingMessage,
) -> Result<(), TransportError> {
    let body = msg.encode_to_vec();
    if body.len() > MAX_FRAME_LEN {
        return Err(TransportError::FrameTooLarge(body.len()));
    }
    let len = u32::try_from(body.len()).map_err(|_| TransportError::InvalidFrame)?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    w.write_all(&out).await?;
    w.flush().await?;
    Ok(())
}

pub(crate) async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<ChannelBindingMessage, TransportError> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| TransportError::FrameTooLarge(usize::MAX))?;
    if len > MAX_FRAME_LEN {
        return Err(TransportError::FrameTooLarge(len));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    ChannelBindingMessage::decode(&body[..]).map_err(|_| TransportError::InvalidFrame)
}

fn own_message(
    key: &HybridKeyPair,
    view: &ChannelView,
    include_public_key: bool,
) -> Result<ChannelBindingMessage, TransportError> {
    let sig = sign_binding(key, view)?;
    Ok(ChannelBindingMessage {
        key_id: key.key_id().as_bytes().to_vec(),
        signature: sig.to_bytes(),
        protocol_version: PROTOCOL_VERSION,
        public_key: if include_public_key {
            key.public_key().to_bytes()
        } else {
            Vec::new()
        },
    })
}

fn check_message(
    msg: &ChannelBindingMessage,
    view: &ChannelView,
    expected_key: &HybridPublicKey,
) -> Result<(), TransportError> {
    if msg.protocol_version != PROTOCOL_VERSION {
        return Err(TransportError::UnsupportedVersion(msg.protocol_version));
    }
    if msg.key_id.as_slice() != expected_key.key_id().as_bytes() {
        return Err(TransportError::KeyIdMismatch);
    }
    let sig = HybridSignature::from_bytes(&msg.signature)?;
    verify_binding(expected_key, view, &sig)?;
    Ok(())
}

fn exporter_of<D>(conn: &ConnectionCommon<D>) -> Result<[u8; EXPORTER_LEN], TransportError> {
    Ok(export_binding_material(conn)?)
}

/// Annehmende Seite: TLS-Accept plus Kanalbindung als Responder.
#[derive(Clone)]
pub struct BindingAcceptor {
    /// TLS-Acceptor (Strict: `server_config`, Enrollment: `enrollment_server_config`).
    pub tls_acceptor: TlsAcceptor,
    /// Eigener hybrider Schlüssel.
    pub own_key: Arc<HybridKeyPair>,
    /// Eigenes Serverzertifikat; dieselbe Instanz, die der TLS-Konfiguration als
    /// `ResolvesServerCert` dient. Der Fingerprint der Kanalbindung wird je
    /// Verbindung aus dem aktuellen Leaf gebildet. Beim Austausch des Zertifikats
    /// kann ein genau zeitgleich laufender Handshake scheitern (Bindung gegen das
    /// andere Zertifikat); der Peer verbindet sich dann erneut.
    pub own_cert: Arc<ReloadableServerCert>,
    /// Auflösung der Client-Zertifikate (nur im Modus Strict genutzt).
    pub resolver: Arc<dyn PeerResolver>,
    /// Timeout für TLS-Accept plus Bindung.
    pub handshake_timeout: Duration,
    /// Modus.
    pub mode: BindingMode,
}

impl BindingAcceptor {
    /// Führt TLS-Accept und Kanalbindung durch.
    pub async fn accept(&self, tcp: TcpStream) -> Result<BoundStream, TransportError> {
        let remote_addr = tcp.peer_addr()?;
        tokio::time::timeout(self.handshake_timeout, self.accept_inner(tcp, remote_addr))
            .await
            .map_err(|_| TransportError::Timeout)?
    }

    async fn accept_inner(
        &self,
        tcp: TcpStream,
        remote_addr: SocketAddr,
    ) -> Result<BoundStream, TransportError> {
        let mut tls = self.tls_acceptor.accept(tcp).await?;
        let (exporter, peer_cert) = {
            let conn = tls.get_ref().1;
            let cert = conn
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| c.as_ref().to_vec());
            (exporter_of(conn)?, cert)
        };
        let own_fp = cert_fingerprint(&self.own_cert.leaf_der());
        let own_id = self.own_key.key_id();

        let info = match self.mode {
            BindingMode::Strict => {
                let cert = peer_cert.ok_or(TransportError::MissingPeerCertificate)?;
                let resolved = self.resolver.resolve(&cert).await?;
                if identity_from_cert_der(&cert)? != resolved.identity {
                    return Err(TransportError::IdentityMismatch);
                }
                let v = view(
                    Role::Responder,
                    own_id,
                    resolved.expected_key.key_id(),
                    own_fp,
                    cert_fingerprint(&cert),
                    exporter,
                )?;
                let msg = read_frame(&mut tls).await?;
                check_message(&msg, &v, &resolved.expected_key)?;
                write_frame(&mut tls, &own_message(&self.own_key, &v, false)?).await?;
                PeerInfo {
                    identity: Some(resolved.identity),
                    key_id: resolved.expected_key.key_id(),
                    public_key: resolved.expected_key,
                    remote_addr,
                    exporter,
                    peer_cert_der: Some(cert),
                }
            }
            BindingMode::Enrollment => {
                let msg = read_frame(&mut tls).await?;
                let client_key = HybridPublicKey::from_bytes(&msg.public_key)?;
                let v = view(
                    Role::Responder,
                    own_id,
                    client_key.key_id(),
                    own_fp,
                    cert_fingerprint(&[]),
                    exporter,
                )?;
                check_message(&msg, &v, &client_key)?;
                write_frame(&mut tls, &own_message(&self.own_key, &v, true)?).await?;
                PeerInfo {
                    identity: None,
                    key_id: client_key.key_id(),
                    public_key: client_key,
                    remote_addr,
                    exporter,
                    peer_cert_der: peer_cert,
                }
            }
        };
        Ok(BoundStream { inner: tls, info })
    }
}

/// Vorprüfung je Remote-IP vor dem TLS-Accept; `false` schließt die
/// Verbindung sofort.
pub type PreHandshakeCheck = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// Stream für `tonic::transport::Server::serve_with_incoming`.
///
/// Mit `pre_handshake` wird jede TCP-Verbindung vor dem TLS-Accept geprüft und
/// bei `false` sofort geschlossen. Handshakes laufen in eigenen Tasks (höchstens `max_concurrent_handshakes`
/// gleichzeitig); fehlgeschlagene werden geloggt und übersprungen. Muss in
/// einer Tokio-Runtime aufgerufen werden. Der Hintergrundtask endet, wenn
/// der Stream fallengelassen wird.
pub fn incoming(
    listener: TcpListener,
    acceptor: BindingAcceptor,
    max_concurrent_handshakes: usize,
    pre_handshake: Option<PreHandshakeCheck>,
) -> impl tokio_stream::Stream<Item = Result<BoundStream, io::Error>> {
    let limit = max_concurrent_handshakes.max(1);
    let (tx, rx) = mpsc::channel::<Result<BoundStream, io::Error>>(limit);
    let sem = Arc::new(Semaphore::new(limit));
    tokio::spawn(async move {
        loop {
            let permit = tokio::select! {
                () = tx.closed() => break,
                p = sem.clone().acquire_owned() => match p {
                    Ok(p) => p,
                    Err(_) => break,
                },
            };
            let tcp = tokio::select! {
                () = tx.closed() => break,
                r = listener.accept() => match r {
                    Ok((tcp, _)) => tcp,
                    Err(e) => {
                        tracing::warn!(error = %e, "tcp accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };
            if let Some(check) = &pre_handshake {
                match tcp.peer_addr() {
                    Ok(addr) if check(addr.ip()) => {}
                    Ok(addr) => {
                        tracing::warn!(remote = %addr.ip(), "connection rejected before handshake");
                        continue;
                    }
                    Err(_) => continue,
                }
            }
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let result = acceptor.accept(tcp).await;
                drop(permit);
                match result {
                    Ok(stream) => {
                        let _ = tx.send(Ok(stream)).await;
                    }
                    Err(e) => tracing::warn!(error = %e, "handshake failed"),
                }
            });
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

fn server_name(uri: &Uri) -> Result<ServerName<'static>, TransportError> {
    let host = uri.host().ok_or(TransportError::InvalidUri)?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    ServerName::try_from(host.to_owned()).map_err(|_| TransportError::InvalidUri)
}

type HandshakeOutcome = (
    tokio_rustls::client::TlsStream<TcpStream>,
    HybridPublicKey,
    [u8; EXPORTER_LEN],
);

/// Client-Seite des Handshakes (TCP, TLS, Bindung als Initiator). Liefert den
/// verifizierten Server-Schlüssel.
async fn client_handshake(
    addr: SocketAddr,
    name: ServerName<'static>,
    config: Arc<ClientConfig>,
    own_key: &HybridKeyPair,
    own_cert_der: Option<&[u8]>,
    expected: Expected,
) -> Result<HandshakeOutcome, TransportError> {
    let tcp = TcpStream::connect(addr).await?;
    let mut tls = TlsConnector::from(config).connect(name, tcp).await?;
    let (exporter, server_cert) = {
        let conn = tls.get_ref().1;
        let cert = conn
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref().to_vec())
            .ok_or(TransportError::MissingPeerCertificate)?;
        (exporter_of(conn)?, cert)
    };
    let own_fp = own_cert_der.map_or_else(|| cert_fingerprint(&[]), cert_fingerprint);
    let server_fp = cert_fingerprint(&server_cert);
    let enrollment = matches!(expected, Expected::KeyId(_));
    let peer_key_id = match &expected {
        Expected::Key(k) => k.key_id(),
        Expected::KeyId(id) => *id,
    };
    let v = view(
        Role::Initiator,
        own_key.key_id(),
        peer_key_id,
        own_fp,
        server_fp,
        exporter,
    )?;
    write_frame(&mut tls, &own_message(own_key, &v, enrollment)?).await?;
    let reply = read_frame(&mut tls).await?;
    let server_key = match expected {
        Expected::Key(k) => *k,
        Expected::KeyId(id) => {
            let k = HybridPublicKey::from_bytes(&reply.public_key)?;
            if k.key_id() != id {
                return Err(TransportError::KeyIdMismatch);
            }
            k
        }
    };
    check_message(&reply, &v, &server_key)?;
    Ok((tls, server_key, exporter))
}

enum Expected {
    Key(Box<HybridPublicKey>),
    KeyId(KeyId),
}

type Slot = Arc<Mutex<Option<(HybridPublicKey, [u8; EXPORTER_LEN])>>>;

async fn connect_inner(
    uri: &str,
    addr: SocketAddr,
    config: Arc<ClientConfig>,
    own_key: Arc<HybridKeyPair>,
    own_cert_der: Option<Vec<u8>>,
    expected: Arc<dyn Fn() -> Expected + Send + Sync>,
    slot: Slot,
) -> Result<Channel, TransportError> {
    let parsed: Uri = uri.parse().map_err(|_| TransportError::InvalidUri)?;
    let name = server_name(&parsed)?;
    let endpoint = Endpoint::from_shared(uri.to_owned())
        .map_err(|_| TransportError::InvalidUri)?
        .http2_keep_alive_interval(KEEPALIVE_INTERVAL)
        .keep_alive_timeout(KEEPALIVE_TIMEOUT)
        .keep_alive_while_idle(true);
    let connector = tower::service_fn(move |_uri: Uri| {
        let name = name.clone();
        let config = config.clone();
        let own_key = own_key.clone();
        let own_cert_der = own_cert_der.clone();
        let expected = expected.clone();
        let slot = slot.clone();
        async move {
            let fut = client_handshake(
                addr,
                name,
                config,
                &own_key,
                own_cert_der.as_deref(),
                expected(),
            );
            let (tls, server_key, exporter) = tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, fut)
                .await
                .map_err(|_| TransportError::Timeout)??;
            if let Ok(mut g) = slot.lock() {
                *g = Some((server_key, exporter));
            }
            Ok::<_, TransportError>(TokioIo::new(tls))
        }
    });
    Ok(endpoint.connect_with_connector(connector).await?)
}

/// Verbindet sich mit einem Master (mTLS plus Kanalbindung gegen den
/// gepinnten `expected_server_key`). `uri` muss das Schema `http://` haben
/// (TLS macht der eigene Connector); der Host der URI ist der TLS-Servername.
/// `own_cert_der` ist das Leaf-Zertifikat aus `client_config` (für den
/// Fingerprint in der Bindung).
pub async fn connect(
    uri: &str,
    addr: SocketAddr,
    client_config: Arc<ClientConfig>,
    own_key: Arc<HybridKeyPair>,
    own_cert_der: &[u8],
    expected_server_key: HybridPublicKey,
) -> Result<Channel, TransportError> {
    connect_inner(
        uri,
        addr,
        client_config,
        own_key,
        Some(own_cert_der.to_vec()),
        Arc::new(move || Expected::Key(Box::new(expected_server_key.clone()))),
        Arc::new(Mutex::new(None)),
    )
    .await
}

/// Wie [`connect`], liefert zusätzlich den TLS-Exporter-Wert des aufgebauten
/// Kanals (für kanalgebundene Beweise, z. B. den Erneuerungs-Proof). Der Kanal
/// sollte nur für kurze Aufrufe genutzt werden: Baut tonic die Verbindung später
/// neu auf, gilt der Exporter nicht mehr.
pub async fn connect_with_exporter(
    uri: &str,
    addr: SocketAddr,
    client_config: Arc<ClientConfig>,
    own_key: Arc<HybridKeyPair>,
    own_cert_der: &[u8],
    expected_server_key: HybridPublicKey,
) -> Result<(Channel, [u8; EXPORTER_LEN]), TransportError> {
    let slot: Slot = Arc::new(Mutex::new(None));
    let channel = connect_inner(
        uri,
        addr,
        client_config,
        own_key,
        Some(own_cert_der.to_vec()),
        Arc::new(move || Expected::Key(Box::new(expected_server_key.clone()))),
        slot.clone(),
    )
    .await?;
    let (_, exporter) = slot
        .lock()
        .ok()
        .and_then(|mut g| g.take())
        .ok_or(TransportError::InvalidFrame)?;
    Ok((channel, exporter))
}

/// Enrollment-Verbindung ohne Client-Zertifikat. Der Master-Schlüssel wird
/// gegen `expected_master_key_id` (Fingerprint aus dem Token) geprüft und
/// zurückgegeben, ebenso der TLS-Exporter des Kanals (für den Enrollment-Proof).
pub async fn connect_enrollment(
    uri: &str,
    addr: SocketAddr,
    enrollment_client_config: Arc<ClientConfig>,
    own_key: Arc<HybridKeyPair>,
    expected_master_key_id: KeyId,
) -> Result<(Channel, HybridPublicKey, [u8; EXPORTER_LEN]), TransportError> {
    let slot: Slot = Arc::new(Mutex::new(None));
    let channel = connect_inner(
        uri,
        addr,
        enrollment_client_config,
        own_key,
        None,
        Arc::new(move || Expected::KeyId(expected_master_key_id)),
        slot.clone(),
    )
    .await?;
    let (key, exporter) = slot
        .lock()
        .ok()
        .and_then(|mut g| g.take())
        .ok_or(TransportError::InvalidFrame)?;
    Ok((channel, key, exporter))
}
