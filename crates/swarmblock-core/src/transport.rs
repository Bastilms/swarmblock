//! Transport layer: mTLS (tokio-rustls) plus hybrid channel binding on the raw TLS
//! stream, before the HTTP/2 start (TECH_STACK sections 3, 5.2, 5.11).
//!
//! Frame: u32 big-endian length + prost-encoded `ChannelBindingMessage`
//! (max. 16 KiB). The initiator (TCP client) sends first, the responder checks and
//! replies, the initiator checks. Checking is always against the expected,
//! registered or pinned key; the only exception is enrollment (see
//! [`BindingMode::Enrollment`], [`connect_enrollment`]).
//!
//! In enrollment there is no client certificate; the fingerprint of the missing
//! certificate side is the BLAKE3 hash of the empty input, which enters the
//! binding.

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

/// Maximum size of a channel binding frame (without length prefix).
pub const MAX_FRAME_LEN: usize = 16 * 1024;
/// Protocol version of the channel binding.
pub const PROTOCOL_VERSION: u32 = 1;
/// Timeout for the TLS and binding handshake on the client side.
pub const CLIENT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// HTTP/2 keepalive of outgoing connections (detects dead peers).
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// Waiting time for the response to a keepalive ping.
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);

/// Errors of the transport layer.
#[derive(Debug, Error)]
pub enum TransportError {
    /// I/O error (incl. TLS handshake).
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    /// Handshake timeout.
    #[error("handshake timed out")]
    Timeout,
    /// Frame larger than permitted.
    #[error("binding frame too large: {0} bytes")]
    FrameTooLarge(usize),
    /// Frame cannot be decoded or is invalid in content.
    #[error("invalid binding frame")]
    InvalidFrame,
    /// Counterpart uses a different protocol version.
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u32),
    /// Peer certificate missing.
    #[error("peer certificate missing")]
    MissingPeerCertificate,
    /// Peer is not known/admitted.
    #[error("unknown or inactive peer")]
    UnknownPeer,
    /// Resolver identity does not match the certificate.
    #[error("resolved identity does not match certificate")]
    IdentityMismatch,
    /// Key ID in the frame does not match the expected key.
    #[error("key id does not match the expected key")]
    KeyIdMismatch,
    /// Invalid URI.
    #[error("invalid uri")]
    InvalidUri,
    /// Certificate/identity.
    #[error(transparent)]
    Pki(#[from] PkiError),
    /// Crypto error.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Channel binding invalid.
    #[error(transparent)]
    ChannelBinding(#[from] ChannelBindingError),
    /// TLS error (exporter).
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// tonic transport error.
    #[error("transport error: {0}")]
    Tonic(#[from] tonic::transport::Error),
}

/// Resolved peer: identity and expected (registered) key.
#[derive(Debug, Clone)]
pub struct ResolvedPeer {
    /// Identity (must match the certificate).
    pub identity: Identity,
    /// Registered hybrid public key.
    pub expected_key: HybridPublicKey,
}

/// Resolves a peer certificate to identity and expected key.
#[async_trait]
pub trait PeerResolver: Send + Sync {
    /// Unknown/inactive peers return `Err`.
    async fn resolve(&self, peer_cert_der: &[u8]) -> Result<ResolvedPeer, TransportError>;
}

/// Operating mode of the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingMode {
    /// Mandatory mTLS; the client key comes from the resolver.
    Strict,
    /// Enrollment: no client certificate; the client key comes from the frame.
    Enrollment,
}

/// Checked information about the counterpart, as a request extension.
#[derive(Debug, Clone)]
pub struct PeerInfo {
    /// Identity from the certificate; `None` in enrollment.
    pub identity: Option<Identity>,
    /// Key ID of the peer.
    pub key_id: KeyId,
    /// Hybrid public key of the peer.
    pub public_key: HybridPublicKey,
    /// Address of the peer.
    pub remote_addr: SocketAddr,
    /// TLS exporter value of the channel (for channel-bound proofs, e.g. the enrollment proof).
    pub exporter: [u8; EXPORTER_LEN],
    /// Leaf certificate of the peer (DER); `None` if none was presented (enrollment).
    pub peer_cert_der: Option<Vec<u8>>,
}

/// Server stream after successful channel binding.
pub struct BoundStream {
    inner: tokio_rustls::server::TlsStream<TcpStream>,
    info: PeerInfo,
}

impl BoundStream {
    /// Checked peer information.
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

/// Accepting side: TLS accept plus channel binding as responder.
#[derive(Clone)]
pub struct BindingAcceptor {
    /// TLS acceptor (strict: `server_config`, enrollment: `enrollment_server_config`).
    pub tls_acceptor: TlsAcceptor,
    /// Own hybrid key.
    pub own_key: Arc<HybridKeyPair>,
    /// Own server certificate; the same instance that serves the TLS configuration as
    /// `ResolvesServerCert`. The channel binding fingerprint is formed per connection
    /// from the current leaf. When the certificate is exchanged, a handshake running at
    /// exactly the same time may fail (binding against the other certificate); the peer
    /// then reconnects.
    pub own_cert: Arc<ReloadableServerCert>,
    /// Resolution of client certificates (used only in strict mode).
    pub resolver: Arc<dyn PeerResolver>,
    /// Timeout for TLS accept plus binding.
    pub handshake_timeout: Duration,
    /// Mode.
    pub mode: BindingMode,
}

impl BindingAcceptor {
    /// Performs TLS accept and channel binding.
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

/// Pre-check per remote IP before the TLS accept; `false` closes the
/// connection immediately.
pub type PreHandshakeCheck = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// Stream for `tonic::transport::Server::serve_with_incoming`.
///
/// With `pre_handshake`, every TCP connection is checked before the TLS accept and
/// closed immediately on `false`. Handshakes run in their own tasks (at most
/// `max_concurrent_handshakes` at the same time); failed ones are logged and skipped.
/// Must be called within a Tokio runtime. The background task ends when the stream
/// is dropped.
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

/// Client side of the handshake (TCP, TLS, binding as initiator). Returns the
/// verified server key.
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

/// Connects to a master (mTLS plus channel binding against the pinned
/// `expected_server_key`). `uri` must have the scheme `http://` (TLS is handled by
/// our own connector); the host of the URI is the TLS server name.
/// `own_cert_der` is the leaf certificate from `client_config` (for the fingerprint
/// in the binding).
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

/// Like [`connect`], additionally returns the TLS exporter value of the established
/// channel (for channel-bound proofs, e.g. the renewal proof). The channel should
/// only be used for short calls: if tonic re-establishes the connection later, the
/// exporter no longer applies.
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

/// Enrollment connection without client certificate. The master key is checked
/// against `expected_master_key_id` (fingerprint from the token) and returned, as
/// is the TLS exporter of the channel (for the enrollment proof).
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
