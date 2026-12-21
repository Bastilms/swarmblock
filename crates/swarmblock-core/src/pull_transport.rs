//! Channel binding for HTTPS listeners (pull endpoint of the remote bouncer,
//! TECH_STACK 2.10, 3, 5.11): mTLS plus hybrid channel binding on the raw
//! TLS stream, *before* the HTTP start. The stream can afterwards be used by any
//! HTTP server or client (hyper).
//!
//! In contrast to [`crate::transport`] (master channels, gRPC/h2):
//!
//! * own context and exporter label ([`CTX_PULL_CHANNEL_BINDING`]), so that a
//!   binding can never be confused between the master and the pull channel;
//! * one listener serves both states: with a client certificate (strict, checked
//!   against the registered hybrid key of the agent) and without
//!   (enrollment; the key comes from the frame; membership is only proven by the
//!   one-time token, see [`AgentEnrollRequest`]).
//!
//! Frame and flow (initiator sends first, responder checks and replies)
//! correspond to [`crate::transport`].

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use swarmblock_proto::v1::ChannelBindingMessage;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::channel_binding::{
    cert_fingerprint, sign_binding_with, verify_binding_with, ChannelView, Role, EXPORTER_LEN,
};
use crate::crypto::{
    HybridKeyPair, HybridPublicKey, HybridSignature, KeyId, CTX_PULL_CHANNEL_BINDING,
};
use crate::pki::identity_from_cert_der;
use crate::tls::{export_binding_material_with_label, ReloadableServerCert};
use crate::transport::{
    read_frame, view, write_frame, PeerInfo, PeerResolver, TransportError,
    CLIENT_HANDSHAKE_TIMEOUT, PROTOCOL_VERSION,
};

/// Server stream after successful channel binding at the pull endpoint.
pub struct PullStream {
    inner: tokio_rustls::server::TlsStream<TcpStream>,
    info: PeerInfo,
}

impl PullStream {
    /// Checked peer information. `identity == None`: enrollment state (no client
    /// certificate; the key comes from the frame and is not yet registered).
    #[must_use]
    pub fn peer_info(&self) -> &PeerInfo {
        &self.info
    }
}

impl AsyncRead for PullStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PullStream {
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

fn own_message(
    key: &HybridKeyPair,
    view: &ChannelView,
    include_public_key: bool,
) -> Result<ChannelBindingMessage, TransportError> {
    let sig = sign_binding_with(CTX_PULL_CHANNEL_BINDING, key, view)?;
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
    verify_binding_with(CTX_PULL_CHANNEL_BINDING, expected_key, view, &sig)?;
    Ok(())
}

/// Accepting side of the pull endpoint: TLS accept plus channel binding as
/// responder. With client certificate: strict (resolution via `resolver`);
/// without it: enrollment state.
#[derive(Clone)]
pub struct PullAcceptor {
    /// TLS acceptor (`tls::pull_server_config_reloadable`).
    pub tls_acceptor: TlsAcceptor,
    /// Own hybrid key of the pull endpoint.
    pub own_key: Arc<HybridKeyPair>,
    /// Own server certificate (same instance as in the TLS configuration).
    pub own_cert: Arc<ReloadableServerCert>,
    /// Resolution of client certificates (registered agents; revoked ones
    /// return `Err`).
    pub resolver: Arc<dyn PeerResolver>,
    /// Timeout for TLS accept plus binding.
    pub handshake_timeout: Duration,
}

impl PullAcceptor {
    /// Performs TLS accept and channel binding.
    pub async fn accept(&self, tcp: TcpStream) -> Result<PullStream, TransportError> {
        let remote_addr = tcp.peer_addr()?;
        tokio::time::timeout(self.handshake_timeout, self.accept_inner(tcp, remote_addr))
            .await
            .map_err(|_| TransportError::Timeout)?
    }

    async fn accept_inner(
        &self,
        tcp: TcpStream,
        remote_addr: SocketAddr,
    ) -> Result<PullStream, TransportError> {
        let mut tls = self.tls_acceptor.accept(tcp).await?;
        let (exporter, peer_cert) = {
            let conn = tls.get_ref().1;
            let cert = conn
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| c.as_ref().to_vec());
            (
                export_binding_material_with_label(conn, CTX_PULL_CHANNEL_BINDING)?,
                cert,
            )
        };
        let own_fp = cert_fingerprint(&self.own_cert.leaf_der());
        let own_id = self.own_key.key_id();
        let info = if let Some(cert) = peer_cert {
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
        } else {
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
                peer_cert_der: None,
            }
        };
        Ok(PullStream { inner: tls, info })
    }
}

/// Expected pull endpoint key on the client side.
#[derive(Debug, Clone)]
pub enum PullExpected {
    /// Registered or pinned key (normal operation, renewal).
    Key(Box<HybridPublicKey>),
    /// Only the key ID is known (enrollment, from the token); the key comes from
    /// the response and must match the ID.
    KeyId(KeyId),
}

/// Established, bound client connection.
pub struct PullConnection {
    /// TLS stream after the channel binding (for hyper or similar).
    pub tls: tokio_rustls::client::TlsStream<TcpStream>,
    /// Verified key of the pull endpoint.
    pub server_key: HybridPublicKey,
    /// TLS exporter value (for channel-bound proofs).
    pub exporter: [u8; EXPORTER_LEN],
}

impl std::fmt::Debug for PullConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PullConnection").finish_non_exhaustive()
    }
}

/// Builds TCP, TLS and the channel binding (as initiator). `host` is the TLS server
/// name (DNS name or IP literal), `own_cert_der` the leaf from `config`
/// (without: enrollment).
pub async fn connect_pull(
    addr: SocketAddr,
    host: &str,
    config: Arc<ClientConfig>,
    own_key: &HybridKeyPair,
    own_cert_der: Option<&[u8]>,
    expected: PullExpected,
) -> Result<PullConnection, TransportError> {
    let name = ServerName::try_from(host.trim_matches(|c| c == '[' || c == ']').to_owned())
        .map_err(|_| TransportError::InvalidUri)?;
    let fut = async {
        let tcp = TcpStream::connect(addr).await?;
        let mut tls = TlsConnector::from(config).connect(name, tcp).await?;
        let (exporter, server_cert) = {
            let conn = tls.get_ref().1;
            let cert = conn
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| c.as_ref().to_vec())
                .ok_or(TransportError::MissingPeerCertificate)?;
            (
                export_binding_material_with_label(conn, CTX_PULL_CHANNEL_BINDING)?,
                cert,
            )
        };
        let own_fp = own_cert_der.map_or_else(|| cert_fingerprint(&[]), cert_fingerprint);
        let enrollment = matches!(expected, PullExpected::KeyId(_));
        let peer_key_id = match &expected {
            PullExpected::Key(k) => k.key_id(),
            PullExpected::KeyId(id) => *id,
        };
        let v = view(
            Role::Initiator,
            own_key.key_id(),
            peer_key_id,
            own_fp,
            cert_fingerprint(&server_cert),
            exporter,
        )?;
        write_frame(&mut tls, &own_message(own_key, &v, enrollment)?).await?;
        let reply = read_frame(&mut tls).await?;
        let server_key = match expected {
            PullExpected::Key(k) => *k,
            PullExpected::KeyId(id) => {
                let k = HybridPublicKey::from_bytes(&reply.public_key)?;
                if k.key_id() != id {
                    return Err(TransportError::KeyIdMismatch);
                }
                k
            }
        };
        check_message(&reply, &v, &server_key)?;
        Ok(PullConnection {
            tls,
            server_key,
            exporter,
        })
    };
    tokio::time::timeout(CLIENT_HANDSHAKE_TIMEOUT, fut)
        .await
        .map_err(|_| TransportError::Timeout)?
}

// ---------------------------------------------------------------------------
// Enrollment and renewal of a bouncer agent (HTTP payloads)
// ---------------------------------------------------------------------------

/// Path of the agent enrollment (`POST`, only in the enrollment state).
pub const PATH_AGENT_ENROLL: &str = "/v1/agent/enroll";
/// Path of the certificate renewal (`POST`, only with a valid client certificate).
pub const PATH_AGENT_RENEW: &str = "/v1/agent/renew";

/// Enrollment request of a bouncer agent (prost-encoded, `POST` to
/// [`PATH_AGENT_ENROLL`]).
#[derive(Clone, PartialEq, prost::Message)]
pub struct AgentEnrollRequest {
    /// One-time token (secret from the enrollment token).
    #[prost(bytes = "vec", tag = "1")]
    pub token: Vec<u8>,
    /// CSR (DER, Ed25519) for the TLS certificate.
    #[prost(bytes = "vec", tag = "2")]
    pub csr_der: Vec<u8>,
    /// Hybrid public key of the agent (`HybridPublicKey::to_bytes`).
    #[prost(bytes = "vec", tag = "3")]
    pub hybrid_public_key: Vec<u8>,
    /// Hybrid signature (context `CTX_AGENT_ENROLL`) over
    /// [`agent_enroll_proof_message`].
    #[prost(bytes = "vec", tag = "4")]
    pub proof: Vec<u8>,
}

/// Response to [`AgentEnrollRequest`].
#[derive(Clone, PartialEq, prost::Message)]
pub struct AgentEnrollResponse {
    /// Assigned agent ID.
    #[prost(string, tag = "1")]
    pub agent_id: String,
    /// Zone of the remote bouncer.
    #[prost(string, tag = "2")]
    pub zone_id: String,
    /// Issued certificate (DER).
    #[prost(bytes = "vec", tag = "3")]
    pub cert_der: Vec<u8>,
    /// CA of the pull endpoint (DER).
    #[prost(bytes = "vec", tag = "4")]
    pub ca_der: Vec<u8>,
}

/// Renewal request (`POST` to [`PATH_AGENT_RENEW`]).
#[derive(Clone, PartialEq, prost::Message)]
pub struct AgentRenewRequest {
    /// CSR (DER, Ed25519) with a new TLS key.
    #[prost(bytes = "vec", tag = "1")]
    pub csr_der: Vec<u8>,
    /// Hybrid signature (context `CTX_AGENT_RENEW`) over
    /// [`crate::renewal::renew_proof_message`] (CSR hash plus exporter).
    #[prost(bytes = "vec", tag = "2")]
    pub proof: Vec<u8>,
}

/// Response to [`AgentRenewRequest`].
#[derive(Clone, PartialEq, prost::Message)]
pub struct AgentRenewResponse {
    /// New certificate (DER).
    #[prost(bytes = "vec", tag = "1")]
    pub cert_der: Vec<u8>,
    /// CA of the pull endpoint (DER).
    #[prost(bytes = "vec", tag = "2")]
    pub ca_der: Vec<u8>,
}

/// Text of the enrollment proof:
/// `BLAKE3(token) || BLAKE3(csr) || hybrid_public_key || tls_exporter`.
#[must_use]
pub fn agent_enroll_proof_message(
    token_secret: &[u8],
    csr_der: &[u8],
    hybrid_public_key: &[u8],
    exporter: &[u8; EXPORTER_LEN],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(64 + hybrid_public_key.len() + EXPORTER_LEN);
    msg.extend_from_slice(blake3::hash(token_secret).as_bytes());
    msg.extend_from_slice(blake3::hash(csr_der).as_bytes());
    msg.extend_from_slice(hybrid_public_key);
    msg.extend_from_slice(exporter);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enroll_proof_binds_every_input() {
        let a = agent_enroll_proof_message(b"t", b"csr", b"pk", &[1; EXPORTER_LEN]);
        assert_ne!(
            a,
            agent_enroll_proof_message(b"u", b"csr", b"pk", &[1; EXPORTER_LEN])
        );
        assert_ne!(
            a,
            agent_enroll_proof_message(b"t", b"csR", b"pk", &[1; EXPORTER_LEN])
        );
        assert_ne!(
            a,
            agent_enroll_proof_message(b"t", b"csr", b"pK", &[1; EXPORTER_LEN])
        );
        assert_ne!(
            a,
            agent_enroll_proof_message(b"t", b"csr", b"pk", &[2; EXPORTER_LEN])
        );
    }

    #[test]
    fn messages_roundtrip() {
        use prost::Message;
        let r = AgentRenewRequest {
            csr_der: vec![1, 2],
            proof: vec![3],
        };
        assert_eq!(
            AgentRenewRequest::decode(r.encode_to_vec().as_slice()).unwrap(),
            r
        );
    }
}
