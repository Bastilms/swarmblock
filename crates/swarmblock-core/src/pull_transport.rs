//! Kanalbindung für HTTPS-Listener (Pull-Endpunkt des Remote-Bouncers,
//! TECH_STACK 2.10, 3, 5.11): mTLS plus hybride Kanalbindung auf dem rohen
//! TLS-Stream, *vor* dem HTTP-Start. Der Stream kann danach von einem
//! beliebigen HTTP-Server bzw. -Client (hyper) genutzt werden.
//!
//! Im Unterschied zu [`crate::transport`] (Master-Kanäle, gRPC/h2) gilt:
//!
//! * eigenes Kontext- und Exporter-Label ([`CTX_PULL_CHANNEL_BINDING`]), damit
//!   eine Bindung nie zwischen Master- und Pull-Kanal verwechselt werden kann;
//! * ein Listener bedient beide Zustände: mit Client-Zertifikat (strikt, Prüfung
//!   gegen den registrierten hybriden Schlüssel des Agents) und ohne
//!   (Enrollment, der Schlüssel kommt aus dem Rahmen; die Zugehörigkeit weist
//!   erst das Einmal-Token nach, siehe [`AgentEnrollRequest`]).
//!
//! Rahmen und Ablauf (Initiator sendet zuerst, Responder prüft und antwortet)
//! entsprechen [`crate::transport`].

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

/// Server-Stream nach erfolgreicher Kanalbindung am Pull-Endpunkt.
pub struct PullStream {
    inner: tokio_rustls::server::TlsStream<TcpStream>,
    info: PeerInfo,
}

impl PullStream {
    /// Geprüfte Peer-Informationen. `identity == None`: Enrollment-Zustand
    /// (kein Client-Zertifikat, der Schlüssel stammt aus dem Rahmen und ist
    /// noch nicht registriert).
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

/// Annehmende Seite des Pull-Endpunkts: TLS-Accept plus Kanalbindung als
/// Responder. Mit Client-Zertifikat strikt (Auflösung über `resolver`), ohne
/// im Enrollment-Zustand.
#[derive(Clone)]
pub struct PullAcceptor {
    /// TLS-Acceptor (`tls::pull_server_config_reloadable`).
    pub tls_acceptor: TlsAcceptor,
    /// Eigener hybrider Schlüssel des Pull-Endpunkts.
    pub own_key: Arc<HybridKeyPair>,
    /// Eigenes Serverzertifikat (dieselbe Instanz wie in der TLS-Konfiguration).
    pub own_cert: Arc<ReloadableServerCert>,
    /// Auflösung der Client-Zertifikate (registrierte Agents; widerrufene
    /// liefern `Err`).
    pub resolver: Arc<dyn PeerResolver>,
    /// Timeout für TLS-Accept plus Bindung.
    pub handshake_timeout: Duration,
}

impl PullAcceptor {
    /// Führt TLS-Accept und Kanalbindung durch.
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

/// Erwarteter Pull-Endpunkt-Schlüssel auf Client-Seite.
#[derive(Debug, Clone)]
pub enum PullExpected {
    /// Registrierter bzw. gepinnter Schlüssel (normaler Betrieb, Erneuerung).
    Key(Box<HybridPublicKey>),
    /// Nur die Key-ID ist bekannt (Enrollment, aus dem Token); der Schlüssel
    /// kommt aus der Antwort und muss zur ID passen.
    KeyId(KeyId),
}

/// Aufgebaute, gebundene Client-Verbindung.
pub struct PullConnection {
    /// TLS-Stream nach der Kanalbindung (für hyper o. Ä.).
    pub tls: tokio_rustls::client::TlsStream<TcpStream>,
    /// Verifizierter Schlüssel des Pull-Endpunkts.
    pub server_key: HybridPublicKey,
    /// TLS-Exporter-Wert (für kanalgebundene Beweise).
    pub exporter: [u8; EXPORTER_LEN],
}

impl std::fmt::Debug for PullConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PullConnection").finish_non_exhaustive()
    }
}

/// Baut TCP, TLS und die Kanalbindung (als Initiator) auf. `host` ist der
/// TLS-Servername (DNS-Name oder IP-Literal), `own_cert_der` das Leaf aus
/// `config` (ohne: Enrollment).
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
// Enrollment und Erneuerung eines Bouncer-Agents (HTTP-Nutzdaten)
// ---------------------------------------------------------------------------

/// Pfad des Agent-Enrollments (`POST`, nur im Enrollment-Zustand).
pub const PATH_AGENT_ENROLL: &str = "/v1/agent/enroll";
/// Pfad der Zertifikatserneuerung (`POST`, nur mit gültigem Client-Zertifikat).
pub const PATH_AGENT_RENEW: &str = "/v1/agent/renew";

/// Enrollment-Anfrage eines Bouncer-Agents (prost-kodiert, `POST` auf
/// [`PATH_AGENT_ENROLL`]).
#[derive(Clone, PartialEq, prost::Message)]
pub struct AgentEnrollRequest {
    /// Einmal-Token (Geheimnis aus dem Enrollment-Token).
    #[prost(bytes = "vec", tag = "1")]
    pub token: Vec<u8>,
    /// CSR (DER, Ed25519) für das TLS-Zertifikat.
    #[prost(bytes = "vec", tag = "2")]
    pub csr_der: Vec<u8>,
    /// Hybrider Public Key des Agents (`HybridPublicKey::to_bytes`).
    #[prost(bytes = "vec", tag = "3")]
    pub hybrid_public_key: Vec<u8>,
    /// Hybride Signatur (Kontext `CTX_AGENT_ENROLL`) über
    /// [`agent_enroll_proof_message`].
    #[prost(bytes = "vec", tag = "4")]
    pub proof: Vec<u8>,
}

/// Antwort auf [`AgentEnrollRequest`].
#[derive(Clone, PartialEq, prost::Message)]
pub struct AgentEnrollResponse {
    /// Vergebene Agent-ID.
    #[prost(string, tag = "1")]
    pub agent_id: String,
    /// Zone des Remote-Bouncers.
    #[prost(string, tag = "2")]
    pub zone_id: String,
    /// Ausgestelltes Zertifikat (DER).
    #[prost(bytes = "vec", tag = "3")]
    pub cert_der: Vec<u8>,
    /// CA des Pull-Endpunkts (DER).
    #[prost(bytes = "vec", tag = "4")]
    pub ca_der: Vec<u8>,
}

/// Erneuerungsanfrage (`POST` auf [`PATH_AGENT_RENEW`]).
#[derive(Clone, PartialEq, prost::Message)]
pub struct AgentRenewRequest {
    /// CSR (DER, Ed25519) mit neuem TLS-Schlüssel.
    #[prost(bytes = "vec", tag = "1")]
    pub csr_der: Vec<u8>,
    /// Hybride Signatur (Kontext `CTX_AGENT_RENEW`) über
    /// [`crate::renewal::renew_proof_message`] (CSR-Hash plus Exporter).
    #[prost(bytes = "vec", tag = "2")]
    pub proof: Vec<u8>,
}

/// Antwort auf [`AgentRenewRequest`].
#[derive(Clone, PartialEq, prost::Message)]
pub struct AgentRenewResponse {
    /// Neues Zertifikat (DER).
    #[prost(bytes = "vec", tag = "1")]
    pub cert_der: Vec<u8>,
    /// CA des Pull-Endpunkts (DER).
    #[prost(bytes = "vec", tag = "2")]
    pub ca_der: Vec<u8>,
}

/// Text des Enrollment-Proofs:
/// `BLAKE3(token) || BLAKE3(csr) || hybrider_public_key || tls_exporter`.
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
