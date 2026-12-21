//! TLS-Konfiguration (TECH_STACK 5.11): rustls 0.23 mit aws-lc-rs, nur TLS 1.3,
//! nur X25519MLKEM768, mTLS gegen die Master-CA, keine Session-Wiederaufnahme.

use std::sync::{Arc, RwLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, WebPkiServerVerifier};
use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{
    ClientHello, NoServerSessionStorage, ResolvesServerCert, WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, ConnectionCommon, DigitallySignedStruct, DistinguishedName, RootCertStore,
    ServerConfig, SignatureScheme,
};
use thiserror::Error;

use crate::channel_binding::{cert_fingerprint, CHANNEL_BINDING_LABEL, EXPORTER_LEN};
use crate::pki::{identity_from_cert_der, Identity};

const ALPN_H2: &[u8] = b"h2";

/// Fehler der TLS-Konfiguration.
#[derive(Debug, Error)]
pub enum TlsError {
    /// Fehler in rustls (Konfiguration, Schlüssel, Exporter).
    #[error("tls error: {0}")]
    Rustls(#[from] rustls::Error),
    /// CA-Zertifikat nicht verwendbar.
    #[error("invalid ca certificate")]
    InvalidCa,
    /// Client-Verifier nicht erzeugbar.
    #[error("cannot build client verifier")]
    Verifier,
    /// Zertifikat und privater Schlüssel passen nicht zusammen oder sind ungültig.
    #[error("invalid server certificate or key")]
    InvalidServerCert,
}

/// Serverzertifikat eines Listeners, das zur Laufzeit ersetzt werden kann
/// (Hot-Reload ohne Neustart): Als `ResolvesServerCert` liefert es jedem neuen
/// Handshake das zum Zeitpunkt des Handshakes aktuelle Zertifikat samt
/// Schlüssel; bestehende Verbindungen bleiben unberührt. `suffix` sind feste
/// Zertifikate, die der Kette nach dem Leaf angehängt werden (z. B. die CA beim
/// Enrollment).
pub struct ReloadableServerCert {
    current: RwLock<Arc<CertifiedKey>>,
    suffix: Vec<Vec<u8>>,
}

impl std::fmt::Debug for ReloadableServerCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadableServerCert")
            .finish_non_exhaustive()
    }
}

impl ReloadableServerCert {
    /// Neues Serverzertifikat aus Leaf (DER) und privatem Schlüssel (PKCS#8).
    pub fn new(
        leaf_der: &[u8],
        key_pkcs8: &[u8],
        suffix: Vec<Vec<u8>>,
    ) -> Result<Arc<Self>, TlsError> {
        let current = Self::build(leaf_der, key_pkcs8, &suffix)?;
        Ok(Arc::new(Self {
            current: RwLock::new(Arc::new(current)),
            suffix,
        }))
    }

    fn build(
        leaf_der: &[u8],
        key_pkcs8: &[u8],
        suffix: &[Vec<u8>],
    ) -> Result<CertifiedKey, TlsError> {
        if !crate::pki::cert_matches_key(leaf_der, key_pkcs8) {
            return Err(TlsError::InvalidServerCert);
        }
        let provider = crypto_provider();
        let signing = provider
            .key_provider
            .load_private_key(key(key_pkcs8))
            .map_err(|_| TlsError::InvalidServerCert)?;
        let mut certs = vec![CertificateDer::from(leaf_der.to_vec())];
        certs.extend(suffix.iter().cloned().map(CertificateDer::from));
        Ok(CertifiedKey::new(certs, signing))
    }

    /// Ersetzt Leaf und Schlüssel; neue Handshakes verwenden sie sofort. Passen
    /// Zertifikat und Schlüssel nicht zusammen, bleibt das bisherige erhalten.
    pub fn replace(&self, leaf_der: &[u8], key_pkcs8: &[u8]) -> Result<(), TlsError> {
        let next = Arc::new(Self::build(leaf_der, key_pkcs8, &self.suffix)?);
        *self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
        Ok(())
    }

    /// Aktuelles Leaf-Zertifikat (DER).
    #[must_use]
    pub fn leaf_der(&self) -> Vec<u8> {
        self.snapshot()
            .cert
            .first()
            .map(|c| c.as_ref().to_vec())
            .unwrap_or_default()
    }

    fn snapshot(&self) -> Arc<CertifiedKey> {
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl ResolvesServerCert for ReloadableServerCert {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.snapshot())
    }
}

/// Krypto-Provider: nur `X25519MLKEM768` und TLS-1.3-Suiten AES-256-GCM und
/// ChaCha20-Poly1305.
pub fn crypto_provider() -> CryptoProvider {
    let mut provider = default_provider();
    provider.kx_groups = vec![kx_group::X25519MLKEM768];
    provider.cipher_suites = vec![
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    provider
}

fn roots(ca_der: &[u8]) -> Result<Arc<RootCertStore>, TlsError> {
    let mut store = RootCertStore::empty();
    store
        .add(CertificateDer::from(ca_der.to_vec()))
        .map_err(|_| TlsError::InvalidCa)?;
    Ok(Arc::new(store))
}

fn chain(certs: &[Vec<u8>]) -> Vec<CertificateDer<'static>> {
    certs.iter().cloned().map(CertificateDer::from).collect()
}

fn key(pkcs8: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec()))
}

fn server_config_inner(
    ca_cert_der: &[u8],
    cert: Arc<ReloadableServerCert>,
    allow_unauthenticated: bool,
) -> Result<Arc<ServerConfig>, TlsError> {
    let provider = Arc::new(crypto_provider());
    let mut builder =
        WebPkiClientVerifier::builder_with_provider(roots(ca_cert_der)?, provider.clone());
    if allow_unauthenticated {
        builder = builder.allow_unauthenticated();
    }
    let verifier = builder.build().map_err(|_| TlsError::Verifier)?;
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(cert);
    Ok(Arc::new(finish_server_config(config)))
}

fn finish_server_config(config: ServerConfig) -> ServerConfig {
    finish_server_config_alpn(config, ALPN_H2)
}

fn finish_server_config_alpn(mut config: ServerConfig, alpn: &[u8]) -> ServerConfig {
    config.alpn_protocols = vec![alpn.to_vec()];
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    config
}

/// Serverzertifikat aus einer festen Kette (Leaf zuerst) und Schlüssel.
fn static_cert(chain: &[Vec<u8>], key_pkcs8: &[u8]) -> Result<Arc<ReloadableServerCert>, TlsError> {
    let (leaf, rest) = chain.split_first().ok_or(TlsError::InvalidServerCert)?;
    ReloadableServerCert::new(leaf, key_pkcs8, rest.to_vec())
}

/// Server-Konfiguration mit Pflicht-mTLS gegen die eigene CA.
pub fn server_config(
    ca_cert_der: &[u8],
    server_cert_chain: &[Vec<u8>],
    server_key_pkcs8: &[u8],
) -> Result<Arc<ServerConfig>, TlsError> {
    server_config_reloadable(
        ca_cert_der,
        static_cert(server_cert_chain, server_key_pkcs8)?,
    )
}

/// Wie [`server_config`], mit zur Laufzeit austauschbarem Serverzertifikat.
pub fn server_config_reloadable(
    ca_cert_der: &[u8],
    cert: Arc<ReloadableServerCert>,
) -> Result<Arc<ServerConfig>, TlsError> {
    server_config_inner(ca_cert_der, cert, false)
}

/// Server-Konfiguration für den Enrollment-Endpunkt: Client-Zertifikat optional.
pub fn enrollment_server_config(
    ca_cert_der: &[u8],
    server_cert_chain: &[Vec<u8>],
    server_key_pkcs8: &[u8],
) -> Result<Arc<ServerConfig>, TlsError> {
    enrollment_server_config_reloadable(
        ca_cert_der,
        static_cert(server_cert_chain, server_key_pkcs8)?,
    )
}

/// Wie [`enrollment_server_config`], mit zur Laufzeit austauschbarem Serverzertifikat.
pub fn enrollment_server_config_reloadable(
    ca_cert_der: &[u8],
    cert: Arc<ReloadableServerCert>,
) -> Result<Arc<ServerConfig>, TlsError> {
    server_config_inner(ca_cert_der, cert, true)
}

fn client_config_inner(
    pinned_ca_der: &[u8],
    client_auth: Option<(&[Vec<u8>], &[u8])>,
) -> Result<Arc<ClientConfig>, TlsError> {
    client_config_alpn(pinned_ca_der, client_auth, ALPN_H2)
}

fn client_config_alpn(
    pinned_ca_der: &[u8],
    client_auth: Option<(&[Vec<u8>], &[u8])>,
    alpn: &[u8],
) -> Result<Arc<ClientConfig>, TlsError> {
    let builder = ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots(pinned_ca_der)?);
    let mut config = match client_auth {
        Some((certs, k)) => builder.with_client_auth_cert(chain(certs), key(k))?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

/// Client-Konfiguration: gepinnte CA als einziger Vertrauensanker, Client-Zertifikat.
pub fn client_config(
    pinned_ca_der: &[u8],
    client_cert_chain: &[Vec<u8>],
    client_key_pkcs8: &[u8],
) -> Result<Arc<ClientConfig>, TlsError> {
    client_config_inner(pinned_ca_der, Some((client_cert_chain, client_key_pkcs8)))
}

/// Client-Konfiguration für das Enrollment (ohne Client-Zertifikat).
pub fn enrollment_client_config(pinned_ca_der: &[u8]) -> Result<Arc<ClientConfig>, TlsError> {
    client_config_inner(pinned_ca_der, None)
}

/// Server-Zertifikatsprüfung fürs Enrollment: Der Server sendet
/// `[Server-Zertifikat, CA-Zertifikat]`; das letzte Kettenelement muss den
/// gepinnten Fingerprint haben und ist dann der einzige Trust-Anchor für das
/// End-Entity-Zertifikat (Name, Gültigkeit, EKU, Signatur per webpki).
#[derive(Debug)]
struct PinnedCaVerifier {
    ca_fingerprint: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let ca = intermediates.last().ok_or_else(|| {
            rustls::Error::General("server did not send the pinned ca certificate".into())
        })?;
        if cert_fingerprint(ca.as_ref()) != self.ca_fingerprint {
            return Err(rustls::Error::General(
                "ca certificate does not match the pinned fingerprint".into(),
            ));
        }
        let mut store = RootCertStore::empty();
        store
            .add(ca.clone())
            .map_err(|_| rustls::Error::General("invalid ca certificate".into()))?;
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(store), self.provider.clone())
                .build()
                .map_err(|_| rustls::Error::General("cannot build server verifier".into()))?;
        verifier.verify_server_cert(end_entity, &[], server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("tls 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Client-Konfiguration für das Enrollment mit CA-Pinning per Fingerprint
/// (ohne Client-Zertifikat). Der Server muss die Kette
/// `[Server-Zertifikat, CA-Zertifikat]` senden.
pub fn enrollment_client_config_pinned(
    ca_fingerprint: [u8; 32],
) -> Result<Arc<ClientConfig>, TlsError> {
    enrollment_client_config_pinned_alpn(ca_fingerprint, ALPN_H2)
}

fn enrollment_client_config_pinned_alpn(
    ca_fingerprint: [u8; 32],
    alpn: &[u8],
) -> Result<Arc<ClientConfig>, TlsError> {
    let provider = Arc::new(crypto_provider());
    let verifier = Arc::new(PinnedCaVerifier {
        ca_fingerprint,
        provider: provider.clone(),
    });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

/// Quelle der gepinnten Peer-CAs (Master-zu-Master, keine gemeinsame Root-CA):
/// liefert zu einer Master-ID die CA, die deren Zertifikate ausstellen darf.
/// Unbekannte oder nicht aktivierte Peers liefern `None`.
pub trait PeerCaSource: Send + Sync {
    /// Gepinnte CA (DER) des Peers `master_id`.
    fn ca_for_master(&self, master_id: &str) -> Option<Vec<u8>>;
}

/// Prüft ein Client-Zertifikat gegen genau eine CA (Kette, Gültigkeit, Namen
/// nicht relevant, EKU clientAuth, Signatur per webpki).
pub fn verify_client_cert_with_ca(
    ca_der: &[u8],
    cert_der: &[u8],
    now: UnixTime,
) -> Result<(), rustls::Error> {
    let store =
        roots(ca_der).map_err(|_| rustls::Error::General("invalid ca certificate".into()))?;
    let verifier = WebPkiClientVerifier::builder_with_provider(store, Arc::new(crypto_provider()))
        .build()
        .map_err(|_| rustls::Error::General("cannot build client verifier".into()))?;
    verifier
        .verify_client_cert(&CertificateDer::from(cert_der.to_vec()), &[], now)
        .map(drop)
}

/// Dynamischer Client-Zertifikatsverifier für den Peer-Listener: akzeptiert nur
/// Zertifikate mit der Identität `Master{master_id}`, die von der für diese
/// `master_id` gepinnten CA ausgestellt wurden. Die CA-Liste wird bei jedem
/// Handshake neu aus der [`PeerCaSource`] gelesen.
struct PeerClientVerifier {
    source: Arc<dyn PeerCaSource>,
    provider: Arc<CryptoProvider>,
}

impl std::fmt::Debug for PeerClientVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerClientVerifier").finish_non_exhaustive()
    }
}

impl ClientCertVerifier for PeerClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::General(
                "peer certificate chains are not supported".into(),
            ));
        }
        let Ok(Identity::Master { master_id }) = identity_from_cert_der(end_entity.as_ref()) else {
            return Err(rustls::Error::General(
                "certificate does not carry a master identity".into(),
            ));
        };
        let ca = self
            .source
            .ca_for_master(&master_id)
            .ok_or_else(|| rustls::Error::General("unknown peer".into()))?;
        verify_client_cert_with_ca(&ca, end_entity.as_ref(), now)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("tls 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Server-Konfiguration des Peer-Listeners: Client-Zertifikat Pflicht,
/// geprüft vom dynamischen Verifier gegen die aktuell gepinnten Peer-CAs.
pub fn peer_server_config(
    source: Arc<dyn PeerCaSource>,
    server_cert_chain: &[Vec<u8>],
    server_key_pkcs8: &[u8],
) -> Result<Arc<ServerConfig>, TlsError> {
    peer_server_config_reloadable(source, static_cert(server_cert_chain, server_key_pkcs8)?)
}

/// Wie [`peer_server_config`], mit zur Laufzeit austauschbarem Serverzertifikat.
pub fn peer_server_config_reloadable(
    source: Arc<dyn PeerCaSource>,
    cert: Arc<ReloadableServerCert>,
) -> Result<Arc<ServerConfig>, TlsError> {
    let provider = Arc::new(crypto_provider());
    let verifier = Arc::new(PeerClientVerifier {
        source,
        provider: provider.clone(),
    });
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(cert);
    Ok(Arc::new(finish_server_config(config)))
}

/// Serverzertifikat eines öffentlichen Listeners (Web-PKI, z. B. Let's Encrypt): eine
/// Kette aus Leaf und Zwischenzertifikaten samt Schlüssel, die zur Laufzeit komplett
/// (auch mit geänderten Zwischenzertifikaten) ersetzt werden kann.
pub struct ReloadableChainCert {
    current: RwLock<Arc<CertifiedKey>>,
}

impl std::fmt::Debug for ReloadableChainCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadableChainCert")
            .finish_non_exhaustive()
    }
}

impl ReloadableChainCert {
    /// Neue Kette (Leaf zuerst, DER) und privater Schlüssel (PKCS#8).
    pub fn new(chain_der: &[Vec<u8>], key_pkcs8: &[u8]) -> Result<Arc<Self>, TlsError> {
        Ok(Arc::new(Self {
            current: RwLock::new(Arc::new(Self::build(chain_der, key_pkcs8)?)),
        }))
    }

    fn build(chain_der: &[Vec<u8>], key_pkcs8: &[u8]) -> Result<CertifiedKey, TlsError> {
        let (leaf, rest) = chain_der.split_first().ok_or(TlsError::InvalidServerCert)?;
        ReloadableServerCert::build(leaf, key_pkcs8, rest)
    }

    /// Ersetzt Kette und Schlüssel; passen sie nicht zusammen, bleibt die bisherige Kette.
    pub fn replace(&self, chain_der: &[Vec<u8>], key_pkcs8: &[u8]) -> Result<(), TlsError> {
        let next = Arc::new(Self::build(chain_der, key_pkcs8)?);
        *self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
        Ok(())
    }

    /// Aktuelles Leaf-Zertifikat (DER).
    #[must_use]
    pub fn leaf_der(&self) -> Vec<u8> {
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .cert
            .first()
            .map(|c| c.as_ref().to_vec())
            .unwrap_or_default()
    }
}

impl ResolvesServerCert for ReloadableChainCert {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(
            self.current
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        )
    }
}

/// Server-Konfiguration des öffentlichen Access-Portals (TECH_STACK 5.11, best effort):
/// TLS 1.3, `X25519MLKEM768` bevorzugt, dazu klassischer Fallback (`X25519`, P-256,
/// P-384), weil Browser PQ-Hybrid nicht durchgängig anbieten. Kein Client-Zertifikat, keine
/// Session-Wiederaufnahme, kein 0-RTT. Die strikten Konfigurationen dieses Moduls bleiben
/// bei ausschließlich `X25519MLKEM768`; dies ist die einzige Stelle mit Fallback.
pub fn portal_server_config(cert: Arc<ReloadableChainCert>) -> Result<Arc<ServerConfig>, TlsError> {
    let mut provider = default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    provider.cipher_suites = vec![
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(cert);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// ALPN-Kennung der Pull-Verbindungen (HTTP/1.1 über TLS, Kanalbindung vor HTTP).
pub const ALPN_PULL: &[u8] = b"http/1.1";

/// Server-Konfiguration des Pull-Endpunkts für Bouncer-Agents: Client-Zertifikat
/// optional (ohne: nur Enrollment), wenn vorhanden gegen `ca_cert_der` geprüft;
/// ALPN `http/1.1`.
pub fn pull_server_config_reloadable(
    ca_cert_der: &[u8],
    cert: Arc<ReloadableServerCert>,
) -> Result<Arc<ServerConfig>, TlsError> {
    let provider = Arc::new(crypto_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(roots(ca_cert_der)?, provider.clone())
            .allow_unauthenticated()
            .build()
            .map_err(|_| TlsError::Verifier)?;
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(cert);
    Ok(Arc::new(finish_server_config_alpn(config, ALPN_PULL)))
}

/// Client-Konfiguration eines Bouncer-Agents mit Client-Zertifikat; die
/// gepinnte Pull-CA ist der einzige Vertrauensanker; ALPN `http/1.1`.
pub fn pull_client_config(
    pinned_ca_der: &[u8],
    client_cert_chain: &[Vec<u8>],
    client_key_pkcs8: &[u8],
) -> Result<Arc<ClientConfig>, TlsError> {
    client_config_alpn(
        pinned_ca_der,
        Some((client_cert_chain, client_key_pkcs8)),
        ALPN_PULL,
    )
}

/// Client-Konfiguration für das Enrollment am Pull-Endpunkt: CA-Pinning per
/// Fingerprint (Server sendet `[Serverzertifikat, CA]`), kein Client-Zertifikat.
pub fn pull_enrollment_client_config_pinned(
    ca_fingerprint: [u8; 32],
) -> Result<Arc<ClientConfig>, TlsError> {
    enrollment_client_config_pinned_alpn(ca_fingerprint, ALPN_PULL)
}

/// TLS-Exporter-Wert für die Kanalbindung (Label `swarmblock-channel-binding-v1`,
/// kein Kontext). Beide Seiten erhalten denselben Wert.
pub fn export_binding_material<D>(
    conn: &ConnectionCommon<D>,
) -> Result<[u8; EXPORTER_LEN], TlsError> {
    export_binding_material_with_label(conn, CHANNEL_BINDING_LABEL)
}

/// Wie [`export_binding_material`], mit eigenem Exporter-Label (Pull-Endpunkt).
pub fn export_binding_material_with_label<D>(
    conn: &ConnectionCommon<D>,
    label: &[u8],
) -> Result<[u8; EXPORTER_LEN], TlsError> {
    let mut out = [0u8; EXPORTER_LEN];
    conn.export_keying_material(&mut out, label, None)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rustls::pki_types::ServerName;
    use rustls::{ClientConnection, HandshakeKind, NamedGroup, ProtocolVersion, ServerConnection};

    use super::*;
    use crate::pki::{generate_csr, CertificateAuthority, Identity};

    const DAY: Duration = Duration::from_secs(86_400);

    struct Pki {
        ca: CertificateAuthority,
        server_cert: Vec<u8>,
        server_key: Vec<u8>,
        client_cert: Vec<u8>,
        client_key: Vec<u8>,
    }

    fn client_id() -> Identity {
        Identity::Client {
            zone_id: "z1".into(),
            client_id: "c1".into(),
        }
    }

    fn make_pki(master: &str) -> Pki {
        let ca = CertificateAuthority::generate(master).unwrap();
        let (server_cert, server_key) = ca
            .issue_server_cert(
                &Identity::Master {
                    master_id: master.into(),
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

    fn pump(
        from: &mut rustls::Connection,
        to: &mut rustls::Connection,
    ) -> Result<(), rustls::Error> {
        let mut buf = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut buf).unwrap();
        }
        if buf.is_empty() {
            return Ok(());
        }
        let mut rd = &buf[..];
        while !rd.is_empty() {
            to.read_tls(&mut rd).unwrap();
            to.process_new_packets()?;
        }
        Ok(())
    }

    fn handshake(
        client_cfg: Arc<ClientConfig>,
        server_cfg: Arc<ServerConfig>,
    ) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
        let name = ServerName::try_from("localhost").unwrap();
        let mut c: rustls::Connection = ClientConnection::new(client_cfg, name).unwrap().into();
        let mut s: rustls::Connection = ServerConnection::new(server_cfg).unwrap().into();
        for _ in 0..20 {
            if !c.is_handshaking() && !s.is_handshaking() {
                break;
            }
            let r1 = pump(&mut c, &mut s);
            let r2 = pump(&mut s, &mut c);
            r1?;
            r2?;
        }
        if c.is_handshaking() || s.is_handshaking() {
            return Err(rustls::Error::General("handshake incomplete".into()));
        }
        match (c, s) {
            (rustls::Connection::Client(c), rustls::Connection::Server(s)) => Ok((c, s)),
            _ => unreachable!(),
        }
    }

    fn std_configs(p: &Pki) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
        let cc = client_config(
            p.ca.cert_der(),
            std::slice::from_ref(&p.client_cert),
            &p.client_key,
        )
        .unwrap();
        let sc = server_config(
            p.ca.cert_der(),
            std::slice::from_ref(&p.server_cert),
            &p.server_key,
        )
        .unwrap();
        (cc, sc)
    }

    #[test]
    fn mtls_handshake_pq_tls13_and_exporter() {
        let p = make_pki("m1");
        let (cc, sc) = std_configs(&p);
        let (c, s) = handshake(cc, sc).unwrap();
        for g in [
            c.negotiated_key_exchange_group().unwrap().name(),
            s.negotiated_key_exchange_group().unwrap().name(),
        ] {
            assert_eq!(g, NamedGroup::X25519MLKEM768);
        }
        assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(s.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(c.alpn_protocol(), Some(&b"h2"[..]));
        let ec = export_binding_material(&c).unwrap();
        let es = export_binding_material(&s).unwrap();
        assert_eq!(ec, es);
        assert_ne!(ec, [0u8; 32]);
        // Server sieht das Client-Zertifikat.
        let peer = s.peer_certificates().unwrap();
        assert_eq!(peer[0].as_ref(), &p.client_cert[..]);
    }

    #[test]
    fn x25519_only_client_fails() {
        let p = make_pki("m1");
        let (_, sc) = std_configs(&p);
        let mut provider = crypto_provider();
        provider.kx_groups = vec![kx_group::X25519];
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(p.ca.cert_der().to_vec()))
            .unwrap();
        let cc = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![CertificateDer::from(p.client_cert.clone())],
                key(&p.client_key),
            )
            .unwrap();
        assert!(handshake(Arc::new(cc), sc).is_err());
    }

    fn plain_client(
        ca: &[u8],
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> Arc<ClientConfig> {
        let mut provider = default_provider();
        provider.kx_groups = groups;
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(ca.to_vec())).unwrap();
        Arc::new(
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    #[test]
    fn portal_config_prefers_pq_falls_back_to_classical_and_reloads_the_chain() {
        let p = make_pki("m1");
        let cert =
            ReloadableChainCert::new(std::slice::from_ref(&p.server_cert), &p.server_key).unwrap();
        let sc = portal_server_config(cert.clone()).unwrap();
        // PQ-Hybrid wird bevorzugt ...
        let (c, s) = handshake(
            plain_client(
                p.ca.cert_der(),
                vec![kx_group::X25519MLKEM768, kx_group::X25519],
            ),
            sc.clone(),
        )
        .unwrap();
        assert_eq!(
            c.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519MLKEM768
        );
        assert_eq!(s.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert!(s.peer_certificates().is_none(), "no client certificate");
        // ... ein klassischer Client faellt zurueck (nur TLS 1.3) ...
        let (c, _) = handshake(plain_client(p.ca.cert_der(), vec![kx_group::X25519]), sc).unwrap();
        assert_eq!(
            c.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519
        );
        // ... und die strikten Konfigurationen lassen den Fallback weiterhin nicht zu.
        let (_, strict) = std_configs(&p);
        assert!(handshake(
            plain_client(p.ca.cert_der(), vec![kx_group::X25519]),
            strict
        )
        .is_err());
        // Austausch: ein nicht passender Schluessel behaelt die bisherige Kette.
        let other = make_pki("m2");
        let leaf = cert.leaf_der();
        assert!(cert
            .replace(std::slice::from_ref(&other.server_cert), &p.server_key)
            .is_err());
        assert_eq!(cert.leaf_der(), leaf);
        cert.replace(std::slice::from_ref(&other.server_cert), &other.server_key)
            .unwrap();
        assert_eq!(cert.leaf_der(), other.server_cert);
        assert!(ReloadableChainCert::new(&[], &p.server_key).is_err());
    }

    #[test]
    fn client_cert_from_foreign_ca_rejected() {
        let p = make_pki("m1");
        let other = make_pki("m2");
        let sc = server_config(
            p.ca.cert_der(),
            std::slice::from_ref(&p.server_cert),
            &p.server_key,
        )
        .unwrap();
        let cc = client_config(
            p.ca.cert_der(),
            std::slice::from_ref(&other.client_cert),
            &other.client_key,
        )
        .unwrap();
        assert!(handshake(cc, sc).is_err());
    }

    #[test]
    fn server_from_foreign_ca_rejected() {
        let p = make_pki("m1");
        let other = make_pki("m2");
        let sc = server_config(
            other.ca.cert_der(),
            std::slice::from_ref(&other.server_cert),
            &other.server_key,
        )
        .unwrap();
        let cc = client_config(
            p.ca.cert_der(),
            std::slice::from_ref(&p.client_cert),
            &p.client_key,
        )
        .unwrap();
        assert!(handshake(cc, sc).is_err());
    }

    #[test]
    fn missing_client_cert_rejected_but_enrollment_allows() {
        let p = make_pki("m1");
        let cc = enrollment_client_config(p.ca.cert_der()).unwrap();
        let strict = server_config(
            p.ca.cert_der(),
            std::slice::from_ref(&p.server_cert),
            &p.server_key,
        )
        .unwrap();
        assert!(handshake(cc.clone(), strict).is_err());
        let open = enrollment_server_config(
            p.ca.cert_der(),
            std::slice::from_ref(&p.server_cert),
            &p.server_key,
        )
        .unwrap();
        let (_, s) = handshake(cc, open).unwrap();
        assert!(s.peer_certificates().is_none());
    }

    fn enroll_chain(p: &Pki) -> Vec<Vec<u8>> {
        vec![p.server_cert.clone(), p.ca.cert_der().to_vec()]
    }

    fn enroll_server(p: &Pki, chain: &[Vec<u8>]) -> Arc<ServerConfig> {
        enrollment_server_config(p.ca.cert_der(), chain, &p.server_key).unwrap()
    }

    #[test]
    fn pinned_enrollment_accepts_matching_fingerprint() {
        let p = make_pki("m1");
        let cc = enrollment_client_config_pinned(cert_fingerprint(p.ca.cert_der())).unwrap();
        let (c, s) = handshake(cc, enroll_server(&p, &enroll_chain(&p))).unwrap();
        assert!(s.peer_certificates().is_none());
        assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            export_binding_material(&c).unwrap(),
            export_binding_material(&s).unwrap()
        );
    }

    #[test]
    fn pinned_enrollment_rejects_other_fingerprint() {
        let p = make_pki("m1");
        let other = make_pki("m2");
        let cc = enrollment_client_config_pinned(cert_fingerprint(other.ca.cert_der())).unwrap();
        assert!(handshake(cc, enroll_server(&p, &enroll_chain(&p))).is_err());
    }

    #[test]
    fn pinned_enrollment_rejects_server_without_ca_in_chain() {
        let p = make_pki("m1");
        let cc = enrollment_client_config_pinned(cert_fingerprint(p.ca.cert_der())).unwrap();
        let leaf_only = vec![p.server_cert.clone()];
        assert!(handshake(cc, enroll_server(&p, &leaf_only)).is_err());
    }

    #[test]
    fn pinned_enrollment_rejects_foreign_server_cert_with_pinned_ca_attached() {
        // Angreifer: eigenes Serverzertifikat (andere CA), dazu das oeffentliche
        // CA-Zertifikat mit passendem Fingerprint. Die Signatur stimmt nicht.
        let p = make_pki("m1");
        let attacker = make_pki("m2");
        let cc = enrollment_client_config_pinned(cert_fingerprint(p.ca.cert_der())).unwrap();
        let chain = vec![attacker.server_cert.clone(), p.ca.cert_der().to_vec()];
        assert!(handshake(cc, enroll_server(&attacker, &chain)).is_err());
    }

    struct MapSource(Vec<(String, Vec<u8>)>);
    impl PeerCaSource for MapSource {
        fn ca_for_master(&self, master_id: &str) -> Option<Vec<u8>> {
            self.0
                .iter()
                .find(|(m, _)| m == master_id)
                .map(|(_, ca)| ca.clone())
        }
    }

    /// Server `b` (Peer-Listener), Client `a` praesentiert sein Master-Zertifikat.
    fn peer_handshake(
        source: Arc<dyn PeerCaSource>,
        server: &Pki,
        client_ca_for_server: &[u8],
        client_cert: &[u8],
        client_key: &[u8],
    ) -> Result<(), rustls::Error> {
        let sc = peer_server_config(
            source,
            std::slice::from_ref(&server.server_cert),
            &server.server_key,
        )
        .unwrap();
        let cc = client_config(client_ca_for_server, &[client_cert.to_vec()], client_key).unwrap();
        handshake(cc, sc).map(drop)
    }

    #[test]
    fn peer_verifier_accepts_pinned_master_cert_only() {
        let a = make_pki("a");
        let b = make_pki("b");
        let source: Arc<dyn PeerCaSource> =
            Arc::new(MapSource(vec![("a".into(), a.ca.cert_der().to_vec())]));
        // Gepinnte CA + passende Identitaet: ok (beide EKU, Master-Zertifikat als Client).
        peer_handshake(
            source.clone(),
            &b,
            b.ca.cert_der(),
            &a.server_cert,
            &a.server_key,
        )
        .unwrap();
        // Zertifikat einer fremden CA mit derselben Master-ID: abgelehnt.
        let imposter = make_pki("a");
        assert!(peer_handshake(
            source.clone(),
            &b,
            b.ca.cert_der(),
            &imposter.server_cert,
            &imposter.server_key,
        )
        .is_err());
        // Nicht gepinnter Master (andere ID, eigene CA): abgelehnt.
        let c = make_pki("c");
        assert!(peer_handshake(
            source.clone(),
            &b,
            b.ca.cert_der(),
            &c.server_cert,
            &c.server_key,
        )
        .is_err());
        // Client-Zertifikat (keine Master-Identitaet) der gepinnten CA: abgelehnt.
        assert!(
            peer_handshake(source, &b, b.ca.cert_der(), &a.client_cert, &a.client_key,).is_err()
        );
        // Peer aus der Quelle entfernt: sofort abgelehnt (dynamisch).
        let empty: Arc<dyn PeerCaSource> = Arc::new(MapSource(Vec::new()));
        assert!(peer_handshake(empty, &b, b.ca.cert_der(), &a.server_cert, &a.server_key).is_err());
    }

    #[test]
    fn no_session_resumption() {
        let p = make_pki("m1");
        let (cc, sc) = std_configs(&p);
        for _ in 0..2 {
            let (c, s) = handshake(cc.clone(), sc.clone()).unwrap();
            assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full));
            assert_eq!(s.handshake_kind(), Some(HandshakeKind::Full));
        }
    }

    #[test]
    fn reloadable_cert_replaces_leaf_and_rejects_mismatched_key() {
        let p = make_pki("m1");
        let (other_cert, other_key) =
            p.ca.issue_server_cert(
                &Identity::Master {
                    master_id: "m1".into(),
                },
                &["localhost".into()],
                &[],
                DAY,
            )
            .unwrap();
        let r = ReloadableServerCert::new(&p.server_cert, &p.server_key, vec![vec![9]]).unwrap();
        assert_eq!(r.leaf_der(), p.server_cert);
        assert!(r.replace(&other_cert, &p.server_key).is_err());
        assert_eq!(r.leaf_der(), p.server_cert);
        r.replace(&other_cert, &other_key).unwrap();
        assert_eq!(r.leaf_der(), other_cert);
        // Neue Handshakes sehen das neue Zertifikat.
        let cfg = server_config_reloadable(p.ca.cert_der(), r.clone()).unwrap();
        let cc = client_config(
            p.ca.cert_der(),
            std::slice::from_ref(&p.client_cert),
            &p.client_key,
        )
        .unwrap();
        handshake(cc, cfg).unwrap();
    }
}
