//! Cryptographic identity of the master (loaded from key store and state)
//! and the transport acceptors built from it.

use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use swarmblock_core::crypto::{HybridKeyPair, HybridPublicKey};
use swarmblock_core::pki::{
    cert_matches_key, cert_serial, cert_supports_mutual_tls, cert_validity, CertificateAuthority,
    Identity,
};
use swarmblock_core::tls::{self, PeerCaSource, ReloadableServerCert};
use swarmblock_core::transport::{
    BindingAcceptor, BindingMode, PeerResolver, ResolvedPeer, TransportError,
};
use zeroize::Zeroizing;

use crate::config::MasterConfig;
use crate::error::MasterError;
use crate::init::SERVER_CERT_VALIDITY;
use crate::keystore::KeyStore;
use crate::store::{AuditLog, NewAuditEvent, StateStore};
use crate::util::now_millis;

/// State key: master ID.
pub const STATE_MASTER_ID: &str = "master_id";
/// State key: server certificate (DER, base64).
pub const STATE_SERVER_CERT: &str = "server_cert_der_b64";

/// Current server certificate including the TLS key.
struct ServerMaterial {
    cert_der: Vec<u8>,
    tls_key: Zeroizing<Vec<u8>>,
}

/// Loaded master identity.
///
/// Server certificate and TLS key are replaceable at runtime
/// ([`Self::install_server_cert`]): the TLS configurations of the listeners fetch
/// the certificate from [`ReloadableServerCert`] on every new handshake
/// (hot reload without restart); existing connections keep their certificate.
pub struct MasterIdentity {
    /// Master CA.
    pub ca: Arc<CertificateAuthority>,
    /// Hybrid signature key.
    pub signing_key: Arc<HybridKeyPair>,
    server: RwLock<ServerMaterial>,
    /// Server certificate for the strict, peer and admin listeners.
    tls_cert: Arc<ReloadableServerCert>,
    /// Server certificate for enrollment (chain incl. the CA certificate).
    enroll_cert: Arc<ReloadableServerCert>,
}

impl std::fmt::Debug for MasterIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterIdentity").finish_non_exhaustive()
    }
}

impl MasterIdentity {
    /// Loads CA, signature key, TLS key and server certificate.
    pub async fn load(
        keystore: &dyn KeyStore,
        state: &dyn StateStore,
    ) -> Result<Self, MasterError> {
        let ca = keystore
            .load_ca()
            .await?
            .ok_or(MasterError::NotInitialized)?;
        let signing_key = keystore
            .load_signing_key()
            .await?
            .ok_or(MasterError::NotInitialized)?;
        let tls_key = keystore
            .load_tls_key()
            .await?
            .ok_or(MasterError::NotInitialized)?;
        let cert_b64 = state
            .get_state(STATE_SERVER_CERT)
            .await?
            .ok_or(MasterError::NotInitialized)?;
        let server_cert_der = STANDARD
            .decode(cert_b64)
            .map_err(|_| MasterError::Invalid("stored server certificate corrupt".into()))?;
        // Chain incl. CA certificate in enrollment: the client pins the CA by fingerprint.
        let tls_cert = ReloadableServerCert::new(&server_cert_der, &tls_key, Vec::new())?;
        let enroll_cert =
            ReloadableServerCert::new(&server_cert_der, &tls_key, vec![ca.cert_der().to_vec()])?;
        Ok(Self {
            ca: Arc::new(ca),
            signing_key: Arc::new(signing_key),
            server: RwLock::new(ServerMaterial {
                cert_der: server_cert_der,
                tls_key,
            }),
            tls_cert,
            enroll_cert,
        })
    }

    /// Public hybrid master key.
    #[must_use]
    pub fn public_key(&self) -> &HybridPublicKey {
        self.signing_key.public_key()
    }

    /// Current server certificate (leaf, DER).
    #[must_use]
    pub fn server_cert_der(&self) -> Vec<u8> {
        self.server
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .cert_der
            .clone()
    }

    /// Current private TLS key (PKCS#8).
    #[must_use]
    pub fn tls_key(&self) -> Zeroizing<Vec<u8>> {
        self.server
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .tls_key
            .clone()
    }

    /// Replaceable server certificate (strict, peer and admin listeners).
    #[must_use]
    pub fn tls_cert(&self) -> Arc<ReloadableServerCert> {
        self.tls_cert.clone()
    }

    /// Takes over a new server certificate including key: all new handshakes
    /// on all listeners and all new outgoing peer connections use it.
    /// If certificate and key do not match, everything remains unchanged.
    pub fn install_server_cert(&self, cert_der: &[u8], tls_key: &[u8]) -> Result<(), MasterError> {
        let mut server = self
            .server
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.tls_cert.replace(cert_der, tls_key)?;
        self.enroll_cert.replace(cert_der, tls_key)?;
        server.cert_der = cert_der.to_vec();
        server.tls_key = Zeroizing::new(tls_key.to_vec());
        Ok(())
    }

    /// Acceptor for the data path (mandatory mTLS, key from the `resolver`).
    pub fn strict_acceptor(
        &self,
        resolver: Arc<dyn PeerResolver>,
        cfg: &MasterConfig,
    ) -> Result<BindingAcceptor, MasterError> {
        let tls_cfg = tls::server_config_reloadable(self.ca.cert_der(), self.tls_cert.clone())?;
        Ok(self.acceptor(
            tls_cfg,
            self.tls_cert.clone(),
            resolver,
            cfg,
            BindingMode::Strict,
        ))
    }

    /// Acceptor for the peer listener: client certificate mandatory, checked by the
    /// dynamic verifier against the peer CAs pinned in `source`; the
    /// channel binding uses the pinned key from `resolver`.
    pub fn peer_acceptor(
        &self,
        source: Arc<dyn PeerCaSource>,
        resolver: Arc<dyn PeerResolver>,
        cfg: &MasterConfig,
    ) -> Result<BindingAcceptor, MasterError> {
        let tls_cfg = tls::peer_server_config_reloadable(source, self.tls_cert.clone())?;
        Ok(self.acceptor(
            tls_cfg,
            self.tls_cert.clone(),
            resolver,
            cfg,
            BindingMode::Strict,
        ))
    }

    /// TLS client configuration for outgoing peer connections: own
    /// master certificate as client certificate, server accepted only against the pinned
    /// peer CA. Uses the certificate current at the time of the call.
    pub fn peer_client_config(
        &self,
        peer_ca_der: &[u8],
    ) -> Result<Arc<tokio_rustls::rustls::ClientConfig>, MasterError> {
        let (cert, key) = {
            let server = self
                .server
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (server.cert_der.clone(), server.tls_key.clone())
        };
        Ok(tls::client_config(
            peer_ca_der,
            std::slice::from_ref(&cert),
            &key,
        )?)
    }

    /// Acceptor for enrollment (without client certificate).
    pub fn enrollment_acceptor(&self, cfg: &MasterConfig) -> Result<BindingAcceptor, MasterError> {
        let tls_cfg =
            tls::enrollment_server_config_reloadable(self.ca.cert_der(), self.enroll_cert.clone())?;
        Ok(self.acceptor(
            tls_cfg,
            self.enroll_cert.clone(),
            Arc::new(NoResolver),
            cfg,
            BindingMode::Enrollment,
        ))
    }

    fn acceptor(
        &self,
        tls_cfg: Arc<tokio_rustls::rustls::ServerConfig>,
        own_cert: Arc<ReloadableServerCert>,
        resolver: Arc<dyn PeerResolver>,
        cfg: &MasterConfig,
        mode: BindingMode,
    ) -> BindingAcceptor {
        BindingAcceptor {
            tls_acceptor: tokio_rustls::TlsAcceptor::from(tls_cfg),
            own_key: self.signing_key.clone(),
            own_cert,
            resolver,
            handshake_timeout: cfg.handshake_timeout,
            mode,
        }
    }
}

/// Details needed to reissue the server certificate.
pub struct ServerCertIssuer {
    /// Key store (where the new TLS key is stored).
    pub keystore: Arc<dyn KeyStore>,
    /// Master ID (identity in the certificate).
    pub master_id: String,
    /// DNS names in the certificate.
    pub dns_names: Vec<String>,
    /// IP addresses in the certificate.
    pub ip_sans: Vec<IpAddr>,
}

impl ServerCertIssuer {
    /// From the configuration.
    #[must_use]
    pub fn from_config(cfg: &MasterConfig) -> Self {
        let (dns_names, ip_sans) = cfg.server_sans();
        Self {
            keystore: Arc::new(crate::init::open_keystore(cfg)),
            master_id: cfg.master_id.clone(),
            dns_names,
            ip_sans,
        }
    }
}

/// Reissues the server certificate with the same CA and a new TLS key
/// if its remaining lifetime is below `renew_before` (or it has already
/// expired). Order: new key in the key store, then certificate in the
/// database, then hot reload of the listeners, then audit `master.server_cert_renewed`.
/// If the process aborts after the key, the stored certificate no longer matches
/// the key; [`ensure_peer_capable_cert`] then reissues at the next start. Peers and
/// clients pin CA and hybrid key, not the leaf. Returns `true` if it was reissued.
pub async fn renew_server_cert_if_due<S: StateStore + AuditLog>(
    identity: &MasterIdentity,
    issuer: &ServerCertIssuer,
    store: &S,
    now_ms: i64,
    renew_before: Duration,
) -> Result<bool, MasterError> {
    let old_cert = identity.server_cert_der();
    let validity = cert_validity(&old_cert)?;
    let before_ms = i64::try_from(renew_before.as_millis()).unwrap_or(i64::MAX);
    if validity.remaining_ms(now_ms) > before_ms {
        return Ok(false);
    }
    let (new_cert, new_key) = identity.ca.issue_server_cert(
        &Identity::Master {
            master_id: issuer.master_id.clone(),
        },
        &issuer.dns_names,
        &issuer.ip_sans,
        SERVER_CERT_VALIDITY,
    )?;
    issuer.keystore.store_tls_key(&new_key).await?;
    store
        .set_state(STATE_SERVER_CERT, &STANDARD.encode(&new_cert))
        .await?;
    identity.install_server_cert(&new_cert, &new_key)?;
    let new_validity = cert_validity(&new_cert)?;
    store
        .append(&NewAuditEvent {
            at: now_millis(),
            actor: "system".into(),
            action: "master.server_cert_renewed".into(),
            target: Some(issuer.master_id.clone()),
            details: serde_json::json!({
                "old_serial": crate::util::hex(&cert_serial(&old_cert)?),
                "new_serial": crate::util::hex(&cert_serial(&new_cert)?),
                "old_not_after_ms": validity.not_after_ms,
                "new_not_after_ms": new_validity.not_after_ms,
            }),
        })
        .await?;
    tracing::info!(
        not_after_ms = new_validity.not_after_ms,
        "server certificate renewed"
    );
    Ok(true)
}

/// Migration (peering): the master certificate must be usable as TLS server AND
/// client (EKU serverAuth + clientAuth) and match the stored TLS key. If an EKU is
/// missing (certificate from a version before peering) or the pair does not match
/// (e.g. after an interrupted earlier run), a new certificate is issued with a
/// new TLS key (same CA, same names from `server_names`). Clients and peers pin the
/// CA, not the leaf; existing connections remain untouched, and the master is migrated
/// at the next start (so at every `run`). Returns `true` if it was reissued.
///
/// Order of reissuing: first the new key, then the certificate.
/// If the process aborts in between, the old certificate no longer matches the
/// key; the next run then reissues.
pub async fn ensure_peer_capable_cert<S: StateStore + AuditLog>(
    cfg: &MasterConfig,
    keystore: &dyn KeyStore,
    store: &S,
) -> Result<bool, MasterError> {
    let ca = keystore
        .load_ca()
        .await?
        .ok_or(MasterError::NotInitialized)?;
    let tls_key = keystore
        .load_tls_key()
        .await?
        .ok_or(MasterError::NotInitialized)?;
    let cert_der = store
        .get_state(STATE_SERVER_CERT)
        .await?
        .ok_or(MasterError::NotInitialized)
        .and_then(|b64| {
            STANDARD
                .decode(b64)
                .map_err(|_| MasterError::Invalid("stored server certificate corrupt".into()))
        })?;
    if cert_supports_mutual_tls(&cert_der) && cert_matches_key(&cert_der, &tls_key) {
        return Ok(false);
    }
    let (dns, ips) = cfg.server_sans();
    let (new_cert, new_key) = ca.issue_server_cert(
        &Identity::Master {
            master_id: cfg.master_id.clone(),
        },
        &dns,
        &ips,
        SERVER_CERT_VALIDITY,
    )?;
    keystore.store_tls_key(&new_key).await?;
    store
        .set_state(STATE_SERVER_CERT, &STANDARD.encode(&new_cert))
        .await?;
    store
        .append(&NewAuditEvent {
            at: now_millis(),
            actor: "system".into(),
            action: "master.server_cert_reissued".into(),
            target: Some(cfg.master_id.clone()),
            details: serde_json::json!({
                "reason": "server certificate lacked serverAuth+clientAuth or did not match the tls key",
            }),
        })
        .await?;
    tracing::info!("server certificate reissued (serverAuth + clientAuth)");
    Ok(true)
}

/// Resolver for enrollment mode (unused there): rejects everything.
struct NoResolver;

#[async_trait]
impl PeerResolver for NoResolver {
    async fn resolve(&self, _peer_cert_der: &[u8]) -> Result<ResolvedPeer, TransportError> {
        Err(TransportError::UnknownPeer)
    }
}
