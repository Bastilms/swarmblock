//! Kryptografische Identitaet des Masters (aus Keystore und State geladen)
//! und die daraus gebauten Transport-Acceptor.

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

/// State-Schluessel: Master-ID.
pub const STATE_MASTER_ID: &str = "master_id";
/// State-Schluessel: Serverzertifikat (DER, base64).
pub const STATE_SERVER_CERT: &str = "server_cert_der_b64";

/// Aktuelles Serverzertifikat samt TLS-Schluessel.
struct ServerMaterial {
    cert_der: Vec<u8>,
    tls_key: Zeroizing<Vec<u8>>,
}

/// Geladene Master-Identitaet.
///
/// Serverzertifikat und TLS-Schluessel sind zur Laufzeit austauschbar
/// ([`Self::install_server_cert`]): Die TLS-Konfigurationen der Listener holen sich
/// das Zertifikat bei jedem neuen Handshake aus [`ReloadableServerCert`]
/// (Hot-Reload ohne Neustart); bestehende Verbindungen behalten ihr Zertifikat.
pub struct MasterIdentity {
    /// Master-CA.
    pub ca: Arc<CertificateAuthority>,
    /// Hybrider Signaturschluessel.
    pub signing_key: Arc<HybridKeyPair>,
    server: RwLock<ServerMaterial>,
    /// Serverzertifikat fuer Strict-, Peer- und Admin-Listener.
    tls_cert: Arc<ReloadableServerCert>,
    /// Serverzertifikat fuers Enrollment (Kette inkl. CA-Zertifikat).
    enroll_cert: Arc<ReloadableServerCert>,
}

impl std::fmt::Debug for MasterIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterIdentity").finish_non_exhaustive()
    }
}

impl MasterIdentity {
    /// Laedt CA, Signaturschluessel, TLS-Schluessel und Serverzertifikat.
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
        // Kette inkl. CA-Zertifikat im Enrollment: der Client pinnt die CA per Fingerprint.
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

    /// Oeffentlicher hybrider Master-Schluessel.
    #[must_use]
    pub fn public_key(&self) -> &HybridPublicKey {
        self.signing_key.public_key()
    }

    /// Aktuelles Serverzertifikat (Leaf, DER).
    #[must_use]
    pub fn server_cert_der(&self) -> Vec<u8> {
        self.server
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .cert_der
            .clone()
    }

    /// Aktueller privater TLS-Schluessel (PKCS#8).
    #[must_use]
    pub fn tls_key(&self) -> Zeroizing<Vec<u8>> {
        self.server
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .tls_key
            .clone()
    }

    /// Austauschbares Serverzertifikat (Strict-, Peer- und Admin-Listener).
    #[must_use]
    pub fn tls_cert(&self) -> Arc<ReloadableServerCert> {
        self.tls_cert.clone()
    }

    /// Uebernimmt ein neues Serverzertifikat samt Schluessel: Alle neuen Handshakes
    /// auf allen Listenern und alle neuen ausgehenden Peer-Verbindungen nutzen es.
    /// Passen Zertifikat und Schluessel nicht zusammen, bleibt alles unveraendert.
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

    /// Acceptor fuer den Datenpfad (Pflicht-mTLS, Schluessel vom `resolver`).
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

    /// Acceptor fuer den Peer-Listener: Client-Zertifikat Pflicht, geprueft vom
    /// dynamischen Verifier gegen die in `source` gepinnten Peer-CAs; die
    /// Kanalbindung nutzt den gepinnten Schluessel aus `resolver`.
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

    /// TLS-Client-Konfiguration fuer ausgehende Peer-Verbindungen: eigenes
    /// Master-Zertifikat als Client-Zertifikat, Server nur gegen die gepinnte
    /// Peer-CA. Nutzt das zum Aufrufzeitpunkt aktuelle Zertifikat.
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

    /// Acceptor fuer das Enrollment (ohne Client-Zertifikat).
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

/// Angaben, die zum Neuausstellen des Serverzertifikats noetig sind.
pub struct ServerCertIssuer {
    /// Schluesselspeicher (hier wird der neue TLS-Schluessel abgelegt).
    pub keystore: Arc<dyn KeyStore>,
    /// Master-ID (Identitaet im Zertifikat).
    pub master_id: String,
    /// DNS-Namen im Zertifikat.
    pub dns_names: Vec<String>,
    /// IP-Adressen im Zertifikat.
    pub ip_sans: Vec<IpAddr>,
}

impl ServerCertIssuer {
    /// Aus der Konfiguration.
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

/// Stellt das Serverzertifikat mit derselben CA und einem neuen TLS-Schluessel neu
/// aus, wenn seine Restlaufzeit unter `renew_before` liegt (oder es bereits
/// abgelaufen ist). Reihenfolge: neuer Schluessel im Keystore, dann Zertifikat in
/// der Datenbank, dann Hot-Reload der Listener, dann Audit `master.server_cert_renewed`.
/// Bricht der Prozess nach dem Schluessel ab, passt das gespeicherte Zertifikat nicht
/// mehr zum Schluessel; [`ensure_peer_capable_cert`] stellt dann beim naechsten Start neu
/// aus. Peers und Clients pinnen CA und hybriden Schluessel, nicht das Leaf. Liefert
/// `true`, wenn neu ausgestellt wurde.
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

/// Migration (Peering): Das Master-Zertifikat muss als TLS-Server UND -Client
/// nutzbar sein (EKU serverAuth + clientAuth) und zum gespeicherten TLS-Schluessel
/// passen. Fehlt eine EKU (Zertifikat aus einer Version vor dem Peering) oder passt
/// das Paar nicht zusammen (z. B. nach einem unterbrochenen frueheren Lauf), wird
/// mit neuem TLS-Schluessel ein neues Zertifikat ausgestellt (gleiche CA, gleiche
/// Namen aus `server_names`). Clients und Peers pinnen die CA, nicht das Leaf;
/// bestehende Verbindungen bleiben unberuehrt, der Master wird beim naechsten
/// Start (also bei jedem `run`) migriert. Liefert `true`, wenn neu ausgestellt wurde.
///
/// Reihenfolge bei der Neuausstellung: erst der neue Schluessel, dann das Zertifikat.
/// Bricht der Prozess dazwischen ab, passt das alte Zertifikat nicht mehr zum
/// Schluessel; der naechste Lauf stellt dann erneut aus.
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

/// Resolver fuer den Enrollment-Modus (dort ungenutzt): lehnt alles ab.
struct NoResolver;

#[async_trait]
impl PeerResolver for NoResolver {
    async fn resolve(&self, _peer_cert_der: &[u8]) -> Result<ResolvedPeer, TransportError> {
        Err(TransportError::UnknownPeer)
    }
}
