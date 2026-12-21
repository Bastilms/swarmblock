//! Identität des Agents am Pull-Endpunkt des Remote-Bouncers: Enrollment,
//! Speicherung und Erneuerung (TECH_STACK 2.10, 5.2, 5.11).
//!
//! Alles liegt in einer Datei `state_dir/identity.bin` (0600, atomar ersetzt):
//! Agent-ID, Zone, Endpunkt, hybrider Seed, TLS-Schlüssel samt Zertifikat,
//! gepinnte CA des Pull-Endpunkts und dessen hybrider Schlüssel.
//!
//! * **Enrollment** (`swarmblock-bouncer-agent enroll --token-file`): Das
//!   Einmal-Token nennt Zone, CA-Fingerprint, Key-ID des Pull-Endpunkts und
//!   den Endpunkt. Der Agent erzeugt lokal hybriden Schlüssel, TLS-Schlüssel und
//!   CSR, verbindet sich ohne Client-Zertifikat (CA per Fingerprint gepinnt,
//!   Kanalbindung gegen die Key-ID), beweist per Proof (Kontext
//!   `CTX_AGENT_ENROLL`: Token, CSR, Schlüssel, TLS-Exporter) den Besitz des
//!   Schlüssels und erhält sein Zertifikat.
//! * **Erneuerung** (`POST /v1/agent/renew`): auf einer strikten Verbindung mit
//!   dem aktuellen Zertifikat; Proof (Kontext `CTX_AGENT_RENEW`) über CSR-Hash
//!   und Exporter. Neuer TLS-Schlüssel, gleicher hybrider Schlüssel.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use prost::Message;
use swarmblock_core::channel_binding::cert_fingerprint;
use swarmblock_core::crypto::{HybridKeyPair, HybridPublicKey, CTX_AGENT_ENROLL, CTX_AGENT_RENEW};
use swarmblock_core::enroll_token::EnrollmentToken;
use swarmblock_core::pki::{
    cert_matches_key, cert_validity, generate_csr, identity_from_cert_der, CertValidity,
    Identity as CertIdentity,
};
use swarmblock_core::pull_transport::{
    agent_enroll_proof_message, connect_pull, AgentEnrollRequest, AgentEnrollResponse,
    AgentRenewRequest, AgentRenewResponse, PullExpected, PATH_AGENT_ENROLL, PATH_AGENT_RENEW,
};
use swarmblock_core::renewal::renew_proof_message;
use swarmblock_core::tls;
use zeroize::Zeroizing;

use crate::error::{AgentError, Result};
use crate::fsutil::{ensure_private_dir, read_secret_bytes, write_atomic};
use crate::http::exchange;

const FILE: &str = "identity.bin";
const MAX_RESPONSE: usize = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, PartialEq, prost::Message)]
struct Stored {
    #[prost(string, tag = "1")]
    agent_id: String,
    #[prost(string, tag = "2")]
    zone_id: String,
    #[prost(string, tag = "3")]
    endpoint: String,
    #[prost(bytes = "vec", tag = "4")]
    hybrid_seed: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    tls_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "6")]
    tls_cert: Vec<u8>,
    #[prost(bytes = "vec", tag = "7")]
    ca_der: Vec<u8>,
    #[prost(bytes = "vec", tag = "8")]
    server_public_key: Vec<u8>,
}

/// Identität des Agents (nach dem Enrollment).
pub struct AgentIdentity {
    /// Vom Remote-Bouncer vergebene Agent-ID.
    pub agent_id: String,
    /// Zone.
    pub zone_id: String,
    /// `host:port` aus dem Enrollment-Token.
    pub endpoint: String,
    /// Hybrider Schlüssel des Agents (registriert beim Remote-Bouncer).
    pub hybrid: Arc<HybridKeyPair>,
    /// TLS-Schlüssel (PKCS#8).
    pub tls_key: Zeroizing<Vec<u8>>,
    /// TLS-Zertifikat (DER).
    pub tls_cert: Vec<u8>,
    /// Gepinnte CA des Pull-Endpunkts (DER).
    pub ca_der: Vec<u8>,
    /// Hybrider Schlüssel des Pull-Endpunkts (Kanalbindung).
    pub server_key: HybridPublicKey,
}

impl std::fmt::Debug for AgentIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentIdentity")
            .field("agent_id", &self.agent_id)
            .field("zone_id", &self.zone_id)
            .finish_non_exhaustive()
    }
}

fn err(what: &str) -> AgentError {
    AgentError::Config(what.to_owned())
}

fn net(what: &str, e: impl std::fmt::Display) -> AgentError {
    AgentError::Network(format!("{what}: {e}"))
}

impl AgentIdentity {
    fn path(state_dir: &Path) -> PathBuf {
        state_dir.join(FILE)
    }

    /// Ob bereits ein Enrollment stattgefunden hat.
    #[must_use]
    pub fn exists(state_dir: &Path) -> bool {
        Self::path(state_dir).exists()
    }

    /// Lädt die Identität (Rechteprüfung wie bei Secrets).
    pub fn load(state_dir: &Path) -> Result<Self> {
        let path = Self::path(state_dir);
        let bytes = read_secret_bytes(&path).map_err(|e| {
            AgentError::Config(format!(
                "cannot load the agent identity ({e}); run `swarmblock-bouncer-agent enroll` first"
            ))
        })?;
        let s = Stored::decode(bytes.as_slice())
            .map_err(|_| err("the agent identity file is corrupt"))?;
        let hybrid = HybridKeyPair::from_seed(&s.hybrid_seed)
            .map_err(|e| AgentError::Config(format!("invalid hybrid key: {e}")))?;
        let server_key = HybridPublicKey::from_bytes(&s.server_public_key)
            .map_err(|e| AgentError::Config(format!("invalid pull endpoint key: {e}")))?;
        if !cert_matches_key(&s.tls_cert, &s.tls_key) {
            return Err(err("the TLS certificate does not match the TLS key"));
        }
        Ok(Self {
            agent_id: s.agent_id,
            zone_id: s.zone_id,
            endpoint: s.endpoint,
            hybrid: Arc::new(hybrid),
            tls_key: Zeroizing::new(s.tls_key),
            tls_cert: s.tls_cert,
            ca_der: s.ca_der,
            server_key,
        })
    }

    /// Speichert die Identität atomar (0600).
    pub fn store(&self, state_dir: &Path) -> Result<()> {
        ensure_private_dir(state_dir)?;
        let seed = self
            .hybrid
            .to_seed()
            .map_err(|e| AgentError::Config(format!("key export: {e}")))?;
        let s = Stored {
            agent_id: self.agent_id.clone(),
            zone_id: self.zone_id.clone(),
            endpoint: self.endpoint.clone(),
            hybrid_seed: seed.to_vec(),
            tls_key: self.tls_key.to_vec(),
            tls_cert: self.tls_cert.clone(),
            ca_der: self.ca_der.clone(),
            server_public_key: self.server_key.to_bytes(),
        };
        let mut data = Zeroizing::new(s.encode_to_vec());
        write_atomic(&Self::path(state_dir), &data, 0o600)?;
        data.fill(0);
        Ok(())
    }

    /// Gültigkeitsfenster des Zertifikats.
    pub fn validity(&self) -> Result<CertValidity> {
        cert_validity(&self.tls_cert)
            .map_err(|e| AgentError::Config(format!("unreadable agent certificate: {e}")))
    }

    /// TLS-Konfiguration mit Client-Zertifikat.
    pub fn tls_config(&self) -> Result<Arc<rustls::ClientConfig>> {
        tls::pull_client_config(
            &self.ca_der,
            std::slice::from_ref(&self.tls_cert),
            &self.tls_key,
        )
        .map_err(|e| AgentError::Tls(e.to_string()))
    }
}

/// Löst `host:port` auf.
pub async fn resolve(endpoint: &str) -> Result<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::lookup_host(endpoint.to_owned()),
    )
    .await
    .map_err(|_| AgentError::Network(format!("resolving {endpoint} timed out")))?
    .map_err(|e| net(&format!("cannot resolve {endpoint}"), e))?
    .collect();
    if addrs.is_empty() {
        return Err(AgentError::Network(format!("{endpoint} has no address")));
    }
    Ok(addrs)
}

/// Zerlegt `host:port` (IPv6 in eckigen Klammern).
pub fn split_endpoint(endpoint: &str) -> Result<(String, u16)> {
    let (h, p) = endpoint
        .rsplit_once(':')
        .ok_or_else(|| err("endpoint must be host:port"))?;
    let port: u16 = p.parse().map_err(|_| err("endpoint port is invalid"))?;
    let host = h.trim_matches(|c| c == '[' || c == ']');
    if host.is_empty() {
        return Err(err("endpoint host is empty"));
    }
    Ok((host.to_owned(), port))
}

fn now_ms() -> i64 {
    crate::agent::now_ms()
}

/// Führt das Enrollment durch und speichert die Identität. `endpoint_override`
/// (`host:port`) ersetzt den Endpunkt aus dem Token (Tests).
pub async fn enroll(
    state_dir: &Path,
    zone_id: &str,
    token_text: &str,
    endpoint_override: Option<&str>,
) -> Result<AgentIdentity> {
    let token = EnrollmentToken::parse(token_text.trim())
        .map_err(|e| AgentError::Config(format!("invalid enrollment token: {e}")))?;
    if token.zone_id != zone_id {
        return Err(AgentError::Config(format!(
            "the token is for zone {:?}, the configuration for zone {zone_id:?}",
            token.zone_id
        )));
    }
    ensure_private_dir(state_dir)?;
    if AgentIdentity::exists(state_dir) {
        return Err(AgentError::Config(format!(
            "already enrolled (state in {}); remove {FILE} to enroll again",
            state_dir.display()
        )));
    }
    let key = Arc::new(
        HybridKeyPair::generate()
            .map_err(|e| AgentError::Config(format!("key generation: {e}")))?,
    );
    let (csr, tls_key) = generate_csr(&CertIdentity::Bouncer {
        zone_id: token.zone_id.clone(),
        bouncer_id: "hint".into(),
    })
    .map_err(|e| AgentError::Config(format!("csr generation: {e}")))?;
    let endpoint = endpoint_override.unwrap_or(&token.endpoint).to_owned();
    let (host, _) = split_endpoint(&endpoint)?;
    let cfg = tls::pull_enrollment_client_config_pinned(token.master_ca_fingerprint)
        .map_err(|e| AgentError::Tls(e.to_string()))?;
    let mut last = None;
    let mut connected = None;
    for addr in resolve(&endpoint).await? {
        match connect_pull(
            addr,
            &host,
            cfg.clone(),
            &key,
            None,
            PullExpected::KeyId(token.master_key_id),
        )
        .await
        {
            Ok(c) => {
                connected = Some(c);
                break;
            }
            Err(e) => last = Some(e),
        }
    }
    let conn = connected.ok_or_else(|| {
        AgentError::Network(format!(
            "cannot connect to the enrollment endpoint {endpoint}: {}",
            last.map_or_else(|| "no address".into(), |e| e.to_string())
        ))
    })?;
    let pk = key.public_key().to_bytes();
    let proof = key
        .sign(
            CTX_AGENT_ENROLL,
            &agent_enroll_proof_message(&*token.secret, &csr, &pk, &conn.exporter),
        )
        .map_err(|e| AgentError::Config(format!("signing the enrollment proof: {e}")))?
        .to_bytes();
    let body = AgentEnrollRequest {
        token: token.secret.to_vec(),
        csr_der: csr,
        hybrid_public_key: pk,
        proof,
    }
    .encode_to_vec();
    let server_key = conn.server_key.clone();
    let (status, resp) = exchange(
        conn.tls,
        &host,
        "POST",
        PATH_AGENT_ENROLL,
        Some(body),
        MAX_RESPONSE,
        REQUEST_TIMEOUT,
    )
    .await?;
    if !status.is_success() {
        return Err(AgentError::Network(format!(
            "enrollment rejected by the pull endpoint (status {status})"
        )));
    }
    let resp = AgentEnrollResponse::decode(resp.as_slice())
        .map_err(|e| net("invalid enrollment response", e))?;
    check_issued(
        &resp.cert_der,
        &resp.ca_der,
        &tls_key,
        &CertIdentity::Bouncer {
            zone_id: token.zone_id.clone(),
            bouncer_id: resp.agent_id.clone(),
        },
        &cert_fingerprint(&resp.ca_der),
        Some(&token.master_ca_fingerprint),
    )?;
    let identity = AgentIdentity {
        agent_id: resp.agent_id,
        zone_id: token.zone_id.clone(),
        endpoint: token.endpoint.clone(),
        hybrid: key,
        tls_key,
        tls_cert: resp.cert_der,
        ca_der: resp.ca_der,
        server_key,
    };
    identity.store(state_dir)?;
    Ok(identity)
}

/// Prüft ein ausgestelltes Zertifikat: richtige Identität, passt zum
/// Schlüssel, führt zur gepinnten CA (Fingerprint), ist jetzt gültig.
fn check_issued(
    cert: &[u8],
    ca: &[u8],
    key: &[u8],
    identity: &CertIdentity,
    ca_fp: &[u8; 32],
    pinned_fp: Option<&[u8; 32]>,
) -> Result<()> {
    if pinned_fp.is_some_and(|p| p != ca_fp) {
        return Err(AgentError::Network(
            "the CA in the response does not match the pinned fingerprint".into(),
        ));
    }
    let got = identity_from_cert_der(cert)
        .map_err(|_| AgentError::Network("the certificate carries no identity".into()))?;
    if &got != identity {
        return Err(AgentError::Network(
            "the certificate identity does not match".into(),
        ));
    }
    if !cert_matches_key(cert, key) {
        return Err(AgentError::Network(
            "the certificate does not match the local key".into(),
        ));
    }
    let now = rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_millis(
        u64::try_from(now_ms()).unwrap_or(0),
    ));
    tls::verify_client_cert_with_ca(ca, cert, now)
        .map_err(|_| AgentError::Network("the certificate is not issued by the pinned CA".into()))
}

/// Erneuert das Zertifikat über eine strikte Verbindung mit dem aktuellen
/// Zertifikat und speichert das Ergebnis. Gibt die neue Identität zurück.
pub async fn renew(
    state_dir: &Path,
    current: &AgentIdentity,
    addr: SocketAddr,
    host: &str,
) -> Result<AgentIdentity> {
    let cfg = current.tls_config()?;
    let conn = connect_pull(
        addr,
        host,
        cfg,
        &current.hybrid,
        Some(&current.tls_cert),
        PullExpected::Key(Box::new(current.server_key.clone())),
    )
    .await
    .map_err(|e| AgentError::Network(format!("cannot connect for renewal: {e}")))?;
    let cert_identity = CertIdentity::Bouncer {
        zone_id: current.zone_id.clone(),
        bouncer_id: current.agent_id.clone(),
    };
    let (csr, new_key) = generate_csr(&cert_identity)
        .map_err(|e| AgentError::Config(format!("csr generation: {e}")))?;
    let proof = current
        .hybrid
        .sign(CTX_AGENT_RENEW, &renew_proof_message(&csr, &conn.exporter))
        .map_err(|e| AgentError::Config(format!("signing the renewal proof: {e}")))?
        .to_bytes();
    let body = AgentRenewRequest {
        csr_der: csr,
        proof,
    }
    .encode_to_vec();
    let (status, resp) = exchange(
        conn.tls,
        host,
        "POST",
        PATH_AGENT_RENEW,
        Some(body),
        MAX_RESPONSE,
        REQUEST_TIMEOUT,
    )
    .await?;
    if !status.is_success() {
        return Err(AgentError::Network(format!(
            "renewal rejected by the pull endpoint (status {status})"
        )));
    }
    let resp = AgentRenewResponse::decode(resp.as_slice())
        .map_err(|e| net("invalid renewal response", e))?;
    // Die CA bleibt die gepinnte; eine abweichende CA wird abgelehnt.
    let pinned = cert_fingerprint(&current.ca_der);
    check_issued(
        &resp.cert_der,
        &current.ca_der,
        &new_key,
        &cert_identity,
        &pinned,
        None,
    )?;
    if cert_fingerprint(&resp.ca_der) != pinned {
        return Err(AgentError::Network(
            "the CA in the renewal response does not match the pinned CA".into(),
        ));
    }
    let renewed = AgentIdentity {
        agent_id: current.agent_id.clone(),
        zone_id: current.zone_id.clone(),
        endpoint: current.endpoint.clone(),
        hybrid: current.hybrid.clone(),
        tls_key: new_key,
        tls_cert: resp.cert_der,
        ca_der: current.ca_der.clone(),
        server_key: current.server_key.clone(),
    };
    renewed.store(state_dir)?;
    Ok(renewed)
}
