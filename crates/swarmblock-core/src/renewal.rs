//! Renewal of client/bouncer certificates (TECH_STACK 2.3 "Rotation via the
//! enrollment API", 5.2).
//!
//! Shared building blocks for client and bouncer: schedule (renewal when the
//! remaining lifetime falls below a fraction of the total lifetime, with jitter),
//! retry backoff, the proof text and the `Renew` call including checking the
//! response. Storing the key and certificate remains the caller's task
//! (own file storage).

use std::time::Duration;

use swarmblock_proto::v1::client_service_client::ClientServiceClient;
use swarmblock_proto::v1::RenewRequest;
use thiserror::Error;
use tonic::transport::Channel;
use zeroize::Zeroizing;

use crate::channel_binding::{cert_fingerprint, EXPORTER_LEN};
use crate::crypto::{HybridKeyPair, CTX_RENEW};
use crate::pki::{
    cert_matches_key, cert_validity, generate_csr, identity_from_cert_der, CertValidity,
};
use crate::tls::verify_client_cert_with_ca;

/// Default: renewal as soon as less than a third of the total lifetime remains.
pub const DEFAULT_RENEW_FRACTION: f64 = 1.0 / 3.0;
/// Share of the renewal window by which the jitter brings the time forward at most.
const JITTER_SHARE: f64 = 0.2;
/// First waiting time after a failed renewal attempt.
pub const RETRY_MIN: Duration = Duration::from_secs(30);
/// Upper limit of the waiting time between renewal attempts.
pub const RETRY_MAX: Duration = Duration::from_secs(3_600);

/// Error of a renewal.
#[derive(Debug, Error)]
pub enum RenewError {
    /// The master rejected it (gRPC status code).
    #[error("renewal rejected by the master: {0}")]
    Rejected(tonic::Code),
    /// The master's response is unusable.
    #[error("invalid renewal response: {0}")]
    InvalidResponse(&'static str),
    /// Local error (certificate, key generation, signature).
    #[error("local error: {0}")]
    Local(String),
}

/// Random value in the range `[0, 1]` (for jitter; `0` on error).
#[must_use]
pub fn random_unit() -> f64 {
    let mut b = [0u8; 4];
    if aws_lc_rs::rand::fill(&mut b).is_err() {
        return 0.0;
    }
    f64::from(u32::from_le_bytes(b)) / f64::from(u32::MAX)
}

/// Waiting time until the next renewal attempt: the time lies
/// `fraction` of the total lifetime before expiry, brought forward by up to 20 %
/// of this window (`jitter` in `[0, 1]`). Zero if renewal is already due.
#[must_use]
pub fn renewal_delay(v: &CertValidity, now_ms: i64, fraction: f64, jitter: f64) -> Duration {
    let window = v.total_ms() as f64 * fraction.clamp(0.0, 1.0);
    let lead = window * (1.0 + JITTER_SHARE * jitter.clamp(0.0, 1.0));
    let due_at = v.not_after_ms as f64 - lead;
    let wait = due_at - now_ms as f64;
    if wait <= 0.0 || !wait.is_finite() {
        Duration::ZERO
    } else {
        Duration::from_millis(wait as u64)
    }
}

/// Waiting time before attempt number `attempt` (0 = first retry attempt):
/// doubles from [`RETRY_MIN`] up to [`RETRY_MAX`] (the caller applies the jitter).
#[must_use]
pub fn retry_delay(attempt: u32) -> Duration {
    RETRY_MIN
        .saturating_mul(1u32.checked_shl(attempt.min(16)).unwrap_or(u32::MAX))
        .min(RETRY_MAX)
}

/// Text from which the renewal proof is formed:
/// `BLAKE3(csr_der) || tls_exporter` (context `CTX_RENEW`).
#[must_use]
pub fn renew_proof_message(csr_der: &[u8], exporter: &[u8; EXPORTER_LEN]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(32 + EXPORTER_LEN);
    msg.extend_from_slice(blake3::hash(csr_der).as_bytes());
    msg.extend_from_slice(exporter);
    msg
}

/// Result of a successful renewal.
pub struct Renewed {
    /// New certificate (DER).
    pub cert_der: Vec<u8>,
    /// New TLS key (PKCS#8, DER) for the new certificate.
    pub key_pkcs8: Zeroizing<Vec<u8>>,
    /// End of validity (Unix milliseconds).
    pub not_after_ms: i64,
}

/// Requests a new certificate via `channel` (strict mTLS connection with the current
/// certificate; `exporter` comes from exactly this channel). Creates locally a new
/// Ed25519 TLS key with CSR, signs the proof with the hybrid identity key and checks
/// the response: same identity, matches the new key, leads to the pinned CA (the CA
/// of the response is only accepted with the same fingerprint as `pinned_ca_der`;
/// the stored one remains the pinned CA) and is now valid.
pub async fn request_renewal(
    channel: Channel,
    exporter: &[u8; EXPORTER_LEN],
    hybrid: &HybridKeyPair,
    current_cert_der: &[u8],
    pinned_ca_der: &[u8],
    now_ms: i64,
) -> Result<Renewed, RenewError> {
    let identity = identity_from_cert_der(current_cert_der)
        .map_err(|e| RenewError::Local(format!("current certificate: {e}")))?;
    let (csr, key_pkcs8) =
        generate_csr(&identity).map_err(|e| RenewError::Local(format!("csr generation: {e}")))?;
    let proof = hybrid
        .sign(CTX_RENEW, &renew_proof_message(&csr, exporter))
        .map_err(|e| RenewError::Local(format!("signing the renewal proof: {e}")))?
        .to_bytes();
    let resp = ClientServiceClient::new(channel)
        .renew(RenewRequest {
            csr_der: csr,
            proof,
        })
        .await
        .map_err(|s| RenewError::Rejected(s.code()))?
        .into_inner();

    let pinned_fp = cert_fingerprint(pinned_ca_der);
    if !resp
        .ca_chain_der
        .iter()
        .any(|c| cert_fingerprint(c) == pinned_fp)
    {
        return Err(RenewError::InvalidResponse(
            "no CA certificate matches the pinned fingerprint",
        ));
    }
    let new_identity = identity_from_cert_der(&resp.cert_der)
        .map_err(|_| RenewError::InvalidResponse("certificate carries no identity"))?;
    if new_identity != identity {
        return Err(RenewError::InvalidResponse("certificate identity changed"));
    }
    if !cert_matches_key(&resp.cert_der, &key_pkcs8) {
        return Err(RenewError::InvalidResponse(
            "certificate does not match the new key",
        ));
    }
    let now = rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_millis(
        u64::try_from(now_ms).unwrap_or(0),
    ));
    verify_client_cert_with_ca(pinned_ca_der, &resp.cert_der, now)
        .map_err(|_| RenewError::InvalidResponse("certificate is not issued by the pinned CA"))?;
    let validity = cert_validity(&resp.cert_der)
        .map_err(|_| RenewError::InvalidResponse("certificate is unreadable"))?;
    Ok(Renewed {
        cert_der: resp.cert_der,
        key_pkcs8,
        not_after_ms: validity.not_after_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(total_h: i64) -> CertValidity {
        CertValidity {
            not_before_ms: 0,
            not_after_ms: total_h * 3_600_000,
        }
    }

    #[test]
    fn delay_is_zero_once_due_and_jitter_only_pulls_earlier() {
        let c = v(90);
        let hour = 3_600_000;
        // 90 h lifetime, renewal at 30 h remaining: due after 60 h (without jitter).
        assert_eq!(
            renewal_delay(&c, 0, DEFAULT_RENEW_FRACTION, 0.0),
            Duration::from_millis(60 * hour as u64)
        );
        assert_eq!(
            renewal_delay(&c, 60 * hour, DEFAULT_RENEW_FRACTION, 0.0),
            Duration::ZERO
        );
        // Maximum jitter: 20 % of the 30 h window = 6 h earlier.
        assert_eq!(
            renewal_delay(&c, 0, DEFAULT_RENEW_FRACTION, 1.0),
            Duration::from_millis(54 * hour as u64)
        );
        // Expired: immediately.
        assert_eq!(
            renewal_delay(&c, 100 * hour, DEFAULT_RENEW_FRACTION, 0.5),
            Duration::ZERO
        );
    }

    #[test]
    fn retry_delay_doubles_up_to_the_cap() {
        assert_eq!(retry_delay(0), Duration::from_secs(30));
        assert_eq!(retry_delay(1), Duration::from_secs(60));
        assert_eq!(retry_delay(3), Duration::from_secs(240));
        assert_eq!(retry_delay(40), RETRY_MAX);
    }

    #[test]
    fn proof_message_binds_csr_and_exporter() {
        let a = renew_proof_message(b"csr-a", &[1; EXPORTER_LEN]);
        assert_eq!(a.len(), 32 + EXPORTER_LEN);
        assert_ne!(a, renew_proof_message(b"csr-b", &[1; EXPORTER_LEN]));
        assert_ne!(a, renew_proof_message(b"csr-a", &[2; EXPORTER_LEN]));
    }
}
