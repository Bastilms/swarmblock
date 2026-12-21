//! Erneuerung von Client-/Bouncer-Zertifikaten (TECH_STACK 2.3 "Rotation über die
//! Enrollment-API", 5.2).
//!
//! Gemeinsame Bausteine für Client und Bouncer: Zeitplan (Erneuerung, wenn die
//! Restlaufzeit unter einen Bruchteil der Gesamtlaufzeit fällt, mit Jitter),
//! Wiederholungs-Backoff, der Proof-Text und der `Renew`-Aufruf samt Prüfung der
//! Antwort. Das Speichern von Schlüssel und Zertifikat bleibt Sache des Aufrufers
//! (eigene Dateiablage).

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

/// Standard: Erneuerung, sobald weniger als ein Drittel der Gesamtlaufzeit übrig ist.
pub const DEFAULT_RENEW_FRACTION: f64 = 1.0 / 3.0;
/// Anteil des Erneuerungsfensters, um den der Jitter den Zeitpunkt höchstens vorzieht.
const JITTER_SHARE: f64 = 0.2;
/// Erste Wartezeit nach einem fehlgeschlagenen Erneuerungsversuch.
pub const RETRY_MIN: Duration = Duration::from_secs(30);
/// Obergrenze der Wartezeit zwischen Erneuerungsversuchen.
pub const RETRY_MAX: Duration = Duration::from_secs(3_600);

/// Fehler einer Erneuerung.
#[derive(Debug, Error)]
pub enum RenewError {
    /// Der Master hat abgelehnt (gRPC-Statuscode).
    #[error("renewal rejected by the master: {0}")]
    Rejected(tonic::Code),
    /// Die Antwort des Masters ist unbrauchbar.
    #[error("invalid renewal response: {0}")]
    InvalidResponse(&'static str),
    /// Lokaler Fehler (Zertifikat, Schlüsselerzeugung, Signatur).
    #[error("local error: {0}")]
    Local(String),
}

/// Zufallswert im Bereich `[0, 1]` (für Jitter; bei Fehler `0`).
#[must_use]
pub fn random_unit() -> f64 {
    let mut b = [0u8; 4];
    if aws_lc_rs::rand::fill(&mut b).is_err() {
        return 0.0;
    }
    f64::from(u32::from_le_bytes(b)) / f64::from(u32::MAX)
}

/// Wartezeit bis zum nächsten Erneuerungsversuch: Der Zeitpunkt liegt
/// `fraction` der Gesamtlaufzeit vor Ablauf, um bis zu 20 % dieses Fensters
/// vorgezogen (`jitter` in `[0, 1]`). Null, wenn die Erneuerung schon fällig ist.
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

/// Wartezeit vor dem Versuch Nummer `attempt` (0 = erster Wiederholungsversuch):
/// verdoppelt sich ab [`RETRY_MIN`] bis [`RETRY_MAX`] (Jitter macht der Aufrufer).
#[must_use]
pub fn retry_delay(attempt: u32) -> Duration {
    RETRY_MIN
        .saturating_mul(1u32.checked_shl(attempt.min(16)).unwrap_or(u32::MAX))
        .min(RETRY_MAX)
}

/// Text, über den der Erneuerungs-Proof gebildet wird:
/// `BLAKE3(csr_der) || tls_exporter` (Kontext `CTX_RENEW`).
#[must_use]
pub fn renew_proof_message(csr_der: &[u8], exporter: &[u8; EXPORTER_LEN]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(32 + EXPORTER_LEN);
    msg.extend_from_slice(blake3::hash(csr_der).as_bytes());
    msg.extend_from_slice(exporter);
    msg
}

/// Ergebnis einer erfolgreichen Erneuerung.
pub struct Renewed {
    /// Neues Zertifikat (DER).
    pub cert_der: Vec<u8>,
    /// Neuer TLS-Schlüssel (PKCS#8, DER) zum neuen Zertifikat.
    pub key_pkcs8: Zeroizing<Vec<u8>>,
    /// Ende der Gültigkeit (Unix-Millisekunden).
    pub not_after_ms: i64,
}

/// Fordert über `channel` (Strict-mTLS-Verbindung mit dem aktuellen Zertifikat;
/// `exporter` stammt von genau diesem Kanal) ein neues Zertifikat an. Erzeugt
/// lokal einen neuen Ed25519-TLS-Schlüssel samt CSR, signiert den Proof mit dem
/// hybriden Identitätsschlüssel und prüft die Antwort: gleiche Identität, passt
/// zum neuen Schlüssel, führt zur gepinnten CA (die CA der Antwort wird nur bei
/// gleichem Fingerprint wie `pinned_ca_der` akzeptiert; gespeichert bleibt die
/// gepinnte CA) und ist jetzt gültig.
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
        // 90 h Laufzeit, Erneuerung bei 30 h Rest: fällig nach 60 h (ohne Jitter).
        assert_eq!(
            renewal_delay(&c, 0, DEFAULT_RENEW_FRACTION, 0.0),
            Duration::from_millis(60 * hour as u64)
        );
        assert_eq!(
            renewal_delay(&c, 60 * hour, DEFAULT_RENEW_FRACTION, 0.0),
            Duration::ZERO
        );
        // Maximaler Jitter: 20 % des 30-h-Fensters = 6 h früher.
        assert_eq!(
            renewal_delay(&c, 0, DEFAULT_RENEW_FRACTION, 1.0),
            Duration::from_millis(54 * hour as u64)
        );
        // Abgelaufen: sofort.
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
