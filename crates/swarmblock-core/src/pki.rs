//! Zertifikatsverwaltung (TECH_STACK 2.2/2.3/3): Master-CA, Identitäten als
//! genau ein SAN-URI, Ausstellung aus CSR (klassische Ed25519-Zertifikate).

use std::net::IpAddr;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
    PKCS_ED25519,
};
use rustls::pki_types::{CertificateDer, CertificateSigningRequestDer, PrivatePkcs8KeyDer};
use thiserror::Error;
use time::OffsetDateTime;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

const URI_PREFIX: &str = "urn:swarmblock:";
/// Maximale Länge einer ID.
pub const MAX_ID_LEN: usize = 64;

/// Fehler der PKI-Funktionen.
#[derive(Debug, Error)]
pub enum PkiError {
    /// Ungültige ID (erlaubt: `[a-z0-9-]`, 1..=64 Zeichen).
    #[error("invalid id")]
    InvalidId,
    /// Ungültige Identitäts-URI.
    #[error("invalid identity uri")]
    InvalidIdentityUri,
    /// Zertifikat enthält keine swarmblock-URI.
    #[error("certificate has no swarmblock identity")]
    NoIdentity,
    /// Zertifikat enthält mehr als eine swarmblock-URI.
    #[error("certificate has multiple swarmblock identities")]
    MultipleIdentities,
    /// Die Identität hat nicht die für diese Operation erlaubte Art.
    #[error("identity kind not allowed for this operation")]
    WrongIdentityKind,
    /// CSR ungültig, falsche Signatur oder nicht Ed25519.
    #[error("invalid csr")]
    InvalidCsr,
    /// Zertifikat nicht parsbar.
    #[error("invalid certificate")]
    InvalidCertificate,
    /// Gültigkeitsdauer nicht darstellbar.
    #[error("invalid validity")]
    InvalidValidity,
    /// Fehler im Zertifikatsgenerator.
    #[error("certificate generation failed")]
    Generation,
}

fn validate_id(id: &str) -> Result<(), PkiError> {
    let ok = (1..=MAX_ID_LEN).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(PkiError::InvalidId)
    }
}

/// Aus dem Zertifikat abgeleitete Identität.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    /// Client-Daemon einer Zone.
    Client {
        /// Zone.
        zone_id: String,
        /// Client.
        client_id: String,
    },
    /// Bouncer einer Zone.
    Bouncer {
        /// Zone.
        zone_id: String,
        /// Bouncer.
        bouncer_id: String,
    },
    /// Kleines Setup (Account).
    SmallSetup {
        /// Account.
        account_id: String,
    },
    /// Master (Serverzertifikat).
    Master {
        /// Master.
        master_id: String,
    },
}

impl Identity {
    /// Validiert alle IDs.
    pub fn validate(&self) -> Result<(), PkiError> {
        match self {
            Self::Client { zone_id, client_id } => {
                validate_id(zone_id)?;
                validate_id(client_id)
            }
            Self::Bouncer {
                zone_id,
                bouncer_id,
            } => {
                validate_id(zone_id)?;
                validate_id(bouncer_id)
            }
            Self::SmallSetup { account_id } => validate_id(account_id),
            Self::Master { master_id } => validate_id(master_id),
        }
    }

    /// Kodiert als SAN-URI.
    pub fn to_uri(&self) -> Result<String, PkiError> {
        self.validate()?;
        Ok(match self {
            Self::Client { zone_id, client_id } => {
                format!("{URI_PREFIX}client:{zone_id}:{client_id}")
            }
            Self::Bouncer {
                zone_id,
                bouncer_id,
            } => {
                format!("{URI_PREFIX}bouncer:{zone_id}:{bouncer_id}")
            }
            Self::SmallSetup { account_id } => format!("{URI_PREFIX}small-setup:{account_id}"),
            Self::Master { master_id } => format!("{URI_PREFIX}master:{master_id}"),
        })
    }

    /// Parst eine SAN-URI strikt.
    pub fn from_uri(uri: &str) -> Result<Self, PkiError> {
        let rest = uri
            .strip_prefix(URI_PREFIX)
            .ok_or(PkiError::InvalidIdentityUri)?;
        let parts: Vec<&str> = rest.split(':').collect();
        let own = |s: &str| s.to_owned();
        let identity = match parts.as_slice() {
            ["client", z, c] => Self::Client {
                zone_id: own(z),
                client_id: own(c),
            },
            ["bouncer", z, b] => Self::Bouncer {
                zone_id: own(z),
                bouncer_id: own(b),
            },
            ["small-setup", a] => Self::SmallSetup { account_id: own(a) },
            ["master", m] => Self::Master { master_id: own(m) },
            _ => return Err(PkiError::InvalidIdentityUri),
        };
        identity.validate()?;
        Ok(identity)
    }
}

/// Extrahiert die Identität aus einem Zertifikat (genau eine swarmblock-URI).
pub fn identity_from_cert_der(der: &[u8]) -> Result<Identity, PkiError> {
    let (rest, cert) = X509Certificate::from_der(der).map_err(|_| PkiError::InvalidCertificate)?;
    if !rest.is_empty() {
        return Err(PkiError::InvalidCertificate);
    }
    let mut found: Option<Identity> = None;
    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                if let GeneralName::URI(uri) = name {
                    if uri.starts_with(URI_PREFIX) {
                        if found.is_some() {
                            return Err(PkiError::MultipleIdentities);
                        }
                        found = Some(Identity::from_uri(uri)?);
                    }
                }
            }
        }
    }
    found.ok_or(PkiError::NoIdentity)
}

/// Seriennummer des Zertifikats (Bytes, big-endian).
pub fn cert_serial(der: &[u8]) -> Result<Vec<u8>, PkiError> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|_| PkiError::InvalidCertificate)?;
    Ok(cert.raw_serial().to_vec())
}

/// Gültigkeitsfenster eines Zertifikats (Unix-Millisekunden).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertValidity {
    /// Beginn der Gültigkeit.
    pub not_before_ms: i64,
    /// Ende der Gültigkeit.
    pub not_after_ms: i64,
}

impl CertValidity {
    /// Gesamtlaufzeit in Millisekunden.
    #[must_use]
    pub fn total_ms(&self) -> i64 {
        self.not_after_ms.saturating_sub(self.not_before_ms)
    }

    /// Restlaufzeit zum Zeitpunkt `now_ms` (negativ, wenn abgelaufen).
    #[must_use]
    pub fn remaining_ms(&self, now_ms: i64) -> i64 {
        self.not_after_ms.saturating_sub(now_ms)
    }

    /// Ist das Zertifikat zum Zeitpunkt `now_ms` abgelaufen?
    #[must_use]
    pub fn is_expired(&self, now_ms: i64) -> bool {
        now_ms >= self.not_after_ms
    }
}

/// Gültigkeitsfenster des Zertifikats (`notBefore`, `notAfter`).
pub fn cert_validity(der: &[u8]) -> Result<CertValidity, PkiError> {
    let (rest, cert) = X509Certificate::from_der(der).map_err(|_| PkiError::InvalidCertificate)?;
    if !rest.is_empty() {
        return Err(PkiError::InvalidCertificate);
    }
    let v = cert.validity();
    Ok(CertValidity {
        not_before_ms: v.not_before.timestamp().saturating_mul(1000),
        not_after_ms: v.not_after.timestamp().saturating_mul(1000),
    })
}

fn random_serial() -> Result<SerialNumber, PkiError> {
    let mut bytes = [0u8; 16];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| PkiError::Generation)?;
    // Positiv (oberstes Bit 0) und nicht null (oberstes Bit 1 der zweiten Hälfte).
    bytes[0] &= 0x7f;
    bytes[0] |= 0x40;
    Ok(SerialNumber::from_slice(&bytes))
}

fn validity_window(validity: Duration) -> Result<(OffsetDateTime, OffsetDateTime), PkiError> {
    let span = time::Duration::try_from(validity).map_err(|_| PkiError::InvalidValidity)?;
    let now = OffsetDateTime::now_utc();
    let not_before = now - time::Duration::minutes(5);
    let not_after = now.checked_add(span).ok_or(PkiError::InvalidValidity)?;
    Ok((not_before, not_after))
}

fn leaf_params(
    identity: &Identity,
    validity: Duration,
    eku: Vec<ExtendedKeyUsagePurpose>,
) -> Result<CertificateParams, PkiError> {
    let uri = identity.to_uri()?;
    let mut params = CertificateParams::default();
    let (nb, na) = validity_window(validity)?;
    params.not_before = nb;
    params.not_after = na;
    params.serial_number = Some(random_serial()?);
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = eku;
    params.distinguished_name = DistinguishedName::new();
    params.subject_alt_names.push(SanType::URI(
        uri.try_into().map_err(|_| PkiError::Generation)?,
    ));
    Ok(params)
}

/// Master-CA (Ed25519).
pub struct CertificateAuthority {
    cert_der: Vec<u8>,
    key_pkcs8: Zeroizing<Vec<u8>>,
    issuer: Issuer<'static, KeyPair>,
}

impl std::fmt::Debug for CertificateAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateAuthority")
            .finish_non_exhaustive()
    }
}

impl CertificateAuthority {
    /// Erzeugt eine neue CA (Pfadlänge 0, keyCertSign/cRLSign).
    pub fn generate(master_id: &str) -> Result<Self, PkiError> {
        validate_id(master_id)?;
        let key = KeyPair::generate_for(&PKCS_ED25519).map_err(|_| PkiError::Generation)?;
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, format!("swarmblock-ca-{master_id}"));
        params.distinguished_name = dn;
        params.serial_number = Some(random_serial()?);
        let now = OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::minutes(5);
        params.not_after = now + time::Duration::days(3650);
        let cert = params.self_signed(&key).map_err(|_| PkiError::Generation)?;
        let cert_der = cert.der().to_vec();
        let key_pkcs8 = Zeroizing::new(key.serialize_der());
        Self::from_der(&cert_der, &key_pkcs8)
    }

    /// Importiert eine CA aus DER-Zertifikat und PKCS#8-Schlüssel.
    pub fn from_der(cert_der: &[u8], key_pkcs8: &[u8]) -> Result<Self, PkiError> {
        let key = KeyPair::try_from(&PrivatePkcs8KeyDer::from(key_pkcs8))
            .map_err(|_| PkiError::InvalidCertificate)?;
        if !key.is_compatible(&PKCS_ED25519) {
            return Err(PkiError::InvalidCertificate);
        }
        let issuer = Issuer::from_ca_cert_der(&CertificateDer::from(cert_der.to_vec()), key)
            .map_err(|_| PkiError::InvalidCertificate)?;
        Ok(Self {
            cert_der: cert_der.to_vec(),
            key_pkcs8: Zeroizing::new(key_pkcs8.to_vec()),
            issuer,
        })
    }

    /// CA-Zertifikat (DER).
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// CA-Schlüssel (PKCS#8, DER).
    pub fn key_pkcs8(&self) -> &Zeroizing<Vec<u8>> {
        &self.key_pkcs8
    }

    /// Stellt aus einem CSR ein Clientzertifikat aus. Alle vom CSR angefragten
    /// Namen/Extensions werden ignoriert; nur `identity` wird eingetragen.
    pub fn issue_from_csr(
        &self,
        csr_der: &[u8],
        identity: &Identity,
        validity: Duration,
    ) -> Result<Vec<u8>, PkiError> {
        if matches!(identity, Identity::Master { .. }) {
            return Err(PkiError::WrongIdentityKind);
        }
        let csr = parse_csr(csr_der)?;
        let params = leaf_params(
            identity,
            validity,
            vec![ExtendedKeyUsagePurpose::ClientAuth],
        )?;
        let cert = params
            .signed_by(&csr.public_key, &self.issuer)
            .map_err(|_| PkiError::Generation)?;
        Ok(cert.der().to_vec())
    }

    /// Stellt ein Zertifikat für einen Master aus. Liefert `(cert_der, key_pkcs8)`.
    /// Das Zertifikat trägt serverAuth UND clientAuth (EKU), damit der Master es
    /// sowohl als TLS-Server als auch als TLS-Client bei Peer-Verbindungen
    /// (Master zu Master, TECH_STACK 3) nutzen kann.
    pub fn issue_server_cert(
        &self,
        identity: &Identity,
        dns_names: &[String],
        ip_sans: &[IpAddr],
        validity: Duration,
    ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), PkiError> {
        if !matches!(identity, Identity::Master { .. }) {
            return Err(PkiError::WrongIdentityKind);
        }
        let mut params = leaf_params(
            identity,
            validity,
            vec![
                ExtendedKeyUsagePurpose::ServerAuth,
                ExtendedKeyUsagePurpose::ClientAuth,
            ],
        )?;
        for name in dns_names {
            params.subject_alt_names.push(SanType::DnsName(
                name.clone().try_into().map_err(|_| PkiError::Generation)?,
            ));
        }
        for ip in ip_sans {
            params.subject_alt_names.push(SanType::IpAddress(*ip));
        }
        let key = KeyPair::generate_for(&PKCS_ED25519).map_err(|_| PkiError::Generation)?;
        let cert = params
            .signed_by(&key, &self.issuer)
            .map_err(|_| PkiError::Generation)?;
        Ok((cert.der().to_vec(), Zeroizing::new(key.serialize_der())))
    }
}

/// Trägt das Zertifikat sowohl serverAuth als auch clientAuth (EKU)?
#[must_use]
pub fn cert_supports_mutual_tls(der: &[u8]) -> bool {
    let Ok((rest, cert)) = X509Certificate::from_der(der) else {
        return false;
    };
    if !rest.is_empty() {
        return false;
    }
    matches!(
        cert.extended_key_usage(),
        Ok(Some(eku)) if eku.value.server_auth && eku.value.client_auth
    )
}

/// Gehört der öffentliche Schlüssel des Zertifikats zum privaten PKCS#8-Schlüssel?
#[must_use]
pub fn cert_matches_key(der: &[u8], key_pkcs8: &[u8]) -> bool {
    let Ok((rest, cert)) = X509Certificate::from_der(der) else {
        return false;
    };
    if !rest.is_empty() {
        return false;
    }
    let Ok(key) = KeyPair::try_from(&PrivatePkcs8KeyDer::from(key_pkcs8)) else {
        return false;
    };
    rcgen::PublicKeyData::der_bytes(&key) == cert.public_key().subject_public_key.data.as_ref()
}

/// Prüft ein CA-Zertifikat (DER): parsebar, CA-Flag (basicConstraints) gesetzt und
/// aktuell gültig. Für das Pinnen fremder Master-CAs (Peer-Import).
pub fn validate_ca_certificate(der: &[u8]) -> Result<(), PkiError> {
    let (rest, cert) = X509Certificate::from_der(der).map_err(|_| PkiError::InvalidCertificate)?;
    if !rest.is_empty() || !cert.is_ca() || !cert.validity().is_valid() {
        return Err(PkiError::InvalidCertificate);
    }
    Ok(())
}

fn parse_csr(csr_der: &[u8]) -> Result<CertificateSigningRequestParams, PkiError> {
    let csr =
        CertificateSigningRequestParams::from_der(&CertificateSigningRequestDer::from(csr_der))
            .map_err(|_| PkiError::InvalidCsr)?;
    if rcgen::PublicKeyData::algorithm(&csr.public_key) != &PKCS_ED25519 {
        return Err(PkiError::InvalidCsr);
    }
    Ok(csr)
}

/// Prüft eine CSR (Struktur, Selbstsignatur, Ed25519-Schlüssel), ohne etwas
/// auszustellen.
pub fn validate_csr(csr_der: &[u8]) -> Result<(), PkiError> {
    parse_csr(csr_der).map(drop)
}

/// Erzeugt lokal einen Ed25519-Schlüssel und einen CSR. Der `identity_hint`
/// landet nur als unverbindlicher CSR-Inhalt; der Master ignoriert ihn.
/// Liefert `(csr_der, key_pkcs8)`.
pub fn generate_csr(identity_hint: &Identity) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), PkiError> {
    let uri = identity_hint.to_uri()?;
    let key = KeyPair::generate_for(&PKCS_ED25519).map_err(|_| PkiError::Generation)?;
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.subject_alt_names.push(SanType::URI(
        uri.try_into().map_err(|_| PkiError::Generation)?,
    ));
    let csr = params
        .serialize_request(&key)
        .map_err(|_| PkiError::Generation)?;
    Ok((csr.der().to_vec(), Zeroizing::new(key.serialize_der())))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: Duration = Duration::from_secs(86_400);

    fn client() -> Identity {
        Identity::Client {
            zone_id: "zone-1".into(),
            client_id: "c1".into(),
        }
    }

    #[test]
    fn validate_csr_accepts_valid_and_rejects_broken() {
        let (csr, _) = generate_csr(&client()).unwrap();
        validate_csr(&csr).unwrap();
        assert!(matches!(
            validate_csr(&[0x30, 0x03, 0x02, 0x01, 0x00]),
            Err(PkiError::InvalidCsr)
        ));
        assert!(matches!(validate_csr(&[]), Err(PkiError::InvalidCsr)));
        // Signatur verfaelscht (letztes Byte)
        let mut bad = csr.clone();
        *bad.last_mut().unwrap() ^= 0x01;
        assert!(matches!(validate_csr(&bad), Err(PkiError::InvalidCsr)));
    }

    #[test]
    fn master_cert_has_both_ekus_and_matches_its_key() {
        let ca = CertificateAuthority::generate("m1").unwrap();
        let id = Identity::Master {
            master_id: "m1".into(),
        };
        let (cert, key) = ca
            .issue_server_cert(&id, &["localhost".into()], &[], DAY)
            .unwrap();
        assert!(cert_supports_mutual_tls(&cert));
        assert!(cert_matches_key(&cert, &key));
        let (_, other_key) = ca
            .issue_server_cert(&id, &["localhost".into()], &[], DAY)
            .unwrap();
        assert!(!cert_matches_key(&cert, &other_key));
        assert!(!cert_supports_mutual_tls(&[1, 2, 3]));
    }

    #[test]
    fn server_auth_only_cert_is_not_mutual() {
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let ca = CertificateAuthority::generate("m1").unwrap();
        let params = leaf_params(
            &Identity::Master {
                master_id: "m1".into(),
            },
            DAY,
            vec![ExtendedKeyUsagePurpose::ServerAuth],
        )
        .unwrap();
        let cert = params.signed_by(&key, &ca.issuer).unwrap();
        assert!(!cert_supports_mutual_tls(cert.der()));
    }

    #[test]
    fn ca_certificate_validation() {
        let ca = CertificateAuthority::generate("m1").unwrap();
        validate_ca_certificate(ca.cert_der()).unwrap();
        let (leaf, _) = ca
            .issue_server_cert(
                &Identity::Master {
                    master_id: "m1".into(),
                },
                &["localhost".into()],
                &[],
                DAY,
            )
            .unwrap();
        assert!(validate_ca_certificate(&leaf).is_err());
        assert!(validate_ca_certificate(&[1, 2, 3]).is_err());
    }

    #[test]
    fn uri_roundtrip() {
        let ids = [
            client(),
            Identity::Bouncer {
                zone_id: "z".into(),
                bouncer_id: "b-2".into(),
            },
            Identity::SmallSetup {
                account_id: "acc9".into(),
            },
            Identity::Master {
                master_id: "m".into(),
            },
        ];
        for id in ids {
            let uri = id.to_uri().unwrap();
            assert_eq!(Identity::from_uri(&uri).unwrap(), id);
        }
        assert_eq!(
            client().to_uri().unwrap(),
            "urn:swarmblock:client:zone-1:c1"
        );
    }

    #[test]
    fn invalid_ids_rejected() {
        for bad in ["", "A", "a:b", "a b", "ä", &"a".repeat(65)] {
            let id = Identity::Master {
                master_id: bad.into(),
            };
            assert!(id.to_uri().is_err(), "{bad:?}");
        }
        assert!(Identity::Master {
            master_id: "a".repeat(64)
        }
        .to_uri()
        .is_ok());
        for bad in [
            "urn:swarmblock:client:z",
            "urn:swarmblock:client:z:c:x",
            "urn:swarmblock:unknown:x",
            "urn:swarmblock:master:Evil",
            "urn:other:master:x",
            "urn:swarmblock:master:",
        ] {
            assert!(Identity::from_uri(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn issue_and_parse() {
        let ca = CertificateAuthority::generate("m1").unwrap();
        let (csr, _key) = generate_csr(&client()).unwrap();
        let der = ca.issue_from_csr(&csr, &client(), DAY).unwrap();
        assert_eq!(identity_from_cert_der(&der).unwrap(), client());
        assert_eq!(cert_serial(&der).unwrap().len(), 16);
        // Import/Export der CA
        let ca2 = CertificateAuthority::from_der(ca.cert_der(), ca.key_pkcs8()).unwrap();
        let der2 = ca2.issue_from_csr(&csr, &client(), DAY).unwrap();
        assert_ne!(cert_serial(&der).unwrap(), cert_serial(&der2).unwrap());
    }

    #[test]
    fn csr_san_is_ignored() {
        let ca = CertificateAuthority::generate("m1").unwrap();
        let evil = Identity::Master {
            master_id: "evil".into(),
        };
        let (csr, _key) = generate_csr(&evil).unwrap();
        let der = ca.issue_from_csr(&csr, &client(), DAY).unwrap();
        assert_eq!(identity_from_cert_der(&der).unwrap(), client());
        assert!(!der.windows(4).any(|w| w == b"evil"));
        // Master-Identität darf nicht per CSR ausgestellt werden.
        assert!(ca.issue_from_csr(&csr, &evil, DAY).is_err());
    }

    #[test]
    fn two_uris_rejected() {
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut params = CertificateParams::default();
        for u in ["urn:swarmblock:master:a", "urn:swarmblock:master:b"] {
            params
                .subject_alt_names
                .push(SanType::URI(u.to_string().try_into().unwrap()));
        }
        let cert = params.self_signed(&key).unwrap();
        assert!(matches!(
            identity_from_cert_der(cert.der()),
            Err(PkiError::MultipleIdentities)
        ));
        let none = CertificateParams::default().self_signed(&key).unwrap();
        assert!(matches!(
            identity_from_cert_der(none.der()),
            Err(PkiError::NoIdentity)
        ));
    }

    #[test]
    fn server_cert_identity() {
        let ca = CertificateAuthority::generate("m1").unwrap();
        let id = Identity::Master {
            master_id: "m1".into(),
        };
        let (der, _) = ca
            .issue_server_cert(&id, &["localhost".into()], &[], DAY)
            .unwrap();
        assert_eq!(identity_from_cert_der(&der).unwrap(), id);
        assert!(ca.issue_server_cert(&client(), &[], &[], DAY).is_err());
    }

    #[test]
    fn cert_validity_reports_the_window() {
        let ca = CertificateAuthority::generate("m1").unwrap();
        let (csr, _) = generate_csr(&client()).unwrap();
        let der = ca.issue_from_csr(&csr, &client(), DAY).unwrap();
        let v = cert_validity(&der).unwrap();
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        assert!(!v.is_expired(now));
        // 5 Minuten Rückdatierung plus ein Tag
        assert!((v.total_ms() - (86_400_000 + 300_000)).abs() < 5_000);
        assert!((v.remaining_ms(now) - 86_400_000).abs() < 5_000);
        assert!(v.is_expired(v.not_after_ms));
        assert!(cert_validity(b"junk").is_err());
        // Die CA ist zehn Jahre gültig.
        let ca_v = cert_validity(ca.cert_der()).unwrap();
        assert!(ca_v.remaining_ms(now) > 3_600 * 86_400_000_i64 - 86_400_000);
    }
}
