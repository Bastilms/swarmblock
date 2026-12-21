//! Enrollment token (TECH_STACK 5.2 "Enrollment"): one-time secret plus the
//! pins of the master (CA fingerprint, hybrid key ID) and the endpoint.
//!
//! Text form: `swbe1.` + base64url (without padding) of the binary encoding
//! `version u8 | secret[32] | ca_fp[32] | key_id[32] | zone_len u8 | zone |
//!  endpoint_len u16 (BE) | endpoint`. When parsing, the length must match exactly.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::{KeyId, KEY_ID_LEN};

/// Prefix of the text form.
pub const TOKEN_PREFIX: &str = "swbe1.";
/// Current token version.
pub const TOKEN_VERSION: u8 = 1;
/// Length of the secret.
pub const SECRET_LEN: usize = 32;
/// Maximum length of the endpoint.
pub const MAX_ENDPOINT_LEN: usize = 255;
/// Maximum length of the zone ID.
pub const MAX_ZONE_ID_LEN: usize = 64;
/// Maximum length of the text form (protection against oversized input).
const MAX_TEXT_LEN: usize = 1024;
const TOKEN_HASH_CONTEXT: &str = "swarmblock enroll-token v1";
const FIXED_LEN: usize = 1 + SECRET_LEN + 32 + KEY_ID_LEN + 1 + 2;

/// Errors when encoding or parsing.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum EnrollTokenError {
    /// Prefix missing or wrong.
    #[error("invalid token prefix")]
    Prefix,
    /// Not valid base64url.
    #[error("invalid token encoding")]
    Encoding,
    /// Unsupported version.
    #[error("unsupported token version {0}")]
    Version(u8),
    /// Length does not match the structure.
    #[error("invalid token length")]
    Length,
    /// Zone ID invalid.
    #[error("invalid zone id")]
    ZoneId,
    /// Endpoint invalid.
    #[error("invalid endpoint")]
    Endpoint,
}

/// Enrollment token.
#[derive(Clone)]
pub struct EnrollmentToken {
    /// Version (currently 1).
    pub version: u8,
    /// Secret (one-time token).
    pub secret: Zeroizing<[u8; SECRET_LEN]>,
    /// Zone.
    pub zone_id: String,
    /// Fingerprint (`cert_fingerprint`) of the master CA.
    pub master_ca_fingerprint: [u8; 32],
    /// Key ID of the hybrid master key.
    pub master_key_id: KeyId,
    /// `host:port` of the enrollment listener.
    pub endpoint: String,
}

impl fmt::Debug for EnrollmentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollmentToken")
            .field("version", &self.version)
            .field("zone_id", &self.zone_id)
            .field("master_key_id", &self.master_key_id)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

fn valid_zone_id(id: &str) -> bool {
    (1..=MAX_ZONE_ID_LEN).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_endpoint(e: &str) -> bool {
    !e.is_empty() && e.len() <= MAX_ENDPOINT_LEN && e.bytes().all(|b| b.is_ascii_graphic())
}

impl EnrollmentToken {
    /// Encodes the token. Invalid fields (version/ID/endpoint) return an error.
    pub fn encode(&self) -> Result<String, EnrollTokenError> {
        if self.version != TOKEN_VERSION {
            return Err(EnrollTokenError::Version(self.version));
        }
        if !valid_zone_id(&self.zone_id) {
            return Err(EnrollTokenError::ZoneId);
        }
        if !valid_endpoint(&self.endpoint) {
            return Err(EnrollTokenError::Endpoint);
        }
        let mut buf = Zeroizing::new(Vec::with_capacity(
            FIXED_LEN + self.zone_id.len() + self.endpoint.len(),
        ));
        buf.push(self.version);
        buf.extend_from_slice(&*self.secret);
        buf.extend_from_slice(&self.master_ca_fingerprint);
        buf.extend_from_slice(self.master_key_id.as_bytes());
        buf.push(u8::try_from(self.zone_id.len()).map_err(|_| EnrollTokenError::ZoneId)?);
        buf.extend_from_slice(self.zone_id.as_bytes());
        let elen = u16::try_from(self.endpoint.len()).map_err(|_| EnrollTokenError::Endpoint)?;
        buf.extend_from_slice(&elen.to_be_bytes());
        buf.extend_from_slice(self.endpoint.as_bytes());
        Ok(format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(&*buf)))
    }

    /// Parses the text form strictly.
    pub fn parse(text: &str) -> Result<Self, EnrollTokenError> {
        if text.len() > MAX_TEXT_LEN {
            return Err(EnrollTokenError::Length);
        }
        let body = text
            .strip_prefix(TOKEN_PREFIX)
            .ok_or(EnrollTokenError::Prefix)?;
        let raw = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(body)
                .map_err(|_| EnrollTokenError::Encoding)?,
        );
        let mut r = Reader(&raw);
        let version = r.u8()?;
        if version != TOKEN_VERSION {
            return Err(EnrollTokenError::Version(version));
        }
        let secret = Zeroizing::new(r.array::<SECRET_LEN>()?);
        let master_ca_fingerprint = r.array::<32>()?;
        let master_key_id = KeyId::from_bytes(r.array::<KEY_ID_LEN>()?);
        let zlen = usize::from(r.u8()?);
        let zone_id = std::str::from_utf8(r.take(zlen)?)
            .map_err(|_| EnrollTokenError::ZoneId)?
            .to_owned();
        let elen = usize::from(u16::from_be_bytes(r.array::<2>()?));
        let endpoint = std::str::from_utf8(r.take(elen)?)
            .map_err(|_| EnrollTokenError::Endpoint)?
            .to_owned();
        if !r.0.is_empty() {
            return Err(EnrollTokenError::Length);
        }
        if !valid_zone_id(&zone_id) {
            return Err(EnrollTokenError::ZoneId);
        }
        if !valid_endpoint(&endpoint) {
            return Err(EnrollTokenError::Endpoint);
        }
        Ok(Self {
            version,
            secret,
            zone_id,
            master_ca_fingerprint,
            master_key_id,
            endpoint,
        })
    }

    /// BLAKE3 `derive_key("swarmblock enroll-token v1", secret)`; only this
    /// hash is stored by the master.
    #[must_use]
    pub fn token_hash(&self) -> [u8; 32] {
        token_hash(&self.secret)
    }
}

/// Hash of a token secret (see [`EnrollmentToken::token_hash`]).
#[must_use]
pub fn token_hash(secret: &[u8; SECRET_LEN]) -> [u8; 32] {
    blake3::derive_key(TOKEN_HASH_CONTEXT, secret)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], EnrollTokenError> {
        if self.0.len() < n {
            return Err(EnrollTokenError::Length);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, EnrollTokenError> {
        Ok(self.take(1)?[0])
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], EnrollTokenError> {
        self.take(N)?
            .try_into()
            .map_err(|_| EnrollTokenError::Length)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> EnrollmentToken {
        EnrollmentToken {
            version: TOKEN_VERSION,
            secret: Zeroizing::new([7u8; 32]),
            zone_id: "zone-1".into(),
            master_ca_fingerprint: [1u8; 32],
            master_key_id: KeyId::from_bytes([2u8; 32]),
            endpoint: "master.example:7444".into(),
        }
    }

    #[test]
    fn roundtrip() {
        let t = sample();
        let text = t.encode().unwrap();
        assert!(text.starts_with("swbe1."));
        let p = EnrollmentToken::parse(&text).unwrap();
        assert_eq!(*p.secret, *t.secret);
        assert_eq!(p.zone_id, t.zone_id);
        assert_eq!(p.master_ca_fingerprint, t.master_ca_fingerprint);
        assert_eq!(p.master_key_id, t.master_key_id);
        assert_eq!(p.endpoint, t.endpoint);
        assert_eq!(p.token_hash(), t.token_hash());
    }

    #[test]
    fn debug_hides_secret() {
        let s = format!("{:?}", sample());
        assert!(!s.contains("secret"));
        assert!(!s.contains("[7, 7"));
    }

    #[test]
    fn hash_is_domain_separated() {
        let t = sample();
        assert_ne!(t.token_hash(), *blake3::hash(&*t.secret).as_bytes());
        assert_eq!(
            t.token_hash(),
            blake3::derive_key("swarmblock enroll-token v1", &*t.secret)
        );
    }

    fn raw(t: &EnrollmentToken) -> Vec<u8> {
        let text = t.encode().unwrap();
        URL_SAFE_NO_PAD
            .decode(text.strip_prefix(TOKEN_PREFIX).unwrap())
            .unwrap()
    }

    fn text_of(raw: &[u8]) -> String {
        format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw))
    }

    #[test]
    fn rejects_bad_prefix_and_encoding() {
        let text = sample().encode().unwrap();
        assert_eq!(
            EnrollmentToken::parse(&text.replace("swbe1.", "swbe2.")).unwrap_err(),
            EnrollTokenError::Prefix
        );
        assert_eq!(
            EnrollmentToken::parse("swbe1.!!!").unwrap_err(),
            EnrollTokenError::Encoding
        );
        assert_eq!(
            EnrollmentToken::parse(&format!("{text}=")).unwrap_err(),
            EnrollTokenError::Encoding
        );
        assert_eq!(
            EnrollmentToken::parse(&"a".repeat(2000)).unwrap_err(),
            EnrollTokenError::Length
        );
    }

    #[test]
    fn rejects_bad_version_and_lengths() {
        let mut r = raw(&sample());
        let mut v = r.clone();
        v[0] = 2;
        assert_eq!(
            EnrollmentToken::parse(&text_of(&v)).unwrap_err(),
            EnrollTokenError::Version(2)
        );
        // trailing byte
        r.push(0);
        assert_eq!(
            EnrollmentToken::parse(&text_of(&r)).unwrap_err(),
            EnrollTokenError::Length
        );
        // truncated
        let r = raw(&sample());
        assert_eq!(
            EnrollmentToken::parse(&text_of(&r[..r.len() - 1])).unwrap_err(),
            EnrollTokenError::Length
        );
        assert_eq!(
            EnrollmentToken::parse(&text_of(&[])).unwrap_err(),
            EnrollTokenError::Length
        );
    }

    #[test]
    fn rejects_invalid_zone_and_endpoint() {
        for z in ["", "Zone", "a_b", &"a".repeat(65)] {
            let mut t = sample();
            t.zone_id = z.into();
            assert_eq!(t.encode().unwrap_err(), EnrollTokenError::ZoneId, "{z}");
        }
        let mut t = sample();
        t.endpoint = String::new();
        assert_eq!(t.encode().unwrap_err(), EnrollTokenError::Endpoint);
        t.endpoint = "a".repeat(256);
        assert_eq!(t.encode().unwrap_err(), EnrollTokenError::Endpoint);
        t.endpoint = "a".repeat(255);
        assert!(EnrollmentToken::parse(&t.encode().unwrap()).is_ok());
        // Parser rejects spaces in the endpoint
        let mut r = raw(&sample());
        let last = r.len() - 1;
        r[last] = b' ';
        assert_eq!(
            EnrollmentToken::parse(&text_of(&r)).unwrap_err(),
            EnrollTokenError::Endpoint
        );
        // Parser rejects an invalid zone
        let mut r = raw(&sample());
        r[1 + 32 + 32 + 32 + 1] = b'X';
        assert_eq!(
            EnrollmentToken::parse(&text_of(&r)).unwrap_err(),
            EnrollTokenError::ZoneId
        );
    }
}
