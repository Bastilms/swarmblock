//! Access-Enrollment-Token (TECH_STACK 2.12 "Enrollment-Token"): Einmal-Geheimnis
//! plus die drei Pins (Fingerprint der Access-Master-CA, Key-ID des hybriden
//! Access-Master-Schlüssels, Key-ID des hybriden Community-Master-Schlüssels) und
//! der Endpunkt. Der Account steht nicht im Token, sondern ist serverseitig an den
//! Token-Hash gebunden.
//!
//! Textform: `swba1.` + base64url (ohne Padding) der Binärkodierung
//! `version u8 | secret[32] | ca_fp[32] | access_key_id[32] | community_key_id[32] |
//!  endpoint_len u16 (BE) | endpoint`. Beim Parsen muss die Länge exakt passen.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::{KeyId, KEY_ID_LEN};
pub use crate::enroll_token::{MAX_ENDPOINT_LEN, SECRET_LEN};

/// Präfix der Textform.
pub const TOKEN_PREFIX: &str = "swba1.";
/// Aktuelle Token-Version.
pub const TOKEN_VERSION: u8 = 1;
const MAX_TEXT_LEN: usize = 1024;
const TOKEN_HASH_CONTEXT: &str = "swarmblock access-token v1";
const FIXED_LEN: usize = 1 + SECRET_LEN + 32 + 2 * KEY_ID_LEN + 2;

/// Fehler beim Kodieren/Parsen.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AccessTokenError {
    /// Präfix fehlt oder falsch.
    #[error("invalid token prefix")]
    Prefix,
    /// Kein gültiges base64url.
    #[error("invalid token encoding")]
    Encoding,
    /// Nicht unterstützte Version.
    #[error("unsupported token version {0}")]
    Version(u8),
    /// Länge passt nicht zur Struktur.
    #[error("invalid token length")]
    Length,
    /// Endpunkt ungültig.
    #[error("invalid endpoint")]
    Endpoint,
}

/// Access-Enrollment-Token.
#[derive(Clone)]
pub struct AccessToken {
    /// Version (aktuell 1).
    pub version: u8,
    /// Geheimnis (Einmal-Token).
    pub secret: Zeroizing<[u8; SECRET_LEN]>,
    /// Fingerprint (`cert_fingerprint`) der Access-Master-CA.
    pub access_ca_fingerprint: [u8; 32],
    /// Key-ID des hybriden Access-Master-Schlüssels.
    pub access_key_id: KeyId,
    /// Key-ID des hybriden Community-Master-Schlüssels.
    pub community_key_id: KeyId,
    /// `host:port` des Enrollment-Listeners des Access-Masters.
    pub endpoint: String,
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessToken")
            .field("version", &self.version)
            .field("access_key_id", &self.access_key_id)
            .field("community_key_id", &self.community_key_id)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

fn valid_endpoint(e: &str) -> bool {
    !e.is_empty() && e.len() <= MAX_ENDPOINT_LEN && e.bytes().all(|b| b.is_ascii_graphic())
}

impl AccessToken {
    /// Kodiert das Token.
    pub fn encode(&self) -> Result<String, AccessTokenError> {
        if self.version != TOKEN_VERSION {
            return Err(AccessTokenError::Version(self.version));
        }
        if !valid_endpoint(&self.endpoint) {
            return Err(AccessTokenError::Endpoint);
        }
        let mut buf = Zeroizing::new(Vec::with_capacity(FIXED_LEN + self.endpoint.len()));
        buf.push(self.version);
        buf.extend_from_slice(&*self.secret);
        buf.extend_from_slice(&self.access_ca_fingerprint);
        buf.extend_from_slice(self.access_key_id.as_bytes());
        buf.extend_from_slice(self.community_key_id.as_bytes());
        let elen = u16::try_from(self.endpoint.len()).map_err(|_| AccessTokenError::Endpoint)?;
        buf.extend_from_slice(&elen.to_be_bytes());
        buf.extend_from_slice(self.endpoint.as_bytes());
        Ok(format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(&*buf)))
    }

    /// Parst die Textform strikt.
    pub fn parse(text: &str) -> Result<Self, AccessTokenError> {
        if text.len() > MAX_TEXT_LEN {
            return Err(AccessTokenError::Length);
        }
        let body = text
            .strip_prefix(TOKEN_PREFIX)
            .ok_or(AccessTokenError::Prefix)?;
        let raw = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(body)
                .map_err(|_| AccessTokenError::Encoding)?,
        );
        if raw.len() < FIXED_LEN {
            return Err(AccessTokenError::Length);
        }
        let version = raw[0];
        if version != TOKEN_VERSION {
            return Err(AccessTokenError::Version(version));
        }
        let take = |from: usize, n: usize| &raw[from..from + n];
        let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
        secret.copy_from_slice(take(1, SECRET_LEN));
        let mut ca = [0u8; 32];
        ca.copy_from_slice(take(1 + SECRET_LEN, 32));
        let mut access = [0u8; KEY_ID_LEN];
        access.copy_from_slice(take(1 + SECRET_LEN + 32, KEY_ID_LEN));
        let mut community = [0u8; KEY_ID_LEN];
        community.copy_from_slice(take(1 + SECRET_LEN + 32 + KEY_ID_LEN, KEY_ID_LEN));
        let at = FIXED_LEN - 2;
        let elen = usize::from(u16::from_be_bytes([raw[at], raw[at + 1]]));
        if raw.len() != FIXED_LEN + elen {
            return Err(AccessTokenError::Length);
        }
        let endpoint = std::str::from_utf8(&raw[FIXED_LEN..])
            .map_err(|_| AccessTokenError::Endpoint)?
            .to_owned();
        if !valid_endpoint(&endpoint) {
            return Err(AccessTokenError::Endpoint);
        }
        Ok(Self {
            version,
            secret,
            access_ca_fingerprint: ca,
            access_key_id: KeyId::from_bytes(access),
            community_key_id: KeyId::from_bytes(community),
            endpoint,
        })
    }

    /// Hash des Geheimnisses (nur dieser wird gespeichert).
    #[must_use]
    pub fn token_hash(&self) -> [u8; 32] {
        token_hash(&self.secret)
    }
}

/// BLAKE3-`derive_key("swarmblock access-token v1", secret)`.
#[must_use]
pub fn token_hash(secret: &[u8; SECRET_LEN]) -> [u8; 32] {
    blake3::derive_key(TOKEN_HASH_CONTEXT, secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> AccessToken {
        AccessToken {
            version: TOKEN_VERSION,
            secret: Zeroizing::new([7u8; 32]),
            access_ca_fingerprint: [1u8; 32],
            access_key_id: KeyId::from_bytes([2u8; 32]),
            community_key_id: KeyId::from_bytes([3u8; 32]),
            endpoint: "access.example:7444".into(),
        }
    }

    #[test]
    fn roundtrip_and_hash_domain() {
        let t = sample();
        let text = t.encode().unwrap();
        assert!(text.starts_with("swba1."));
        let p = AccessToken::parse(&text).unwrap();
        assert_eq!(*p.secret, *t.secret);
        assert_eq!(p.access_ca_fingerprint, t.access_ca_fingerprint);
        assert_eq!(p.access_key_id, t.access_key_id);
        assert_eq!(p.community_key_id, t.community_key_id);
        assert_eq!(p.endpoint, t.endpoint);
        assert_ne!(t.token_hash(), crate::enroll_token::token_hash(&t.secret));
    }

    #[test]
    fn rejects_malformed_input() {
        let text = sample().encode().unwrap();
        assert_eq!(
            AccessToken::parse(&text.replace("swba1.", "swbe1.")).unwrap_err(),
            AccessTokenError::Prefix
        );
        assert_eq!(
            AccessToken::parse("swba1.!!!").unwrap_err(),
            AccessTokenError::Encoding
        );
        assert_eq!(
            AccessToken::parse(&text[..text.len() - 4]).unwrap_err(),
            AccessTokenError::Length
        );
        assert_eq!(
            AccessToken::parse(&"a".repeat(2000)).unwrap_err(),
            AccessTokenError::Length
        );
        let mut t = sample();
        t.endpoint = String::new();
        assert_eq!(t.encode().unwrap_err(), AccessTokenError::Endpoint);
        // Ein Enrollment-Token ist kein Access-Token.
        assert_eq!(
            AccessToken::parse("swbe1.AAAA").unwrap_err(),
            AccessTokenError::Prefix
        );
    }

    #[test]
    fn debug_hides_secret() {
        assert!(!format!("{:?}", sample()).contains("[7, 7"));
    }
}
