//! Access enrollment token (TECH_STACK 2.12 "Enrollment token"): one-time secret
//! plus the three pins (fingerprint of the access-master CA, key ID of the hybrid
//! access-master key, key ID of the hybrid community-master key) and the endpoint.
//! The account is not in the token, but is bound server-side to the token hash.
//! Token-Hash gebunden.
//!
//! Text form: `swba1.` + base64url (without padding) of the binary encoding
//! `version u8 | secret[32] | ca_fp[32] | access_key_id[32] | community_key_id[32] |
//!  endpoint_len u16 (BE) | endpoint`. When parsing, the length must match exactly.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::{KeyId, KEY_ID_LEN};
pub use crate::enroll_token::{MAX_ENDPOINT_LEN, SECRET_LEN};

/// Prefix of the text form.
pub const TOKEN_PREFIX: &str = "swba1.";
/// Current token version.
pub const TOKEN_VERSION: u8 = 1;
const MAX_TEXT_LEN: usize = 1024;
const TOKEN_HASH_CONTEXT: &str = "swarmblock access-token v1";
const FIXED_LEN: usize = 1 + SECRET_LEN + 32 + 2 * KEY_ID_LEN + 2;

/// Errors when encoding or parsing.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AccessTokenError {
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
    /// Endpoint invalid.
    #[error("invalid endpoint")]
    Endpoint,
}

/// Access enrollment token.
#[derive(Clone)]
pub struct AccessToken {
    /// Version (currently 1).
    pub version: u8,
    /// Secret (one-time token).
    pub secret: Zeroizing<[u8; SECRET_LEN]>,
    /// Fingerprint (`cert_fingerprint`) of the access-master CA.
    pub access_ca_fingerprint: [u8; 32],
    /// Key ID of the hybrid access-master key.
    pub access_key_id: KeyId,
    /// Key ID of the hybrid community-master key.
    pub community_key_id: KeyId,
    /// `host:port` of the enrollment listener of the access master.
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
    /// Encodes the token.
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

    /// Parses the text form strictly.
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

    /// Hash of the secret (only this one is stored).
    #[must_use]
    pub fn token_hash(&self) -> [u8; 32] {
        token_hash(&self.secret)
    }
}

/// BLAKE3 `derive_key("swarmblock access-token v1", secret)`.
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
        // An enrollment token is not an access token.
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
