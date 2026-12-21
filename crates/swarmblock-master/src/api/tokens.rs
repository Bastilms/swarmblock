//! API-Tokens der Admin-API: Format `swbt1.<token_id>.<secret base64url>`,
//! gespeichert wird nur der BLAKE3-`derive_key`-Hash des Geheimnisses.

use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use zeroize::Zeroizing;

use crate::config::MasterConfig;
use crate::error::MasterError;
use crate::init::open_initialized_store;
use crate::store::{
    ApiRole, ApiScope, ApiTokenStore, AuditLog, Millis, NewApiToken, NewAuditEvent, StoreError,
    ZoneStore,
};
use crate::util::now_millis;

/// Versionspraefix des Token-Formats.
pub const TOKEN_PREFIX: &str = "swbt1";
/// Laenge des Geheimnisses in Bytes (256 Bit).
pub const SECRET_LEN: usize = 32;
const ID_BYTES: usize = 12;
const KDF_CONTEXT: &str = "swarmblock api token v1";
/// Hoechstlaenge eines Tokens im Header.
pub const MAX_TOKEN_TEXT_LEN: usize = 128;

/// Hash des Token-Geheimnisses.
#[must_use]
pub fn hash_secret(secret: &[u8]) -> [u8; 32] {
    blake3::derive_key(KDF_CONTEXT, secret)
}

/// Zerlegt ein Token in `(token_id, geheimnis)`. `None` bei jeder Formabweichung.
#[must_use]
pub fn parse_token(text: &str) -> Option<(String, Zeroizing<Vec<u8>>)> {
    if text.len() > MAX_TOKEN_TEXT_LEN {
        return None;
    }
    let mut parts = text.split('.');
    let (prefix, id, secret) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || prefix != TOKEN_PREFIX {
        return None;
    }
    let id_ok = (8..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !id_ok {
        return None;
    }
    let secret = URL_SAFE_NO_PAD.decode(secret).ok()?;
    (secret.len() == SECRET_LEN).then(|| (id.to_owned(), Zeroizing::new(secret)))
}

/// Prueft einen Token-Namen (`[a-z0-9][a-z0-9._-]{0,63}`; er ist der Audit-Akteur).
pub fn validate_name(name: &str) -> Result<(), MasterError> {
    let mut bytes = name.bytes();
    let ok = (1..=64).contains(&name.len())
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
        });
    if ok {
        Ok(())
    } else {
        Err(MasterError::Invalid(
            "token name must match [a-z0-9][a-z0-9._-]{0,63}".into(),
        ))
    }
}

/// Maximale Gueltigkeit eines API-Tokens.
pub const MAX_API_TOKEN_TTL: Duration = Duration::from_secs(365 * 86_400);

/// Erzeugt und speichert ein API-Token; liefert dessen Textform (nur jetzt sichtbar).
pub async fn create_api_token<S: ApiTokenStore + ZoneStore>(
    store: &S,
    name: &str,
    role: ApiRole,
    scope: &ApiScope,
    ttl: Duration,
    now: Millis,
) -> Result<String, MasterError> {
    validate_name(name)?;
    if ttl.is_zero() || ttl > MAX_API_TOKEN_TTL {
        return Err(MasterError::Invalid(
            "ttl must be between 1s and 365d".into(),
        ));
    }
    if let ApiScope::Zone(z) = scope {
        if store.get_zone(z).await?.is_none() {
            return Err(MasterError::Invalid(format!("unknown zone '{z}'")));
        }
    }
    let expires_at = Millis::try_from(ttl.as_millis())
        .ok()
        .and_then(|ms| now.checked_add(ms))
        .ok_or_else(|| MasterError::Invalid("ttl too large".into()))?;
    let mut id_raw = [0u8; ID_BYTES];
    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
    aws_lc_rs::rand::fill(&mut id_raw)
        .and_then(|()| aws_lc_rs::rand::fill(&mut *secret))
        .map_err(|_| MasterError::Invalid("random generator failed".into()))?;
    let token_id = URL_SAFE_NO_PAD.encode(id_raw);
    let text = format!(
        "{TOKEN_PREFIX}.{token_id}.{}",
        URL_SAFE_NO_PAD.encode(*secret)
    );
    store
        .create_api_token(&NewApiToken {
            token_id,
            hash: hash_secret(&*secret),
            name: name.to_owned(),
            role,
            scope: scope.clone(),
            expires_at,
            created_at: now,
        })
        .await
        .map_err(|e| match e {
            StoreError::AlreadyExists => {
                MasterError::Invalid("an active token with this name already exists".into())
            }
            other => other.into(),
        })?;
    Ok(text)
}

/// `swarmblock-master api-token create`: erzeugt ein Token lokal (Audit-Akteur `cli`).
pub async fn create_api_token_cli(
    cfg: &MasterConfig,
    name: &str,
    role: ApiRole,
    scope: &ApiScope,
    ttl: Duration,
) -> Result<String, MasterError> {
    let store = open_initialized_store(cfg).await?;
    let now = now_millis();
    let result = async {
        let text = create_api_token(&store, name, role, scope, ttl, now).await?;
        store
            .append(&NewAuditEvent {
                at: now,
                actor: "cli".into(),
                action: "api_token.create".into(),
                target: Some(name.to_owned()),
                details: serde_json::json!({
                    "role": role.as_str(),
                    "scope": scope.to_text(),
                    "ttl_secs": ttl.as_secs(),
                }),
            })
            .await?;
        Ok(text)
    }
    .await;
    store.close().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_roundtrip_and_rejects_malformed() {
        let secret = [7u8; SECRET_LEN];
        let text = format!("swbt1.abcdefghij.{}", URL_SAFE_NO_PAD.encode(secret));
        let (id, s) = parse_token(&text).unwrap();
        assert_eq!(id, "abcdefghij");
        assert_eq!(&*s, &secret);
        for bad in [
            "",
            "swbt1.abcdefghij",
            "swbt2.abcdefghij.AAAA",
            "swbt1.abc.AAAA",
            &format!("swbt1.abcdefghij.{}.x", URL_SAFE_NO_PAD.encode(secret)),
            &format!("swbt1.abcdefghij.{}", URL_SAFE_NO_PAD.encode([1u8; 16])),
            &format!("swbt1.abc/defghij.{}", URL_SAFE_NO_PAD.encode(secret)),
            &"x".repeat(500),
        ] {
            assert!(parse_token(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn names_are_validated() {
        for ok in ["ci", "ops-1", "a.b_c"] {
            assert!(validate_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-x", "Ops", "a b", "a/b", &"a".repeat(65)] {
            assert!(validate_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn hash_depends_on_secret() {
        assert_ne!(hash_secret(&[1; 32]), hash_secret(&[2; 32]));
        assert_eq!(hash_secret(&[1; 32]), hash_secret(&[1; 32]));
    }
}
