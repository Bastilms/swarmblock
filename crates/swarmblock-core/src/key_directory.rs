//! Schlüsselverzeichnis des Community-Masters (TECH_STACK 2.4, 5.2): hybrid
//! signierte Liste der Schlüssel der Sub-Master, damit Decisions nicht
//! benachbarter Ursprünge prüfbar sind.
//!
//! * Signatur: Kontext [`CTX_KEY_DIRECTORY`] über `KeyDirectory`, vom
//!   ausstellenden Community-Master; der Empfänger prüft gegen dessen
//!   **gepinnten** Schlüssel (nie gegen einen Schlüssel aus der Nachricht).
//! * Rollback-Schutz: `version` muss strikt über der zuletzt akzeptierten liegen.
//! * Gültigkeit: `valid_until` muss in der Zukunft liegen, `issued_at` darf
//!   höchstens die Uhrenabweichung vorauslaufen.
//! * Einträge: höchstens [`MAX_ENTRIES`], gültiger hybrider Public Key,
//!   eindeutige Key-IDs, Status gesetzt, `previous_key_ids` je 32 Byte.

use std::collections::HashSet;

use prost::Message;
use swarmblock_proto::v1::{KeyDirectory, KeyStatus, Signed};
use thiserror::Error;

use crate::crypto::{
    CryptoError, HybridKeyPair, HybridPublicKey, HybridSignature, CTX_KEY_DIRECTORY, KEY_ID_LEN,
};

/// Höchstzahl Einträge eines Verzeichnisses.
pub const MAX_ENTRIES: usize = 256;
/// Höchstzahl `previous_key_ids` je Eintrag.
pub const MAX_PREVIOUS_KEYS: usize = 8;
/// Längste `master_id`/`operator_id`.
const MAX_ID_LEN: usize = 64;

/// Fehler beim Ausstellen/Prüfen eines Schlüsselverzeichnisses.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum KeyDirectoryError {
    /// Signieren fehlgeschlagen.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Signatur gehört nicht zum gepinnten Aussteller-Schlüssel.
    #[error("key id does not match the pinned issuer key")]
    WrongIssuerKey,
    /// Hybride Signatur ungültig.
    #[error("invalid signature")]
    InvalidSignature,
    /// Payload nicht dekodierbar oder strukturell ungültig.
    #[error("malformed key directory: {0}")]
    Malformed(&'static str),
    /// Version nicht größer als die zuletzt akzeptierte (Rollback/Wiederholung).
    #[error("stale key directory version {version} (last accepted {last})")]
    Stale {
        /// Version der Nachricht.
        version: u64,
        /// Zuletzt akzeptierte Version.
        last: u64,
    },
    /// Verzeichnis abgelaufen.
    #[error("key directory expired")]
    Expired,
    /// `issued_at` liegt zu weit in der Zukunft.
    #[error("key directory not yet valid")]
    NotYetValid,
}

/// Signiert ein Verzeichnis als ausstellender Community-Master.
pub fn sign_key_directory(
    key: &HybridKeyPair,
    directory: &KeyDirectory,
) -> Result<Signed, KeyDirectoryError> {
    check_structure(directory)?;
    let payload = directory.encode_to_vec();
    let sig = key.sign(CTX_KEY_DIRECTORY, &payload)?;
    Ok(Signed {
        payload,
        key_id: key.key_id().as_bytes().to_vec(),
        signature: sig.to_bytes(),
    })
}

/// Prüft Signatur, Struktur, Versions-Monotonie und Gültigkeit.
/// `pinned_issuer_key` stammt aus der lokalen Peer-Tabelle; `last_version` ist
/// die zuletzt akzeptierte Version dieses Ausstellers (0 = keine);
/// `skew_ms` ist die erlaubte Vorlaufzeit von `issued_at`.
pub fn verify_key_directory(
    signed: &Signed,
    pinned_issuer_key: &HybridPublicKey,
    last_version: u64,
    now_ms: i64,
    skew_ms: i64,
) -> Result<KeyDirectory, KeyDirectoryError> {
    if signed.key_id.as_slice() != pinned_issuer_key.key_id().as_bytes().as_slice() {
        return Err(KeyDirectoryError::WrongIssuerKey);
    }
    let sig = HybridSignature::from_bytes(&signed.signature)
        .map_err(|_| KeyDirectoryError::InvalidSignature)?;
    pinned_issuer_key
        .verify(CTX_KEY_DIRECTORY, &signed.payload, &sig)
        .map_err(|_| KeyDirectoryError::InvalidSignature)?;
    let dir = KeyDirectory::decode(signed.payload.as_slice())
        .map_err(|_| KeyDirectoryError::Malformed("undecodable"))?;
    check_structure(&dir)?;
    if dir.version <= last_version {
        return Err(KeyDirectoryError::Stale {
            version: dir.version,
            last: last_version,
        });
    }
    if dir.valid_until_ms <= now_ms {
        return Err(KeyDirectoryError::Expired);
    }
    if dir.issued_at_ms > now_ms.saturating_add(skew_ms) {
        return Err(KeyDirectoryError::NotYetValid);
    }
    Ok(dir)
}

fn id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ID_LEN
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn check_structure(dir: &KeyDirectory) -> Result<(), KeyDirectoryError> {
    let bad = KeyDirectoryError::Malformed;
    if !id_ok(&dir.issuer_master_id) {
        return Err(bad("issuer_master_id"));
    }
    if dir.version == 0 {
        return Err(bad("version"));
    }
    if dir.valid_until_ms <= dir.issued_at_ms {
        return Err(bad("validity window"));
    }
    if dir.entries.len() > MAX_ENTRIES {
        return Err(bad("too many entries"));
    }
    let mut seen = HashSet::new();
    for e in &dir.entries {
        if !id_ok(&e.master_id) {
            return Err(bad("master_id"));
        }
        if !e.operator_id.is_empty() && !id_ok(&e.operator_id) {
            return Err(bad("operator_id"));
        }
        let key = HybridPublicKey::from_bytes(&e.public_key).map_err(|_| bad("public_key"))?;
        if !seen.insert(key.key_id()) {
            return Err(bad("duplicate key"));
        }
        if matches!(
            KeyStatus::try_from(e.status),
            Err(_) | Ok(KeyStatus::Unspecified)
        ) {
            return Err(bad("status"));
        }
        if e.valid_until_ms <= e.valid_from_ms {
            return Err(bad("entry validity window"));
        }
        if e.previous_key_ids.len() > MAX_PREVIOUS_KEYS
            || e.previous_key_ids.iter().any(|k| k.len() != KEY_ID_LEN)
        {
            return Err(bad("previous_key_ids"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use swarmblock_proto::v1::KeyDirectoryEntry;

    use super::*;

    fn entry(id: &str, key: &HybridKeyPair, status: KeyStatus) -> KeyDirectoryEntry {
        KeyDirectoryEntry {
            master_id: id.into(),
            operator_id: "op-1".into(),
            public_key: key.public_key().to_bytes(),
            status: status.into(),
            valid_from_ms: 0,
            valid_until_ms: 10_000,
            previous_key_ids: Vec::new(),
        }
    }

    fn dir(version: u64, entries: Vec<KeyDirectoryEntry>) -> KeyDirectory {
        KeyDirectory {
            issuer_master_id: "community".into(),
            version,
            issued_at_ms: 100,
            valid_until_ms: 5_000,
            entries,
        }
    }

    #[test]
    fn sign_and_verify() {
        let issuer = HybridKeyPair::generate().unwrap();
        let sub = HybridKeyPair::generate().unwrap();
        let d = dir(3, vec![entry("sub-b", &sub, KeyStatus::Active)]);
        let signed = sign_key_directory(&issuer, &d).unwrap();
        let got = verify_key_directory(&signed, issuer.public_key(), 2, 1_000, 60).unwrap();
        assert_eq!(got, d);
    }

    #[test]
    fn rejects_rollback_expiry_wrong_key_and_tampering() {
        let issuer = HybridKeyPair::generate().unwrap();
        let other = HybridKeyPair::generate().unwrap();
        let d = dir(3, Vec::new());
        let signed = sign_key_directory(&issuer, &d).unwrap();
        let p = issuer.public_key();
        assert_eq!(
            verify_key_directory(&signed, p, 3, 1_000, 60),
            Err(KeyDirectoryError::Stale {
                version: 3,
                last: 3
            })
        );
        assert!(matches!(
            verify_key_directory(&signed, p, 9, 1_000, 60),
            Err(KeyDirectoryError::Stale { .. })
        ));
        assert_eq!(
            verify_key_directory(&signed, p, 0, 5_000, 60),
            Err(KeyDirectoryError::Expired)
        );
        assert_eq!(
            verify_key_directory(&signed, p, 0, 1, 60),
            Err(KeyDirectoryError::NotYetValid)
        );
        assert_eq!(
            verify_key_directory(&signed, other.public_key(), 0, 1_000, 60),
            Err(KeyDirectoryError::WrongIssuerKey)
        );
        let mut t = signed.clone();
        t.payload[0] ^= 1;
        assert!(verify_key_directory(&t, p, 0, 1_000, 60).is_err());
        // Signatur eines anderen Kontexts (gleiche Payload) gilt nicht.
        let sig = issuer
            .sign(crate::crypto::CTX_PEER_ENVELOPE, &signed.payload)
            .unwrap();
        let wrong = Signed {
            signature: sig.to_bytes(),
            ..signed
        };
        assert_eq!(
            verify_key_directory(&wrong, p, 0, 1_000, 60),
            Err(KeyDirectoryError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_bad_structure() {
        let issuer = HybridKeyPair::generate().unwrap();
        let sub = HybridKeyPair::generate().unwrap();
        let mut bad_status = entry("sub-b", &sub, KeyStatus::Active);
        bad_status.status = 0;
        let mut bad_prev = entry("sub-b", &sub, KeyStatus::Active);
        bad_prev.previous_key_ids = vec![vec![1; 5]];
        let mut bad_key = entry("sub-b", &sub, KeyStatus::Active);
        bad_key.public_key = vec![1; 10];
        let dup = vec![
            entry("sub-b", &sub, KeyStatus::Active),
            entry("sub-c", &sub, KeyStatus::Active),
        ];
        for entries in [vec![bad_status], vec![bad_prev], vec![bad_key], dup] {
            assert!(sign_key_directory(&issuer, &dir(1, entries)).is_err());
        }
        assert!(sign_key_directory(&issuer, &dir(0, Vec::new())).is_err());
    }
}
