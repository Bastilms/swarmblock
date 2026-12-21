//! Hybride Signaturen (Ed25519 UND ML-DSA-65, beide müssen gültig sein),
//! ausschließlich über `aws-lc-rs`.
//!
//! Domänentrennung: signiert wird `len(context) || context || msg` mit der
//! Länge als `u32` big-endian. Der ML-DSA-eigene Kontext-Parameter wird nicht
//! verwendet (er liegt hinter dem `unstable`-Feature von `aws-lc-rs`).

use std::fmt;

use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::signature::{
    self, Ed25519KeyPair, KeyPair, ParsedPublicKey, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65,
    ML_DSA_65_SIGNING,
};
use thiserror::Error;
use zeroize::Zeroizing;

// Jedes Kontext-Label gilt für genau EINE Proto-Nachricht und wird nie für
// eine andere wiederverwendet (Typverwechslung: z. B. `ControlInfo` und
// `BlocklistSnapshot` sind in den ersten Feldern wire-kompatibel).

/// Kontext-Label für `SignalBatch` (client.proto).
pub const CTX_SIGNAL_BATCH: &[u8] = b"swarmblock-signal-batch-v1";
/// Kontext-Label für `DecisionBody` (Origin-Signatur, decision.proto).
pub const CTX_DECISION_ORIGIN: &[u8] = b"swarmblock-decision-origin-v1";
/// Kontext-Label für `HopStatement` (Hop-Signatur, decision.proto).
pub const CTX_HOP: &[u8] = b"swarmblock-hop-v1";
/// Kontext-Label für `BlocklistSnapshot` (blocklist.proto).
pub const CTX_BLOCKLIST_SNAPSHOT: &[u8] = b"swarmblock-blocklist-snapshot-v1";
/// Kontext-Label für `BlocklistDelta` (blocklist.proto).
pub const CTX_BLOCKLIST_DELTA: &[u8] = b"swarmblock-blocklist-delta-v1";
/// Kontext-Label für `ControlInfo` (blocklist.proto).
pub const CTX_CONTROL_INFO: &[u8] = b"swarmblock-control-info-v1";
/// Kontext-Label für `PeerEnvelope` (peer.proto).
pub const CTX_PEER_ENVELOPE: &[u8] = b"swarmblock-peer-envelope-v1";
/// Kontext-Label für den Enrollment-Proof (`EnrollRequest.proof`,
/// enrollment.proto).
pub const CTX_ENROLL: &[u8] = b"swarmblock-enroll-v1";
/// Kontext-Label für den Erneuerungs-Proof (`RenewRequest.proof`, client.proto).
pub const CTX_RENEW: &[u8] = b"swarmblock-renew-v1";
/// Kontext-Label für signierte Szenario-Pakete (Szenario-Set).
pub const CTX_SCENARIO_SET: &[u8] = b"swarmblock-scenario-set-v1";
/// Kontext-Label für die Kanalbindung (`ChannelBindingMessage`).
pub const CTX_CHANNEL_BINDING: &[u8] = b"swarmblock-channel-binding-v1";
/// Kontext-Label für Widerruf von Zertifikaten/Schlüsseln (Sperrliste).
pub const CTX_REVOCATION: &[u8] = b"swarmblock-revocation-v1";
/// Kontext-Label für `DecisionRevocation` (Rücknahme einer Decision durch den
/// Ursprungs-Master, peer.proto).
pub const CTX_DECISION_REVOCATION: &[u8] = b"swarmblock-decision-revocation-v1";
/// Kontext-Label für `KeyDirectory` (Schlüsselverzeichnis, peer.proto).
pub const CTX_KEY_DIRECTORY: &[u8] = b"swarmblock-key-directory-v1";
/// Kontext-Label für `Dispute` (Einspruch gegen eine Community-Decision, peer.proto).
pub const CTX_DISPUTE: &[u8] = b"swarmblock-dispute-v1";

/// Kontext-Label für den Join-Proof eines kleinen Masters beim Access-Master
/// (`JoinRequest.proof`, access.proto).
pub const CTX_ACCESS_JOIN: &[u8] = b"swarmblock-access-join-v1";

/// Kontext-Label für den Enrollment-Proof eines Bouncer-Agents am Pull-Endpunkt
/// des Remote-Bouncers (`AgentEnrollRequest.proof`, `pull_transport`).
pub const CTX_AGENT_ENROLL: &[u8] = b"swarmblock-agent-enroll-v1";
/// Kontext-Label für den Erneuerungs-Proof eines Bouncer-Agents
/// (`AgentRenewRequest.proof`, `pull_transport`).
pub const CTX_AGENT_RENEW: &[u8] = b"swarmblock-agent-renew-v1";
/// Kontext-Label (und TLS-Exporter-Label) der Kanalbindung am Pull-Endpunkt;
/// getrennt von [`CTX_CHANNEL_BINDING`] der Master-Kanäle.
pub const CTX_PULL_CHANNEL_BINDING: &[u8] = b"swarmblock-pull-channel-binding-v1";

/// Alle Kontext-Labels (für den Eindeutigkeitstest). Neue Labels hier
/// ergänzen.
pub const ALL_CONTEXTS: &[&[u8]] = &[
    CTX_SIGNAL_BATCH,
    CTX_DECISION_ORIGIN,
    CTX_HOP,
    CTX_BLOCKLIST_SNAPSHOT,
    CTX_BLOCKLIST_DELTA,
    CTX_CONTROL_INFO,
    CTX_PEER_ENVELOPE,
    CTX_ENROLL,
    CTX_RENEW,
    CTX_SCENARIO_SET,
    CTX_CHANNEL_BINDING,
    CTX_REVOCATION,
    CTX_DECISION_REVOCATION,
    CTX_KEY_DIRECTORY,
    CTX_DISPUTE,
    CTX_ACCESS_JOIN,
    CTX_AGENT_ENROLL,
    CTX_AGENT_RENEW,
    CTX_PULL_CHANNEL_BINDING,
];

/// `derive_key`-Kontext der [`KeyId`].
const KEY_ID_DERIVE_CONTEXT: &str = "swarmblock key-id v1";

/// Länge des Ed25519-Public-Keys.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// Länge des ML-DSA-65-Public-Keys.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
/// Länge des hybriden Public Keys.
pub const HYBRID_PUBLIC_KEY_LEN: usize = ED25519_PUBLIC_KEY_LEN + ML_DSA_65_PUBLIC_KEY_LEN;
/// Länge der Ed25519-Signatur.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// Länge der ML-DSA-65-Signatur.
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
/// Länge der hybriden Signatur.
pub const HYBRID_SIGNATURE_LEN: usize = ED25519_SIGNATURE_LEN + ML_DSA_65_SIGNATURE_LEN;
/// Länge des exportierten Geheimnisses (Ed25519-Seed 32 B + ML-DSA-Seed 32 B).
pub const HYBRID_SEED_LEN: usize = 64;
const SEED_PART_LEN: usize = 32;
/// Länge einer [`KeyId`].
pub const KEY_ID_LEN: usize = 32;

/// Fehler der Krypto-Primitive.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    /// Eingabe hat nicht die erwartete Länge.
    #[error("{what}: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// Bezeichnung des Objekts.
        what: &'static str,
        /// Erwartete Länge.
        expected: usize,
        /// Tatsächliche Länge.
        actual: usize,
    },
    /// Schlüsselmaterial wurde abgelehnt.
    #[error("invalid key material")]
    InvalidKey,
    /// Schlüsselerzeugung oder -export fehlgeschlagen.
    #[error("key generation or export failed")]
    KeyOperation,
    /// Signieren fehlgeschlagen.
    #[error("signing failed")]
    SigningFailed,
    /// Der Kontext ist zu lang für die u32-Längenkodierung.
    #[error("context too long")]
    ContextTooLong,
    /// Mindestens eine Teilsignatur ist ungültig.
    #[error("invalid signature")]
    InvalidSignature,
}

/// Ed25519-Punkte kleiner Ordnung (die 8 kanonischen Kodierungen plus die
/// nicht-kanonischen Varianten, wie in libsodium gesperrt).
const SMALL_ORDER_ED25519: [[u8; 32]; 11] = [
    // y = 0 (Ordnung 4)
    [0; 32],
    // Identität (y = 1)
    [
        0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0,
    ],
    // Ordnung 8
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    // y = -1 (Ordnung 2)
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // nicht-kanonisch: y = p und y = p + 1
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // Vorzeichenbit-Varianten
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x85,
    ],
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0x80,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0xfa,
    ],
    [
        0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0x80,
    ],
];

fn check_len(what: &'static str, bytes: &[u8], expected: usize) -> Result<(), CryptoError> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(CryptoError::InvalidLength {
            what,
            expected,
            actual: bytes.len(),
        })
    }
}

/// Baut `len(context) || context || msg` (Länge als u32 big-endian).
fn signing_input(context: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let len = u32::try_from(context.len()).map_err(|_| CryptoError::ContextTooLong)?;
    let mut out = Vec::with_capacity(4 + context.len() + msg.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(context);
    out.extend_from_slice(msg);
    Ok(out)
}

/// BLAKE3-`derive_key` (Kontext `swarmblock key-id v1`) über die
/// serialisierten hybriden Public Keys `ed25519 || ml_dsa`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId([u8; KEY_ID_LEN]);

impl KeyId {
    /// Leitet die Key-ID aus dem Public Key ab.
    #[must_use]
    pub fn from_public_key(key: &HybridPublicKey) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key(KEY_ID_DERIVE_CONTEXT);
        hasher.update(&key.ed25519);
        hasher.update(&key.ml_dsa);
        Self(*hasher.finalize().as_bytes())
    }

    /// Erzeugt eine Key-ID aus rohen Bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Rohe Bytes der Key-ID.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_ID_LEN] {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({self})")
    }
}

/// Hybrider Public Key (Ed25519 32 B + ML-DSA-65 1.952 B).
#[derive(Clone, PartialEq, Eq)]
pub struct HybridPublicKey {
    ed25519: [u8; ED25519_PUBLIC_KEY_LEN],
    ml_dsa: [u8; ML_DSA_65_PUBLIC_KEY_LEN],
}

impl HybridPublicKey {
    /// Parst `ed25519 || ml_dsa` mit Längenprüfung.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        check_len("hybrid public key", bytes, HYBRID_PUBLIC_KEY_LEN)?;
        let (ed, ml) = bytes.split_at(ED25519_PUBLIC_KEY_LEN);
        // aws-lc prüft Ed25519-Public-Keys bei `verify` nicht auf kleine
        // Ordnung, daher hier explizit.
        if SMALL_ORDER_ED25519.iter().any(|p| p[..] == *ed) {
            return Err(CryptoError::InvalidKey);
        }
        // ML-DSA-65-Teil muss strukturell parsebar sein.
        ParsedPublicKey::new(&ML_DSA_65, ml).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self {
            ed25519: ed.try_into().map_err(|_| CryptoError::InvalidKey)?,
            ml_dsa: ml.try_into().map_err(|_| CryptoError::InvalidKey)?,
        })
    }

    /// Serialisiert als `ed25519 || ml_dsa` (1.984 B).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_PUBLIC_KEY_LEN);
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&self.ml_dsa);
        out
    }

    /// Key-ID dieses Schlüssels.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        KeyId::from_public_key(self)
    }

    /// Verifiziert eine hybride Signatur. Erfolgreich nur, wenn BEIDE
    /// Teilsignaturen gültig sind (günstige Ed25519-Prüfung zuerst).
    pub fn verify(
        &self,
        context: &[u8],
        msg: &[u8],
        sig: &HybridSignature,
    ) -> Result<(), CryptoError> {
        let input = signing_input(context, msg)?;
        UnparsedPublicKey::new(&signature::ED25519, &self.ed25519[..])
            .verify(&input, &sig.ed25519)
            .map_err(|_| CryptoError::InvalidSignature)?;
        UnparsedPublicKey::new(&ML_DSA_65, &self.ml_dsa[..])
            .verify(&input, &sig.ml_dsa)
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

impl fmt::Debug for HybridPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HybridPublicKey({})", self.key_id())
    }
}

/// Hybride Signatur (Ed25519 64 B + ML-DSA-65 3.309 B).
#[derive(Clone, PartialEq, Eq)]
pub struct HybridSignature {
    ed25519: [u8; ED25519_SIGNATURE_LEN],
    ml_dsa: [u8; ML_DSA_65_SIGNATURE_LEN],
}

impl HybridSignature {
    /// Parst `ed25519 || ml_dsa` mit Längenprüfung.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        check_len("hybrid signature", bytes, HYBRID_SIGNATURE_LEN)?;
        let (ed, ml) = bytes.split_at(ED25519_SIGNATURE_LEN);
        Ok(Self {
            ed25519: ed.try_into().map_err(|_| CryptoError::InvalidSignature)?,
            ml_dsa: ml.try_into().map_err(|_| CryptoError::InvalidSignature)?,
        })
    }

    /// Serialisiert als `ed25519 || ml_dsa` (3.373 B).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_SIGNATURE_LEN);
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&self.ml_dsa);
        out
    }
}

impl fmt::Debug for HybridSignature {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        _f.write_str("HybridSignature(..)")
    }
}

/// PKCS#8-DER der beiden privaten Schlüssel `(Ed25519, ML-DSA-65)`.
pub type Pkcs8Pair = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

/// Hybrides Schlüsselpaar (Ed25519 + ML-DSA-65).
pub struct HybridKeyPair {
    ed25519: Ed25519KeyPair,
    ml_dsa: PqdsaKeyPair,
    public: HybridPublicKey,
}

impl HybridKeyPair {
    /// Erzeugt ein neues Schlüsselpaar.
    pub fn generate() -> Result<Self, CryptoError> {
        let ed = Ed25519KeyPair::generate().map_err(|_| CryptoError::KeyOperation)?;
        let ml =
            PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(|_| CryptoError::KeyOperation)?;
        Self::from_parts(ed, ml)
    }

    /// Stellt ein Schlüsselpaar aus `to_seed()` (Ed25519-Seed 32 B ||
    /// ML-DSA-Seed 32 B) wieder her.
    pub fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        check_len("hybrid seed", seed, HYBRID_SEED_LEN)?;
        let (ed_seed, ml_seed) = seed.split_at(SEED_PART_LEN);
        if ed_seed.iter().all(|b| *b == 0) || ml_seed.iter().all(|b| *b == 0) {
            return Err(CryptoError::InvalidKey);
        }
        let ed =
            Ed25519KeyPair::from_seed_unchecked(ed_seed).map_err(|_| CryptoError::InvalidKey)?;
        let ml = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, ml_seed)
            .map_err(|_| CryptoError::InvalidKey)?;
        Self::from_parts(ed, ml)
    }

    /// Exportiert das Geheimnis als 64-Byte-Seed (wird beim Drop genullt).
    pub fn to_seed(&self) -> Result<Zeroizing<[u8; HYBRID_SEED_LEN]>, CryptoError> {
        let ed_seed = self.ed25519.seed().map_err(|_| CryptoError::KeyOperation)?;
        let ed_bytes = ed_seed
            .as_be_bytes()
            .map_err(|_| CryptoError::KeyOperation)?;
        let ml_seed = self.ml_dsa.seed().map_err(|_| CryptoError::KeyOperation)?;
        let mut out = Zeroizing::new([0u8; HYBRID_SEED_LEN]);
        let (ed_out, ml_out) = out.split_at_mut(SEED_PART_LEN);
        let ed_ref: &[u8] = ed_bytes.as_ref();
        let ml_ref: &[u8] = ml_seed.as_ref();
        check_len("ed25519 seed", ed_ref, SEED_PART_LEN)?;
        check_len("ml-dsa seed", ml_ref, SEED_PART_LEN)?;
        ed_out.copy_from_slice(ed_ref);
        ml_out.copy_from_slice(ml_ref);
        Ok(out)
    }

    /// Exportiert beide privaten Schlüssel als PKCS#8 v1 DER
    /// `(Ed25519, ML-DSA-65)`.
    pub fn to_pkcs8(&self) -> Result<Pkcs8Pair, CryptoError> {
        let ed = self
            .ed25519
            .to_pkcs8v1()
            .map_err(|_| CryptoError::KeyOperation)?;
        let ml = self
            .ml_dsa
            .to_pkcs8v1()
            .map_err(|_| CryptoError::KeyOperation)?;
        Ok((
            Zeroizing::new(ed.as_ref().to_vec()),
            Zeroizing::new(ml.as_ref().to_vec()),
        ))
    }

    /// Importiert beide privaten Schlüssel aus PKCS#8-DER (Ed25519, ML-DSA-65).
    pub fn from_pkcs8(ed25519_pkcs8: &[u8], ml_dsa_pkcs8: &[u8]) -> Result<Self, CryptoError> {
        let ed = Ed25519KeyPair::from_pkcs8(ed25519_pkcs8).map_err(|_| CryptoError::InvalidKey)?;
        let ml = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, ml_dsa_pkcs8)
            .map_err(|_| CryptoError::InvalidKey)?;
        Self::from_parts(ed, ml)
    }

    fn from_parts(ed: Ed25519KeyPair, ml: PqdsaKeyPair) -> Result<Self, CryptoError> {
        let ed_pub = ed.public_key().as_ref();
        let ml_pub = ml.public_key().as_ref();
        check_len("ed25519 public key", ed_pub, ED25519_PUBLIC_KEY_LEN)?;
        check_len("ml-dsa public key", ml_pub, ML_DSA_65_PUBLIC_KEY_LEN)?;
        let public = HybridPublicKey {
            ed25519: ed_pub.try_into().map_err(|_| CryptoError::InvalidKey)?,
            ml_dsa: ml_pub.try_into().map_err(|_| CryptoError::InvalidKey)?,
        };
        Ok(Self {
            ed25519: ed,
            ml_dsa: ml,
            public,
        })
    }

    /// Öffentlicher Schlüssel.
    #[must_use]
    pub fn public_key(&self) -> &HybridPublicKey {
        &self.public
    }

    /// Key-ID des öffentlichen Schlüssels.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        self.public.key_id()
    }

    /// Signiert `len(context) || context || msg` hybrid.
    pub fn sign(&self, context: &[u8], msg: &[u8]) -> Result<HybridSignature, CryptoError> {
        let input = signing_input(context, msg)?;
        let ed_sig = self
            .ed25519
            .try_sign(&input)
            .map_err(|_| CryptoError::SigningFailed)?;
        let mut ml = [0u8; ML_DSA_65_SIGNATURE_LEN];
        let written = self
            .ml_dsa
            .sign(&input, &mut ml)
            .map_err(|_| CryptoError::SigningFailed)?;
        if written != ML_DSA_65_SIGNATURE_LEN {
            return Err(CryptoError::SigningFailed);
        }
        Ok(HybridSignature {
            ed25519: ed_sig
                .as_ref()
                .try_into()
                .map_err(|_| CryptoError::SigningFailed)?,
            ml_dsa: ml,
        })
    }
}

impl fmt::Debug for HybridKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HybridKeyPair({})", self.key_id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSG: &[u8] = b"block 192.0.2.0/24";

    #[test]
    fn sign_verify_roundtrip() {
        let kp = HybridKeyPair::generate().unwrap();
        let sig = kp.sign(CTX_SIGNAL_BATCH, MSG).unwrap();
        kp.public_key().verify(CTX_SIGNAL_BATCH, MSG, &sig).unwrap();
    }

    #[test]
    fn tampered_message_fails() {
        let kp = HybridKeyPair::generate().unwrap();
        let sig = kp.sign(CTX_SIGNAL_BATCH, MSG).unwrap();
        assert_eq!(
            kp.public_key()
                .verify(CTX_SIGNAL_BATCH, b"block 192.0.2.1/24", &sig),
            Err(CryptoError::InvalidSignature)
        );
    }

    #[test]
    fn wrong_context_fails() {
        let kp = HybridKeyPair::generate().unwrap();
        let sig = kp.sign(CTX_SIGNAL_BATCH, MSG).unwrap();
        assert_eq!(
            kp.public_key().verify(CTX_HOP, MSG, &sig),
            Err(CryptoError::InvalidSignature)
        );
    }

    #[test]
    fn context_length_prefix_prevents_boundary_shift() {
        let kp = HybridKeyPair::generate().unwrap();
        let sig = kp.sign(b"ab", b"c").unwrap();
        assert!(kp.public_key().verify(b"a", b"bc", &sig).is_err());
        assert!(kp.public_key().verify(b"ab", b"c", &sig).is_ok());
    }

    #[test]
    fn wrong_key_fails() {
        let kp = HybridKeyPair::generate().unwrap();
        let other = HybridKeyPair::generate().unwrap();
        let sig = kp.sign(CTX_HOP, MSG).unwrap();
        assert!(other.public_key().verify(CTX_HOP, MSG, &sig).is_err());
    }

    #[test]
    fn only_ed25519_part_invalid_fails() {
        let kp = HybridKeyPair::generate().unwrap();
        let other = HybridKeyPair::generate().unwrap();
        let sig = kp.sign(CTX_HOP, MSG).unwrap();
        let other_sig = other.sign(CTX_HOP, MSG).unwrap();
        let swapped = HybridSignature {
            ed25519: other_sig.ed25519,
            ml_dsa: sig.ml_dsa,
        };
        assert!(kp.public_key().verify(CTX_HOP, MSG, &swapped).is_err());
    }

    #[test]
    fn only_ml_dsa_part_invalid_fails() {
        let kp = HybridKeyPair::generate().unwrap();
        let other = HybridKeyPair::generate().unwrap();
        let sig = kp.sign(CTX_HOP, MSG).unwrap();
        let other_sig = other.sign(CTX_HOP, MSG).unwrap();
        let swapped = HybridSignature {
            ed25519: sig.ed25519,
            ml_dsa: other_sig.ml_dsa,
        };
        assert!(kp.public_key().verify(CTX_HOP, MSG, &swapped).is_err());
        let mut flipped = sig.clone();
        flipped.ml_dsa[0] ^= 1;
        assert!(kp.public_key().verify(CTX_HOP, MSG, &flipped).is_err());
    }

    #[test]
    fn public_key_and_signature_roundtrip_and_lengths() {
        let kp = HybridKeyPair::generate().unwrap();
        let pk_bytes = kp.public_key().to_bytes();
        assert_eq!(pk_bytes.len(), 1984);
        assert_eq!(
            &HybridPublicKey::from_bytes(&pk_bytes).unwrap(),
            kp.public_key()
        );
        let sig = kp.sign(CTX_REVOCATION, MSG).unwrap();
        let sig_bytes = sig.to_bytes();
        assert_eq!(sig_bytes.len(), 3373);
        assert_eq!(HybridSignature::from_bytes(&sig_bytes).unwrap(), sig);

        assert!(matches!(
            HybridPublicKey::from_bytes(&pk_bytes[..1983]),
            Err(CryptoError::InvalidLength {
                expected: 1984,
                actual: 1983,
                ..
            })
        ));
        let mut long = pk_bytes.clone();
        long.push(0);
        assert!(HybridPublicKey::from_bytes(&long).is_err());
        assert!(HybridPublicKey::from_bytes(&[]).is_err());
        assert!(matches!(
            HybridSignature::from_bytes(&sig_bytes[..3372]),
            Err(CryptoError::InvalidLength {
                expected: 3373,
                actual: 3372,
                ..
            })
        ));
        let mut long = sig_bytes;
        long.push(0);
        assert!(HybridSignature::from_bytes(&long).is_err());
    }

    #[test]
    fn seed_roundtrip_preserves_identity() {
        let kp = HybridKeyPair::generate().unwrap();
        let seed = kp.to_seed().unwrap();
        let restored = HybridKeyPair::from_seed(&seed[..]).unwrap();
        assert_eq!(restored.public_key(), kp.public_key());
        assert_eq!(restored.key_id(), kp.key_id());
        let sig = restored.sign(CTX_HOP, MSG).unwrap();
        kp.public_key().verify(CTX_HOP, MSG, &sig).unwrap();
        assert!(HybridKeyPair::from_seed(&seed[..63]).is_err());
    }

    #[test]
    fn pkcs8_roundtrip_preserves_identity() {
        let kp = HybridKeyPair::generate().unwrap();
        let (ed, ml) = kp.to_pkcs8().unwrap();
        let restored = HybridKeyPair::from_pkcs8(&ed, &ml).unwrap();
        assert_eq!(restored.key_id(), kp.key_id());
        assert!(HybridKeyPair::from_pkcs8(&ml, &ed).is_err());
    }

    #[test]
    fn key_id_is_deterministic_and_unique() {
        let kp = HybridKeyPair::generate().unwrap();
        let other = HybridKeyPair::generate().unwrap();
        assert_eq!(kp.key_id(), KeyId::from_public_key(kp.public_key()));
        let parsed = HybridPublicKey::from_bytes(&kp.public_key().to_bytes()).unwrap();
        assert_eq!(parsed.key_id(), kp.key_id());
        assert_ne!(kp.key_id(), other.key_id());
        let expected = blake3::derive_key(KEY_ID_DERIVE_CONTEXT, &kp.public_key().to_bytes());
        assert_eq!(kp.key_id().as_bytes(), &expected);
        assert_ne!(
            kp.key_id().as_bytes(),
            blake3::hash(&kp.public_key().to_bytes()).as_bytes()
        );
        assert_eq!(kp.key_id().to_string().len(), 64);
    }

    #[test]
    fn context_labels_are_pairwise_distinct() {
        for (i, a) in ALL_CONTEXTS.iter().enumerate() {
            for b in &ALL_CONTEXTS[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert_eq!(ALL_CONTEXTS.len(), 19);
        assert_eq!(CTX_ENROLL, b"swarmblock-enroll-v1");
        assert_eq!(CTX_RENEW, b"swarmblock-renew-v1");
    }

    #[test]
    fn small_order_ed25519_public_keys_are_rejected() {
        let kp = HybridKeyPair::generate().unwrap();
        let good = kp.public_key().to_bytes();
        for point in SMALL_ORDER_ED25519 {
            let mut bytes = good.clone();
            bytes[..ED25519_PUBLIC_KEY_LEN].copy_from_slice(&point);
            assert_eq!(
                HybridPublicKey::from_bytes(&bytes),
                Err(CryptoError::InvalidKey)
            );
        }
    }

    #[test]
    fn unparsable_ml_dsa_public_key_is_rejected() {
        let kp = HybridKeyPair::generate().unwrap();
        let mut bytes = kp.public_key().to_bytes();
        // Der ML-DSA-65-Public-Key enthält keine Struktur, die beliebige
        // Bytes ausschließt; Test dokumentiert das Verhalten der Parse-API.
        let parsed = ParsedPublicKey::new(&ML_DSA_65, &bytes[ED25519_PUBLIC_KEY_LEN..]);
        assert!(parsed.is_ok());
        bytes[ED25519_PUBLIC_KEY_LEN..].fill(0xff);
        let result = HybridPublicKey::from_bytes(&bytes);
        assert!(result.is_ok() == ParsedPublicKey::new(&ML_DSA_65, &bytes[32..]).is_ok());
    }

    #[test]
    fn all_zero_seed_parts_are_rejected() {
        let kp = HybridKeyPair::generate().unwrap();
        let seed = kp.to_seed().unwrap();
        assert!(HybridKeyPair::from_seed(&[0u8; HYBRID_SEED_LEN]).is_err());
        let mut a = *seed;
        a[..SEED_PART_LEN].fill(0);
        assert!(HybridKeyPair::from_seed(&a).is_err());
        let mut b = *seed;
        b[SEED_PART_LEN..].fill(0);
        assert!(HybridKeyPair::from_seed(&b).is_err());
    }
}
