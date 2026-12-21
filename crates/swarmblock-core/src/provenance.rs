//! Herkunftsnachweis von Decisions (TECH_STACK 5.2 "Herkunftskette"):
//! Origin-Signatur des Ursprungs-Masters und Hop-Signaturen weiterleitender
//! Master.
//!
//! Die Hash-Kette folgt dem Kommentar zu `Hop` in `decision.proto`:
//!
//! * `prev_hash` des ersten Hops = BLAKE3-256 über `origin.payload`,
//! * `prev_hash` jedes Folge-Hops = BLAKE3-256 über die Konkatenation
//!   `origin.signature || hop_1.signature.signature || ... || hop_(k-1).signature.signature`
//!   (die bisherige Kette; Hop `k` ist der Hop, dessen `prev_hash` berechnet wird).
//!
//! Hop-Signaturen decken `HopStatement { prev_hash, master_id }` ab
//! (Kontext [`CTX_HOP`]); die Origin-Signatur deckt `DecisionBody` ab (Kontext
//! [`CTX_DECISION_ORIGIN`]). Identitäten werden nie aus der Nachricht
//! übernommen: [`verify_chain`] löst jede `key_id` über den Aufrufer auf und
//! vergleicht die in der Payload genannte Master-ID mit der aufgelösten.

use prost::Message;
use swarmblock_proto::v1::{
    Decision, DecisionBody, DecisionRevocation, Dispute, Hop, HopStatement, Signed,
};
use thiserror::Error;

use crate::crypto::{
    CryptoError, HybridKeyPair, HybridPublicKey, HybridSignature, KeyId, CTX_DECISION_ORIGIN,
    CTX_DECISION_REVOCATION, CTX_DISPUTE, CTX_HOP, KEY_ID_LEN,
};

/// Länge von `prev_hash` (BLAKE3-256).
pub const PREV_HASH_LEN: usize = 32;

/// Fehler der Herkunftsprüfung.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProvenanceError {
    /// Signieren fehlgeschlagen.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Origin-Signatur oder Payload fehlt bzw. ist nicht dekodierbar.
    #[error("origin missing or malformed")]
    MalformedOrigin,
    /// Hop `index` fehlt oder ist nicht dekodierbar.
    #[error("hop {0} missing or malformed")]
    MalformedHop(usize),
    /// Mehr Hops als erlaubt.
    #[error("hop limit exceeded ({hops} > {limit})")]
    HopLimit {
        /// Anzahl Hops der Nachricht.
        hops: usize,
        /// Erlaubtes Maximum.
        limit: usize,
    },
    /// Schlüssel des Signierers unbekannt (Origin: `index = None`).
    #[error("unknown signing key (hop {0:?})")]
    UnknownKey(Option<usize>),
    /// Aufgelöster Schlüssel passt nicht zur `key_id` der Signatur.
    #[error("resolved key does not match key id (hop {0:?})")]
    KeyIdMismatch(Option<usize>),
    /// Hybride Signatur ungültig (Origin: `index = None`).
    #[error("invalid signature (hop {0:?})")]
    InvalidSignature(Option<usize>),
    /// `DecisionBody.origin_master_id` passt nicht zur aufgelösten Identität.
    #[error("origin master id does not match the resolved identity")]
    OriginIdentityMismatch,
    /// `HopStatement.master_id` passt nicht zur aufgelösten Identität.
    #[error("hop {0} master id does not match the resolved identity")]
    HopIdentityMismatch(usize),
    /// `prev_hash` von Hop `index` passt nicht zur bisherigen Kette.
    #[error("hop {0} breaks the hash chain")]
    BrokenChain(usize),
}

/// Erfolgreich geprüfte Decision.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedDecision {
    /// Aufgelöste Identität des Ursprungs-Masters.
    pub origin_master_id: String,
    /// Signierte Aussage.
    pub body: DecisionBody,
    /// Master-IDs der weiterleitenden Hops in Reihenfolge (aufgelöst, nicht behauptet).
    pub hops: Vec<String>,
}

fn sign_payload(
    key: &HybridKeyPair,
    context: &[u8],
    payload: Vec<u8>,
) -> Result<Signed, ProvenanceError> {
    let sig = key.sign(context, &payload)?;
    Ok(Signed {
        payload,
        key_id: key.key_id().as_bytes().to_vec(),
        signature: sig.to_bytes(),
    })
}

/// Signiert die Aussage als Ursprungs-Master (`CTX_DECISION_ORIGIN`).
pub fn sign_origin(key: &HybridKeyPair, body: &DecisionBody) -> Result<Signed, ProvenanceError> {
    sign_payload(key, CTX_DECISION_ORIGIN, body.encode_to_vec())
}

fn signature_bytes(hop: &Hop) -> Option<&[u8]> {
    hop.signature.as_ref().map(|s| s.signature.as_slice())
}

/// `prev_hash` für den Hop, der auf `hops_before` folgt.
fn chain_hash(origin: &Signed, hops_before: &[Hop]) -> Result<[u8; PREV_HASH_LEN], usize> {
    if hops_before.is_empty() {
        return Ok(*blake3::hash(&origin.payload).as_bytes());
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(&origin.signature);
    for (i, hop) in hops_before.iter().enumerate() {
        hasher.update(signature_bytes(hop).ok_or(i)?);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Hängt einen Hop an: `master_id` ist die eigene ID des weiterleitenden Masters.
/// Die empfangene Kette wird hier nicht geprüft (das tut [`verify_chain`]).
pub fn add_hop(
    key: &HybridKeyPair,
    master_id: &str,
    decision: &Decision,
) -> Result<Decision, ProvenanceError> {
    let origin = decision
        .origin
        .as_ref()
        .ok_or(ProvenanceError::MalformedOrigin)?;
    let prev_hash =
        chain_hash(origin, &decision.provenance).map_err(ProvenanceError::MalformedHop)?;
    let statement = HopStatement {
        prev_hash: prev_hash.to_vec(),
        master_id: master_id.to_owned(),
    };
    let signed = sign_payload(key, CTX_HOP, statement.encode_to_vec())?;
    let mut out = decision.clone();
    out.provenance.push(Hop {
        signature: Some(signed),
    });
    Ok(out)
}

/// Löst die Signatur über den Aufrufer auf und prüft sie. Liefert die
/// aufgelöste Master-ID.
fn verify_signed(
    signed: &Signed,
    context: &[u8],
    index: Option<usize>,
    resolve_key: &impl Fn(&KeyId) -> Option<(HybridPublicKey, String)>,
) -> Result<String, ProvenanceError> {
    let key_id_bytes: [u8; KEY_ID_LEN] = signed
        .key_id
        .as_slice()
        .try_into()
        .map_err(|_| ProvenanceError::UnknownKey(index))?;
    let key_id = KeyId::from_bytes(key_id_bytes);
    let (public_key, master_id) = resolve_key(&key_id).ok_or(ProvenanceError::UnknownKey(index))?;
    if public_key.key_id() != key_id {
        return Err(ProvenanceError::KeyIdMismatch(index));
    }
    let sig = HybridSignature::from_bytes(&signed.signature)
        .map_err(|_| ProvenanceError::InvalidSignature(index))?;
    public_key
        .verify(context, &signed.payload, &sig)
        .map_err(|_| ProvenanceError::InvalidSignature(index))?;
    Ok(master_id)
}

/// Prüft die komplette Herkunftskette: Origin-Signatur, jede Hop-Signatur, die
/// `prev_hash`-Kette, die Master-Identität jedes Hops und des Ursprungs sowie
/// das Hop-Limit. `resolve_key` löst eine `key_id` zu `(Public Key, master_id)`
/// auf (lokale Pin-Tabelle bzw. Schlüsselverzeichnis); `None` = unbekannt.
pub fn verify_chain(
    decision: &Decision,
    resolve_key: impl Fn(&KeyId) -> Option<(HybridPublicKey, String)>,
    hop_limit: usize,
) -> Result<VerifiedDecision, ProvenanceError> {
    if decision.provenance.len() > hop_limit {
        return Err(ProvenanceError::HopLimit {
            hops: decision.provenance.len(),
            limit: hop_limit,
        });
    }
    let origin = decision
        .origin
        .as_ref()
        .ok_or(ProvenanceError::MalformedOrigin)?;
    let origin_id = verify_signed(origin, CTX_DECISION_ORIGIN, None, &resolve_key)?;
    let body = DecisionBody::decode(origin.payload.as_slice())
        .map_err(|_| ProvenanceError::MalformedOrigin)?;
    if body.origin_master_id != origin_id {
        return Err(ProvenanceError::OriginIdentityMismatch);
    }
    let mut hops = Vec::with_capacity(decision.provenance.len());
    for (i, hop) in decision.provenance.iter().enumerate() {
        let signed = hop
            .signature
            .as_ref()
            .ok_or(ProvenanceError::MalformedHop(i))?;
        let hop_id = verify_signed(signed, CTX_HOP, Some(i), &resolve_key)?;
        let statement = HopStatement::decode(signed.payload.as_slice())
            .map_err(|_| ProvenanceError::MalformedHop(i))?;
        if statement.master_id != hop_id {
            return Err(ProvenanceError::HopIdentityMismatch(i));
        }
        let expected =
            chain_hash(origin, &decision.provenance[..i]).map_err(ProvenanceError::MalformedHop)?;
        if statement.prev_hash.as_slice() != expected.as_slice() {
            return Err(ProvenanceError::BrokenChain(i));
        }
        hops.push(hop_id);
    }
    Ok(VerifiedDecision {
        origin_master_id: origin_id,
        body,
        hops,
    })
}

/// Längstes `reason`-Feld einer [`DecisionRevocation`] (Zeichen).
pub const MAX_REVOCATION_REASON_CHARS: usize = 256;

/// Signiert die Rücknahme als Ursprungs-Master (`CTX_DECISION_REVOCATION`).
/// Die Revocation wird nie mit Hops versehen: Weiterleiter reichen das
/// `Signed` unverändert weiter; nur der Ursprung kann widerrufen.
pub fn sign_revocation(
    key: &HybridKeyPair,
    revocation: &DecisionRevocation,
) -> Result<Signed, ProvenanceError> {
    sign_payload(key, CTX_DECISION_REVOCATION, revocation.encode_to_vec())
}

/// Prüft eine Revocation: Signatur (über den Aufrufer aufgelöster Schlüssel),
/// Struktur (16-Byte-ID, begrenzter Grund) und dass `origin_master_id` der
/// aufgelösten Identität entspricht (ein Nicht-Origin kann nicht widerrufen).
pub fn verify_revocation(
    signed: &Signed,
    resolve_key: impl Fn(&KeyId) -> Option<(HybridPublicKey, String)>,
) -> Result<DecisionRevocation, ProvenanceError> {
    let id = verify_signed(signed, CTX_DECISION_REVOCATION, None, &resolve_key)?;
    let rev = DecisionRevocation::decode(signed.payload.as_slice())
        .map_err(|_| ProvenanceError::MalformedOrigin)?;
    if rev.origin_decision_id.len() != 16
        || rev.reason.chars().count() > MAX_REVOCATION_REASON_CHARS
    {
        return Err(ProvenanceError::MalformedOrigin);
    }
    if rev.origin_master_id != id {
        return Err(ProvenanceError::OriginIdentityMismatch);
    }
    Ok(rev)
}

/// Längstes `reason`-Feld eines [`Dispute`] (Zeichen).
pub const MAX_DISPUTE_REASON_CHARS: usize = 256;

/// Signiert einen Einspruch als Ursprungs-Master (`CTX_DISPUTE`).
pub fn sign_dispute(key: &HybridKeyPair, dispute: &Dispute) -> Result<Signed, ProvenanceError> {
    sign_payload(key, CTX_DISPUTE, dispute.encode_to_vec())
}

/// Prüft einen Einspruch: Signatur (über den Aufrufer aufgelöster Schlüssel),
/// Struktur (Ziel vorhanden, 16-Byte-ID, begrenzter Grund) und dass
/// `origin_master_id` der aufgelösten Identität entspricht.
pub fn verify_dispute(
    signed: &Signed,
    resolve_key: impl Fn(&KeyId) -> Option<(HybridPublicKey, String)>,
) -> Result<Dispute, ProvenanceError> {
    let id = verify_signed(signed, CTX_DISPUTE, None, &resolve_key)?;
    let d =
        Dispute::decode(signed.payload.as_slice()).map_err(|_| ProvenanceError::MalformedOrigin)?;
    if d.community_decision_id.len() != 16
        || d.target.is_none()
        || d.reason.chars().count() > MAX_DISPUTE_REASON_CHARS
    {
        return Err(ProvenanceError::MalformedOrigin);
    }
    if d.origin_master_id != id {
        return Err(ProvenanceError::OriginIdentityMismatch);
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    struct Keys {
        pairs: Vec<(HybridKeyPair, String)>,
    }

    impl Keys {
        fn new(ids: &[&str]) -> Self {
            Self {
                pairs: ids
                    .iter()
                    .map(|id| (HybridKeyPair::generate().unwrap(), (*id).to_owned()))
                    .collect(),
            }
        }

        fn resolver(&self) -> impl Fn(&KeyId) -> Option<(HybridPublicKey, String)> + '_ {
            let map: HashMap<KeyId, (HybridPublicKey, String)> = self
                .pairs
                .iter()
                .map(|(k, id)| (k.key_id(), (k.public_key().clone(), id.clone())))
                .collect();
            move |id| map.get(id).cloned()
        }
    }

    fn body(origin: &str) -> DecisionBody {
        DecisionBody {
            decision_id: vec![7; 16],
            zone_id: "z".into(),
            origin_master_id: origin.into(),
            scenarios: vec!["ssh-bf".into()],
            created_at_ms: 1,
            expires_at_ms: 2,
            ..DecisionBody::default()
        }
    }

    fn decision(keys: &Keys) -> Decision {
        Decision {
            origin: Some(sign_origin(&keys.pairs[0].0, &body(&keys.pairs[0].1)).unwrap()),
            provenance: Vec::new(),
        }
    }

    fn forward(keys: &Keys, d: &Decision, who: usize) -> Decision {
        add_hop(&keys.pairs[who].0, &keys.pairs[who].1, d).unwrap()
    }

    #[test]
    fn valid_chain_with_zero_one_two_hops() {
        let keys = Keys::new(&["origin", "hop-a", "hop-b"]);
        let d0 = decision(&keys);
        let v = verify_chain(&d0, keys.resolver(), 3).unwrap();
        assert_eq!(v.origin_master_id, "origin");
        assert_eq!(v.body, body("origin"));
        assert!(v.hops.is_empty());

        let d1 = forward(&keys, &d0, 1);
        let v = verify_chain(&d1, keys.resolver(), 3).unwrap();
        assert_eq!(v.hops, vec!["hop-a"]);

        let d2 = forward(&keys, &d1, 2);
        let v = verify_chain(&d2, keys.resolver(), 3).unwrap();
        assert_eq!(v.hops, vec!["hop-a", "hop-b"]);
        assert_eq!(v.origin_master_id, "origin");
    }

    #[test]
    fn hop_limit_is_enforced() {
        let keys = Keys::new(&["origin", "hop-a", "hop-b"]);
        let d2 = forward(&keys, &forward(&keys, &decision(&keys), 1), 2);
        assert!(verify_chain(&d2, keys.resolver(), 2).is_ok());
        assert_eq!(
            verify_chain(&d2, keys.resolver(), 1),
            Err(ProvenanceError::HopLimit { hops: 2, limit: 1 })
        );
    }

    #[test]
    fn tampered_origin_or_hop_fails() {
        let keys = Keys::new(&["origin", "hop-a"]);
        let d1 = forward(&keys, &decision(&keys), 1);

        let mut bad = d1.clone();
        let o = bad.origin.as_mut().unwrap();
        o.payload.push(0);
        assert_eq!(
            verify_chain(&bad, keys.resolver(), 3),
            Err(ProvenanceError::InvalidSignature(None))
        );

        let mut bad = d1.clone();
        let h = bad.provenance[0].signature.as_mut().unwrap();
        let last = h.signature.len() - 1;
        h.signature[last] ^= 1;
        assert_eq!(
            verify_chain(&bad, keys.resolver(), 3),
            Err(ProvenanceError::InvalidSignature(Some(0)))
        );

        let mut bad = d1;
        bad.provenance[0].signature.as_mut().unwrap().payload[0] ^= 1;
        assert!(verify_chain(&bad, keys.resolver(), 3).is_err());
    }

    #[test]
    fn wrong_prev_hash_fails() {
        let keys = Keys::new(&["origin", "hop-a"]);
        let d0 = decision(&keys);
        // Hop signiert mit falschem prev_hash (gueltige Signatur, falsche Kette).
        let statement = HopStatement {
            prev_hash: vec![0; PREV_HASH_LEN],
            master_id: "hop-a".into(),
        };
        let signed = sign_payload(&keys.pairs[1].0, CTX_HOP, statement.encode_to_vec()).unwrap();
        let mut d = d0;
        d.provenance.push(Hop {
            signature: Some(signed),
        });
        assert_eq!(
            verify_chain(&d, keys.resolver(), 3),
            Err(ProvenanceError::BrokenChain(0))
        );
    }

    #[test]
    fn swapped_hop_order_fails() {
        let keys = Keys::new(&["origin", "hop-a", "hop-b"]);
        let d2 = forward(&keys, &forward(&keys, &decision(&keys), 1), 2);
        let mut swapped = d2;
        swapped.provenance.swap(0, 1);
        assert!(matches!(
            verify_chain(&swapped, keys.resolver(), 3),
            Err(ProvenanceError::BrokenChain(_))
        ));
    }

    #[test]
    fn removed_hop_breaks_chain() {
        let keys = Keys::new(&["origin", "hop-a", "hop-b"]);
        let mut d2 = forward(&keys, &forward(&keys, &decision(&keys), 1), 2);
        d2.provenance.remove(0);
        assert_eq!(
            verify_chain(&d2, keys.resolver(), 3),
            Err(ProvenanceError::BrokenChain(0))
        );
    }

    #[test]
    fn master_id_mismatch_fails() {
        let keys = Keys::new(&["origin", "hop-a"]);
        // Hop behauptet eine andere Master-ID als die aufgeloeste.
        let d0 = decision(&keys);
        let forged = add_hop(&keys.pairs[1].0, "somebody-else", &d0).unwrap();
        assert_eq!(
            verify_chain(&forged, keys.resolver(), 3),
            Err(ProvenanceError::HopIdentityMismatch(0))
        );
        // Origin-Body behauptet eine andere Ursprungs-ID als die aufgeloeste.
        let lying = Decision {
            origin: Some(sign_origin(&keys.pairs[0].0, &body("somebody-else")).unwrap()),
            provenance: Vec::new(),
        };
        assert_eq!(
            verify_chain(&lying, keys.resolver(), 3),
            Err(ProvenanceError::OriginIdentityMismatch)
        );
    }

    #[test]
    fn unknown_key_fails() {
        let keys = Keys::new(&["origin", "hop-a"]);
        let stranger = HybridKeyPair::generate().unwrap();
        let d0 = decision(&keys);
        let d1 = add_hop(&stranger, "hop-a", &d0).unwrap();
        assert_eq!(
            verify_chain(&d1, keys.resolver(), 3),
            Err(ProvenanceError::UnknownKey(Some(0)))
        );
        let unknown_origin = Decision {
            origin: Some(sign_origin(&stranger, &body("origin")).unwrap()),
            provenance: Vec::new(),
        };
        assert_eq!(
            verify_chain(&unknown_origin, keys.resolver(), 3),
            Err(ProvenanceError::UnknownKey(None))
        );
    }

    #[test]
    fn missing_origin_fails() {
        let keys = Keys::new(&["origin"]);
        let d = Decision::default();
        assert_eq!(
            verify_chain(&d, keys.resolver(), 3),
            Err(ProvenanceError::MalformedOrigin)
        );
        assert!(add_hop(&keys.pairs[0].0, "origin", &d).is_err());
    }

    fn revocation(origin: &str) -> DecisionRevocation {
        DecisionRevocation {
            origin_decision_id: vec![7; 16],
            version: 0,
            origin_master_id: origin.into(),
            revoked_at_ms: 5,
            reason: "admin".into(),
        }
    }

    #[test]
    fn revocation_roundtrip_and_forgery() {
        let keys = Keys::new(&["origin", "other"]);
        let signed = sign_revocation(&keys.pairs[0].0, &revocation("origin")).unwrap();
        let rev = verify_revocation(&signed, keys.resolver()).unwrap();
        assert_eq!(rev, revocation("origin"));
        // Ein anderer Master kann nicht im Namen des Ursprungs widerrufen.
        let forged = sign_revocation(&keys.pairs[1].0, &revocation("origin")).unwrap();
        assert_eq!(
            verify_revocation(&forged, keys.resolver()),
            Err(ProvenanceError::OriginIdentityMismatch)
        );
        // Falscher Kontext (Origin-Signatur einer Decision) wird nicht akzeptiert.
        let wrong_ctx = sign_origin(&keys.pairs[0].0, &body("origin")).unwrap();
        assert!(verify_revocation(&wrong_ctx, keys.resolver()).is_err());
        // Manipulierte Payload.
        let mut tampered = signed;
        tampered.payload.push(0);
        assert!(verify_revocation(&tampered, keys.resolver()).is_err());
    }

    #[test]
    fn revocation_structure_is_checked() {
        let keys = Keys::new(&["origin"]);
        let mut r = revocation("origin");
        r.origin_decision_id = vec![1; 15];
        let s = sign_revocation(&keys.pairs[0].0, &r).unwrap();
        assert!(verify_revocation(&s, keys.resolver()).is_err());
        let mut r = revocation("origin");
        r.reason = "x".repeat(MAX_REVOCATION_REASON_CHARS + 1);
        let s = sign_revocation(&keys.pairs[0].0, &r).unwrap();
        assert!(verify_revocation(&s, keys.resolver()).is_err());
    }

    #[test]
    fn dispute_roundtrip_forgery_and_structure() {
        let keys = Keys::new(&["sub", "other"]);
        let dispute = |origin: &str| Dispute {
            target: Some(swarmblock_proto::v1::IpPrefix {
                addr: vec![203, 0, 113, 9],
                prefix_len: 32,
            }),
            community_decision_id: vec![5; 16],
            reason: "legit".into(),
            observed_at_ms: 1,
            origin_master_id: origin.into(),
            automatic: false,
        };
        let signed = sign_dispute(&keys.pairs[0].0, &dispute("sub")).unwrap();
        assert_eq!(
            verify_dispute(&signed, keys.resolver()).unwrap(),
            dispute("sub")
        );
        // Das Flag `automatic` ist signiert: ein auf `true` umgesetztes Feld bricht die
        // Signatur (die alte Signatur bleibt, nur die Payload wird veraendert).
        let mut flipped = dispute("sub");
        flipped.automatic = true;
        let tampered = Signed {
            payload: flipped.encode_to_vec(),
            ..signed.clone()
        };
        assert!(verify_dispute(&tampered, keys.resolver()).is_err());
        // Die korrekt signierte Variante mit `automatic = true` bleibt gueltig und
        // liefert das Flag zurueck.
        let auto = sign_dispute(&keys.pairs[0].0, &flipped).unwrap();
        assert!(verify_dispute(&auto, keys.resolver()).unwrap().automatic);
        // Fremde Identitaet im Body.
        let forged = sign_dispute(&keys.pairs[1].0, &dispute("sub")).unwrap();
        assert!(verify_dispute(&forged, keys.resolver()).is_err());
        // Falscher Kontext (Revocation-Signatur ist kein Dispute).
        let wrong_ctx = sign_payload(
            &keys.pairs[0].0,
            CTX_DECISION_REVOCATION,
            dispute("sub").encode_to_vec(),
        )
        .unwrap();
        assert!(verify_dispute(&wrong_ctx, keys.resolver()).is_err());
        let mut bad = dispute("sub");
        bad.community_decision_id = vec![1; 3];
        let s = sign_dispute(&keys.pairs[0].0, &bad).unwrap();
        assert!(verify_dispute(&s, keys.resolver()).is_err());
        let mut bad = dispute("sub");
        bad.target = None;
        let s = sign_dispute(&keys.pairs[0].0, &bad).unwrap();
        assert!(verify_dispute(&s, keys.resolver()).is_err());
    }
}
