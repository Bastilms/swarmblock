//! Provenance of decisions (TECH_STACK 5.2 "Origin chain"):
//! origin signature of the originating master and hop signatures of forwarding
//! masters.
//!
//! The hash chain follows the comment on `Hop` in `decision.proto`:
//!
//! * `prev_hash` of the first hop = BLAKE3-256 over `origin.payload`,
//! * `prev_hash` of each subsequent hop = BLAKE3-256 over the concatenation
//!   `origin.signature || hop_1.signature.signature || ... || hop_(k-1).signature.signature`
//!   (the chain so far; hop `k` is the hop whose `prev_hash` is computed).
//!
//! Hop signatures cover `HopStatement { prev_hash, master_id }` (context
//! [`CTX_HOP`]); the origin signature covers `DecisionBody` (context
//! [`CTX_DECISION_ORIGIN`]). Identities are never taken from the message:
//! [`verify_chain`] resolves each `key_id` via the caller and compares the master ID
//! named in the payload with the resolved one.

use prost::Message;
use swarmblock_proto::v1::{
    Decision, DecisionBody, DecisionRevocation, Dispute, Hop, HopStatement, Signed,
};
use thiserror::Error;

use crate::crypto::{
    CryptoError, HybridKeyPair, HybridPublicKey, HybridSignature, KeyId, CTX_DECISION_ORIGIN,
    CTX_DECISION_REVOCATION, CTX_DISPUTE, CTX_HOP, KEY_ID_LEN,
};

/// Length of `prev_hash` (BLAKE3-256).
pub const PREV_HASH_LEN: usize = 32;

/// Errors of the provenance check.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProvenanceError {
    /// Signing failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Origin signature or payload is missing or cannot be decoded.
    #[error("origin missing or malformed")]
    MalformedOrigin,
    /// Hop `index` is missing or cannot be decoded.
    #[error("hop {0} missing or malformed")]
    MalformedHop(usize),
    /// More hops than permitted.
    #[error("hop limit exceeded ({hops} > {limit})")]
    HopLimit {
        /// Number of hops in the message.
        hops: usize,
        /// Permitted maximum.
        limit: usize,
    },
    /// Signer's key unknown (origin: `index = None`).
    #[error("unknown signing key (hop {0:?})")]
    UnknownKey(Option<usize>),
    /// Resolved key does not match the `key_id` of the signature.
    #[error("resolved key does not match key id (hop {0:?})")]
    KeyIdMismatch(Option<usize>),
    /// Hybrid signature invalid (origin: `index = None`).
    #[error("invalid signature (hop {0:?})")]
    InvalidSignature(Option<usize>),
    /// `DecisionBody.origin_master_id` does not match the resolved identity.
    #[error("origin master id does not match the resolved identity")]
    OriginIdentityMismatch,
    /// `HopStatement.master_id` does not match the resolved identity.
    #[error("hop {0} master id does not match the resolved identity")]
    HopIdentityMismatch(usize),
    /// `prev_hash` of hop `index` does not match the chain so far.
    #[error("hop {0} breaks the hash chain")]
    BrokenChain(usize),
}

/// Successfully checked decision.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedDecision {
    /// Resolved identity of the originating master.
    pub origin_master_id: String,
    /// Signed statement.
    pub body: DecisionBody,
    /// Master IDs of the forwarding hops in order (resolved, not asserted).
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

/// Signs the statement as the originating master (`CTX_DECISION_ORIGIN`).
pub fn sign_origin(key: &HybridKeyPair, body: &DecisionBody) -> Result<Signed, ProvenanceError> {
    sign_payload(key, CTX_DECISION_ORIGIN, body.encode_to_vec())
}

fn signature_bytes(hop: &Hop) -> Option<&[u8]> {
    hop.signature.as_ref().map(|s| s.signature.as_slice())
}

/// `prev_hash` for the hop that follows `hops_before`.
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

/// Appends a hop: `master_id` is the own ID of the forwarding master.
/// The received chain is not checked here (that is done by [`verify_chain`]).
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

/// Resolves the signature via the caller and checks it. Returns the
/// resolved master ID.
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

/// Checks the complete origin chain: origin signature, every hop signature, the
/// `prev_hash` chain, the master identity of every hop and of the origin, as well as
/// the hop limit. `resolve_key` resolves a `key_id` to `(public key, master_id)`
/// (local pin table or key directory); `None` = unknown.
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

/// Longest `reason` field of a [`DecisionRevocation`] (characters).
pub const MAX_REVOCATION_REASON_CHARS: usize = 256;

/// Signs the revocation as the originating master (`CTX_DECISION_REVOCATION`).
/// The revocation is never given hops: forwarders pass the `Signed` on unchanged;
/// only the origin can revoke.
pub fn sign_revocation(
    key: &HybridKeyPair,
    revocation: &DecisionRevocation,
) -> Result<Signed, ProvenanceError> {
    sign_payload(key, CTX_DECISION_REVOCATION, revocation.encode_to_vec())
}

/// Checks a revocation: signature (key resolved by the caller), structure
/// (16-byte ID, bounded reason), and that `origin_master_id` matches the resolved
/// identity (a non-origin cannot revoke).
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

/// Longest `reason` field of a [`Dispute`] (characters).
pub const MAX_DISPUTE_REASON_CHARS: usize = 256;

/// Signs a dispute as the originating master (`CTX_DISPUTE`).
pub fn sign_dispute(key: &HybridKeyPair, dispute: &Dispute) -> Result<Signed, ProvenanceError> {
    sign_payload(key, CTX_DISPUTE, dispute.encode_to_vec())
}

/// Checks a dispute: signature (key resolved by the caller),
/// structure (target present, 16-byte ID, bounded reason) and that
/// `origin_master_id` matches the resolved identity.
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
        // Hop signed with wrong prev_hash (valid signature, wrong chain).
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
        // Hop claims a different master ID than the resolved one.
        let d0 = decision(&keys);
        let forged = add_hop(&keys.pairs[1].0, "somebody-else", &d0).unwrap();
        assert_eq!(
            verify_chain(&forged, keys.resolver(), 3),
            Err(ProvenanceError::HopIdentityMismatch(0))
        );
        // Origin body claims a different origin ID than the resolved one.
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
        // Another master cannot revoke on behalf of the origin.
        let forged = sign_revocation(&keys.pairs[1].0, &revocation("origin")).unwrap();
        assert_eq!(
            verify_revocation(&forged, keys.resolver()),
            Err(ProvenanceError::OriginIdentityMismatch)
        );
        // Wrong context (origin signature of a decision) is not accepted.
        let wrong_ctx = sign_origin(&keys.pairs[0].0, &body("origin")).unwrap();
        assert!(verify_revocation(&wrong_ctx, keys.resolver()).is_err());
        // Manipulated payload.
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
        // The flag `automatic` is signed: a field set to `true` breaks the
        // signature (the old signature remains, only the payload is changed).
        let mut flipped = dispute("sub");
        flipped.automatic = true;
        let tampered = Signed {
            payload: flipped.encode_to_vec(),
            ..signed.clone()
        };
        assert!(verify_dispute(&tampered, keys.resolver()).is_err());
        // The correctly signed variant with `automatic = true` remains valid and
        // returns the flag.
        let auto = sign_dispute(&keys.pairs[0].0, &flipped).unwrap();
        assert!(verify_dispute(&auto, keys.resolver()).unwrap().automatic);
        // Foreign identity in the body.
        let forged = sign_dispute(&keys.pairs[1].0, &dispute("sub")).unwrap();
        assert!(verify_dispute(&forged, keys.resolver()).is_err());
        // Wrong context (revocation signature is not a dispute).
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
