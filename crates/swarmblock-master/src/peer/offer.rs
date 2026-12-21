//! Peer-Angebot: oeffentliche Daten, mit denen ein anderer Master diesen Master
//! als Peer pinnen kann (TECH_STACK 2.3: gepinntes Zertifikat + gepinnter hybrider
//! Schluessel, keine gemeinsame Root-CA). Format: JSON, base64 (Standard-Alphabet)
//! kodiert. Das Angebot ist nicht geheim; seine Echtheit wird ueber den
//! Out-of-band-Abgleich der Fingerprints gesichert.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use swarmblock_core::channel_binding::cert_fingerprint;

use crate::config::MasterConfig;
use crate::error::MasterError;
use crate::identity::STATE_SERVER_CERT;
use crate::init::{open_initialized_store, open_keystore};
use crate::keystore::KeyStore;
use crate::store::StateStore;
use crate::util::hex;

/// Version des Angebotsformats.
pub const OFFER_VERSION: u32 = 1;
/// Hoechstgroesse eines Angebots (Text) beim Import.
pub const MAX_OFFER_LEN: usize = 64 * 1024;

/// Peer-Angebot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerOffer {
    /// Formatversion ([`OFFER_VERSION`]).
    pub version: u32,
    /// Master-ID (wird zur Peer-ID des Importeurs).
    pub master_id: String,
    /// Oeffentlicher `host:port` des Peer-Listeners.
    pub endpoint: String,
    /// TLS-Servername, den der Verbindungsaufbauer erwartet.
    pub tls_server_name: String,
    /// CA-Zertifikat (DER, base64).
    pub ca_cert_der_b64: String,
    /// Hybrider Public Key (Ed25519 || ML-DSA-65, base64).
    pub public_key_b64: String,
    /// BLAKE3-Fingerprint des CA-Zertifikats (hex) zum Abgleich.
    pub ca_fingerprint: String,
    /// Key-ID des hybriden Public Keys (hex) zum Abgleich.
    pub key_id: String,
    /// BLAKE3-Fingerprint des aktuellen Leaf-Zertifikats (hex); informativ.
    #[serde(default)]
    pub cert_fingerprint: Option<String>,
}

impl PeerOffer {
    /// JSON, base64-kodiert (eine Zeile).
    pub fn encode(&self) -> Result<String, MasterError> {
        let json = serde_json::to_vec(self)
            .map_err(|e| MasterError::Invalid(format!("cannot encode peer offer: {e}")))?;
        Ok(STANDARD.encode(json))
    }

    /// Dekodiert ein Angebot: base64(JSON) oder rohes JSON (Text darf von
    /// Leerraum umgeben sein).
    pub fn decode(text: &str) -> Result<Self, MasterError> {
        let text = text.trim();
        if text.is_empty() || text.len() > MAX_OFFER_LEN {
            return Err(MasterError::Invalid("peer offer has invalid size".into()));
        }
        let json: Vec<u8> = if text.starts_with('{') {
            text.as_bytes().to_vec()
        } else {
            STANDARD
                .decode(text)
                .map_err(|_| MasterError::Invalid("peer offer is not valid base64".into()))?
        };
        let offer: Self = serde_json::from_slice(&json)
            .map_err(|_| MasterError::Invalid("peer offer is not valid".into()))?;
        if offer.version != OFFER_VERSION {
            return Err(MasterError::Invalid(format!(
                "unsupported peer offer version {}",
                offer.version
            )));
        }
        Ok(offer)
    }
}

/// Erstellt das Peer-Angebot dieses Masters (`swarmblock-master peer export`).
/// Braucht `peer.public_endpoint` in der Konfiguration.
pub async fn export_peer_offer(cfg: &MasterConfig) -> Result<PeerOffer, MasterError> {
    let endpoint = cfg
        .peer
        .public_endpoint
        .clone()
        .ok_or_else(|| MasterError::Invalid("peer.public_endpoint is not configured".into()))?;
    let keystore = open_keystore(cfg);
    let ca = keystore
        .load_ca()
        .await?
        .ok_or(MasterError::NotInitialized)?;
    let signing = keystore
        .load_signing_key()
        .await?
        .ok_or(MasterError::NotInitialized)?;
    let store = open_initialized_store(cfg).await?;
    let leaf = store.get_state(STATE_SERVER_CERT).await;
    store.close().await;
    let leaf_fp = leaf?
        .and_then(|b64| STANDARD.decode(b64).ok())
        .map(|der| hex(&cert_fingerprint(&der)));
    Ok(PeerOffer {
        version: OFFER_VERSION,
        master_id: cfg.master_id.clone(),
        endpoint,
        tls_server_name: cfg.peer_tls_server_name(),
        ca_cert_der_b64: STANDARD.encode(ca.cert_der()),
        public_key_b64: STANDARD.encode(signing.public_key().to_bytes()),
        ca_fingerprint: hex(&cert_fingerprint(ca.cert_der())),
        key_id: signing.key_id().to_string(),
        cert_fingerprint: leaf_fp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer() -> PeerOffer {
        PeerOffer {
            version: OFFER_VERSION,
            master_id: "m2".into(),
            endpoint: "m2.example.com:7445".into(),
            tls_server_name: "m2.example.com".into(),
            ca_cert_der_b64: STANDARD.encode([1, 2, 3]),
            public_key_b64: STANDARD.encode([4, 5, 6]),
            ca_fingerprint: "aa".into(),
            key_id: "bb".into(),
            cert_fingerprint: None,
        }
    }

    #[test]
    fn encode_decode_roundtrip_and_raw_json() {
        let o = offer();
        let text = o.encode().unwrap();
        assert_eq!(PeerOffer::decode(&text).unwrap(), o);
        assert_eq!(PeerOffer::decode(&format!("  {text}\n")).unwrap(), o);
        let json = serde_json::to_string(&o).unwrap();
        assert_eq!(PeerOffer::decode(&json).unwrap(), o);
    }

    #[test]
    fn rejects_garbage_and_wrong_version() {
        assert!(PeerOffer::decode("").is_err());
        assert!(PeerOffer::decode("not base64!!").is_err());
        assert!(PeerOffer::decode(&STANDARD.encode("{}")).is_err());
        let mut o = offer();
        o.version = 2;
        assert!(PeerOffer::decode(&o.encode().unwrap()).is_err());
        assert!(PeerOffer::decode(&"A".repeat(MAX_OFFER_LEN + 1)).is_err());
    }
}
