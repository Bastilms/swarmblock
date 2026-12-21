//! `PeerResolver` des Peer-Listeners: findet den Peer anhand der Zertifikats-
//! Identitaet und der gepinnten CA, prueft Status und Sperrliste und liefert den
//! gepinnten hybriden Schluessel fuer die Kanalbindung.

use std::sync::Arc;

use async_trait::async_trait;
use swarmblock_core::crypto::HybridPublicKey;
use swarmblock_core::pki::{identity_from_cert_der, Identity};
use swarmblock_core::tls::verify_client_cert_with_ca;
use swarmblock_core::transport::{PeerResolver, ResolvedPeer, TransportError};
use tokio_rustls::rustls::pki_types::UnixTime;

use super::registry::PeerRegistry;
use crate::store::{PeerRole, RevocationKind, RevocationStore};

/// Resolver des Peer-Listeners.
pub struct PeerStoreResolver<S> {
    registry: Arc<PeerRegistry>,
    store: Arc<S>,
    own_master_id: String,
}

impl<S> PeerStoreResolver<S> {
    /// Neuer Resolver.
    #[must_use]
    pub fn new(registry: Arc<PeerRegistry>, store: Arc<S>, own_master_id: String) -> Self {
        Self {
            registry,
            store,
            own_master_id,
        }
    }
}

fn deny(reason: &str) -> TransportError {
    tracing::warn!(reason, "peer rejected");
    TransportError::UnknownPeer
}

#[async_trait]
impl<S: RevocationStore + 'static> PeerResolver for PeerStoreResolver<S> {
    async fn resolve(&self, peer_cert_der: &[u8]) -> Result<ResolvedPeer, TransportError> {
        let identity = identity_from_cert_der(peer_cert_der)?;
        let Identity::Master { master_id } = &identity else {
            return Err(deny("identity kind not allowed"));
        };
        let peer = self
            .registry
            .get(master_id)
            .ok_or_else(|| deny("unknown peer"))?;
        if !peer.enabled {
            return Err(deny("peer disabled"));
        }
        // Access-Master und kleine Master verbinden sich nur ueber den Access-Dienst.
        if matches!(peer.role, PeerRole::Access | PeerRole::SmallSetup) {
            return Err(deny("role not allowed on the peer listener"));
        }
        // Deterministische Regel gegen doppelte Streams: Die Seite mit der
        // kleineren master_id baut auf; wer kleiner ist als der Peer, nimmt
        // seine Verbindungen nicht an.
        if self.own_master_id.as_str() < master_id.as_str() {
            return Err(deny("peer must accept our connection, not dial us"));
        }
        // Defense in depth: das Zertifikat muss von der CA genau dieses Peers stammen.
        verify_client_cert_with_ca(&peer.ca_cert_der, peer_cert_der, UnixTime::now())
            .map_err(|_| deny("certificate not issued by the pinned ca"))?;
        let revoked = self
            .store
            .is_revoked(RevocationKind::KeyId, &peer.key_id)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "revocation lookup failed");
                TransportError::UnknownPeer
            })?;
        if revoked {
            return Err(deny("key revoked"));
        }
        let expected_key = HybridPublicKey::from_bytes(&peer.public_key)?;
        if expected_key.key_id().as_bytes() != &peer.key_id {
            return Err(deny("stored key inconsistent"));
        }
        Ok(ResolvedPeer {
            identity,
            expected_key,
        })
    }
}
