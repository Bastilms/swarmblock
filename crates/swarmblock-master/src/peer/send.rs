//! Senden von Peer-Nachrichten: `PeerEnvelope` mit persistierter, monotoner
//! Sequenznummer je Peer und Gueltigkeitsfenster, hybrid signiert
//! (`CTX_PEER_ENVELOPE`) mit dem Master-Signaturschluessel.

use std::time::Duration;

use prost::Message;
use swarmblock_core::crypto::CTX_PEER_ENVELOPE;
use swarmblock_proto::v1::{PeerEnvelope, Signed};

use super::hub::PeerHub;
use super::receive::PeerBody;
use crate::store::{PeerStore, StoreError};

/// Wartezeit auf Platz im Ausgangspuffer einer Session.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Fehler beim Senden.
#[derive(Debug, thiserror::Error)]
pub enum SendError {
    /// Peer unbekannt oder deaktiviert.
    #[error("peer unknown or disabled")]
    UnknownPeer,
    /// `send_enabled` ist fuer den Peer aus.
    #[error("sending to this peer is disabled")]
    SendDisabled,
    /// Keine aktive Session.
    #[error("peer is not connected")]
    NotConnected,
    /// Nachricht groesser als erlaubt.
    #[error("message too large")]
    TooLarge,
    /// Session beendet oder Puffer voll.
    #[error("session closed")]
    Closed,
    /// Persistenz (Sequenznummer).
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Signieren fehlgeschlagen.
    #[error("signing failed")]
    Signing,
}

impl PeerHub {
    /// Sendet `body` an `peer_id` ueber die aktive Session. Die Sequenznummer wird
    /// vor dem Senden persistiert (Luecken sind erlaubt, Wiederholungen nie). Je Peer
    /// serialisiert, damit Sequenznummern in Sendereihenfolge ankommen.
    /// Liefert die vergebene Sequenznummer.
    pub async fn send<S: PeerStore + ?Sized>(
        &self,
        store: &S,
        peer_id: &str,
        body: PeerBody,
    ) -> Result<u64, SendError> {
        let peer = self
            .registry
            .get(peer_id)
            .filter(|p| p.enabled)
            .ok_or(SendError::UnknownPeer)?;
        if !peer.send_enabled {
            return Err(SendError::SendDisabled);
        }
        let tx = self
            .outbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer_id)
            .map(|e| e.tx.clone())
            .ok_or(SendError::NotConnected)?;
        let tx = tx.lock().await;
        let sequence = store.next_out_seq(peer_id).await?;
        let now = self.now();
        let validity = i64::try_from(self.cfg.envelope_validity.as_millis()).unwrap_or(i64::MAX);
        let envelope = PeerEnvelope {
            sequence,
            valid_from_ms: now,
            valid_until_ms: now.saturating_add(validity),
            body: Some(body.into_envelope_body()),
        };
        let payload = envelope.encode_to_vec();
        if payload.len() > self.cfg.max_message_bytes {
            return Err(SendError::TooLarge);
        }
        let signature = self
            .signing_key
            .sign(CTX_PEER_ENVELOPE, &payload)
            .map_err(|_| SendError::Signing)?;
        let signed = Signed {
            payload,
            key_id: self.signing_key.key_id().as_bytes().to_vec(),
            signature: signature.to_bytes(),
        };
        tokio::time::timeout(SEND_TIMEOUT, tx.send(signed))
            .await
            .map_err(|_| SendError::Closed)?
            .map_err(|_| SendError::Closed)?;
        self.count_sent(peer_id);
        Ok(sequence)
    }
}
