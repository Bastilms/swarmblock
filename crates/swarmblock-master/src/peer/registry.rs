//! Memory image of the peer table: synchronous access for the TLS verifier and
//! the peer sessions. The database remains the source of truth; every
//! change reloads the image ([`PeerRegistry::replace_all`]).

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use swarmblock_core::tls::PeerCaSource;
use tokio::sync::watch;

use crate::store::PeerRecord;

/// Current peer table in memory.
pub struct PeerRegistry {
    peers: RwLock<HashMap<String, Arc<PeerRecord>>>,
    changed: watch::Sender<u64>,
}

impl Default for PeerRegistry {
    fn default() -> Self {
        Self {
            peers: RwLock::new(HashMap::new()),
            changed: watch::channel(0).0,
        }
    }
}

impl std::fmt::Debug for PeerRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerRegistry").finish_non_exhaustive()
    }
}

impl PeerRegistry {
    /// Replaces the image and notifies observers.
    pub fn replace_all(&self, peers: Vec<PeerRecord>) {
        let map = peers
            .into_iter()
            .map(|p| (p.peer_id.clone(), Arc::new(p)))
            .collect();
        *self
            .peers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = map;
        self.changed.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// Peer by ID (equal to the master ID of the peer).
    #[must_use]
    pub fn get(&self, peer_id: &str) -> Option<Arc<PeerRecord>> {
        self.peers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer_id)
            .cloned()
    }

    /// Peer by the key ID of its pinned key.
    #[must_use]
    pub fn by_key_id(&self, key_id: &[u8; 32]) -> Option<Arc<PeerRecord>> {
        self.peers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .find(|p| &p.key_id == key_id)
            .cloned()
    }

    /// Updates only the trust value in the image (without waking observers).
    pub fn set_trust_score(&self, peer_id: &str, score: f64) {
        let mut map = self
            .peers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(p) = map.get_mut(peer_id) {
            let mut rec = (**p).clone();
            rec.trust_score = score;
            *p = Arc::new(rec);
        }
    }

    /// All peers.
    #[must_use]
    pub fn all(&self) -> Vec<Arc<PeerRecord>> {
        let mut v: Vec<_> = self
            .peers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        v.sort_by(|a, b| a.peer_id.cmp(&b.peer_id));
        v
    }

    /// Observer for changes (counter).
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }
}

/// Only enabled peers supply their pinned CA.
impl PeerCaSource for PeerRegistry {
    fn ca_for_master(&self, master_id: &str) -> Option<Vec<u8>> {
        self.get(master_id)
            .filter(|p| p.enabled)
            .map(|p| p.ca_cert_der.clone())
    }
}
