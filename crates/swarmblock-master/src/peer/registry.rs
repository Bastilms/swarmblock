//! Speicherabbild der Peer-Tabelle: synchroner Zugriff fuer den TLS-Verifier und
//! die Peer-Sessions. Die Datenbank bleibt die Quelle der Wahrheit; jede
//! Aenderung laedt das Abbild neu ([`PeerRegistry::replace_all`]).

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use swarmblock_core::tls::PeerCaSource;
use tokio::sync::watch;

use crate::store::PeerRecord;

/// Aktuelle Peer-Tabelle im Speicher.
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
    /// Ersetzt das Abbild und benachrichtigt Beobachter.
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

    /// Peer anhand der ID (gleich der Master-ID des Peers).
    #[must_use]
    pub fn get(&self, peer_id: &str) -> Option<Arc<PeerRecord>> {
        self.peers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer_id)
            .cloned()
    }

    /// Peer anhand der Key-ID seines gepinnten Schluessels.
    #[must_use]
    pub fn by_key_id(&self, key_id: &[u8; 32]) -> Option<Arc<PeerRecord>> {
        self.peers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .find(|p| &p.key_id == key_id)
            .cloned()
    }

    /// Aktualisiert nur den Trust-Wert im Abbild (ohne Beobachter zu wecken).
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

    /// Alle Peers.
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

    /// Beobachter fuer Aenderungen (Zaehler).
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }
}

/// Nur aktivierte Peers liefern ihre gepinnte CA.
impl PeerCaSource for PeerRegistry {
    fn ca_for_master(&self, master_id: &str) -> Option<Vec<u8>> {
        self.get(master_id)
            .filter(|p| p.enabled)
            .map(|p| p.ca_cert_der.clone())
    }
}
