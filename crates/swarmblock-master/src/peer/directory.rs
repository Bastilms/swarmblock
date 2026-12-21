//! Schluesselaufloesung fuer die Herkunftspruefung (TECH_STACK 5.2
//! "Schluesselverzeichnis"). In 7b nur ueber die lokale Peer-Tabelle; das
//! Schluesselverzeichnis des Community-Masters (7c) wird als weitere
//! [`KeyDirectory`]-Implementierung ergaenzt.

use std::sync::Arc;

use swarmblock_core::crypto::{HybridPublicKey, KeyId};

use super::registry::PeerRegistry;

/// Aufgeloeste Identitaet eines Schluessels.
#[derive(Debug, Clone)]
pub struct DirectoryEntry {
    /// Gepinnter hybrider Public Key.
    pub public_key: HybridPublicKey,
    /// Master-ID des Schluesselinhabers.
    pub master_id: String,
    /// Betreiber-ID, falls bekannt.
    pub operator_id: Option<String>,
}

/// Verzeichnis von Master-Schluesseln (`key_id` -> Identitaet).
pub trait KeyDirectory: Send + Sync {
    /// Identitaet zur `key_id`; `None` = unbekannt oder nicht aktiv.
    fn resolve(&self, key_id: &KeyId) -> Option<DirectoryEntry>;

    /// Betreiber-ID des Masters, falls bekannt.
    fn operator_of(&self, master_id: &str) -> Option<String>;
}

/// Verzeichnis aus der lokalen Peer-Tabelle (nur aktivierte Peers).
pub struct PeerTableDirectory {
    registry: Arc<PeerRegistry>,
}

impl PeerTableDirectory {
    /// Verzeichnis ueber die Peer-Tabelle im Speicher.
    #[must_use]
    pub fn new(registry: Arc<PeerRegistry>) -> Self {
        Self { registry }
    }
}

impl KeyDirectory for PeerTableDirectory {
    fn resolve(&self, key_id: &KeyId) -> Option<DirectoryEntry> {
        let peer = self
            .registry
            .by_key_id(key_id.as_bytes())
            .filter(|p| p.enabled && p.role != crate::store::PeerRole::SmallSetup)?;
        let public_key = HybridPublicKey::from_bytes(&peer.public_key).ok()?;
        Some(DirectoryEntry {
            public_key,
            master_id: peer.peer_id.clone(),
            operator_id: peer.operator_id.clone(),
        })
    }

    fn operator_of(&self, master_id: &str) -> Option<String> {
        self.registry
            .get(master_id)
            .filter(|p| p.enabled && p.role != crate::store::PeerRole::SmallSetup)
            .and_then(|p| p.operator_id.clone())
    }
}

/// Mehrere Verzeichnisse hintereinander: die erste Antwort gilt (lokale Pins
/// zuerst, danach das Verzeichnis des Community-Masters).
pub struct CompositeDirectory {
    dirs: Vec<Arc<dyn KeyDirectory>>,
}

impl CompositeDirectory {
    /// Verzeichnisse in Prioritaetsreihenfolge.
    #[must_use]
    pub fn new(dirs: Vec<Arc<dyn KeyDirectory>>) -> Self {
        Self { dirs }
    }
}

impl KeyDirectory for CompositeDirectory {
    fn resolve(&self, key_id: &KeyId) -> Option<DirectoryEntry> {
        self.dirs.iter().find_map(|d| d.resolve(key_id))
    }

    fn operator_of(&self, master_id: &str) -> Option<String> {
        self.dirs.iter().find_map(|d| d.operator_of(master_id))
    }
}
