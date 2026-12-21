//! Key resolution for the origin check (TECH_STACK 5.2
//! "Key directory"). In 7b only via the local peer table; the
//! key directory of the community master (7c) is added as a further
//! [`KeyDirectory`] implementation.

use std::sync::Arc;

use swarmblock_core::crypto::{HybridPublicKey, KeyId};

use super::registry::PeerRegistry;

/// Resolved identity of a key.
#[derive(Debug, Clone)]
pub struct DirectoryEntry {
    /// Pinned hybrid public key.
    pub public_key: HybridPublicKey,
    /// Master ID of the key holder.
    pub master_id: String,
    /// Operator ID, if known.
    pub operator_id: Option<String>,
}

/// Directory of master keys (`key_id` -> identity).
pub trait KeyDirectory: Send + Sync {
    /// Identity for the `key_id`; `None` = unknown or not active.
    fn resolve(&self, key_id: &KeyId) -> Option<DirectoryEntry>;

    /// Operator ID of the master, if known.
    fn operator_of(&self, master_id: &str) -> Option<String>;
}

/// Directory from the local peer table (only enabled peers).
pub struct PeerTableDirectory {
    registry: Arc<PeerRegistry>,
}

impl PeerTableDirectory {
    /// Directory via the peer table in memory.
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

/// Several directories one after another: the first answer applies (local pins
/// first, then the directory of the community master).
pub struct CompositeDirectory {
    dirs: Vec<Arc<dyn KeyDirectory>>,
}

impl CompositeDirectory {
    /// Directories in priority order.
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
