//! Key directory of the community master (TECH_STACK 2.4, 5.2).
//!
//! # Issuing (`[community] enabled = true`)
//!
//! The directory contains all peers with role `downstream_submaster` and
//! a set `operator_id` (enabled: `active`, disabled: `revoked`). It is reissued
//! (version +1, persisted in `key_directories`) when the content changes or half
//! of the validity has elapsed, and is sent per session to all connected,
//! send-authorized sub-masters. The key rollover (`previous_key_ids`) is not
//! filled automatically (the peer table holds one pin per master).
//!
//! # Receiving
//!
//! Only from peers with role `upstream_community` and `receive_mode = apply`; the
//! signature is checked against the **pinned** key of the sender; the issuer must be
//! the peer ID of the sender; the version must rise monotonically. The last accepted
//! directory is persisted.
//!
//! # Resolution ([`CommunityDirectory`])
//!
//! A key resolves if it appears in a valid directory of an enabled
//! `upstream_community` peer with status `active` and within its time window, and
//! was not superseded by another active entry as `previous_key_id`. Local pins
//! take precedence; an entry is never resolved if
//!
//! - its `master_id` is the own one,
//! - its key is pinned locally under a **different** `master_id`,
//! - the local peer of the `master_id` is disabled or has pinned a different key,
//! - its key was revoked locally (removed peer, `revocations`),
//! - the same `key_id` appears in the (cached) directories under different
//!   `master_id`s (conflict: all involved entries lapse, throttled alarm
//!   `directory_conflict`).
//!
//! Several `upstream_community` issuers are evaluated deterministically, sorted
//! by `peer_id`.
//!
//! # Rollback protection
//!
//! The stored version applies only to the same pinned key (`issuer_key_id`); if the
//! peer is removed, the row lapses. A new key therefore starts again at version 1.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, RwLock};

use prost::Message;
use swarmblock_core::crypto::{HybridPublicKey, KeyId};
use swarmblock_core::key_directory::{sign_key_directory, verify_key_directory};
use swarmblock_proto::v1::{KeyDirectory, KeyDirectoryEntry, KeyStatus, Signed};

use super::directory::{DirectoryEntry, KeyDirectory as KeyDirectoryTrait};
use super::hub::CommunityPins;
use super::registry::PeerRegistry;
use crate::clock::Clock;
use crate::error::MasterError;
use crate::state::{MasterState, MasterStore};
use crate::store::{Millis, PeerRole, ReceiveMode, RevocationKind, StoredKeyDirectory};
use crate::util::hex;

#[derive(Debug, Clone)]
struct CachedEntry {
    key: HybridPublicKey,
    key_id: KeyId,
    master_id: String,
    operator_id: Option<String>,
    status: KeyStatus,
    valid_from: Millis,
    valid_until: Millis,
}

#[derive(Debug, Clone)]
struct CachedDirectory {
    version: u64,
    valid_until: Millis,
    entries: Vec<CachedEntry>,
    superseded: HashSet<KeyId>,
}

impl CachedDirectory {
    fn from_proto(d: &KeyDirectory) -> Self {
        let mut superseded = HashSet::new();
        let mut entries = Vec::new();
        for e in &d.entries {
            let Ok(key) = HybridPublicKey::from_bytes(&e.public_key) else {
                continue;
            };
            let status = KeyStatus::try_from(e.status).unwrap_or(KeyStatus::Unspecified);
            if status == KeyStatus::Active {
                for p in &e.previous_key_ids {
                    if let Ok(b) = <[u8; 32]>::try_from(p.as_slice()) {
                        superseded.insert(KeyId::from_bytes(b));
                    }
                }
            }
            entries.push(CachedEntry {
                key_id: key.key_id(),
                key,
                master_id: e.master_id.clone(),
                operator_id: (!e.operator_id.is_empty()).then(|| e.operator_id.clone()),
                status,
                valid_from: e.valid_from_ms,
                valid_until: e.valid_until_ms,
            });
        }
        Self {
            version: d.version,
            valid_until: d.valid_until_ms,
            entries,
            superseded,
        }
    }
}

#[derive(Debug, Default)]
struct CacheInner {
    by_issuer: BTreeMap<String, CachedDirectory>,
    /// `key_id`s that appear in the directories under different `master_id`s.
    conflicted: HashSet<KeyId>,
    /// Locally revoked keys (removed peers).
    revoked: HashSet<KeyId>,
}

impl CacheInner {
    fn recompute_conflicts(&mut self) {
        let mut seen: HashMap<KeyId, &str> = HashMap::new();
        let mut conflicted = HashSet::new();
        for dir in self.by_issuer.values() {
            for e in &dir.entries {
                match seen.get(&e.key_id) {
                    Some(m) if *m != e.master_id => {
                        conflicted.insert(e.key_id);
                    }
                    Some(_) => {}
                    None => {
                        seen.insert(e.key_id, e.master_id.as_str());
                    }
                }
            }
        }
        self.conflicted = conflicted;
    }
}

/// Most recently accepted directories per issuer (in memory, shared with
/// [`CommunityDirectory`]).
#[derive(Debug, Default)]
pub(crate) struct DirectoryCache {
    inner: RwLock<CacheInner>,
}

impl DirectoryCache {
    fn read(&self) -> std::sync::RwLockReadGuard<'_, CacheInner> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, CacheInner> {
        self.inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Sets the directory of the issuer; returns the contradictory
    /// `key_id`s (otherwise empty).
    pub(crate) fn set(&self, issuer: &str, dir: &KeyDirectory) -> Vec<KeyId> {
        let mut inner = self.write();
        inner
            .by_issuer
            .insert(issuer.to_owned(), CachedDirectory::from_proto(dir));
        inner.recompute_conflicts();
        let mut v: Vec<KeyId> = inner.conflicted.iter().copied().collect();
        v.sort_by_key(|k| *k.as_bytes());
        v
    }

    pub(crate) fn remove_missing(&self, keep: &HashSet<String>) {
        let mut inner = self.write();
        inner.by_issuer.retain(|k, _| keep.contains(k));
        inner.recompute_conflicts();
    }

    /// Replaces the set of locally revoked keys.
    pub(crate) fn set_revoked(&self, keys: HashSet<KeyId>) {
        self.write().revoked = keys;
    }

    pub(crate) fn version(&self, issuer: &str) -> u64 {
        self.read().by_issuer.get(issuer).map_or(0, |d| d.version)
    }
}

/// Resolution of origins/hops via the directory of the upstream community master.
pub struct CommunityDirectory {
    registry: Arc<PeerRegistry>,
    cache: Arc<DirectoryCache>,
    pins: Arc<CommunityPins>,
    clock: Arc<dyn Clock>,
    own_master_id: String,
}

impl CommunityDirectory {
    pub(crate) fn new(
        registry: Arc<PeerRegistry>,
        cache: Arc<DirectoryCache>,
        pins: Arc<CommunityPins>,
        clock: Arc<dyn Clock>,
        own_master_id: String,
    ) -> Self {
        Self {
            registry,
            cache,
            pins,
            clock,
            own_master_id,
        }
    }

    /// Local pins take precedence over the directory (see module docs).
    fn locally_acceptable(&self, e: &CachedEntry, inner: &CacheInner) -> bool {
        if e.master_id == self.own_master_id
            || inner.revoked.contains(&e.key_id)
            || inner.conflicted.contains(&e.key_id)
        {
            return false;
        }
        if self
            .registry
            .by_key_id(e.key_id.as_bytes())
            .is_some_and(|p| p.peer_id != e.master_id || !p.enabled)
        {
            return false;
        }
        match self.registry.get(&e.master_id) {
            Some(p) => p.enabled && p.key_id == *e.key_id.as_bytes(),
            None => true,
        }
    }

    /// Finds the active entry; `pred` selects the entry. The issuers are
    /// evaluated sorted by `peer_id` (deterministic, `BTreeMap`).
    fn find(&self, pred: impl Fn(&CachedEntry, &CachedDirectory) -> bool) -> Option<CachedEntry> {
        let now = self.clock.now_millis();
        let inner = self.cache.read();
        for (issuer, dir) in &inner.by_issuer {
            let trusted = self
                .registry
                .get(issuer)
                .is_some_and(|p| p.enabled && p.role == PeerRole::UpstreamCommunity)
                || self.pins.is_issuer(issuer, &self.registry);
            if !trusted || dir.valid_until <= now {
                continue;
            }
            for e in &dir.entries {
                if e.status != KeyStatus::Active
                    || now < e.valid_from
                    || now >= e.valid_until
                    || dir.superseded.contains(&e.key_id)
                    || !pred(e, dir)
                    || !self.locally_acceptable(e, &inner)
                {
                    continue;
                }
                return Some(e.clone());
            }
        }
        None
    }
}

impl KeyDirectoryTrait for CommunityDirectory {
    fn resolve(&self, key_id: &KeyId) -> Option<DirectoryEntry> {
        let e = self.find(|e, _| e.key_id == *key_id)?;
        Some(DirectoryEntry {
            public_key: e.key,
            master_id: e.master_id,
            operator_id: e.operator_id,
        })
    }

    fn operator_of(&self, master_id: &str) -> Option<String> {
        self.find(|e, _| e.master_id == master_id)
            .and_then(|e| e.operator_id)
    }
}

impl<S: MasterStore> MasterState<S> {
    /// Loads the persisted directories of the enabled `upstream_community` peers
    /// into memory (on every reload of the peer table).
    pub(crate) async fn reload_key_directories(&self) -> Result<(), MasterError> {
        let mut keep = HashSet::new();
        for p in self.peers.registry.all() {
            if !(p.enabled && p.role == PeerRole::UpstreamCommunity) {
                continue;
            }
            keep.insert(p.peer_id.clone());
            let Some(stored) = self.store.get_key_directory(&p.peer_id).await? else {
                continue;
            };
            // Row of an earlier key (other pin): do not load.
            if stored.issuer_key_id != p.key_id {
                continue;
            }
            if self.peers.directories.version(&p.peer_id) >= stored.version {
                continue;
            }
            let Ok(signed) = Signed::decode(stored.signed.as_slice()) else {
                continue;
            };
            let Ok(key) = HybridPublicKey::from_bytes(&p.public_key) else {
                continue;
            };
            // Check again (signature against the pinned key); the version bound is in the database
            // itself.
            // The version bound is in the database itself.
            let skew =
                i64::try_from(self.peers.cfg.clock_skew_tolerance.as_millis()).unwrap_or(i64::MAX);
            if let Ok(dir) = verify_key_directory(
                &signed,
                &key,
                stored.version.saturating_sub(1),
                self.now(),
                skew,
            ) {
                if dir.issuer_master_id == p.peer_id {
                    self.peers.directories.set(&p.peer_id, &dir);
                }
            }
        }
        // Small master: the passed-on directory of the pinned community master.
        for (peer_id, pin) in self.peers.pins.all() {
            let enabled = self
                .peers
                .registry
                .get(&peer_id)
                .is_some_and(|p| p.enabled && p.role == PeerRole::Access);
            if !enabled {
                continue;
            }
            keep.insert(pin.master_id.clone());
            let Some(stored) = self.store.get_key_directory(&pin.master_id).await? else {
                continue;
            };
            if stored.issuer_key_id.as_slice() != pin.key.key_id().as_bytes().as_slice()
                || self.peers.directories.version(&pin.master_id) >= stored.version
            {
                continue;
            }
            let Ok(signed) = Signed::decode(stored.signed.as_slice()) else {
                continue;
            };
            let skew =
                i64::try_from(self.peers.cfg.clock_skew_tolerance.as_millis()).unwrap_or(i64::MAX);
            if let Ok(dir) = verify_key_directory(
                &signed,
                &pin.key,
                stored.version.saturating_sub(1),
                self.now(),
                skew,
            ) {
                if dir.issuer_master_id == pin.master_id {
                    self.peers.directories.set(&pin.master_id, &dir);
                }
            }
        }
        self.peers.directories.remove_missing(&keep);
        let revoked = self
            .store
            .list_revocations()
            .await?
            .into_iter()
            .filter(|r| r.kind == RevocationKind::KeyId)
            .filter_map(|r| <[u8; 32]>::try_from(r.value.as_slice()).ok())
            .map(KeyId::from_bytes)
            .collect();
        self.peers.directories.set_revoked(revoked);
        Ok(())
    }

    /// Evaluates an incoming key directory (result label as for decisions:
    /// `directory_applied` or rejection reason).
    pub async fn handle_peer_key_directory(&self, peer_id: &str, signed: Signed) -> &'static str {
        let label = match self.evaluate_key_directory(peer_id, &signed).await {
            Ok(l) | Err(l) => l,
        };
        self.peers.count_decision(peer_id, label);
        label
    }

    async fn evaluate_key_directory(
        &self,
        peer_id: &str,
        signed: &Signed,
    ) -> Result<&'static str, &'static str> {
        let sender = self
            .peers
            .registry
            .get(peer_id)
            .filter(|p| p.enabled)
            .ok_or("peer_removed")?;
        if sender.receive_mode == ReceiveMode::Off {
            return Err("receive_mode_none");
        }
        // Issuer: a directly pinned community peer, or (small master) the community master
        // passed on via the access master and pinned at join.
        let (issuer, key) = match sender.role {
            PeerRole::UpstreamCommunity => (
                peer_id.to_owned(),
                HybridPublicKey::from_bytes(&sender.public_key).map_err(|_| "internal")?,
            ),
            PeerRole::Access => {
                let pin = self.peers.pins.get(peer_id).ok_or("no_pin")?;
                (pin.master_id, pin.key)
            }
            _ => return Err("not_community"),
        };
        if sender.receive_mode != ReceiveMode::Apply {
            return Err("receive_mode_observe");
        }
        let key_id = key.key_id();
        let stored = self
            .store
            .get_key_directory(&issuer)
            .await
            .map_err(|_| "internal")?;
        // The rollback counter applies only to the same pinned key.
        let last = stored
            .as_ref()
            .filter(|s| s.issuer_key_id.as_slice() == key_id.as_bytes().as_slice())
            .map_or(0, |s| s.version);
        let now = self.now();
        let skew =
            i64::try_from(self.peers.cfg.clock_skew_tolerance.as_millis()).unwrap_or(i64::MAX);
        let dir = verify_key_directory(signed, &key, last, now, skew).map_err(|e| {
            use swarmblock_core::key_directory::KeyDirectoryError as E;
            match e {
                E::Stale { .. } => "directory_stale",
                E::Expired => "directory_expired",
                E::NotYetValid => "not_yet_valid",
                _ => "bad_directory",
            }
        })?;
        if dir.issuer_master_id != issuer {
            return Err("wrong_issuer");
        }
        let saved = self
            .store
            .put_key_directory(
                &StoredKeyDirectory {
                    issuer_master_id: issuer.clone(),
                    issuer_key_id: key_id.as_bytes().to_vec(),
                    version: dir.version,
                    valid_until: dir.valid_until_ms,
                    signed: signed.encode_to_vec(),
                },
                now,
            )
            .await
            .map_err(|_| "internal")?;
        if !saved {
            return Err("directory_stale");
        }
        let conflicts = self.peers.directories.set(&issuer, &dir);
        if !conflicts.is_empty() {
            self.peers
                .alarm(
                    self.store.as_ref(),
                    peer_id,
                    "directory_conflict",
                    serde_json::json!({
                        "key_ids": conflicts.iter().map(|k| hex(k.as_bytes())).collect::<Vec<_>>(),
                    }),
                )
                .await;
        }
        self.audit(
            "system",
            "peer.key_directory_accepted",
            Some(peer_id.to_owned()),
            serde_json::json!({ "version": dir.version, "entries": dir.entries.len() }),
        )
        .await;
        Ok("directory_applied")
    }

    /// Issues the directory (only `[community] enabled`): returns the
    /// current (possibly newly issued) signed directory and its version.
    pub async fn ensure_key_directory(&self) -> Result<Option<(u64, Signed)>, MasterError> {
        if !self.peers.community.enabled {
            return Ok(None);
        }
        let now = self.now();
        let validity =
            i64::try_from(self.peers.community.directory_validity.as_millis()).unwrap_or(i64::MAX);
        let valid_until = now.saturating_add(validity);
        let mut entries: BTreeMap<String, KeyDirectoryEntry> = BTreeMap::new();
        for p in self.peers.registry.all() {
            if p.role != PeerRole::DownstreamSubmaster {
                continue;
            }
            let Some(op) = p.operator_id.clone() else {
                continue;
            };
            entries.insert(
                p.peer_id.clone(),
                KeyDirectoryEntry {
                    master_id: p.peer_id.clone(),
                    operator_id: op,
                    public_key: p.public_key.clone(),
                    status: if p.enabled {
                        KeyStatus::Active
                    } else {
                        KeyStatus::Revoked
                    }
                    .into(),
                    valid_from_ms: p.created_at.min(now),
                    valid_until_ms: 0,
                    previous_key_ids: Vec::new(),
                },
            );
        }
        let stored = self.store.get_key_directory(&self.master_id).await?;
        let current = stored.as_ref().and_then(|s| {
            let signed = Signed::decode(s.signed.as_slice()).ok()?;
            let dir = KeyDirectory::decode(signed.payload.as_slice()).ok()?;
            Some((s.version, signed, dir))
        });
        if let Some((version, signed, dir)) = &current {
            let same = dir.entries.len() == entries.len()
                && dir.entries.iter().all(|e| {
                    entries.get(&e.master_id).is_some_and(|n| {
                        n.public_key == e.public_key
                            && n.status == e.status
                            && n.operator_id == e.operator_id
                    })
                });
            if same && dir.valid_until_ms.saturating_sub(now) > validity / 2 {
                return Ok(Some((*version, signed.clone())));
            }
        }
        let version = current.as_ref().map_or(0, |c| c.0) + 1;
        let mut list: Vec<KeyDirectoryEntry> = entries.into_values().collect();
        for e in &mut list {
            e.valid_until_ms = valid_until;
        }
        let dir = KeyDirectory {
            issuer_master_id: self.master_id.clone(),
            version,
            issued_at_ms: now,
            valid_until_ms: valid_until,
            entries: list,
        };
        let signed = sign_key_directory(&self.identity.signing_key, &dir)
            .map_err(|e| MasterError::Invalid(format!("signing key directory failed: {e}")))?;
        let saved = self
            .store
            .put_key_directory(
                &StoredKeyDirectory {
                    issuer_master_id: self.master_id.clone(),
                    issuer_key_id: Vec::new(),
                    version,
                    valid_until,
                    signed: signed.encode_to_vec(),
                },
                now,
            )
            .await?;
        if !saved {
            // Issued in parallel: the stored one applies.
            return Ok(None);
        }
        self.audit(
            "system",
            "community.key_directory_issued",
            None,
            serde_json::json!({ "version": version, "entries": dir.entries.len() }),
        )
        .await;
        Ok(Some((version, signed)))
    }
}
