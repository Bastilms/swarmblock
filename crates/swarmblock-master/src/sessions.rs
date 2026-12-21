//! Registry of active connections/streams per `(zone, client_id)` (TECH_STACK
//! 2.3: on suspend/revocation, running streams are actively ended).
//!
//! Each stream registers itself and holds the [`SessionGuard`]; it waits in
//! [`SessionGuard::terminated`] for the abort signal. [`SessionRegistry::terminate`]
//! signals all streams of a participant.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::watch;

type Key = (String, String);

#[derive(Default)]
struct Inner {
    next_id: u64,
    sessions: HashMap<Key, Vec<Entry>>,
}

/// Entry of the registry. `stream` marks long-lived subscribe streams (only these
/// count against the stream caps).
struct Entry {
    id: u64,
    stream: bool,
    tx: watch::Sender<bool>,
}

/// A stream may not be registered: the global cap is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooManyStreams;

/// Central registry (cheap to clone).
#[derive(Clone, Default)]
pub struct SessionRegistry {
    inner: Arc<Mutex<Inner>>,
}

impl std::fmt::Debug for SessionRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionRegistry")
            .field("sessions", &self.active_total())
            .finish()
    }
}

impl SessionRegistry {
    /// Empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // Poisoned lock: the state can still be used consistently (map operations only).
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Registers a stream. The guard deregisters itself on drop.
    #[must_use]
    pub fn register(&self, zone_id: &str, client_id: &str) -> SessionGuard {
        let mut inner = self.lock();
        self.insert(&mut inner, zone_id, client_id, false)
    }

    /// Registers a subscribe stream under caps: if the participant already has
    /// `max_per_client` streams, the oldest are ended; if `max_total` streams are
    /// active in total (after this displacement), the registration fails
    /// and nothing is ended.
    pub fn register_stream(
        &self,
        zone_id: &str,
        client_id: &str,
        max_per_client: usize,
        max_total: usize,
    ) -> Result<SessionGuard, TooManyStreams> {
        let mut inner = self.lock();
        let key = (zone_id.to_owned(), client_id.to_owned());
        let own: usize = inner
            .sessions
            .get(&key)
            .map_or(0, |l| l.iter().filter(|e| e.stream).count());
        let evict = (own + 1).saturating_sub(max_per_client.max(1)).min(own);
        let total: usize = inner
            .sessions
            .values()
            .map(|l| l.iter().filter(|e| e.stream).count())
            .sum();
        if total - evict + 1 > max_total {
            return Err(TooManyStreams);
        }
        if evict > 0 {
            if let Some(list) = inner.sessions.get_mut(&key) {
                let mut left = evict;
                list.retain(|e| {
                    if left > 0 && e.stream {
                        left -= 1;
                        e.tx.send_replace(true);
                        false
                    } else {
                        true
                    }
                });
            }
        }
        Ok(self.insert(&mut inner, zone_id, client_id, true))
    }

    fn insert(
        &self,
        inner: &mut Inner,
        zone_id: &str,
        client_id: &str,
        stream: bool,
    ) -> SessionGuard {
        let (tx, rx) = watch::channel(false);
        let id = inner.next_id;
        inner.next_id += 1;
        inner
            .sessions
            .entry((zone_id.to_owned(), client_id.to_owned()))
            .or_default()
            .push(Entry { id, stream, tx });
        SessionGuard {
            registry: self.clone(),
            key: (zone_id.to_owned(), client_id.to_owned()),
            id,
            rx,
        }
    }

    /// Signals the abort to all streams of the participant and removes them
    /// from the registry. Returns the number of ended streams.
    pub fn terminate(&self, zone_id: &str, client_id: &str) -> usize {
        let removed = self
            .lock()
            .sessions
            .remove(&(zone_id.to_owned(), client_id.to_owned()))
            .unwrap_or_default();
        for e in &removed {
            e.tx.send_replace(true);
        }
        removed.len()
    }

    /// Number of active streams of a participant.
    #[must_use]
    pub fn active(&self, zone_id: &str, client_id: &str) -> usize {
        self.lock()
            .sessions
            .get(&(zone_id.to_owned(), client_id.to_owned()))
            .map_or(0, Vec::len)
    }

    /// Number of active streams in total.
    #[must_use]
    pub fn active_total(&self) -> usize {
        self.lock().sessions.values().map(Vec::len).sum()
    }

    fn unregister(&self, key: &Key, id: u64) {
        let mut inner = self.lock();
        if let Some(list) = inner.sessions.get_mut(key) {
            list.retain(|e| e.id != id);
            if list.is_empty() {
                inner.sessions.remove(key);
            }
        }
    }
}

/// Registration of a stream.
pub struct SessionGuard {
    registry: SessionRegistry,
    key: Key,
    id: u64,
    rx: watch::Receiver<bool>,
}

impl SessionGuard {
    /// Was the stream ended via `terminate`?
    #[must_use]
    pub fn is_terminated(&self) -> bool {
        *self.rx.borrow()
    }

    /// Waits until the stream should be ended (cancel-safe).
    pub async fn terminated(&mut self) {
        // `Err` means: sender gone (registry removed the entry) -> also end.
        let _ = self.rx.wait_for(|t| *t).await;
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.registry.unregister(&self.key, self.id);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn terminate_signals_all_streams_of_client_only() {
        let reg = SessionRegistry::new();
        let mut a1 = reg.register("z", "a");
        let mut a2 = reg.register("z", "a");
        let b = reg.register("z", "b");
        let other_zone = reg.register("y", "a");
        assert_eq!(reg.active("z", "a"), 2);
        assert_eq!(reg.active_total(), 4);

        assert_eq!(reg.terminate("z", "a"), 2);
        tokio::time::timeout(Duration::from_secs(1), a1.terminated())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), a2.terminated())
            .await
            .unwrap();
        assert!(a1.is_terminated());
        assert!(!b.is_terminated());
        assert!(!other_zone.is_terminated());
        assert_eq!(reg.active("z", "a"), 0);
        assert_eq!(reg.active_total(), 2);
    }

    #[tokio::test]
    async fn stream_limits_evict_oldest_and_cap_total() {
        let reg = SessionRegistry::new();
        let push = reg.register("z", "a"); // does not count against the stream cap
        let s1 = reg.register_stream("z", "a", 2, 3).unwrap();
        let s2 = reg.register_stream("z", "a", 2, 3).unwrap();
        let s3 = reg.register_stream("z", "a", 2, 3).unwrap();
        assert!(s1.is_terminated(), "oldest stream is ended");
        assert!(!s2.is_terminated() && !s3.is_terminated() && !push.is_terminated());
        let b = reg.register_stream("z", "b", 2, 3).unwrap();
        // 3 streams active (s2, s3, b): another foreign stream does not fit.
        assert_eq!(
            reg.register_stream("z", "c", 2, 3).err(),
            Some(TooManyStreams)
        );
        // Displacing the own oldest stream remains possible when the total is full.
        let _b2 = reg.register_stream("z", "b", 1, 3).unwrap();
        assert!(b.is_terminated());
        assert!(!s2.is_terminated());
    }

    #[tokio::test]
    async fn waiting_stream_is_woken() {
        let reg = SessionRegistry::new();
        let mut g = reg.register("z", "c");
        let task = tokio::spawn(async move {
            g.terminated().await;
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!task.is_finished());
        assert_eq!(reg.terminate("z", "c"), 1);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn drop_unregisters_and_terminate_unknown_is_zero() {
        let reg = SessionRegistry::new();
        assert_eq!(reg.terminate("z", "c"), 0);
        let g = reg.register("z", "c");
        assert_eq!(reg.active("z", "c"), 1);
        drop(g);
        assert_eq!(reg.active("z", "c"), 0);
        assert_eq!(reg.active_total(), 0);
    }

    #[tokio::test]
    async fn new_registration_after_terminate_is_not_terminated() {
        let reg = SessionRegistry::new();
        let old = reg.register("z", "c");
        reg.terminate("z", "c");
        let fresh = reg.register("z", "c");
        assert!(old.is_terminated());
        assert!(!fresh.is_terminated());
        drop(old);
        assert_eq!(reg.active("z", "c"), 1);
    }
}
