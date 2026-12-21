//! Registry aktiver Verbindungen/Streams pro `(zone, client_id)` (TECH_STACK
//! 2.3: bei Suspend/Widerruf werden laufende Streams aktiv beendet).
//!
//! Jeder Stream registriert sich und haelt den [`SessionGuard`]; er wartet in
//! [`SessionGuard::terminated`] auf das Abbruchsignal. [`SessionRegistry::terminate`]
//! signalisiert alle Streams eines Teilnehmers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::watch;

type Key = (String, String);

#[derive(Default)]
struct Inner {
    next_id: u64,
    sessions: HashMap<Key, Vec<Entry>>,
}

/// Eintrag der Registry. `stream` markiert langlebige Subscribe-Streams (nur diese
/// zaehlen gegen die Stream-Obergrenzen).
struct Entry {
    id: u64,
    stream: bool,
    tx: watch::Sender<bool>,
}

/// Ein Stream darf nicht registriert werden: globale Obergrenze erreicht.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooManyStreams;

/// Zentrale Registry (billig klonbar).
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
    /// Leere Registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // Vergiftetes Lock: Zustand ist trotzdem konsistent nutzbar (nur Map-Operationen).
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Registriert einen Stream. Der Guard meldet sich beim Drop wieder ab.
    #[must_use]
    pub fn register(&self, zone_id: &str, client_id: &str) -> SessionGuard {
        let mut inner = self.lock();
        self.insert(&mut inner, zone_id, client_id, false)
    }

    /// Registriert einen Subscribe-Stream unter Obergrenzen: Hat der Teilnehmer bereits
    /// `max_per_client` Streams, werden die aeltesten beendet; sind insgesamt
    /// `max_total` Streams aktiv (nach dieser Verdraengung), schlaegt die Registrierung
    /// fehl und nichts wird beendet.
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

    /// Signalisiert allen Streams des Teilnehmers den Abbruch und entfernt sie
    /// aus der Registry. Liefert die Anzahl beendeter Streams.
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

    /// Anzahl aktiver Streams eines Teilnehmers.
    #[must_use]
    pub fn active(&self, zone_id: &str, client_id: &str) -> usize {
        self.lock()
            .sessions
            .get(&(zone_id.to_owned(), client_id.to_owned()))
            .map_or(0, Vec::len)
    }

    /// Anzahl aktiver Streams insgesamt.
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

/// Registrierung eines Streams.
pub struct SessionGuard {
    registry: SessionRegistry,
    key: Key,
    id: u64,
    rx: watch::Receiver<bool>,
}

impl SessionGuard {
    /// Wurde der Stream per `terminate` beendet?
    #[must_use]
    pub fn is_terminated(&self) -> bool {
        *self.rx.borrow()
    }

    /// Wartet, bis der Stream beendet werden soll (cancel-safe).
    pub async fn terminated(&mut self) {
        // `Err` heisst: Sender weg (Registry entfernt den Eintrag) -> ebenfalls beenden.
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
        let push = reg.register("z", "a"); // zaehlt nicht gegen die Stream-Grenze
        let s1 = reg.register_stream("z", "a", 2, 3).unwrap();
        let s2 = reg.register_stream("z", "a", 2, 3).unwrap();
        let s3 = reg.register_stream("z", "a", 2, 3).unwrap();
        assert!(s1.is_terminated(), "oldest stream is ended");
        assert!(!s2.is_terminated() && !s3.is_terminated() && !push.is_terminated());
        let b = reg.register_stream("z", "b", 2, 3).unwrap();
        // 3 Streams aktiv (s2, s3, b): ein weiterer fremder Stream passt nicht.
        assert_eq!(
            reg.register_stream("z", "c", 2, 3).err(),
            Some(TooManyStreams)
        );
        // Verdraengung des eigenen aeltesten Streams bleibt bei voller Gesamtzahl moeglich.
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
