//! Mock-Backend für Tests.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ipnet::IpNet;

use super::{parse_entry, Applied, Backend};
use crate::error::BackendError;

/// Backend, das seine Einträge im Speicher hält.
#[derive(Debug, Clone)]
pub struct MockBackend {
    max: usize,
    entries: Arc<Mutex<BTreeSet<IpNet>>>,
    fail: Arc<AtomicBool>,
    applies: Arc<AtomicUsize>,
}

impl MockBackend {
    /// Neues, leeres Backend.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max: max_entries,
            entries: Arc::default(),
            fail: Arc::default(),
            applies: Arc::default(),
        }
    }

    /// Setzt vorhandene Einträge (Text).
    ///
    /// # Panics
    /// Bei ungültigem Text oder vergiftetem Mutex (nur Tests).
    #[allow(clippy::unwrap_used, clippy::expect_used)]
    pub fn preload(&self, items: &[&str]) {
        let mut g = self.entries.lock().unwrap();
        for i in items {
            g.insert(parse_entry(i).expect("valid entry"));
        }
    }

    /// Aktuelle Einträge.
    #[must_use]
    pub fn entries(&self) -> BTreeSet<IpNet> {
        self.entries.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Lässt alle Aufrufe fehlschlagen.
    pub fn set_failing(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }

    /// Zahl der `apply`-Aufrufe.
    #[must_use]
    pub fn apply_calls(&self) -> usize {
        self.applies.load(Ordering::SeqCst)
    }

    fn check(&self) -> Result<(), BackendError> {
        if self.fail.load(Ordering::SeqCst) {
            Err(BackendError::Exec {
                program: "mock".into(),
                detail: "mock failure".into(),
            })
        } else {
            Ok(())
        }
    }
}

#[async_trait]
impl Backend for MockBackend {
    fn kind(&self) -> &'static str {
        "mock"
    }

    fn max_entries(&self) -> usize {
        self.max
    }

    async fn list(&self) -> Result<BTreeSet<IpNet>, BackendError> {
        self.check()?;
        Ok(self.entries())
    }

    async fn apply(&self, add: &[IpNet], remove: &[IpNet]) -> Result<Applied, BackendError> {
        self.check()?;
        self.applies.fetch_add(1, Ordering::SeqCst);
        let mut g = self.entries.lock().map_err(|_| BackendError::Exec {
            program: "mock".into(),
            detail: "poisoned".into(),
        })?;
        for r in remove {
            g.remove(r);
        }
        g.extend(add.iter().copied());
        Ok(Applied {
            added: add.len(),
            removed: remove.len(),
        })
    }
}
