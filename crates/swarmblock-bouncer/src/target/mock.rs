//! Mock target for tests.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ipnet::IpNet;

use super::{parse_entry, Applied, Target};
use crate::error::TargetError;

/// Target that keeps its entries in memory.
#[derive(Debug, Clone)]
pub struct MockTarget {
    name: String,
    max: usize,
    entries: Arc<Mutex<BTreeSet<IpNet>>>,
    fail: Arc<AtomicBool>,
    applies: Arc<AtomicUsize>,
}

impl MockTarget {
    /// New, empty target.
    #[must_use]
    pub fn new(name: &str, max_entries: usize) -> Self {
        Self {
            name: name.to_owned(),
            max: max_entries,
            entries: Arc::default(),
            fail: Arc::default(),
            applies: Arc::default(),
        }
    }

    /// Sets existing entries (text).
    ///
    /// # Panics
    /// On invalid text or a poisoned mutex (tests only).
    #[allow(clippy::unwrap_used, clippy::expect_used)]
    pub fn preload(&self, items: &[&str]) {
        let mut g = self.entries.lock().unwrap();
        for i in items {
            g.insert(parse_entry(i).expect("valid entry"));
        }
    }

    /// Current entries.
    #[must_use]
    pub fn entries(&self) -> BTreeSet<IpNet> {
        self.entries.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Makes all calls fail.
    pub fn set_failing(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }

    /// Number of `apply` calls.
    #[must_use]
    pub fn apply_calls(&self) -> usize {
        self.applies.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl Target for MockTarget {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "mock"
    }

    fn max_entries(&self) -> usize {
        self.max
    }

    async fn list(&self) -> Result<BTreeSet<IpNet>, TargetError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(TargetError::Transport("mock failure".into()));
        }
        Ok(self.entries())
    }

    async fn apply(&self, add: &[IpNet], remove: &[IpNet]) -> Result<Applied, TargetError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(TargetError::Transport("mock failure".into()));
        }
        self.applies.fetch_add(1, Ordering::SeqCst);
        let mut g = self
            .entries
            .lock()
            .map_err(|_| TargetError::Api("poisoned".into()))?;
        for r in remove {
            g.remove(r);
        }
        g.extend(add.iter().copied());
        Ok(Applied::all(add, remove))
    }
}
