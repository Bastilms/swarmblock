//! In-Memory-Backend für Tests.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use ipnet::IpNet;

use super::{unix_now_ms, Desired, Enforcer, Present};
use crate::error::{ClientError, Result};

#[derive(Debug, Default)]
struct MockState {
    entries: BTreeMap<IpNet, i64>,
    calls: Vec<String>,
    fail: bool,
}

/// Mock-Enforcer; Klone teilen den Zustand (zum Inspizieren in Tests).
#[derive(Debug, Clone, Default)]
pub struct MockEnforcer {
    state: Arc<Mutex<MockState>>,
}

impl MockEnforcer {
    /// Neuer, leerer Mock.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, MockState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Aktuelle Einträge (Netz → Ablauf ms).
    #[must_use]
    pub fn entries(&self) -> BTreeMap<IpNet, i64> {
        self.lock().entries.clone()
    }

    /// Protokollierte Aufrufe.
    #[must_use]
    pub fn calls(&self) -> Vec<String> {
        self.lock().calls.clone()
    }

    /// Lässt alle folgenden Aufrufe fehlschlagen.
    pub fn set_failing(&self, fail: bool) {
        self.lock().fail = fail;
    }

    /// Trägt direkt einen Eintrag ein (simuliert früheren Bestand).
    pub fn preload(&self, net: IpNet, expires_at_ms: i64) {
        self.lock().entries.insert(net, expires_at_ms);
    }

    fn check(st: &MockState) -> Result<()> {
        if st.fail {
            Err(ClientError::Backend("mock failure".into()))
        } else {
            Ok(())
        }
    }
}

impl Enforcer for MockEnforcer {
    fn name(&self) -> &'static str {
        "mock"
    }

    async fn sync(&self, desired: &[Desired]) -> Result<()> {
        let mut st = self.lock();
        st.calls.push(format!("sync({})", desired.len()));
        Self::check(&st)?;
        st.entries = desired.iter().copied().collect();
        Ok(())
    }

    async fn add_temporary(&self, net: IpNet, ttl: Duration) -> Result<()> {
        let mut st = self.lock();
        st.calls.push(format!("add_temporary({net})"));
        Self::check(&st)?;
        let ttl_ms = i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX);
        st.entries.insert(net, unix_now_ms().saturating_add(ttl_ms));
        Ok(())
    }

    async fn remove(&self, net: IpNet) -> Result<()> {
        let mut st = self.lock();
        st.calls.push(format!("remove({net})"));
        Self::check(&st)?;
        st.entries.remove(&net);
        Ok(())
    }

    async fn list(&self) -> Result<Vec<Present>> {
        let st = self.lock();
        Self::check(&st)?;
        Ok(st.entries.iter().map(|(n, e)| (*n, Some(*e))).collect())
    }

    async fn flush_owned(&self) -> Result<()> {
        let mut st = self.lock();
        st.calls.push("flush_owned".into());
        Self::check(&st)?;
        st.entries.clear();
        Ok(())
    }
}
