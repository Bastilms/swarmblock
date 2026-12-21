//! Laden und Neuladen des signierten Szenario-Pakets.
//!
//! Der Daemon lädt das Paket beim Start ([`read_package`] +
//! [`accept_package`]) und danach bei jedem `SIGHUP` sowie bei jeder Änderung
//! der Paketdatei ([`ScenarioReloader`]). Ein neues Paket wird genau wie beim
//! Start geprüft (Größe, Key-ID, hybride Signatur, Inhalt, Rollback-Schutz
//! gegen die persistierte Version). Schlägt etwas fehl, bleibt das bisherige
//! Szenario-Set aktiv (`error`-Log, [`DaemonStatus::scenario_reload_failures`]).
//! Bei Erfolg wird zuerst die persistierte Version angehoben und dann das Set
//! an die Erkennung übergeben, die den Detektor atomar austauscht
//! ([`crate::detect::Detector::replace_scenarios`]): laufende Zähler-Buckets
//! bleiben für Szenarien mit gleichem Namen erhalten, die entfernter Szenarien
//! werden verworfen.
//!
//! Dateiänderungen werden über das Verzeichnis der Paketdatei überwacht (damit
//! auch ein atomares `rename` erkannt wird) und gedrosselt: Ereignisse eines
//! Schreibvorgangs werden [`DEBOUNCE`] lang gebündelt. Ein Paket mit
//! unverändertem Inhalt wird übersprungen.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use notify::{RecursiveMode, Watcher};
use swarmblock_core::crypto::HybridPublicKey;
use swarmblock_scenario::{load_signed_scenarios, ScenarioError, ScenarioSet, MAX_PACKAGE_BYTES};
use tokio::io::AsyncReadExt;
use tokio::signal::unix::{signal, Signal, SignalKind};
use tokio::sync::{mpsc, watch};
use tracing::{debug, error, info, warn};

use crate::daemon::DaemonStatus;
use crate::error::{ClientError, Result};
use crate::state::{PinnedItem, Store};

/// Bündelungszeit für Dateiereignisse und aufeinanderfolgende Auslöser.
pub const DEBOUNCE: Duration = Duration::from_secs(1);

/// Liest die Paketdatei (höchstens [`MAX_PACKAGE_BYTES`]).
pub async fn read_package(path: &Path) -> Result<Vec<u8>> {
    let cannot = |e: &dyn std::fmt::Display| {
        ClientError::Config(format!(
            "cannot read scenario package {}: {e}",
            path.display()
        ))
    };
    let limit = u64::try_from(MAX_PACKAGE_BYTES).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    tokio::fs::File::open(path)
        .await
        .map_err(|e| cannot(&e))?
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .await
        .map_err(|e| cannot(&e))?;
    if buf.len() > MAX_PACKAGE_BYTES {
        return Err(ScenarioError::TooLarge {
            size: buf.len(),
            max: MAX_PACKAGE_BYTES,
        }
        .into());
    }
    Ok(buf)
}

/// Prüft das Paket gegen den gepinnten Master-Schlüssel und die persistierte
/// Version (Rollback-Schutz) und hebt bei Erfolg die persistierte Version an.
pub async fn accept_package(
    bytes: &[u8],
    master_key: &HybridPublicKey,
    store: &Store,
) -> Result<ScenarioSet> {
    let min_version = store
        .get_pinned(PinnedItem::ScenarioVersion)
        .await?
        .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
        .map_or(0, u64::from_be_bytes);
    let set = load_signed_scenarios(bytes, master_key, min_version)?;
    store
        .set_pinned(PinnedItem::ScenarioVersion, &set.version.to_be_bytes())
        .await?;
    Ok(set)
}

/// Lädt das Paket bei `SIGHUP` und Dateiänderungen neu und übergibt neue Sets
/// an die Erkennung.
pub struct ScenarioReloader {
    /// Pfad der Paketdatei.
    pub path: PathBuf,
    /// Gepinnter Master-Schlüssel.
    pub master_key: HybridPublicKey,
    /// Zustand (persistierte Version).
    pub store: Arc<Store>,
    /// Zähler.
    pub status: Arc<DaemonStatus>,
    /// Kanal zur Erkennung.
    pub tx: mpsc::Sender<ScenarioSet>,
    /// Bündelungszeit (Standard [`DEBOUNCE`]).
    pub debounce: Duration,
}

async fn hangup(sig: &mut Option<Signal>) {
    match sig {
        Some(s) => {
            s.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

async fn wait_stop(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|s| *s).await;
}

impl ScenarioReloader {
    /// Läuft bis `stop`. `loaded` ist der Hash des beim Start geladenen Pakets.
    pub async fn run(self, loaded: blake3::Hash, mut stop: watch::Receiver<bool>) {
        let mut last = loaded;
        let (file_tx, mut file_rx) = mpsc::channel::<()>(1);
        let _watcher = self.start_watcher(file_tx);
        let mut hup = signal(SignalKind::hangup())
            .map_err(|e| warn!(error = %e, "cannot install SIGHUP handler"))
            .ok();
        loop {
            tokio::select! {
                () = wait_stop(&mut stop) => return,
                () = hangup(&mut hup) => info!("SIGHUP received, reloading scenarios"),
                _ = file_rx.recv() => debug!("scenario package directory changed"),
            }
            tokio::select! {
                () = wait_stop(&mut stop) => return,
                () = tokio::time::sleep(self.debounce) => {}
            }
            while file_rx.try_recv().is_ok() {}
            last = self.reload_once(last).await;
        }
    }

    /// Ein Reload-Versuch; liefert den Hash des aktiven Pakets.
    pub async fn reload_once(&self, last: blake3::Hash) -> blake3::Hash {
        let bytes = match read_package(&self.path).await {
            Ok(b) => b,
            Err(e) => {
                self.fail(&e);
                return last;
            }
        };
        let hash = blake3::hash(&bytes);
        if hash == last {
            debug!("scenario package unchanged, nothing to reload");
            return last;
        }
        match accept_package(&bytes, &self.master_key, &self.store).await {
            Ok(set) => {
                let (version, count) = (set.version, set.scenarios.len());
                if self.tx.send(set).await.is_err() {
                    return last;
                }
                self.status.record_scenario_reload();
                info!("reloaded {count} scenarios (version {version})");
                hash
            }
            Err(e) => {
                self.fail(&e);
                last
            }
        }
    }

    fn fail(&self, e: &ClientError) {
        self.status.record_scenario_reload_failure();
        error!("scenario reload rejected, keeping the current scenarios: {e}");
    }

    fn start_watcher(&self, tx: mpsc::Sender<()>) -> Option<notify::RecommendedWatcher> {
        let dir = match self.path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let name = self.path.file_name()?.to_owned();
        let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            if let Ok(ev) = res {
                if ev
                    .paths
                    .iter()
                    .any(|p| p.file_name() == Some(name.as_os_str()))
                {
                    let _ = tx.try_send(());
                }
            }
        })
        .map_err(|e| warn!(error = %e, "cannot create scenario file watcher; only SIGHUP reloads"))
        .ok()?;
        watcher
            .watch(&dir, RecursiveMode::NonRecursive)
            .map_err(
                |e| warn!(error = %e, "cannot watch the scenario directory; only SIGHUP reloads"),
            )
            .ok()?;
        Some(watcher)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{sign_package, TempDir, SSHD_TOML};
    use swarmblock_core::crypto::HybridKeyPair;

    fn versioned(version: u64) -> String {
        SSHD_TOML.replace("version = 1", &format!("version = {version}"))
    }

    struct Fx {
        dir: TempDir,
        key: HybridKeyPair,
        store: Arc<Store>,
        status: Arc<DaemonStatus>,
        reloader: ScenarioReloader,
        rx: mpsc::Receiver<ScenarioSet>,
    }

    async fn fx(initial_version: u64) -> (Fx, blake3::Hash) {
        let dir = TempDir::new();
        let key = HybridKeyPair::generate().unwrap();
        let path = dir.path().join("scenarios.pkg");
        let bytes = sign_package(&key, &versioned(initial_version));
        std::fs::write(&path, &bytes).unwrap();
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        accept_package(&bytes, key.public_key(), &store)
            .await
            .unwrap();
        let status = Arc::new(DaemonStatus::default());
        let (tx, rx) = mpsc::channel(4);
        let reloader = ScenarioReloader {
            path,
            master_key: key.public_key().clone(),
            store: store.clone(),
            status: status.clone(),
            tx,
            debounce: Duration::from_millis(50),
        };
        (
            Fx {
                dir,
                key,
                store,
                status,
                reloader,
                rx,
            },
            blake3::hash(&bytes),
        )
    }

    async fn pinned(store: &Store) -> u64 {
        let b = store.get_pinned(PinnedItem::ScenarioVersion).await.unwrap();
        u64::from_be_bytes(b.unwrap().try_into().unwrap())
    }

    #[tokio::test]
    async fn newer_version_is_applied_and_pinned() {
        let (mut f, h0) = fx(5).await;
        let new = sign_package(&f.key, &versioned(6));
        std::fs::write(&f.reloader.path, &new).unwrap();
        let h1 = f.reloader.reload_once(h0).await;
        assert_eq!(h1, blake3::hash(&new));
        assert_eq!(f.rx.try_recv().unwrap().version, 6);
        assert_eq!(pinned(&f.store).await, 6);
        assert_eq!(f.status.scenario_reloads(), 1);
        assert_eq!(f.status.scenario_reload_failures(), 0);
    }

    #[tokio::test]
    async fn older_version_is_rejected_and_old_set_stays() {
        let (mut f, h0) = fx(5).await;
        std::fs::write(&f.reloader.path, sign_package(&f.key, &versioned(4))).unwrap();
        assert_eq!(f.reloader.reload_once(h0).await, h0);
        assert!(f.rx.try_recv().is_err());
        assert_eq!(pinned(&f.store).await, 5);
        assert_eq!(f.status.scenario_reload_failures(), 1);
        assert_eq!(f.status.scenario_reloads(), 0);
    }

    #[tokio::test]
    async fn broken_signature_keeps_old_set() {
        let (mut f, h0) = fx(5).await;
        let other = HybridKeyPair::generate().unwrap();
        // Fremder Schlüssel.
        std::fs::write(&f.reloader.path, sign_package(&other, &versioned(9))).unwrap();
        assert_eq!(f.reloader.reload_once(h0).await, h0);
        // Veränderter Payload.
        let mut bytes = sign_package(&f.key, &versioned(9));
        let n = bytes.len();
        bytes[n / 2] ^= 0xff;
        std::fs::write(&f.reloader.path, &bytes).unwrap();
        assert_eq!(f.reloader.reload_once(h0).await, h0);
        // Datei fehlt.
        std::fs::remove_file(&f.reloader.path).unwrap();
        assert_eq!(f.reloader.reload_once(h0).await, h0);
        assert!(f.rx.try_recv().is_err());
        assert_eq!(pinned(&f.store).await, 5);
        assert_eq!(f.status.scenario_reload_failures(), 3);
    }

    #[tokio::test]
    async fn unchanged_package_is_skipped() {
        let (mut f, h0) = fx(5).await;
        assert_eq!(f.reloader.reload_once(h0).await, h0);
        assert!(f.rx.try_recv().is_err());
        assert_eq!(f.status.scenario_reloads(), 0);
        assert_eq!(f.status.scenario_reload_failures(), 0);
    }

    #[tokio::test]
    async fn file_change_triggers_reload() {
        let (mut f, h0) = fx(5).await;
        let (stop_tx, stop_rx) = watch::channel(false);
        let dir_path = f.dir.path().to_path_buf();
        let key_bytes = sign_package(&f.key, &versioned(7));
        let task = tokio::spawn(f.reloader.run(h0, stop_rx));
        tokio::time::sleep(Duration::from_millis(300)).await;
        // Atomar ersetzen (Temp-Datei + rename), wie empfohlen.
        let tmp = dir_path.join("scenarios.pkg.new");
        std::fs::write(&tmp, key_bytes).unwrap();
        std::fs::rename(&tmp, dir_path.join("scenarios.pkg")).unwrap();
        let set = tokio::time::timeout(Duration::from_secs(10), f.rx.recv())
            .await
            .expect("reload within 10s")
            .unwrap();
        assert_eq!(set.version, 7);
        stop_tx.send_replace(true);
        task.await.unwrap();
        assert_eq!(f.status.scenario_reloads(), 1);
    }
}
