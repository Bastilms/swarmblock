//! Public HTTPS listener of the portal (TECH_STACK 5.11): TLS 1.3, `X25519MLKEM768`
//! preferred with classic fallback (the only place with fallback), server certificate
//! of the public Web PKI from files (reload on change), own router instance,
//! separate from admin API and data path.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use swarmblock_core::tls::{portal_server_config, ReloadableChainCert};
use tokio::net::TcpListener;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::ServerConfig;

use super::{ip_key, PortalState};
use crate::api::{serve_tls_http, AdminListenerOptions, ListenerHooks, ListenerLimits};
use crate::error::MasterError;
use crate::store::AccessStore;
use crate::util::read_regular_file;

type Stamp = (SystemTime, u64, SystemTime, u64);

/// Largest accepted certificate or key file (PEM). A chain of a few
/// certificates and a PKCS#8 key are far below that.
const MAX_PEM_FILE_BYTES: u64 = 1024 * 1024;

/// Server certificate and key of the portal from files, with reload on change.
pub struct PortalCertFiles {
    cert_file: PathBuf,
    key_file: PathBuf,
    chain: Arc<ReloadableChainCert>,
    stamp: Mutex<Stamp>,
}

impl std::fmt::Debug for PortalCertFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortalCertFiles").finish_non_exhaustive()
    }
}

fn stamp_of(cert: &Path, key: &Path) -> Result<Stamp, std::io::Error> {
    let (c, k) = (std::fs::metadata(cert)?, std::fs::metadata(key)?);
    Ok((c.modified()?, c.len(), k.modified()?, k.len()))
}

/// Reads chain (PEM, leaf first) and PKCS#8 key (PEM). The key must not be
/// readable for "others" (group rights are allowed, e.g. `ssl-cert`).
fn read_pair(cert: &Path, key: &Path) -> Result<(Vec<Vec<u8>>, Vec<u8>), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(key)
            .map_err(|e| format!("key_file: {e}"))?
            .permissions()
            .mode();
        if mode & 0o007 != 0 {
            return Err("key_file must not be accessible by others".into());
        }
    }
    // Never blocking and only regular files (see `read_regular_file`).
    let cert_pem =
        read_regular_file(cert, MAX_PEM_FILE_BYTES).map_err(|e| format!("cert_file: {e}"))?;
    let key_pem =
        read_regular_file(key, MAX_PEM_FILE_BYTES).map_err(|e| format!("key_file: {e}"))?;
    let chain: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(&cert_pem)
        .map(|c| c.map(|c| c.as_ref().to_vec()))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("cert_file: {e}"))?;
    if chain.is_empty() {
        return Err("cert_file contains no certificate".into());
    }
    let key = match PrivateKeyDer::from_pem_slice(&key_pem).map_err(|e| format!("key_file: {e}"))? {
        PrivateKeyDer::Pkcs8(k) => k.secret_pkcs8_der().to_vec(),
        _ => {
            return Err(
                "key_file must be a PKCS#8 key (BEGIN PRIVATE KEY); convert with `openssl pkcs8 -topk8 -nocrypt`"
                    .into(),
            )
        }
    };
    Ok((chain, key))
}

impl PortalCertFiles {
    /// Loads certificate and key; an error (missing file, wrong format,
    /// key does not match the certificate) is a startup error.
    pub fn load(cert_file: &Path, key_file: &Path) -> Result<Arc<Self>, MasterError> {
        let bad = |m: String| MasterError::Invalid(format!("access.portal tls: {m}"));
        let stamp = stamp_of(cert_file, key_file).map_err(|e| bad(e.to_string()))?;
        let (chain, key) = read_pair(cert_file, key_file).map_err(bad)?;
        let chain = ReloadableChainCert::new(&chain, &key)
            .map_err(|_| bad("certificate and key do not match".into()))?;
        Ok(Arc::new(Self {
            cert_file: cert_file.to_owned(),
            key_file: key_file.to_owned(),
            chain,
            stamp: Mutex::new(stamp),
        }))
    }

    /// TLS configuration; new handshakes use the new certificate after a reload.
    pub fn tls_config(&self) -> Result<Arc<ServerConfig>, MasterError> {
        portal_server_config(self.chain.clone())
            .map_err(|e| MasterError::Invalid(format!("access.portal tls: {e}")))
    }

    /// Leaf certificate (DER) of the current chain.
    #[must_use]
    pub fn leaf_der(&self) -> Vec<u8> {
        self.chain.leaf_der()
    }

    /// Reloads if certificate or key have changed. An error (half-written
    /// file, not matching) keeps the previous chain; the next
    /// run tries again. `true` on a successful reload.
    pub fn reload_if_changed(&self) -> bool {
        let Ok(now) = stamp_of(&self.cert_file, &self.key_file) else {
            tracing::warn!("portal: certificate files are not readable; keeping the old chain");
            return false;
        };
        if *self.stamp.lock().unwrap_or_else(PoisonError::into_inner) == now {
            return false;
        }
        let loaded = read_pair(&self.cert_file, &self.key_file)
            .and_then(|(chain, key)| self.chain.replace(&chain, &key).map_err(|e| e.to_string()));
        match loaded {
            Ok(()) => {
                *self.stamp.lock().unwrap_or_else(PoisonError::into_inner) = now;
                tracing::info!("portal: server certificate reloaded");
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "portal: new certificate is not usable; keeping the old one");
                false
            }
        }
    }
}

struct PortalHooks {
    state: Arc<PortalState>,
    certs: Arc<PortalCertFiles>,
    max_per_ip: usize,
    /// A maintenance run is still in progress (no overlapping runs).
    busy: Arc<AtomicBool>,
    /// Start of the running one and last warning about a too-long maintenance run.
    watch: Mutex<MaintenanceWatch>,
}

#[derive(Default)]
struct MaintenanceWatch {
    started: Option<Instant>,
    last_warned: Option<Instant>,
}

/// From this runtime on, a maintenance run counts as hanging (warning, at most once each
/// `STUCK_WARN_EVERY`).
const STUCK_AFTER: Duration = Duration::from_secs(60);
const STUCK_WARN_EVERY: Duration = Duration::from_secs(60);

/// Releases `busy` on drop (also on a panic of the maintenance task).
struct BusyGuard(Arc<AtomicBool>);

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Maintenance of the portal: reload certificate and throwaway file (blocking file access
/// in the blocking pool), clean up sessions and limiters, delete expired sign-in links.
async fn maintenance(state: Arc<PortalState>, certs: Arc<PortalCertFiles>) {
    let now = state.master.now();
    let st = state.clone();
    let joined = tokio::task::spawn_blocking(move || {
        certs.reload_if_changed();
        st.disposable.reload_if_changed();
        st.sessions.prune(now);
        st.limits.cleanup();
    })
    .await;
    if joined.is_err() {
        tracing::warn!("portal: maintenance task failed");
    }
    if let Err(e) = state.master.store.prune_portal_links(now).await {
        tracing::warn!(error = %e, "portal: pruning sign-in links failed");
    }
    state.oidc.sweep(now);
    state.oidc_refresh().await;
}

#[async_trait::async_trait]
impl ListenerHooks for PortalHooks {
    fn admit(&self, peer: IpAddr) -> Option<(IpAddr, usize)> {
        // Public: every source may connect. Behind a trusted proxy all
        // clients share the proxy address, where only the total limit applies.
        if self.state.trusted_proxies.iter().any(|n| n.contains(&peer)) {
            Some((peer, self.state.cfg.max_connections))
        } else {
            Some((ip_key(peer), self.max_per_ip))
        }
    }

    async fn tick(&self) {
        // Maintenance runs in its own task: the accept loop never waits for
        // file accesses or the database. A still-running run is not overlapped.
        if self.busy.swap(true, Ordering::AcqRel) {
            let now = Instant::now();
            let mut w = self.watch.lock().unwrap_or_else(PoisonError::into_inner);
            let running = w.started.map(|s| now.saturating_duration_since(s));
            if running.is_some_and(|r| r >= STUCK_AFTER)
                && w.last_warned
                    .is_none_or(|l| now.saturating_duration_since(l) >= STUCK_WARN_EVERY)
            {
                w.last_warned = Some(now);
                drop(w);
                tracing::warn!(
                    running_secs = running.map_or(0, |r| r.as_secs()),
                    "portal: maintenance run is stuck; certificate, session and link upkeep is paused"
                );
                crate::metrics::portal_alarm("maintenance_stuck");
            }
            return;
        }
        self.watch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .started = Some(Instant::now());
        let guard = BusyGuard(self.busy.clone());
        let (state, certs) = (self.state.clone(), self.certs.clone());
        tokio::spawn(async move {
            let _guard = guard;
            maintenance(state, certs).await;
        });
    }
}

/// Binds the portal listener.
pub async fn bind_portal(addr: SocketAddr) -> Result<TcpListener, MasterError> {
    Ok(TcpListener::bind(addr).await?)
}

/// Runs the portal on `listener` until `shutdown` has completed.
pub async fn serve_portal(
    listener: TcpListener,
    state: Arc<PortalState>,
    certs: Arc<PortalCertFiles>,
    handshake_timeout: Duration,
    shutdown: impl Future<Output = ()>,
) -> Result<(), MasterError> {
    let opts = AdminListenerOptions {
        handshake_timeout,
        max_connections_per_ip: state.cfg.max_connections_per_ip,
        ..AdminListenerOptions::default()
    };
    serve_portal_with(listener, state, certs, opts, shutdown).await
}

/// As [`serve_portal`] with adjustable connection timeouts and limits.
pub async fn serve_portal_with(
    listener: TcpListener,
    state: Arc<PortalState>,
    certs: Arc<PortalCertFiles>,
    opts: AdminListenerOptions,
    shutdown: impl Future<Output = ()>,
) -> Result<(), MasterError> {
    let tls = certs.tls_config()?;
    // Discovery of the OIDC providers before the first login. An error is not a startup error: the
    // provider then remains unavailable until an attempt succeeds (maintenance).
    state.oidc_refresh().await;
    let app = super::http::router(state.clone());
    let limits = ListenerLimits {
        name: "portal",
        max_connections: state.cfg.max_connections,
        tick_interval: state.cfg.reload_interval,
    };
    let hooks = PortalHooks {
        state,
        certs,
        max_per_ip: opts.max_connections_per_ip,
        busy: Arc::new(AtomicBool::new(false)),
        watch: Mutex::new(MaintenanceWatch::default()),
    };
    serve_tls_http(listener, app, tls, opts, limits, &hooks, shutdown).await
}
