//! Oeffentlicher HTTPS-Listener des Portals (TECH_STACK 5.11): TLS 1.3, `X25519MLKEM768`
//! bevorzugt mit klassischem Fallback (die einzige Stelle mit Fallback), Serverzertifikat
//! der oeffentlichen Web-PKI aus Dateien (Neuladen bei Aenderung), eigene Router-Instanz,
//! getrennt von Admin-API und Datenpfad.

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

/// Groesste akzeptierte Zertifikats- oder Schluesseldatei (PEM). Eine Kette aus einigen
/// Zertifikaten und ein PKCS#8-Schluessel sind weit darunter.
const MAX_PEM_FILE_BYTES: u64 = 1024 * 1024;

/// Serverzertifikat und Schluessel des Portals aus Dateien, mit Neuladen bei Aenderung.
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

/// Liest Kette (PEM, Leaf zuerst) und PKCS#8-Schluessel (PEM). Der Schluessel darf fuer
/// "Andere" nicht lesbar sein (Gruppenrechte sind erlaubt, etwa `ssl-cert`).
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
    // Nie blockierend und nur regulaere Dateien (siehe `read_regular_file`).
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
    /// Laedt Zertifikat und Schluessel; ein Fehler (fehlende Datei, falsches Format,
    /// Schluessel passt nicht zum Zertifikat) ist ein Startfehler.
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

    /// TLS-Konfiguration; neue Handshakes nutzen nach einem Neuladen das neue Zertifikat.
    pub fn tls_config(&self) -> Result<Arc<ServerConfig>, MasterError> {
        portal_server_config(self.chain.clone())
            .map_err(|e| MasterError::Invalid(format!("access.portal tls: {e}")))
    }

    /// Leaf-Zertifikat (DER) der aktuellen Kette.
    #[must_use]
    pub fn leaf_der(&self) -> Vec<u8> {
        self.chain.leaf_der()
    }

    /// Laedt neu, wenn sich Zertifikat oder Schluessel geaendert haben. Ein Fehler (halb
    /// geschriebene Datei, passt nicht zusammen) behaelt die bisherige Kette; der naechste
    /// Lauf versucht es erneut. `true` bei einem erfolgreichen Neuladen.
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
    /// Ein Wartungslauf ist noch im Gang (keine ueberlappenden Laeufe).
    busy: Arc<AtomicBool>,
    /// Beginn des laufenden und letzte Warnung ueber einen zu langen Wartungslauf.
    watch: Mutex<MaintenanceWatch>,
}

#[derive(Default)]
struct MaintenanceWatch {
    started: Option<Instant>,
    last_warned: Option<Instant>,
}

/// Ab dieser Laufzeit gilt ein Wartungslauf als haengend (Warnung, hoechstens einmal je
/// `STUCK_WARN_EVERY`).
const STUCK_AFTER: Duration = Duration::from_secs(60);
const STUCK_WARN_EVERY: Duration = Duration::from_secs(60);

/// Gibt `busy` beim Drop frei (auch bei einer Panik des Wartungstasks).
struct BusyGuard(Arc<AtomicBool>);

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Wartung des Portals: Zertifikats- und Wegwerf-Datei neu laden (blockierender Dateizugriff
/// im Blocking-Pool), Sessions und Limiter aufraeumen, abgelaufene Anmelde-Links loeschen.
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
        // Oeffentlich: jede Quelle darf verbinden. Hinter einem vertrauten Proxy teilen sich
        // alle Clients die Proxy-Adresse, dort gilt nur die Gesamtgrenze.
        if self.state.trusted_proxies.iter().any(|n| n.contains(&peer)) {
            Some((peer, self.state.cfg.max_connections))
        } else {
            Some((ip_key(peer), self.max_per_ip))
        }
    }

    async fn tick(&self) {
        // Die Wartung laeuft in einem eigenen Task: die Annahmeschleife wartet nie auf
        // Dateizugriffe oder die Datenbank. Ein noch laufender Lauf wird nicht ueberlagert.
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

/// Bindet den Portal-Listener.
pub async fn bind_portal(addr: SocketAddr) -> Result<TcpListener, MasterError> {
    Ok(TcpListener::bind(addr).await?)
}

/// Betreibt das Portal auf `listener`, bis `shutdown` fertig ist.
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

/// Wie [`serve_portal`] mit einstellbaren Verbindungs-Timeouts und -Grenzen.
pub async fn serve_portal_with(
    listener: TcpListener,
    state: Arc<PortalState>,
    certs: Arc<PortalCertFiles>,
    opts: AdminListenerOptions,
    shutdown: impl Future<Output = ()>,
) -> Result<(), MasterError> {
    let tls = certs.tls_config()?;
    // Discovery der OIDC-Anbieter vor dem ersten Login. Ein Fehler ist kein Startfehler: der
    // Anbieter bleibt dann nicht verfuegbar, bis ein Versuch gelingt (Wartung).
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
