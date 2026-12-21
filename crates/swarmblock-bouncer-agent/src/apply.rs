//! Der privilegierte Prozess (`swarmblock-bouncer-agent apply-daemon`).
//!
//! Er hält als Einziger die Rechte am Ziel (`/dev/pf` bzw. Firewall-API) und
//! nimmt über die lokale IPC ([`crate::ipc`]) nur typisierte Werte entgegen:
//! die ORIGINAL signierten Snapshots/Deltas (er prüft Signatur, Zone, Version,
//! `valid_until`, Präfixgrenzen inkl. Admin-Ausnahme, Never-Block/Allowlist mit
//! Lücken-Ausschneiden und Obergrenzen selbst, genau wie der Client-Enforcer),
//! Host-Adressen des Remote-Bouncers (nur schützend) und Statusabfragen. Der
//! unprivilegierte Prozess ist reiner Transport.
//!
//! Zusätzlich:
//!
//! * **Never-Block automatisch** ([`crate::protect`]): eigene Interface-IPs,
//!   Default-Gateway, DNS-Resolver, IP-Literal des Remote-Bouncers; bei jedem
//!   Durchlauf neu abgeleitet.
//! * **Ablauf-Markierung** ([`EntryStore`]): Die zuletzt durchgesetzte Menge
//!   samt `expires_at` je Eintrag und `valid_until` der Liste liegt
//!   persistiert im privilegierten Zustandsverzeichnis. Beim Start (und ohne
//!   neue Liste) gleicht der Prozess das Ziel damit ab: abgelaufene und
//!   verwaiste Einträge verschwinden, auch wenn der Remote-Bouncer nicht
//!   erreichbar ist.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use swarmblock_core::blocklist::ListStatus;
use tokio::sync::Mutex;
use tracing::{error, info, warn};

use crate::agent::now_ms;
use crate::backend::exec::Exec;
use crate::backend::{Backend, Report};
use crate::config::AgentConfig;
use crate::engine::{cap_entries, nets, Engine, EngineConfig, Entry, Handled, MsgKind};
use crate::error::{AgentError, Result};
use crate::fsutil::{ensure_owned_private_dir, read_state_file, write_atomic};
use crate::ipc::{
    request, ForwardKind, Handler, ListState, Outcome, Request, Response, StatusInfo,
    MAX_ENDPOINT_ADDRS,
};
use crate::protect::{Deriver, ProtectSources};

/// Obergrenze für `entries.json` (Bytes).
const MAX_STORED_BYTES: u64 = 256 * 1024 * 1024;

/// Zeitlimit für einen Abgleich des Ziels.
const SYNC_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct StoredEntry {
    net: String,
    expires_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
struct StoredSet {
    version: u32,
    valid_until_ms: i64,
    list_version: u64,
    entries: Vec<StoredEntry>,
}

/// Persistierte, zuletzt durchgesetzte Menge mit `expires_at` je Eintrag.
pub struct EntryStore {
    path: PathBuf,
    last: Option<StoredSet>,
}

impl EntryStore {
    /// Speicher unter `<dir>/entries.json`.
    #[must_use]
    pub fn new(dir: &Path) -> Self {
        Self {
            path: dir.join("entries.json"),
            last: None,
        }
    }

    fn read(&self) -> Option<StoredSet> {
        match read_state_file(&self.path, MAX_STORED_BYTES) {
            Ok(Some(b)) => match serde_json::from_slice::<StoredSet>(&b) {
                Ok(s) if s.version == 1 => Some(s),
                _ => {
                    warn!(
                        "{} is unreadable; ignoring the persisted entries",
                        self.path.display()
                    );
                    None
                }
            },
            Ok(None) => None,
            Err(e) => {
                warn!("cannot read {}: {e}", self.path.display());
                None
            }
        }
    }

    /// Die persistierte Menge, soweit die Liste noch gültig ist
    /// (`valid_until`) und die Einträge nicht abgelaufen sind.
    #[must_use]
    pub fn load_valid(&self, now_ms: i64) -> Vec<(IpNet, i64)> {
        let Some(s) = self.read() else {
            return Vec::new();
        };
        if s.valid_until_ms <= now_ms {
            return Vec::new();
        }
        s.entries
            .iter()
            .filter(|e| e.expires_ms > now_ms)
            .filter_map(|e| {
                e.net
                    .parse::<IpNet>()
                    .ok()
                    .map(|n| (swarmblock_core::net::normalize_net(n), e.expires_ms))
            })
            .collect()
    }

    /// Persistiert die durchgesetzte Menge (nur bei Änderung).
    pub fn save(
        &mut self,
        valid_until_ms: i64,
        list_version: u64,
        entries: &[Entry],
    ) -> Result<()> {
        let set = StoredSet {
            version: 1,
            valid_until_ms,
            list_version,
            entries: entries
                .iter()
                .map(|e| StoredEntry {
                    net: e.net.to_string(),
                    expires_ms: e.expires_ms,
                })
                .collect(),
        };
        if self.last.as_ref() == Some(&set) {
            return Ok(());
        }
        let data = serde_json::to_vec(&set)
            .map_err(|e| AgentError::Config(format!("cannot encode the entry state: {e}")))?;
        write_atomic(&self.path, &data, 0o600)?;
        self.last = Some(set);
        Ok(())
    }
}

/// Ergebnis eines Abgleichs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reconciled {
    /// Zustand der Liste.
    pub status: ListStatus,
    /// Das Ziel wurde aus der persistierten Menge abgeglichen (keine Liste im
    /// Speicher).
    pub from_persisted: bool,
    /// Dry-Run war wirksam.
    pub dry: bool,
    /// Bericht des Backends.
    pub report: Report,
    /// Wegen der Obergrenze verdrängte Einträge.
    pub evicted: usize,
}

struct Inner {
    engine: Engine,
    backend: Arc<dyn Backend>,
    dry_run: bool,
    protect: ProtectSources,
    deriver: Deriver,
    store: EntryStore,
    last_sync_ok_ms: i64,
    sync_failing: bool,
    entries: u64,
    evicted: u64,
}

/// Kern des privilegierten Prozesses.
pub struct ApplyCore {
    inner: Mutex<Inner>,
    exec: Arc<dyn Exec>,
}

fn list_state(s: ListStatus) -> ListState {
    match s {
        ListStatus::Empty => ListState::Empty,
        ListStatus::Valid => ListState::Valid,
        ListStatus::Expired => ListState::Expired,
    }
}

impl ApplyCore {
    /// Neuer Kern: liest Master-Schlüssel und Rollback-Zähler, bereitet
    /// `apply_state_dir` vor und leitet die Schutzmenge das erste Mal ab.
    pub async fn new(
        cfg: &AgentConfig,
        backend: Arc<dyn Backend>,
        exec: Arc<dyn Exec>,
        protect: ProtectSources,
    ) -> Result<Self> {
        let dir = cfg.apply_state_dir.clone().ok_or_else(|| {
            AgentError::Config("apply_state_dir is required for the privileged process".into())
        })?;
        ensure_owned_private_dir(&dir)?;
        let engine = Engine::new(EngineConfig {
            zone_id: cfg.zone_id.clone(),
            master_key: crate::agent::load_master_key(cfg)?,
            allowlist: cfg.allowlist_nets()?,
            never_block: cfg.never_block_nets()?,
            max_parts: cfg.limits.max_parts,
            max_wide_blocks: cfg.limits.max_wide_blocks,
            version_file: Some(dir.join("version")),
            reset_rollback_state: cfg.reset_rollback_state,
        })?;
        let core = Self {
            inner: Mutex::new(Inner {
                engine,
                backend,
                dry_run: cfg.dry_run,
                protect,
                deriver: Deriver::new(),
                store: EntryStore::new(&dir),
                last_sync_ok_ms: 0,
                sync_failing: false,
                entries: 0,
                evicted: 0,
            }),
            exec,
        };
        core.refresh_protection().await;
        Ok(core)
    }

    /// Leitet die Schutzmenge neu ab.
    pub async fn refresh_protection(&self) {
        // Der Zustand der Ableitung (letzter erfolgreicher Stand je Quelle)
        // bleibt unter dem Lock; die Quellen sind schnell bzw. zeitbegrenzt.
        let mut g = self.inner.lock().await;
        let src = g.protect.clone();
        let derived = g.deriver.derive(&src, self.exec.as_ref()).await;
        g.engine.set_derived_protected(&derived);
    }

    /// Die aktuell abgeleitete Schutzmenge nicht zurückgeben, nur Status.
    pub async fn status(&self, now_ms: i64) -> StatusInfo {
        let g = self.inner.lock().await;
        Self::status_of(&g, now_ms)
    }

    fn status_of(g: &Inner, now_ms: i64) -> StatusInfo {
        StatusInfo {
            current_version: g.engine.current_version().unwrap_or(0),
            persisted_version: g.engine.persisted_version(),
            list_state: list_state(g.engine.status(now_ms)) as i32,
            entries: g.entries,
            last_sync_ok_ms: g.last_sync_ok_ms,
            sync_failing: g.sync_failing,
            evicted: g.evicted,
            dry_run: g.dry_run,
            list_valid_until_ms: g.engine.valid_until_ms().unwrap_or(0),
            protect_derive_failures: g.deriver.failures(),
        }
    }

    /// Gleicht das Ziel ab.
    ///
    /// * Gültige Liste: Sollmenge der Liste (Obergrenze, Never-Block,
    ///   Lücken-Ausschneiden), danach persistiert.
    /// * Abgelaufene Liste: leer (alle eigenen Einträge werden entfernt).
    /// * Keine Liste im Speicher (Start, noch kein Abruf): die persistierte
    ///   Menge, soweit `valid_until` und `expires_at` es zulassen; alles
    ///   andere im Ziel gilt als verwaist und wird entfernt.
    pub async fn reconcile(&self, now_ms: i64) -> Result<Reconciled> {
        let mut g = self.inner.lock().await;
        let view = g.engine.desired(now_ms);
        let mut evicted = 0usize;
        let mut from_persisted = false;
        let entries: Vec<Entry> = match view.status {
            ListStatus::Valid => {
                if view.cut > 0 || view.rejected > 0 || view.wide_rejected > 0 {
                    warn!(
                        "{} entries cut around protected addresses, {} rejected (parts budget), {} rejected (wide blocks)",
                        view.cut, view.rejected, view.wide_rejected
                    );
                }
                let capped = cap_entries(&view.entries, g.backend.max_entries());
                evicted = view.entries.len() - capped.len();
                if evicted > 0 {
                    error!(
                        "ALARM: target limit of {} reached, {evicted} entries evicted (lowest score first)",
                        g.backend.max_entries()
                    );
                }
                capped
            }
            ListStatus::Expired => {
                warn!(
                    "blocklist valid_until expired: the desired set is empty, removing our entries"
                );
                Vec::new()
            }
            ListStatus::Empty => {
                from_persisted = true;
                // Die persistierte Menge ist nicht vertrauenswürdiger als eine
                // Liste: Präfixgrenzen, Never-Block, `max_wide_blocks` und die
                // Obergrenze des Ziels gelten erneut.
                let vetted = g.engine.vet_persisted(g.store.load_valid(now_ms));
                let capped = cap_entries(&vetted, g.backend.max_entries());
                evicted = vetted.len() - capped.len();
                capped
            }
        };
        let want: BTreeSet<IpNet> = nets(&entries);
        let dry = g.dry_run;
        let backend = g.backend.clone();
        let fut = async {
            if dry {
                backend.sync_dry(&want).await
            } else {
                backend.sync(&want).await
            }
        };
        let result = tokio::time::timeout(SYNC_TIMEOUT, fut).await;
        let report = match result {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                g.sync_failing = true;
                return Err(AgentError::Network(format!(
                    "{} sync failed: {e}",
                    backend.kind()
                )));
            }
            Err(_) => {
                g.sync_failing = true;
                return Err(AgentError::Network("sync timed out".into()));
            }
        };
        g.sync_failing = false;
        g.last_sync_ok_ms = now_ms;
        g.entries = report.total as u64;
        g.evicted = evicted as u64;
        if dry && !report.would_block.is_empty() {
            info!(
                "dry-run: would block {} entries (nothing was written)",
                report.would_block.len()
            );
        }
        if report.added + report.removed > 0 {
            info!(
                "{}: +{} -{} (now {})",
                backend.kind(),
                report.added,
                report.removed,
                report.total
            );
        }
        if view.status == ListStatus::Valid {
            let (vu, ver) = (
                g.engine.valid_until_ms().unwrap_or(0),
                g.engine.current_version().unwrap_or(0),
            );
            if let Err(e) = g.store.save(vu, ver, &entries) {
                warn!("cannot persist the applied entries: {e}");
            }
        }
        Ok(Reconciled {
            status: view.status,
            from_persisted,
            dry,
            report,
            evicted,
        })
    }

    /// Ein Durchlauf der Hintergrundschleife: Schutzmenge neu ableiten,
    /// abgleichen (entfernt auch abgelaufene Einträge ohne neue Liste).
    pub async fn tick(&self, now_ms: i64) -> Result<Reconciled> {
        self.refresh_protection().await;
        self.reconcile(now_ms).await
    }

    async fn forward(&self, f: crate::ipc::Forward, now_ms: i64) -> Response {
        let kind = match ForwardKind::try_from(f.kind) {
            Ok(ForwardKind::Snapshot) => MsgKind::Snapshot,
            Ok(ForwardKind::Delta) => MsgKind::Delta,
            _ => return Response::simple(Outcome::Invalid, "unknown message kind"),
        };
        let Some(signed) = f.signed.filter(|s| !s.payload.is_empty()) else {
            return Response::simple(Outcome::Invalid, "missing signed message");
        };
        let handled = self.inner.lock().await.engine.handle(kind, &signed, now_ms);
        let mut resp = match handled {
            Handled::Applied(_) => {
                if let Err(e) = self.reconcile(now_ms).await {
                    error!("sync after an accepted list failed: {e}");
                }
                Response::simple(Outcome::Applied, "")
            }
            Handled::NeedSnapshot => Response::simple(Outcome::NeedSnapshot, "delta does not fit"),
            Handled::Rejected {
                kind,
                reason,
                detail,
            } => {
                warn!("rejected message ({kind:?}, {reason}): {detail}");
                Response::simple(Outcome::Rejected, reason)
            }
        };
        resp.status = Some(self.status(now_ms).await);
        resp
    }

    async fn endpoints(&self, e: crate::ipc::Endpoints, now_ms: i64) -> Response {
        if e.addrs.len() > MAX_ENDPOINT_ADDRS {
            return Response::simple(Outcome::Invalid, "too many endpoint addresses");
        }
        let mut nets = Vec::with_capacity(e.addrs.len());
        for a in &e.addrs {
            let ip = match a.len() {
                4 => <[u8; 4]>::try_from(a.as_slice()).ok().map(IpAddr::from),
                16 => <[u8; 16]>::try_from(a.as_slice()).ok().map(IpAddr::from),
                _ => None,
            };
            let Some(ip) = ip else {
                return Response::simple(Outcome::Invalid, "endpoint address has a wrong size");
            };
            nets.push(IpNet::from(swarmblock_core::net::normalize_ip(ip)));
        }
        self.inner.lock().await.engine.set_resolved_protected(&nets);
        let mut resp = Response::simple(Outcome::Ok, "");
        resp.status = Some(self.status(now_ms).await);
        resp
    }

    /// Verarbeitet eine Anfrage.
    pub async fn handle_request(&self, req: Request, now_ms: i64) -> Response {
        match req.body {
            Some(request::Body::Forward(f)) => self.forward(f, now_ms).await,
            Some(request::Body::Endpoints(e)) => self.endpoints(e, now_ms).await,
            Some(request::Body::Status(_)) => {
                let mut resp = Response::simple(Outcome::Ok, "");
                resp.status = Some(self.status(now_ms).await);
                resp
            }
            None => Response::simple(Outcome::Invalid, "empty request"),
        }
    }
}

/// IPC-Handler des privilegierten Prozesses.
pub struct ApplyHandler(pub Arc<ApplyCore>);

impl Handler for ApplyHandler {
    async fn handle(&self, req: Request) -> Response {
        self.0.handle_request(req, now_ms()).await
    }
}

/// Läuft bis `shutdown` fertig ist: bindet die IPC, gleicht beim Start ab und
/// danach im Intervall `interval_secs` (entfernt auch abgelaufene Einträge
/// ohne neue Liste).
pub async fn run_apply_daemon(
    cfg: AgentConfig,
    backend: Arc<dyn Backend>,
    exec: Arc<dyn Exec>,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    // Das IP-Literal des Remote-Bouncers steht bereits in der Schutzmenge der
    // Konfiguration (`never_block_nets`); aufgelöste Adressen meldet der
    // unprivilegierte Prozess über die IPC.
    let protect = ProtectSources::system(Vec::new());
    let core = Arc::new(ApplyCore::new(&cfg, backend, exec, protect).await?);
    let limits = crate::ipc::Limits {
        max_frame_bytes: cfg.ipc.max_frame_bytes,
        io_timeout: Duration::from_secs(cfg.ipc.io_timeout_secs),
        idle_timeout: Duration::from_secs(cfg.ipc.io_timeout_secs.max(60)),
    };
    // Start: Abgleich mit der persistierten Menge (verwaiste und abgelaufene
    // Einträge entfernen), bevor die erste Liste eintrifft.
    if let Err(e) = core.reconcile(now_ms()).await {
        error!("initial sync failed: {e}");
    }
    let handler = Arc::new(ApplyHandler(core.clone()));
    #[cfg(unix)]
    let server = {
        let uid = cfg.ipc.peer_uid.ok_or_else(|| {
            AgentError::Config("ipc.peer_uid is required for apply-daemon".into())
        })?;
        if rustix::process::geteuid().as_raw() == uid {
            warn!("the privileged process runs as ipc.peer_uid: there is no privilege separation");
        }
        crate::ipc::UnixServer::bind(
            &cfg.ipc.socket_path,
            crate::ipc::PeerPolicy {
                uid,
                gid: cfg.ipc.peer_gid,
            },
            limits,
            crate::ipc::MAX_IPC_CONNECTIONS,
        )?
    };
    info!(
        "apply-daemon listening on {} (zone {})",
        cfg.ipc.socket_path.display(),
        cfg.zone_id
    );
    #[cfg(unix)]
    let serving = server.run(handler);
    #[cfg(windows)]
    let serving = {
        let name = cfg.ipc.socket_path.to_string_lossy().into_owned();
        async move {
            if let Err(e) = crate::ipc::windows::serve(&name, handler, limits).await {
                error!("ipc server ended: {e}");
            }
        }
    };
    let interval = Duration::from_secs(cfg.interval_secs);
    let ticker = {
        let core = core.clone();
        async move {
            loop {
                tokio::time::sleep(interval).await;
                if let Err(e) = core.tick(now_ms()).await {
                    error!("sync failed: {e}");
                }
            }
        }
    };
    tokio::pin!(shutdown);
    tokio::select! {
        () = &mut shutdown => {}
        () = serving => {}
        () = ticker => {}
    }
    #[cfg(unix)]
    let _ = std::fs::remove_file(&cfg.ipc.socket_path);
    info!("apply-daemon stopped");
    Ok(())
}
