//! The privileged process (`swarmblock-bouncer-agent apply-daemon`).
//!
//! It alone holds the rights to the target (`/dev/pf` or the firewall API) and
//! accepts only typed values via the local IPC ([`crate::ipc`]):
//! the ORIGINAL signed snapshots/deltas (it checks signature, zone, version,
//! `valid_until`, prefix limits incl. admin exception, never-block/allowlist with
//! cutting out gaps and caps itself, exactly like the client enforcer),
//! host addresses of the remote bouncer (protecting only) and status queries. The
//! unprivileged process is pure transport.
//!
//! Additionally:
//!
//! * **Never-block automatic** ([`crate::protect`]): own interface IPs,
//!   default gateway, DNS resolvers, IP literal of the remote bouncer; re-derived
//!   on every run.
//! * **Expiry marking** ([`EntryStore`]): the last enforced set
//!   with `expires_at` per entry is stored in the privileged state directory. At startup
//!   (and without a new list) the process reconciles the target with it: expired and
//!   orphaned entries disappear, even if the remote bouncer is not
//!   reachable. Each entry ends at its own `expires_at`, also after `valid_until` of
//!   the list has passed (ADR-0025).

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
use crate::fsutil::read_state_file;
use crate::ipc::{
    request, ForwardKind, Handler, ListState, Outcome, Request, Response, StatusInfo,
    MAX_ENDPOINT_ADDRS,
};
use crate::protect::{Deriver, ProtectSources};
use swarmblock_core::fsutil::{ensure_private_dir, write_atomic};

/// Upper limit for `entries.json` (bytes).
const MAX_STORED_BYTES: u64 = 256 * 1024 * 1024;

/// Time limit for a reconciliation of the target.
const SYNC_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct StoredEntry {
    net: String,
    expires_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
struct StoredSet {
    version: u32,
    list_version: u64,
    /// Wall clock of the save; `0` in files of the older format.
    #[serde(default)]
    saved_at_ms: i64,
    entries: Vec<StoredEntry>,
}

/// Persisted, last enforced set with `expires_at` per entry.
pub struct EntryStore {
    path: PathBuf,
    last: Option<StoredSet>,
}

impl EntryStore {
    /// Storage under `<dir>/entries.json`.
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

    /// The persisted entries that have not expired (`valid_until` of the list does not
    /// count, ADR-0025). `None` while the clock is behind the time of the save (no NTP after
    /// boot): the entries are held until the clock has caught up, so they cannot outlive their
    /// expiry by the clock error; the file keeps them.
    #[must_use]
    pub fn load_valid(&self, now_ms: i64) -> Option<Vec<(IpNet, i64)>> {
        let Some(s) = self.read() else {
            return Some(Vec::new());
        };
        if now_ms < s.saved_at_ms {
            warn!("the clock is behind the last save of the entries; holding them until it has caught up");
            return None;
        }
        Some(
            s.entries
                .iter()
                .filter(|e| e.expires_ms > now_ms)
                .filter_map(|e| {
                    e.net
                        .parse::<IpNet>()
                        .ok()
                        .map(|n| (swarmblock_core::net::normalize_net(n), e.expires_ms))
                })
                .collect(),
        )
    }

    /// Persists the enforced set (only on change of the list version or the entries).
    pub fn save(&mut self, list_version: u64, entries: &[Entry], now_ms: i64) -> Result<()> {
        let set = StoredSet {
            version: 1,
            list_version,
            saved_at_ms: now_ms,
            entries: entries
                .iter()
                .map(|e| StoredEntry {
                    net: e.net.to_string(),
                    expires_ms: e.expires_ms,
                })
                .collect(),
        };
        if self
            .last
            .as_ref()
            .is_some_and(|l| l.list_version == set.list_version && l.entries == set.entries)
        {
            return Ok(());
        }
        let data = serde_json::to_vec(&set)
            .map_err(|e| AgentError::Config(format!("cannot encode the entry state: {e}")))?;
        write_atomic(&self.path, &data, 0o600)?;
        self.last = Some(set);
        Ok(())
    }
}

/// Result of a reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reconciled {
    /// State of the list.
    pub status: ListStatus,
    /// The target was reconciled from the persisted set (no list in
    /// memory).
    pub from_persisted: bool,
    /// Dry run was effective.
    pub dry: bool,
    /// Report of the backend.
    pub report: Report,
    /// Entries evicted because of the cap.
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

/// Core of the privileged process.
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
    /// New core: reads master key and rollback counter, prepares
    /// `apply_state_dir` and derives the protection set for the first time.
    pub async fn new(
        cfg: &AgentConfig,
        backend: Arc<dyn Backend>,
        exec: Arc<dyn Exec>,
        protect: ProtectSources,
    ) -> Result<Self> {
        let dir = cfg.apply_state_dir.clone().ok_or_else(|| {
            AgentError::Config("apply_state_dir is required for the privileged process".into())
        })?;
        ensure_private_dir(&dir)?;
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

    /// Derives the protection set anew.
    pub async fn refresh_protection(&self) {
        // The state of the derivation (last successful state per source)
        // remains under the lock; the sources are fast or time-limited.
        let mut g = self.inner.lock().await;
        let src = g.protect.clone();
        let derived = g.deriver.derive(&src, self.exec.as_ref()).await;
        g.engine.set_derived_protected(&derived);
    }

    /// Does not return the currently derived protection set, only status.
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

    /// Reconciles the target.
    ///
    /// * Valid list: target set of the list (cap, never-block,
    ///   cutting out gaps), then persisted.
    /// * Expired list: the entries of the last valid list, each until its own
    ///   `expires_at` (ADR-0025); not persisted again.
    /// * No list in memory (start, no retrieval yet): the persisted set, as far as
    ///   `expires_at` allows; everything else in the target counts as orphaned and
    ///   is removed.
    pub async fn reconcile(&self, now_ms: i64) -> Result<Reconciled> {
        let mut g = self.inner.lock().await;
        let view = g.engine.desired(now_ms);
        let evicted: usize;
        let mut from_persisted = false;
        let entries: Vec<Entry> = match view.status {
            ListStatus::Valid | ListStatus::Expired => {
                if view.status == ListStatus::Expired {
                    warn!("blocklist valid_until expired: keeping the entries of the last valid list until their own expiry");
                }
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
            ListStatus::Empty => {
                from_persisted = true;
                // The persisted set is not more trustworthy than a list:
                // prefix limits, never-block, `max_wide_blocks` and the cap of the
                // target apply again.
                // Held while the clock is behind the save: the target is unknown, so nothing is
                // synced (an empty sync would remove what is already in place).
                let Some(persisted) = g.store.load_valid(now_ms) else {
                    return Ok(Reconciled {
                        status: view.status,
                        from_persisted,
                        dry: g.dry_run,
                        report: Report::default(),
                        evicted: 0,
                    });
                };
                let vetted = g.engine.vet_persisted(persisted);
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
            let ver = g.engine.current_version().unwrap_or(0);
            if let Err(e) = g.store.save(ver, &entries, now_ms) {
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

    /// One pass of the background loop: derive the protection set anew,
    /// reconcile (also removes expired entries without a new list).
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

    /// Processes a request.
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

/// IPC handler of the privileged process.
pub struct ApplyHandler(pub Arc<ApplyCore>);

impl Handler for ApplyHandler {
    async fn handle(&self, req: Request) -> Response {
        self.0.handle_request(req, now_ms()).await
    }
}

/// Runs until `shutdown` is complete: binds the IPC, reconciles at startup and
/// afterwards at the interval `interval_secs` (also removes expired entries
/// without a new list).
pub async fn run_apply_daemon(
    cfg: AgentConfig,
    backend: Arc<dyn Backend>,
    exec: Arc<dyn Exec>,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    // The IP literal of the remote bouncer is already in the protection set of the
    // configuration (`never_block_nets`); the resolved addresses are reported by the
    // unprivileged process via the IPC.
    let protect = ProtectSources::system(Vec::new());
    let core = Arc::new(ApplyCore::new(&cfg, backend, exec, protect).await?);
    let limits = crate::ipc::Limits {
        max_frame_bytes: cfg.ipc.max_frame_bytes,
        io_timeout: Duration::from_secs(cfg.ipc.io_timeout_secs),
        idle_timeout: Duration::from_secs(cfg.ipc.io_timeout_secs.max(60)),
    };
    // Start: reconcile with the persisted set (remove orphaned and expired
    // entries) before the first list arrives.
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
