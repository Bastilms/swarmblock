//! Unprivilegierter Client-Daemon: Quellen, Erkennung, Outbox, Verbindung
//! zum Master und Weitergabe an den Enforcer.
//!
//! # Ablauf
//!
//! * Quellen (Dateien, journald, Syslog) -> `Detector` -> Signale in die
//!   Outbox (`state::Store`, überlebt Neustarts). Sofortsperren gehen per IPC
//!   an den Enforcer und werden mit `record_local_block` protokolliert.
//! * Netzwerkschleife: Verbindung per `transport::connect` (mTLS, Kanalbindung
//!   gegen den gepinnten Master-Schlüssel), Wiederverbindung mit
//!   exponentiellem Backoff und Jitter. Pro Verbindung laufen Push (Outbox ->
//!   signierter `SignalBatch`), Subscribe (Master-Nachrichten unverändert an
//!   den Enforcer) und Heartbeat nebeneinander.
//! * Zustellung: Jeder Outbox-Abschnitt erhält beim ersten Sendeversuch eine
//!   `batch_id`, die in der Outbox gespeichert wird; Wiederholungen senden
//!   genau diese Zeilen unter derselben ID. Antwortet der Master mit
//!   `AlreadyExists` (Replay), gilt der Abschnitt als zugestellt. Bei
//!   `InvalidArgument` (Poison-Pill-Schutz) werden nur die Zeilen dieses
//!   Abschnitts verworfen, mit `warn`-Log und Zähler
//!   (`DaemonStatus::dropped_invalid_signals`).
//! * Zertifikatserneuerung: Sinkt die Restlaufzeit des Client-Zertifikats unter den
//!   konfigurierten Bruchteil der Gesamtlaufzeit (Standard 1/3, mit Jitter), erzeugt
//!   der Daemon einen neuen Ed25519-TLS-Schlüssel samt CSR und ruft `Renew` auf einer
//!   eigenen kurzen Verbindung auf (Proof über den TLS-Exporter dieser Verbindung).
//!   Schlüssel und Zertifikat werden atomar ersetzt (0600), danach verbindet sich der
//!   Daemon mit dem neuen Zertifikat neu. Fehler werden mit Backoff wiederholt
//!   (Warnung, [`DaemonStatus::cert_renewal_failures`]). Ist das Zertifikat abgelaufen,
//!   bricht der Daemon mit dem Hinweis auf ein nötiges Re-Enrollment ab.
//! * Szenario-Reload: bei `SIGHUP` und bei Änderung der Paketdatei wird das signierte
//!   Paket neu geladen (siehe [`crate::scenario_reload`]); Fehler lassen das alte Set
//!   aktiv.
//! * Der Blocklisten-Cursor wird erst fortgeschrieben, wenn der Enforcer die
//!   Nachricht als `Applied` meldet. Die Version aus dem Payload ist nur ein
//!   Hinweis für den Cursor; geprüft wird ausschließlich im Enforcer.

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use prost::Message;
use swarmblock_core::crypto::{HybridKeyPair, CTX_SIGNAL_BATCH};
use swarmblock_core::pki::cert_validity;
use swarmblock_core::renewal::{random_unit, renewal_delay, request_renewal, retry_delay};
use swarmblock_core::tls;
use swarmblock_core::transport::{connect, connect_with_exporter};
use swarmblock_proto::v1::client_service_client::ClientServiceClient;
use swarmblock_proto::v1::{
    sync_message, BlocklistDelta, BlocklistSnapshot, HeartbeatRequest, PushAck, SignalBatch,
    Signed, SubscribeRequest, SyncMessage,
};
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinSet;
use tonic::transport::Channel;
use tonic::Code;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::config::{resolve_addrs, ClientConfig};
use crate::detect::{Detection, Detector, DetectorConfig};
use crate::enroll::{install_renewed, Credentials};
use crate::error::{ClientError, Result};
use crate::ipc::{
    self, BlockScope, ExtraProtected, ForwardKind, ImmediateBlock, Outcome, ProtectedAddr, Request,
    DEFAULT_MAX_FRAME_BYTES,
};
use crate::scenario_reload::{accept_package, read_package, ScenarioReloader, DEBOUNCE};
use crate::source::file::{FileTailer, FileTailerConfig};
use crate::source::journald::{self, JournaldConfig};
use crate::source::syslog::{load_tls, SyslogConfig, SyslogReceiver};
use crate::source::LogLine;
use crate::source::{docker, kubernetes};
use crate::state::{PinnedItem, Store};
use swarmblock_scenario::ScenarioSet;

/// Dekodierlimit für Nachrichten des Masters (Snapshots können groß sein).
pub const MAX_DECODING_MESSAGE_SIZE: usize = 32 * 1024 * 1024;
/// Höchstzahl Signale in der Outbox (älteste werden verdrängt).
const OUTBOX_MAX_ENTRIES: usize = 100_000;
/// Warteschlange zwischen Quellen und Erkennung.
const LINE_QUEUE: usize = 4096;
/// Zeitlimit für Anfragen an den Enforcer.
const IPC_TIMEOUT: Duration = Duration::from_secs(30);
/// Zeitlimit für den TCP-/TLS-Aufbau zum Master.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Zeitlimit für den `Renew`-Aufruf.
const RENEW_CALL_TIMEOUT: Duration = Duration::from_secs(60);
/// Längste Schlafzeit der Erneuerungsplanung am Stück.
const RENEW_RECHECK: Duration = Duration::from_secs(3_600);

/// Laufzeitstatus des Daemons (von außen lesbar).
#[derive(Debug, Default)]
pub struct DaemonStatus {
    master_reachable: AtomicBool,
    dropped_invalid: AtomicU64,
    cert_renewals: AtomicU64,
    cert_renewal_failures: AtomicU64,
    scenario_reloads: AtomicU64,
    scenario_reload_failures: AtomicU64,
}

impl DaemonStatus {
    /// Ob die Verbindung zum Master steht (letzter Heartbeat erfolgreich).
    #[must_use]
    pub fn master_reachable(&self) -> bool {
        self.master_reachable.load(Ordering::Relaxed)
    }

    /// Zahl der Signale, die der Master als `InvalidArgument` abgelehnt hat und
    /// die deshalb verworfen wurden.
    #[must_use]
    pub fn dropped_invalid_signals(&self) -> u64 {
        self.dropped_invalid.load(Ordering::Relaxed)
    }

    /// Zahl der erfolgreichen Zertifikatserneuerungen seit dem Start.
    #[must_use]
    pub fn cert_renewals(&self) -> u64 {
        self.cert_renewals.load(Ordering::Relaxed)
    }

    /// Zahl der fehlgeschlagenen Erneuerungsversuche seit dem Start.
    #[must_use]
    pub fn cert_renewal_failures(&self) -> u64 {
        self.cert_renewal_failures.load(Ordering::Relaxed)
    }

    /// Zahl der erfolgreichen Szenario-Reloads seit dem Start.
    #[must_use]
    pub fn scenario_reloads(&self) -> u64 {
        self.scenario_reloads.load(Ordering::Relaxed)
    }

    /// Zahl der abgelehnten Szenario-Reloads (Datei, Signatur, Rollback, Inhalt).
    #[must_use]
    pub fn scenario_reload_failures(&self) -> u64 {
        self.scenario_reload_failures.load(Ordering::Relaxed)
    }

    pub(crate) fn record_scenario_reload(&self) {
        self.scenario_reloads.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_scenario_reload_failure(&self) {
        self.scenario_reload_failures
            .fetch_add(1, Ordering::Relaxed);
    }

    fn set_reachable(&self, v: bool) {
        if self.master_reachable.swap(v, Ordering::Relaxed) != v {
            if v {
                info!("master reachable");
            } else {
                warn!("master unreachable");
            }
        }
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn net_err(what: &str, e: impl std::fmt::Display) -> ClientError {
    ClientError::Network(format!("{what}: {e}"))
}

/// Läuft, bis `shutdown` fertig ist.
pub async fn run(cfg: ClientConfig, shutdown: impl Future<Output = ()>) -> Result<()> {
    run_with_status(cfg, shutdown, Arc::new(DaemonStatus::default())).await
}

/// Wie [`run`], mit von außen lesbarem Status.
pub async fn run_with_status(
    cfg: ClientConfig,
    shutdown: impl Future<Output = ()>,
    status: Arc<DaemonStatus>,
) -> Result<()> {
    let store = Arc::new(Store::open(&cfg.db_path()).await?);
    let result = run_inner(&cfg, store.clone(), shutdown, status).await;
    store.close().await;
    result
}

async fn run_inner(
    cfg: &ClientConfig,
    store: Arc<Store>,
    shutdown: impl Future<Output = ()>,
    status: Arc<DaemonStatus>,
) -> Result<()> {
    let creds = Credentials::load(cfg, &store).await?;
    creds.ensure_not_expired(now_ms())?;

    // Szenarien: nur signierte Pakete, mit persistiertem Rollback-Schutz.
    let pkg = read_package(&cfg.scenario_package).await?;
    let set = accept_package(&pkg, &creds.master_key, &store).await?;
    let loaded_hash = blake3::hash(&pkg);
    info!(
        "loaded {} scenarios (version {})",
        set.scenarios.len(),
        set.version
    );

    let mut detector = Detector::new(
        set.scenarios,
        DetectorConfig {
            trusted_proxies: cfg.trusted_proxy_nets()?,
            allowlist: cfg.allowlist_nets()?,
            immediate_block_limit: cfg.immediate.limit,
            immediate_block_period: Duration::from_secs(cfg.immediate.period_secs),
            ..DetectorConfig::default()
        },
    );
    let period_ms =
        i64::try_from(cfg.immediate.period_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
    detector.preload_local_blocks(
        store
            .local_blocks_since(now_ms().saturating_sub(period_ms))
            .await?,
    );

    let (stop_tx, stop_rx) = watch::channel(false);
    let (reload_tx, reload_rx) = mpsc::channel::<ScenarioSet>(4);
    let (line_tx, line_rx) = mpsc::channel::<LogLine>(LINE_QUEUE);
    let flush = Arc::new(Notify::new());
    let mut tasks: JoinSet<(&'static str, Result<()>)> = JoinSet::new();

    // Quellen.
    for path in &cfg.sources.files {
        let tailer = FileTailer::new(FileTailerConfig::new(path.clone()), store.clone());
        let (tx, rx) = (line_tx.clone(), stop_rx.clone());
        tasks.spawn(async move {
            tailer.run(tx, rx).await;
            ("file source", Ok(()))
        });
    }
    if !cfg.sources.journald_units.is_empty() {
        let jc = JournaldConfig::new(
            cfg.sources.journald_units.clone(),
            cfg.sources.journalctl_path.clone(),
        );
        let (st, tx, rx) = (store.clone(), line_tx.clone(), stop_rx.clone());
        tasks.spawn(async move { ("journald source", journald::run(jc, st, tx, rx).await) });
    }
    if let Some(d) = &cfg.sources.docker {
        let reader = crate::enroll::resolve_owner(&d.reader_user)?;
        let dc = docker::DockerSourceConfig {
            socket: d.reader_socket.clone(),
            reader_uid: reader.uid,
            sources: d
                .containers
                .iter()
                .filter_map(|c| c.effective_source_name().map(str::to_owned))
                .collect(),
            max_line_age: Duration::from_secs(d.max_line_age_secs),
        };
        let (tx, rx) = (line_tx.clone(), stop_rx.clone());
        tasks.spawn(async move {
            docker::run(dc, tx, rx).await;
            ("docker source", Ok(()))
        });
    }
    if let Some(k) = &cfg.sources.kubernetes {
        let (k, st, tx, rx) = (k.clone(), store.clone(), line_tx.clone(), stop_rx.clone());
        tasks.spawn(async move { ("kubernetes source", kubernetes::run(k, st, tx, rx).await) });
    }
    if let Some(sys) = &cfg.sources.syslog {
        let mut sc = SyslogConfig::new(sys.listen, sys.allowed_senders.clone());
        sc.tls = load_tls(sys)?;
        let receiver = SyslogReceiver::bind(sc).await?;
        let (tx, rx) = (line_tx.clone(), stop_rx.clone());
        tasks.spawn(async move {
            receiver.run(tx, rx).await;
            ("syslog source", Ok(()))
        });
    }
    drop(line_tx);

    // Szenario-Reload (SIGHUP, Dateiänderung).
    {
        let reloader = ScenarioReloader {
            path: cfg.scenario_package.clone(),
            master_key: creds.master_key.clone(),
            store: store.clone(),
            status: status.clone(),
            tx: reload_tx,
            debounce: DEBOUNCE,
        };
        let rx = stop_rx.clone();
        tasks.spawn(async move {
            reloader.run(loaded_hash, rx).await;
            ("scenario reload", Ok(()))
        });
    }

    // Erkennung -> Outbox / Sofortsperre.
    {
        let p = Pipeline {
            store: store.clone(),
            socket: cfg.enforcer_socket.clone(),
            ttl_secs: cfg.immediate.ttl_secs,
            batch_max: cfg.batch_max,
            flush: flush.clone(),
        };
        tasks.spawn(async move {
            p.run(line_rx, reload_rx, detector).await;
            ("detection", Ok(()))
        });
    }

    // Netzwerk.
    {
        let net = NetLoop {
            cfg: cfg.clone(),
            store: store.clone(),
            creds,
            flush,
            status,
        };
        let rx = stop_rx.clone();
        tasks.spawn(async move { ("network", net.run(rx).await) });
    }

    // Selbstschutz: Master-Adressen dem Enforcer als zusätzlich geschützt melden.
    {
        let rx = stop_rx.clone();
        let (socket, master) = (cfg.enforcer_socket.clone(), cfg.master.addr.clone());
        tasks.spawn(async move {
            (
                "master protection",
                protect_master(socket, master, rx).await,
            )
        });
    }

    let mut failure = None;
    tokio::select! {
        () = shutdown => info!("shutdown requested"),
        Some(done) = tasks.join_next() => match done {
            Ok((name, Ok(()))) => {
                error!("{name} task ended unexpectedly");
                failure = Some(ClientError::Config(format!("{name} task ended unexpectedly")));
            }
            Ok((name, Err(e))) => {
                error!("{name} task failed: {e}");
                failure = Some(e);
            }
            Err(e) => failure = Some(ClientError::Config(format!("task panicked: {e}"))),
        },
    }
    stop_tx.send_replace(true);
    // Die Erkennung leert ihre Warteschlange, sobald die Quellen beendet sind.
    while let Some(done) = tasks.join_next().await {
        if let Ok((name, Err(e))) = done {
            warn!("{name} ended with error during shutdown: {e}");
        }
    }
    info!("daemon stopped");
    failure.map_or(Ok(()), Err)
}

// ---------------------------------------------------------------------
// Selbstschutz: Master-Adressen
// ---------------------------------------------------------------------

/// Abstand, in dem der Daemon die Master-Adresse neu auflöst.
const MASTER_RESOLVE_INTERVAL: Duration = Duration::from_secs(600);

/// Löst `master` (`host:port`) auf und meldet die Adressen dem Enforcer als
/// zusätzlich geschützt. Die erste Auflösung erfolgt sofort. Schlägt eine
/// Auflösung fehl, bleibt die zuletzt gemeldete Menge gültig.
async fn protect_master(
    socket: std::path::PathBuf,
    master: String,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let mut iv = tokio::time::interval(MASTER_RESOLVE_INTERVAL);
    loop {
        tokio::select! {
            _ = iv.tick() => {}
            _ = stop.changed() => return Ok(()),
        }
        let addrs = match resolve_addrs(&master).await {
            Ok(a) => a,
            Err(e) => {
                warn!("master protection: {e}; keeping the last reported set");
                continue;
            }
        };
        let body = ExtraProtected {
            addrs: addrs.iter().map(|a| ProtectedAddr::host(a.ip())).collect(),
        };
        match ipc::request(
            &socket,
            &Request::extra_protected(body),
            DEFAULT_MAX_FRAME_BYTES,
            IPC_TIMEOUT,
        )
        .await
        {
            Ok(resp) => match resp.outcome() {
                Outcome::Applied => debug!("master protection: {}", resp.detail),
                other => warn!(
                    "enforcer rejected master protection ({other:?}): {}",
                    resp.detail
                ),
            },
            Err(e) => warn!("master protection: enforcer unreachable: {e}"),
        }
    }
}

// ---------------------------------------------------------------------
// Erkennung
// ---------------------------------------------------------------------

struct Pipeline {
    store: Arc<Store>,
    socket: std::path::PathBuf,
    ttl_secs: u32,
    batch_max: usize,
    flush: Arc<Notify>,
}

impl Pipeline {
    async fn run(
        self,
        mut rx: mpsc::Receiver<LogLine>,
        mut reload: mpsc::Receiver<ScenarioSet>,
        mut detector: Detector,
    ) {
        loop {
            tokio::select! {
                line = rx.recv() => {
                    let Some(line) = line else { break };
                    for d in detector.process(&line) {
                        self.handle(&d).await;
                    }
                }
                Some(set) = reload.recv() => detector.replace_scenarios(set.scenarios),
            }
        }
    }

    async fn handle(&self, d: &Detection) {
        let signal = d.to_signal();
        match self
            .store
            .enqueue_signal(&signal, now_ms(), OUTBOX_MAX_ENTRIES)
            .await
        {
            Ok(()) => {
                if self
                    .store
                    .outbox_len()
                    .await
                    .is_ok_and(|n| n >= self.batch_max as u64)
                {
                    self.flush.notify_one();
                }
            }
            Err(e) => error!("cannot queue signal for {}: {e}", d.aggregate),
        }
        if d.immediate_block_eligible {
            self.immediate_block(d).await;
        }
    }

    async fn immediate_block(&self, d: &Detection) {
        let (ip, scope) = match d.ip {
            std::net::IpAddr::V4(v4) => (v4.octets().to_vec(), BlockScope::Address),
            std::net::IpAddr::V6(v6) => (
                v6.octets().to_vec(),
                if d.aggregate.prefix_len() == 64 {
                    BlockScope::V6Slash64
                } else {
                    BlockScope::Address
                },
            ),
        };
        let req = Request::immediate(ImmediateBlock {
            ip,
            scope: scope as i32,
            scenario: d.scenario.clone(),
            ttl_secs: self.ttl_secs,
        });
        match ipc::request(&self.socket, &req, DEFAULT_MAX_FRAME_BYTES, IPC_TIMEOUT).await {
            Ok(resp) => match resp.outcome() {
                Outcome::Blocked | Outcome::AlreadyBlocked => {
                    if let Err(e) = self
                        .store
                        .record_local_block(&d.aggregate, &d.scenario, now_ms())
                        .await
                    {
                        error!("cannot record local block: {e}");
                    }
                }
                other => warn!(
                    "enforcer did not block {} ({other:?}): {}",
                    d.aggregate, resp.detail
                ),
            },
            Err(e) => error!("immediate block of {} failed: {e}", d.aggregate),
        }
    }
}

// ---------------------------------------------------------------------
// Netzwerk
// ---------------------------------------------------------------------

struct NetLoop {
    cfg: ClientConfig,
    store: Arc<Store>,
    creds: Credentials,
    flush: Arc<Notify>,
    status: Arc<DaemonStatus>,
}

async fn wait_stop(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|s| *s).await;
}

/// Wartezeit mit Jitter: zwischen der Hälfte und dem vollen Backoff.
fn jittered(d: Duration) -> Duration {
    let mut b = [0u8; 4];
    if aws_lc_rs::rand::fill(&mut b).is_err() {
        return d;
    }
    let frac = f64::from(u32::from_le_bytes(b)) / f64::from(u32::MAX);
    d.mul_f64(0.5 + 0.5 * frac)
}

impl NetLoop {
    fn tls_config(&self) -> Result<Arc<rustls::ClientConfig>> {
        tls::client_config(
            &self.creds.ca_der,
            std::slice::from_ref(&self.creds.cert_der),
            &self.creds.tls_key_pkcs8,
        )
        .map_err(|e| ClientError::Tls(e.to_string()))
    }

    async fn run(mut self, mut stop: watch::Receiver<bool>) -> Result<()> {
        let mut tls_cfg = self.tls_config()?;
        let min = Duration::from_secs(self.cfg.master.reconnect_min_secs);
        let max = Duration::from_secs(self.cfg.master.reconnect_max_secs);
        let mut backoff = min;
        loop {
            if *stop.borrow() {
                return Ok(());
            }
            // Abgelaufen: Erneuerung unmöglich, Re-Enrollment nötig.
            self.creds.ensure_not_expired(now_ms())?;
            let outcome = tokio::select! {
                () = wait_stop(&mut stop) => return Ok(()),
                r = self.session(&tls_cfg, &mut backoff, min) => r,
            };
            self.status.set_reachable(false);
            match outcome {
                // Zertifikat erneuert: sofort mit den neuen Zugangsdaten verbinden.
                Ok(()) => {
                    self.creds = Credentials::load(&self.cfg, &self.store).await?;
                    tls_cfg = self.tls_config()?;
                    backoff = min;
                    continue;
                }
                Err(e) => warn!("master connection ended: {e}"),
            }
            tokio::select! {
                () = wait_stop(&mut stop) => return Ok(()),
                () = tokio::time::sleep(jittered(backoff)) => {}
            }
            backoff = (backoff * 2).min(max);
        }
    }

    async fn connect(
        &self,
        tls_cfg: &Arc<rustls::ClientConfig>,
    ) -> Result<ClientServiceClient<Channel>> {
        let mut last = None;
        for addr in resolve_addrs(&self.cfg.master.addr).await? {
            let fut = connect(
                &self.cfg.master.url,
                addr,
                tls_cfg.clone(),
                self.creds.hybrid.clone(),
                &self.creds.cert_der,
                self.creds.master_key.clone(),
            );
            match tokio::time::timeout(CONNECT_TIMEOUT, fut).await {
                Ok(Ok(ch)) => {
                    return Ok(ClientServiceClient::new(ch)
                        .max_decoding_message_size(MAX_DECODING_MESSAGE_SIZE));
                }
                Ok(Err(e)) => last = Some(e.to_string()),
                Err(_) => last = Some("timeout".into()),
            }
        }
        Err(ClientError::Network(format!(
            "cannot connect to {}: {}",
            self.cfg.master.addr,
            last.unwrap_or_default()
        )))
    }

    /// Eine Verbindung: Aufbau, Heartbeat, dann Push/Subscribe/Heartbeat
    /// nebeneinander, bis eines scheitert. `Ok(())`: Das Zertifikat wurde erneuert
    /// (und abgelegt), die Verbindung wird mit den neuen Zugangsdaten neu aufgebaut.
    async fn session(
        &self,
        tls_cfg: &Arc<rustls::ClientConfig>,
        backoff: &mut Duration,
        min: Duration,
    ) -> Result<()> {
        let mut api = self.connect(tls_cfg).await?;
        api.heartbeat(HeartbeatRequest {})
            .await
            .map_err(|s| net_err("heartbeat", s.code()))?;
        self.status.set_reachable(true);
        *backoff = min;
        tokio::select! {
            e = self.push_loop(api.clone()) => Err(e),
            e = self.subscribe_loop(api.clone()) => Err(e),
            e = self.heartbeat_loop(api) => Err(e),
            () = self.renew_loop() => Ok(()),
        }
    }

    // ------------------------------------------------------- Erneuerung

    /// Wartet bis zur Fälligkeit und erneuert das Zertifikat; kehrt erst nach einer
    /// erfolgreichen Erneuerung zurück. Fehlgeschlagene Versuche werden mit
    /// verdoppelter Wartezeit (und Jitter) wiederholt.
    async fn renew_loop(&self) {
        let jitter = random_unit();
        let mut failures = 0u32;
        loop {
            let validity = match cert_validity(&self.creds.cert_der) {
                Ok(v) => v,
                Err(e) => {
                    error!("cannot read the client certificate, renewal disabled: {e}");
                    std::future::pending::<()>().await;
                    return;
                }
            };
            let delay = renewal_delay(
                &validity,
                now_ms(),
                self.cfg.master.renew_remaining_fraction,
                jitter,
            );
            if !delay.is_zero() {
                // In Stunden-Schritten schlafen: robust gegen Uhrsprünge.
                tokio::time::sleep(delay.min(RENEW_RECHECK)).await;
                continue;
            }
            match self.renew_once().await {
                Ok(()) => return,
                Err(e) => {
                    self.status
                        .cert_renewal_failures
                        .fetch_add(1, Ordering::Relaxed);
                    let left_s = validity.remaining_ms(now_ms()).div_euclid(1000);
                    if left_s <= 0 {
                        error!(
                            "certificate renewal failed and the certificate has expired; \
                             re-enrollment is required: {e}"
                        );
                    } else {
                        warn!("certificate renewal failed ({left_s} s of validity left): {e}");
                    }
                    tokio::time::sleep(jittered(retry_delay(failures))).await;
                    failures = failures.saturating_add(1);
                }
            }
        }
    }

    /// Ein Erneuerungsversuch auf einer eigenen Verbindung.
    async fn renew_once(&self) -> Result<()> {
        let tls_cfg = self.tls_config()?;
        let mut last = None;
        for addr in resolve_addrs(&self.cfg.master.addr).await? {
            let fut = connect_with_exporter(
                &self.cfg.master.url,
                addr,
                tls_cfg.clone(),
                self.creds.hybrid.clone(),
                &self.creds.cert_der,
                self.creds.master_key.clone(),
            );
            let (channel, exporter) = match tokio::time::timeout(CONNECT_TIMEOUT, fut).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    last = Some(e.to_string());
                    continue;
                }
                Err(_) => {
                    last = Some("timeout".into());
                    continue;
                }
            };
            let renewed = tokio::time::timeout(
                RENEW_CALL_TIMEOUT,
                request_renewal(
                    channel,
                    &exporter,
                    &self.creds.hybrid,
                    &self.creds.cert_der,
                    &self.creds.ca_der,
                    now_ms(),
                ),
            )
            .await
            .map_err(|_| net_err("renew", "timeout"))?
            .map_err(|e| net_err("renew", e))?;
            install_renewed(&self.cfg.keys_dir(), &renewed.cert_der, &renewed.key_pkcs8)?;
            self.status.cert_renewals.fetch_add(1, Ordering::Relaxed);
            info!(
                "client certificate renewed (valid until unix time {} ms)",
                renewed.not_after_ms
            );
            return Ok(());
        }
        Err(ClientError::Network(format!(
            "cannot connect to {} for renewal: {}",
            self.cfg.master.addr,
            last.unwrap_or_default()
        )))
    }

    async fn heartbeat_loop(&self, mut api: ClientServiceClient<Channel>) -> ClientError {
        let mut iv =
            tokio::time::interval(Duration::from_secs(self.cfg.master.heartbeat_interval_secs));
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        iv.tick().await;
        loop {
            iv.tick().await;
            match api.heartbeat(HeartbeatRequest {}).await {
                Ok(_) => self.status.set_reachable(true),
                Err(s) => return net_err("heartbeat", s.code()),
            }
        }
    }

    // ------------------------------------------------------------ Push

    async fn push_loop(&self, mut api: ClientServiceClient<Channel>) -> ClientError {
        let mut iv = tokio::time::interval(Duration::from_secs(self.cfg.batch_interval_secs));
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = iv.tick() => {}
                () = self.flush.notified() => {}
            }
            loop {
                match self.push_once(&mut api).await {
                    Ok(n) if n >= self.cfg.batch_max => {}
                    Ok(_) => break,
                    Err(e) => return e,
                }
            }
        }
    }

    /// Sendet ein Batch aus der Outbox; liefert die Zahl der gesendeten Signale.
    async fn push_once(&self, api: &mut ClientServiceClient<Channel>) -> Result<usize> {
        let limit = u32::try_from(self.cfg.batch_max).unwrap_or(u32::MAX);
        let Some(batch) = self
            .store
            .outbox_next_batch(limit, *Uuid::now_v7().as_bytes())
            .await?
        else {
            return Ok(0);
        };
        let seqs: Vec<i64> = batch.entries.iter().map(|e| e.seq).collect();
        let count = batch.entries.len();
        let signed = sign_batch(
            &self.creds.hybrid,
            SignalBatch {
                batch_id: batch.batch_id,
                signals: batch.entries.into_iter().map(|e| e.signal).collect(),
                sent_at_ms: now_ms(),
            },
        )?;
        let result = api
            .push_signals(signed)
            .await
            .map(tonic::Response::into_inner);
        settle_push(&self.store, &self.status, &seqs, result).await?;
        Ok(count)
    }

    // ------------------------------------------------------- Subscribe

    async fn cursor(&self) -> Result<u64> {
        Ok(self
            .store
            .get_pinned(PinnedItem::BlocklistCursor)
            .await?
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map_or(0, u64::from_be_bytes))
    }

    async fn subscribe_loop(&self, mut api: ClientServiceClient<Channel>) -> ClientError {
        let mut from_version = match self.cursor().await {
            Ok(c) => c,
            Err(e) => return e,
        };
        loop {
            let stream = match api.subscribe(SubscribeRequest { from_version }).await {
                Ok(r) => r.into_inner(),
                Err(s) => return net_err("subscribe", s.code()),
            };
            match self.consume(stream).await {
                Ok(StreamEnd::NeedSnapshot) => {
                    info!("enforcer needs a snapshot, resubscribing from version 0");
                    from_version = 0;
                }
                Err(e) => return e,
            }
        }
    }

    async fn consume(&self, mut stream: tonic::Streaming<SyncMessage>) -> Result<StreamEnd> {
        loop {
            let msg = match stream.message().await {
                Ok(Some(m)) => m,
                Ok(None) => return Err(ClientError::Network("subscribe stream ended".into())),
                Err(s) => return Err(net_err("subscribe stream", s.code())),
            };
            let Some((kind, signed, hint)) = classify(msg) else {
                warn!("empty sync message ignored");
                continue;
            };
            let resp = ipc::request(
                &self.cfg.enforcer_socket,
                &Request::forward(kind, signed),
                DEFAULT_MAX_FRAME_BYTES,
                IPC_TIMEOUT,
            )
            .await?;
            match resp.outcome() {
                Outcome::Applied => {
                    if let Some(v) = hint {
                        if v > self.cursor().await? {
                            self.store
                                .set_pinned(PinnedItem::BlocklistCursor, &v.to_be_bytes())
                                .await?;
                        }
                    }
                }
                Outcome::NeedSnapshot => return Ok(StreamEnd::NeedSnapshot),
                other => warn!(
                    "enforcer rejected a {kind:?} message ({other:?}): {}",
                    resp.detail
                ),
            }
            debug!("forwarded {kind:?} message: {:?}", resp.outcome());
        }
    }
}

enum StreamEnd {
    NeedSnapshot,
}

/// Art, unveränderter Umschlag und Versionshinweis für den Cursor.
fn classify(msg: SyncMessage) -> Option<(ForwardKind, Signed, Option<u64>)> {
    match msg.message? {
        sync_message::Message::Snapshot(s) => {
            let v = BlocklistSnapshot::decode(s.payload.as_slice())
                .ok()
                .map(|b| b.version);
            Some((ForwardKind::Snapshot, s, v))
        }
        sync_message::Message::Delta(d) => {
            let v = BlocklistDelta::decode(d.payload.as_slice())
                .ok()
                .map(|b| b.to_version);
            Some((ForwardKind::Delta, d, v))
        }
        sync_message::Message::Control(c) => Some((ForwardKind::Control, c, None)),
    }
}

/// Wertet die Antwort des Masters auf einen Push aus und quittiert die Zeilen.
///
/// * Erfolg: Zeilen quittieren.
/// * `AlreadyExists`: Der Master kennt die `batch_id` bereits (Antwort einer
///   früheren Zustellung ging verloren, der Abschnitt wird unter derselben ID
///   wiederholt) – der Batch gilt als zugestellt, Zeilen quittieren.
/// * `InvalidArgument` (Poison-Pill-Schutz): Der Master verwirft den Batch
///   dauerhaft; er würde die Outbox sonst ewig blockieren. Nur die Zeilen
///   dieses Abschnitts werden verworfen, mit `warn`-Log und Zähler
///   ([`DaemonStatus::dropped_invalid_signals`]).
/// * Alles andere: Versuchszähler erhöhen, Fehler melden (Wiederholung unter
///   derselben `batch_id`).
async fn settle_push(
    store: &Store,
    status: &DaemonStatus,
    seqs: &[i64],
    result: std::result::Result<PushAck, tonic::Status>,
) -> Result<()> {
    match result {
        Ok(ack) => {
            if ack.rejected > 0 {
                warn!(
                    "master rejected {} of {} signals (accepted {})",
                    ack.rejected,
                    seqs.len(),
                    ack.accepted
                );
            }
            store.outbox_ack(seqs).await
        }
        Err(s) if s.code() == Code::AlreadyExists => {
            debug!(
                "master already has this batch, acknowledging {} signals",
                seqs.len()
            );
            store.outbox_ack(seqs).await
        }
        Err(s) if s.code() == Code::InvalidArgument => {
            let total = status
                .dropped_invalid
                .fetch_add(seqs.len() as u64, Ordering::Relaxed)
                + seqs.len() as u64;
            warn!(
                "master rejected a batch of {} signals as invalid, dropping only these \
                 rows ({total} dropped so far): {}",
                seqs.len(),
                s.message()
            );
            store.outbox_ack(seqs).await
        }
        Err(s) => {
            store.outbox_mark_attempt(seqs).await?;
            Err(net_err("push_signals", s.code()))
        }
    }
}

/// Kodiert und signiert einen Batch (`CTX_SIGNAL_BATCH`).
fn sign_batch(key: &HybridKeyPair, batch: SignalBatch) -> Result<Signed> {
    let payload = batch.encode_to_vec();
    let sig = key
        .sign(CTX_SIGNAL_BATCH, &payload)
        .map_err(|e| ClientError::Config(format!("cannot sign signal batch: {e}")))?;
    Ok(Signed {
        payload,
        key_id: key.key_id().as_bytes().to_vec(),
        signature: sig.to_bytes(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn store_with(n: u8) -> (Store, Vec<i64>) {
        let store = Store::open_in_memory().await.unwrap();
        for i in 1..=n {
            let mut id = [0u8; 16];
            id[15] = i;
            let sig = swarmblock_proto::v1::Signal {
                signal_id: id.to_vec(),
                ..Default::default()
            };
            store.enqueue_signal(&sig, 1, 100).await.unwrap();
        }
        let seqs = store
            .outbox_peek(100)
            .await
            .unwrap()
            .iter()
            .map(|e| e.seq)
            .collect();
        (store, seqs)
    }

    #[tokio::test]
    async fn replayed_batch_is_acknowledged_once() {
        let (store, seqs) = store_with(3).await;
        let status = DaemonStatus::default();
        let first = store.outbox_next_batch(10, [1; 16]).await.unwrap().unwrap();
        // Antwort verloren: Fehler, Zeilen bleiben, Versuchszähler steigt.
        let lost = Err(tonic::Status::unavailable("gone"));
        assert!(settle_push(&store, &status, &seqs, lost).await.is_err());
        assert_eq!(store.outbox_len().await.unwrap(), 3);
        // Wiederholung: gleiche ID, Master meldet AlreadyExists -> quittiert.
        let retry = store.outbox_next_batch(10, [2; 16]).await.unwrap().unwrap();
        assert_eq!(retry.batch_id, first.batch_id);
        let dup = Err(tonic::Status::already_exists("batch already seen"));
        settle_push(&store, &status, &seqs, dup).await.unwrap();
        assert_eq!(store.outbox_len().await.unwrap(), 0);
        assert_eq!(status.dropped_invalid_signals(), 0);
    }

    #[tokio::test]
    async fn invalid_argument_drops_only_that_batch_and_counts() {
        let (store, seqs) = store_with(3).await;
        let status = DaemonStatus::default();
        let batch = store.outbox_next_batch(2, [1; 16]).await.unwrap().unwrap();
        let sent: Vec<i64> = batch.entries.iter().map(|e| e.seq).collect();
        let bad = Err(tonic::Status::invalid_argument("invalid batch"));
        settle_push(&store, &status, &sent, bad).await.unwrap();
        assert_eq!(status.dropped_invalid_signals(), 2);
        let left = store.outbox_peek(10).await.unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].seq, seqs[2]);
    }

    #[test]
    fn jitter_stays_within_bounds() {
        let d = Duration::from_secs(8);
        for _ in 0..50 {
            let j = jittered(d);
            assert!(j >= d / 2 && j <= d, "{j:?}");
        }
    }

    #[test]
    fn signed_batch_verifies_with_signal_batch_context() {
        let key = HybridKeyPair::generate().unwrap();
        let signed = sign_batch(
            &key,
            SignalBatch {
                batch_id: vec![1; 16],
                signals: vec![],
                sent_at_ms: 5,
            },
        )
        .unwrap();
        assert_eq!(signed.key_id, key.key_id().as_bytes().to_vec());
        let sig = swarmblock_core::crypto::HybridSignature::from_bytes(&signed.signature).unwrap();
        key.public_key()
            .verify(CTX_SIGNAL_BATCH, &signed.payload, &sig)
            .unwrap();
        assert_eq!(
            SignalBatch::decode(signed.payload.as_slice())
                .unwrap()
                .sent_at_ms,
            5
        );
    }

    #[test]
    fn classify_extracts_version_hints() {
        let snap = BlocklistSnapshot {
            version: 7,
            ..Default::default()
        };
        let msg = SyncMessage {
            message: Some(sync_message::Message::Snapshot(Signed {
                payload: snap.encode_to_vec(),
                ..Default::default()
            })),
        };
        let (kind, _, v) = classify(msg).unwrap();
        assert_eq!((kind, v), (ForwardKind::Snapshot, Some(7)));
        let delta = BlocklistDelta {
            from_version: 7,
            to_version: 9,
            ..Default::default()
        };
        let msg = SyncMessage {
            message: Some(sync_message::Message::Delta(Signed {
                payload: delta.encode_to_vec(),
                ..Default::default()
            })),
        };
        assert_eq!(classify(msg).unwrap().2, Some(9));
        let msg = SyncMessage {
            message: Some(sync_message::Message::Control(Signed::default())),
        };
        assert_eq!(classify(msg).unwrap().2, None);
        assert!(classify(SyncMessage { message: None }).is_none());
    }
}
