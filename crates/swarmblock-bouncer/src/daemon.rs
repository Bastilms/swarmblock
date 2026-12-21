//! Bouncer-Daemon: Subscribe beim Master, Prüfung, Abgleich der Ziele,
//! Pull-Endpunkt und Metriken.
//!
//! # Ablauf
//!
//! * Netzwerkschleife: Verbindung per `transport::connect` (mTLS, Kanalbindung
//!   gegen den gepinnten Master-Schlüssel), Wiederverbindung mit exponentiellem
//!   Backoff und Jitter. Pro Verbindung laufen Subscribe und Heartbeat. Jede
//!   Nachricht prüft der [`Engine`] selbst (nichts wird ungeprüft übernommen).
//! * Zertifikatserneuerung: wie beim Client (Restlaufzeit unter dem konfigurierten
//!   Bruchteil der Gesamtlaufzeit, Standard 1/3, mit Jitter): neuer TLS-Schlüssel samt
//!   CSR, `Renew` auf eigener Verbindung, atomares Ablegen (0600), Neuverbindung.
//!   Fehler: Backoff, Warnung und Metriken `cert_renewal_failures_total`; ein
//!   abgelaufenes Zertifikat beendet den Daemon mit dem Hinweis auf Re-Enrollment.
//! * Abgleichschleife: bei jeder angenommenen Nachricht und alle
//!   `sync_interval_secs` wird die Sollmenge berechnet und jedes Ziel einzeln
//!   (Zeitlimit, Fehler isoliert) abgeglichen. Dabei fallen abgelaufene Einträge
//!   weg. Solange noch nie ein gültiger Stand vorlag, wird kein Ziel angefasst.
//! * Dry-Run: effektiv aus lokalem Schalter und signierten Schaltern; im
//!   Dry-Run wird nichts Neues geschrieben, "würde sperren" wird geloggt und
//!   gezählt, Entfernungen laufen weiter.
//! * Läuft `valid_until` ab, ist die Sollmenge leer; die Ziele werden dann
//!   geleert (Einträge tragen ohnehin nur ihre TTL).

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use swarmblock_core::blocklist::ListStatus;
use swarmblock_core::pki::cert_validity;
use swarmblock_core::renewal::{random_unit, renewal_delay, request_renewal, retry_delay};
use swarmblock_core::tls;
use swarmblock_core::transport::{connect, connect_with_exporter};
use swarmblock_proto::v1::client_service_client::ClientServiceClient;
use swarmblock_proto::v1::{HeartbeatRequest, SubscribeRequest, SyncMessage};
use tokio::sync::{watch, Mutex as AsyncMutex, Notify};
use tokio::task::JoinSet;
use tonic::transport::Channel;
use tracing::{error, info, warn};

use crate::agent_pull::AgentPullServer;
use crate::agents::{AgentPki, Registry};
use crate::config::{resolve_addrs, resolve_hosts, BouncerConfig, TargetConfig};
use crate::engine::{cap_entries, nets, Engine, EngineConfig, Handled};
use crate::enroll::{install_renewed, Credentials};
use crate::error::{BouncerError, Result};
use crate::metrics::{self, Metrics};
use crate::pull::{Publisher, PullServer};
use crate::pull_tokens::TokenStore;
use crate::target::aws::AwsWaf;
use crate::target::cloudflare::{Cloudflare, Timing};
use crate::target::http::{Http, Retry};
use crate::target::opnsense::Opnsense;
use crate::target::Target;

/// Dekodierlimit für Nachrichten des Masters.
const MAX_DECODING_MESSAGE_SIZE: usize = 32 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Zeitlimit für den Abgleich eines Ziels.
const SYNC_TIMEOUT: Duration = Duration::from_secs(300);
/// Intervall der erneuten Auflösung der Never-Block-Hostnamen.
const DNS_REFRESH: Duration = Duration::from_secs(600);
/// Wartezeit vor dem erneuten Abonnieren nach einem Schreibfehler des
/// Zustandsverzeichnisses.
const STATE_WRITE_RETRY: Duration = Duration::from_secs(5);
/// Zeitlimit für den `Renew`-Aufruf.
const RENEW_CALL_TIMEOUT: Duration = Duration::from_secs(60);
/// Längste Schlafzeit der Erneuerungsplanung am Stück.
const RENEW_RECHECK: Duration = Duration::from_secs(3_600);

/// Laufzeitstatus (von außen lesbar).
pub struct Status {
    reachable: AtomicBool,
    /// Metriken.
    pub metrics: Arc<Metrics>,
}

impl Status {
    /// Neuer Status.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            reachable: AtomicBool::new(false),
            metrics: Metrics::new(),
        })
    }

    /// Ob die Verbindung zum Master steht.
    #[must_use]
    pub fn master_reachable(&self) -> bool {
        self.reachable.load(Ordering::Relaxed)
    }

    fn set_reachable(&self, v: bool) {
        if self.reachable.swap(v, Ordering::Relaxed) != v {
            if v {
                info!("master reachable");
            } else {
                warn!("master unreachable");
            }
        }
        self.metrics
            .set("master_reachable", &[], if v { 1.0 } else { 0.0 });
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn net_err(what: &str, e: impl std::fmt::Display) -> BouncerError {
    BouncerError::Network(format!("{what}: {e}"))
}

fn jittered(d: Duration) -> Duration {
    let mut b = [0u8; 4];
    if aws_lc_rs::rand::fill(&mut b).is_err() {
        return d;
    }
    let frac = f64::from(u32::from_le_bytes(b)) / f64::from(u32::MAX);
    d.mul_f64(0.5 + 0.5 * frac)
}

/// Baut die Ziele aus der Konfiguration.
pub fn build_targets(cfg: &BouncerConfig) -> Result<Vec<Arc<dyn Target>>> {
    let mut out: Vec<Arc<dyn Target>> = Vec::new();
    for t in &cfg.targets {
        let target: Arc<dyn Target> = match t {
            TargetConfig::Cloudflare(c) => Arc::new(Cloudflare::new(
                &c.name,
                Http::new(None, Retry::default())?,
                &c.api_base,
                &c.account_id,
                &c.list_id,
                c.api_token_file.clone(),
                c.max_entries,
                Timing::default(),
            )),
            TargetConfig::AwsWaf(c) => Arc::new(
                AwsWaf::new(
                    &c.name,
                    Http::new(None, Retry::default())?,
                    &c.region,
                    &c.scope,
                    c.ipset_v4.clone(),
                    c.ipset_v6.clone(),
                    c.credentials_file.clone(),
                    c.max_entries,
                    c.endpoint.as_deref(),
                    c.take_ownership,
                )
                .map_err(|e| BouncerError::Config(format!("target {}: {e}", c.name)))?,
            ),
            TargetConfig::Opnsense(c) => Arc::new(Opnsense::new(
                &c.name,
                Http::new(c.ca_file.as_deref(), Retry::default())?,
                &c.base_url,
                &c.alias,
                c.api_credentials_file.clone(),
                c.max_entries,
            )),
        };
        out.push(target);
    }
    Ok(out)
}

/// Läuft, bis `shutdown` fertig ist.
pub async fn run(cfg: BouncerConfig, shutdown: impl Future<Output = ()>) -> Result<()> {
    cfg.validate_for_run()?;
    let targets = build_targets(&cfg)?;
    run_with(cfg, targets, shutdown, Status::new()).await
}

struct Runtime {
    cfg: BouncerConfig,
    engine: AsyncMutex<Engine>,
    targets: Vec<Arc<dyn Target>>,
    status: Arc<Status>,
    publisher: Arc<Publisher>,
    notify: Notify,
    would_seen: Mutex<HashMap<String, BTreeSet<IpNet>>>,
    last_dry: AtomicBool,
}

/// Wie [`run`], mit vorgegebenen Zielen und von außen lesbarem Status.
pub async fn run_with(
    cfg: BouncerConfig,
    targets: Vec<Arc<dyn Target>>,
    shutdown: impl Future<Output = ()>,
    status: Arc<Status>,
) -> Result<()> {
    let creds = Credentials::load(&cfg)?;
    creds.ensure_not_expired(now_ms())?;
    let hosts = cfg.never_block_hosts();
    let resolved = resolve_hosts(&hosts).await;
    let mut engine = Engine::new(EngineConfig {
        zone_id: creds.zone_id.clone(),
        bouncer_id: creds.bouncer_id.clone(),
        master_key: creds.master_key.clone(),
        allowlist: cfg.allowlist_nets()?,
        never_block: cfg.never_block_nets()?,
        max_parts: cfg.max_parts,
        max_wide_blocks: cfg.max_wide_blocks,
        local_dry_run: cfg.dry_run,
        version_file: Some(cfg.state_dir.join("version")),
        reset_rollback_state: cfg.reset_rollback_state,
    })?;
    engine.set_resolved_protected(&resolved);
    status.metrics.inc("state_write_errors_total", &[], 0);
    info!(
        "bouncer {} in zone {} starting with {} target(s), dry-run (local): {}",
        creds.bouncer_id,
        creds.zone_id,
        targets.len(),
        cfg.dry_run
    );
    let publisher = Publisher::new();
    let rt = Arc::new(Runtime {
        cfg: cfg.clone(),
        engine: AsyncMutex::new(engine),
        targets,
        status: status.clone(),
        publisher: publisher.clone(),
        notify: Notify::new(),
        would_seen: Mutex::new(HashMap::new()),
        last_dry: AtomicBool::new(false),
    });
    let (stop_tx, stop_rx) = watch::channel(false);
    let wait = |mut rx: watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|s| *s).await;
    };
    let mut tasks: JoinSet<(&'static str, Result<()>)> = JoinSet::new();
    {
        let (rt, rx) = (rt.clone(), stop_rx.clone());
        tasks.spawn(async move { ("network", rt.network_loop(rx).await) });
    }
    {
        let (rt, rx) = (rt.clone(), stop_rx.clone());
        tasks.spawn(async move { ("reconcile", rt.reconcile_loop(rx).await) });
    }
    if !hosts.is_empty() {
        let (rt, rx) = (rt.clone(), stop_rx.clone());
        tasks.spawn(async move { ("dns", rt.dns_loop(hosts, resolved, rx).await) });
    }
    if let Some(a) = &cfg.agent_pull {
        let pki = Arc::new(AgentPki::load_or_create(&cfg.state_dir, &a.server_names)?);
        let registry = Arc::new(Registry::open(&cfg.state_dir)?);
        let server = AgentPullServer::bind(
            a,
            creds.zone_id.clone(),
            pki,
            registry,
            publisher.clone(),
            status.metrics.clone(),
        )
        .await?;
        info!(
            "agent pull endpoint (mTLS + channel binding) listening on {}",
            a.listen
        );
        let rx = stop_rx.clone();
        tasks.spawn(async move {
            server.run(wait(rx)).await;
            ("agent_pull", Ok(()))
        });
    }
    if let Some(p) = &cfg.pull {
        let tokens = Arc::new(TokenStore::open(&cfg.state_dir));
        let server = PullServer::bind(
            p,
            tokens,
            creds.zone_id.clone(),
            publisher,
            status.metrics.clone(),
        )
        .await?;
        info!("pull endpoint listening on {}", p.listen);
        let rx = stop_rx.clone();
        tasks.spawn(async move {
            server.run(wait(rx)).await;
            ("pull", Ok(()))
        });
    }
    if let Some(m) = &cfg.metrics {
        let listener = metrics::bind(m.listen).await?;
        let (metrics, rx) = (status.metrics.clone(), stop_rx.clone());
        tasks.spawn(async move {
            let r = metrics::serve(listener, metrics, wait(rx)).await;
            ("metrics", r.map_err(BouncerError::from))
        });
    }

    let mut failure = None;
    tokio::select! {
        () = shutdown => info!("shutdown requested"),
        Some(done) = tasks.join_next() => match done {
            Ok((name, Ok(()))) => {
                error!("{name} task ended unexpectedly");
                failure = Some(BouncerError::Config(format!("{name} task ended unexpectedly")));
            }
            Ok((name, Err(e))) => {
                error!("{name} task failed: {e}");
                failure = Some(e);
            }
            Err(e) => failure = Some(BouncerError::Config(format!("task panicked: {e}"))),
        },
    }
    stop_tx.send_replace(true);
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    info!("bouncer stopped");
    failure.map_or(Ok(()), Err)
}

async fn wait_stop(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|s| *s).await;
}

impl Runtime {
    // ---------------------------------------------------------- Namen

    /// Löst die Hostnamen der Ziel-APIs und des Masters periodisch auf; die
    /// Adressen schützen zusätzlich vor Sperren. Bei einem Fehlschlag bleibt
    /// der letzte Stand.
    async fn dns_loop(
        &self,
        hosts: Vec<String>,
        mut last: Vec<IpNet>,
        mut stop: watch::Receiver<bool>,
    ) -> Result<()> {
        loop {
            tokio::select! {
                () = wait_stop(&mut stop) => return Ok(()),
                () = tokio::time::sleep(DNS_REFRESH) => {}
            }
            let fresh = resolve_hosts(&hosts).await;
            if fresh.is_empty() {
                warn!("no never-block host resolved; keeping the previous addresses");
                continue;
            }
            if fresh != last {
                self.engine.lock().await.set_resolved_protected(&fresh);
                last = fresh;
                self.notify.notify_one();
            }
        }
    }

    // ---------------------------------------------------------- Netzwerk

    fn tls_config(creds: &Credentials) -> Result<Arc<rustls::ClientConfig>> {
        tls::client_config(
            &creds.ca_der,
            std::slice::from_ref(&creds.cert_der),
            &creds.tls_key_pkcs8,
        )
        .map_err(|e| BouncerError::Tls(e.to_string()))
    }

    async fn network_loop(&self, mut stop: watch::Receiver<bool>) -> Result<()> {
        let mut creds = Credentials::load(&self.cfg)?;
        let mut tls_cfg = Self::tls_config(&creds)?;
        let min = Duration::from_secs(self.cfg.master.reconnect_min_secs);
        let max = Duration::from_secs(self.cfg.master.reconnect_max_secs);
        let mut backoff = min;
        loop {
            if *stop.borrow() {
                return Ok(());
            }
            // Abgelaufen: Erneuerung unmöglich, Re-Enrollment nötig.
            creds.ensure_not_expired(now_ms())?;
            self.publish_cert_expiry(&creds);
            let outcome = tokio::select! {
                () = wait_stop(&mut stop) => return Ok(()),
                r = self.session(&creds, &tls_cfg, &mut backoff, min) => r,
            };
            self.status.set_reachable(false);
            match outcome {
                // Zertifikat erneuert: sofort mit den neuen Zugangsdaten verbinden.
                Ok(()) => {
                    creds = Credentials::load(&self.cfg)?;
                    tls_cfg = Self::tls_config(&creds)?;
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

    fn publish_cert_expiry(&self, creds: &Credentials) {
        if let Ok(not_after) = creds.not_after_ms() {
            self.status.metrics.set(
                "cert_expires_in_seconds",
                &[],
                (not_after - now_ms()).div_euclid(1000) as f64,
            );
        }
    }

    async fn connect(
        &self,
        creds: &Credentials,
        tls_cfg: &Arc<rustls::ClientConfig>,
    ) -> Result<ClientServiceClient<Channel>> {
        let mut last = None;
        for addr in resolve_addrs(&self.cfg.master.addr).await? {
            let fut = connect(
                &self.cfg.master.url,
                addr,
                tls_cfg.clone(),
                creds.hybrid.clone(),
                &creds.cert_der,
                creds.master_key.clone(),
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
        Err(BouncerError::Network(format!(
            "cannot connect to {}: {}",
            self.cfg.master.addr,
            last.unwrap_or_default()
        )))
    }

    async fn session(
        &self,
        creds: &Credentials,
        tls_cfg: &Arc<rustls::ClientConfig>,
        backoff: &mut Duration,
        min: Duration,
    ) -> Result<()> {
        let mut api = self.connect(creds, tls_cfg).await?;
        api.heartbeat(HeartbeatRequest {})
            .await
            .map_err(|s| net_err("heartbeat", s.code()))?;
        self.status.set_reachable(true);
        *backoff = min;
        tokio::select! {
            e = self.subscribe_loop(api.clone()) => Err(e),
            e = self.heartbeat_loop(api) => Err(e),
            () = self.renew_loop(creds, tls_cfg) => Ok(()),
        }
    }

    // ------------------------------------------------------- Erneuerung

    /// Wartet bis zur Fälligkeit und erneuert das Zertifikat; kehrt erst nach einer
    /// erfolgreichen Erneuerung zurück. Fehlgeschlagene Versuche werden mit
    /// verdoppelter Wartezeit (und Jitter) wiederholt.
    async fn renew_loop(&self, creds: &Credentials, tls_cfg: &Arc<rustls::ClientConfig>) {
        let jitter = random_unit();
        let mut failures = 0u32;
        loop {
            let validity = match cert_validity(&creds.cert_der) {
                Ok(v) => v,
                Err(e) => {
                    error!("cannot read the bouncer certificate, renewal disabled: {e}");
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
            match self.renew_once(creds, tls_cfg).await {
                Ok(()) => return,
                Err(e) => {
                    self.status
                        .metrics
                        .inc("cert_renewal_failures_total", &[], 1);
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
    async fn renew_once(
        &self,
        creds: &Credentials,
        tls_cfg: &Arc<rustls::ClientConfig>,
    ) -> Result<()> {
        let mut last = None;
        for addr in resolve_addrs(&self.cfg.master.addr).await? {
            let fut = connect_with_exporter(
                &self.cfg.master.url,
                addr,
                tls_cfg.clone(),
                creds.hybrid.clone(),
                &creds.cert_der,
                creds.master_key.clone(),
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
                    &creds.hybrid,
                    &creds.cert_der,
                    &creds.ca_der,
                    now_ms(),
                ),
            )
            .await
            .map_err(|_| net_err("renew", "timeout"))?
            .map_err(|e| net_err("renew", e))?;
            install_renewed(&self.cfg.keys_dir(), &renewed.cert_der, &renewed.key_pkcs8)?;
            self.status.metrics.inc("cert_renewals_total", &[], 1);
            info!(
                "bouncer certificate renewed (valid until unix time {} ms)",
                renewed.not_after_ms
            );
            return Ok(());
        }
        Err(BouncerError::Network(format!(
            "cannot connect to {} for renewal: {}",
            self.cfg.master.addr,
            last.unwrap_or_default()
        )))
    }

    async fn heartbeat_loop(&self, mut api: ClientServiceClient<Channel>) -> BouncerError {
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

    async fn subscribe_loop(&self, mut api: ClientServiceClient<Channel>) -> BouncerError {
        let mut from_version = self.engine.lock().await.subscribe_from();
        loop {
            let mut stream = match api.subscribe(SubscribeRequest { from_version }).await {
                Ok(r) => r.into_inner(),
                Err(s) => return net_err("subscribe", s.code()),
            };
            loop {
                let msg = match stream.message().await {
                    Ok(Some(m)) => m,
                    Ok(None) => return BouncerError::Network("subscribe stream ended".into()),
                    Err(s) => return net_err("subscribe stream", s.code()),
                };
                if self.on_message(msg).await {
                    info!("delta does not apply, resubscribing from version 0");
                    from_version = 0;
                    break;
                }
            }
        }
    }

    /// Verarbeitet eine Nachricht; `true`, wenn ein Snapshot nötig ist.
    async fn on_message(&self, msg: SyncMessage) -> bool {
        let handled = self
            .engine
            .lock()
            .await
            .handle(msg, now_ms(), Instant::now());
        let m = &self.status.metrics;
        if let Handled::Rejected {
            reason: "state_write",
            detail,
            ..
        } = &handled
        {
            error!("ERROR: state write failed, the message is not applied: {detail}");
            m.inc("state_write_errors_total", &[], 1);
            // Neu abonnieren (Snapshot), sobald das Zustandsverzeichnis wieder
            // beschreibbar ist; bis dahin gilt die Liste nicht als angewendet.
            tokio::time::sleep(STATE_WRITE_RETRY).await;
            return true;
        }
        match handled {
            Handled::Applied(kind) => {
                m.inc("messages_accepted_total", &[("kind", kind.label())], 1);
                self.notify.notify_one();
                false
            }
            Handled::NeedSnapshot => true,
            Handled::Rejected {
                kind,
                reason,
                detail,
            } => {
                warn!("rejected a {} message ({reason}): {detail}", kind.label());
                m.inc(
                    "messages_rejected_total",
                    &[("kind", kind.label()), ("reason", reason)],
                    1,
                );
                false
            }
            Handled::Empty => {
                warn!("empty sync message ignored");
                false
            }
        }
    }

    // --------------------------------------------------------- Abgleich

    async fn reconcile_loop(&self, mut stop: watch::Receiver<bool>) -> Result<()> {
        let mut iv = tokio::time::interval(Duration::from_secs(self.cfg.sync_interval_secs));
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = wait_stop(&mut stop) => return Ok(()),
                _ = iv.tick() => {}
                () = self.notify.notified() => {}
            }
            self.reconcile().await;
        }
    }

    async fn reconcile(&self) {
        let (now, mono) = (now_ms(), Instant::now());
        let reachable = self.status.master_reachable();
        let (view, dry, published) = {
            let e = self.engine.lock().await;
            (
                e.desired(now),
                e.dry_status(mono, reachable),
                e.published().clone(),
            )
        };
        let m = &self.status.metrics;
        m.set("dry_run", &[], if dry.active { 1.0 } else { 0.0 });
        m.set(
            "list_valid",
            &[],
            if view.status == ListStatus::Valid {
                1.0
            } else {
                0.0
            },
        );
        m.set("cut_entries", &[], view.cut as f64);
        m.set(
            "rejected_entries",
            &[("reason", "parts")],
            view.rejected as f64,
        );
        m.set(
            "rejected_entries",
            &[("reason", "wide")],
            view.wide_rejected as f64,
        );
        if let Some(v) = view.version {
            m.set("list_version", &[], v as f64);
        }
        if self.last_dry.swap(dry.active, Ordering::Relaxed) != dry.active {
            if dry.active {
                warn!(
                    "dry-run entered (sources: {:?}); nothing new will be written",
                    dry.sources
                );
            } else {
                warn!("dry-run left; reconciling with the signed blocklist");
            }
        }
        if dry.alarm.is_some() {
            error!("ALARM: signed dry-run control information expired and the master is unreachable; staying in the last valid state");
        }
        if view.status == ListStatus::Empty {
            return;
        }
        if view.status == ListStatus::Expired {
            warn!("blocklist valid_until expired: the desired set is empty");
        }
        for t in &self.targets {
            self.sync_target(t.as_ref(), &view.entries, dry.active)
                .await;
        }
        self.publisher
            .update(&published, &nets(&view.entries), dry.active, true);
    }

    async fn sync_target(&self, t: &dyn Target, entries: &[crate::engine::Entry], dry: bool) {
        let m = &self.status.metrics;
        let name = t.name();
        let l = [("target", name)];
        let accepted: Vec<_> = entries
            .iter()
            .filter(|e| t.accepts(&e.net))
            .cloned()
            .collect();
        let capped = cap_entries(&accepted, t.max_entries());
        if capped.len() < accepted.len() {
            error!(
                "ALARM: target {name} limit of {} reached, {} entries evicted (lowest score first)",
                t.max_entries(),
                accepted.len() - capped.len()
            );
            m.set(
                "evicted_entries",
                &l,
                (accepted.len() - capped.len()) as f64,
            );
        } else {
            m.set("evicted_entries", &l, 0.0);
        }
        let want = nets(&capped);
        let fut = async {
            if dry {
                t.sync_dry(&want).await
            } else {
                t.sync(&want).await
            }
        };
        let result = match tokio::time::timeout(SYNC_TIMEOUT, fut).await {
            Ok(r) => r,
            Err(_) => Err(crate::error::TargetError::Timeout("sync".into())),
        };
        m.set("foreign_entries", &l, t.foreign_entries() as f64);
        match result {
            Ok(r) => {
                m.inc("sync_total", &[("target", name), ("result", "ok")], 1);
                m.inc("entries_added_total", &l, r.added as u64);
                m.inc("entries_removed_total", &l, r.removed as u64);
                m.inc("entries_failed_total", &l, r.failed as u64);
                m.set("entries_deferred", &l, r.deferred as f64);
                if r.failed > 0 || r.deferred > 0 {
                    warn!(
                        "target {name}: {} change(s) failed, {} deferred to the next sync",
                        r.failed, r.deferred
                    );
                }
                m.set("entries", &l, r.total as f64);
                m.set(
                    "last_success_timestamp_seconds",
                    &l,
                    (now_ms() / 1000) as f64,
                );
                if r.added + r.removed > 0 {
                    info!(
                        "target {name}: +{} -{} (now {})",
                        r.added, r.removed, r.total
                    );
                }
                let newly = {
                    let mut seen = self
                        .would_seen
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let prev = seen
                        .insert(name.to_owned(), r.would_block.clone())
                        .unwrap_or_default();
                    r.would_block
                        .iter()
                        .filter(|n| !prev.contains(*n))
                        .copied()
                        .collect::<Vec<_>>()
                };
                for n in newly.iter().take(20) {
                    info!("dry-run: würde sperren {n} (target {name})");
                }
                if newly.len() > 20 {
                    info!(
                        "dry-run: würde sperren: {} weitere Einträge (target {name})",
                        newly.len() - 20
                    );
                }
                m.inc("would_block_total", &l, newly.len() as u64);
                m.set("would_block", &l, r.would_block.len() as f64);
            }
            Err(e) => {
                warn!("target {name}: sync failed: {e}");
                m.inc("sync_total", &[("target", name), ("result", "error")], 1);
            }
        }
    }
}
