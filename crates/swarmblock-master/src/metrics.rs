//! Metrics and health (TECH_STACK 2.7, 3): Prometheus export on its own listener.
//!
//! The listener `metrics_listen` serves `/metrics` (optionally with a bearer token, if
//! `metrics_token_file` is set) and the unauthenticated `/healthz` (only `ok`).
//! Metrics never carry IP addresses as labels, only zone, reason, result or status.

use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::extract::State;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use metrics::{counter, gauge, histogram};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use tokio::net::TcpListener;
use tower_http::timeout::TimeoutLayer;

use crate::error::MasterError;
use crate::state::{MasterState, MasterStore};

/// Time limit per request to the metrics listener.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Shortest length of the metrics token.
const MIN_TOKEN_LEN: usize = 16;
/// Longest length of the metrics token.
const MAX_TOKEN_LEN: usize = 512;
/// Histogram bounds of the job runtimes (seconds).
const JOB_BUCKETS: &[f64] = &[0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 30.0, 120.0];

// ------------------------------------------------------------------ Recorder

static INSTALLED: Mutex<Option<PrometheusHandle>> = Mutex::new(None);

/// Installs the global Prometheus recorder (idempotent) and returns the handle.
pub fn install_recorder() -> Result<PrometheusHandle, MasterError> {
    let mut slot = INSTALLED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(h) = slot.as_ref() {
        return Ok(h.clone());
    }
    let handle = PrometheusBuilder::new()
        .set_buckets_for_metric(
            Matcher::Full("swarmblock_job_duration_seconds".to_owned()),
            JOB_BUCKETS,
        )
        .map_err(|e| MasterError::Invalid(format!("metrics buckets: {e}")))?
        .install_recorder()
        .map_err(|e| MasterError::Invalid(format!("cannot install metrics recorder: {e}")))?;
    *slot = Some(handle.clone());
    Ok(handle)
}

// ------------------------------------------------------------------ Counters

/// Accepted signals of a zone.
pub fn signals_accepted(zone: &str, n: u64) {
    counter!("swarmblock_signals_accepted_total", "zone" => zone.to_owned()).increment(n);
}

/// Discarded signals (reason: `malformed`, `window`, `protected`, `unknown_scenario`,
/// `observation`, `duplicate`).
pub fn signals_rejected(zone: &str, reason: &'static str, n: u64) {
    if n > 0 {
        counter!("swarmblock_signals_rejected_total", "zone" => zone.to_owned(), "reason" => reason)
            .increment(n);
    }
}

/// Rejected batch (reason e.g. `rate_limited`, `too_large`, `replay`).
pub fn batch_rejected(zone: &str, reason: &'static str) {
    counter!("swarmblock_batches_rejected_total", "zone" => zone.to_owned(), "reason" => reason)
        .increment(1);
}

/// Created decision (evaluation, not manual).
pub fn decision_created(zone: &str) {
    counter!("swarmblock_decisions_created_total", "zone" => zone.to_owned()).increment(1);
}

/// Expired decision.
pub fn decision_expired(zone: &str) {
    counter!("swarmblock_decisions_expired_total", "zone" => zone.to_owned()).increment(1);
}

/// Sent snapshot.
pub fn snapshot_sent(zone: &str) {
    counter!("swarmblock_snapshots_sent_total", "zone" => zone.to_owned()).increment(1);
}

/// Sent delta.
pub fn delta_sent(zone: &str) {
    counter!("swarmblock_deltas_sent_total", "zone" => zone.to_owned()).increment(1);
}

/// Truncated snapshot.
pub fn snapshot_truncated(zone: &str) {
    counter!("swarmblock_snapshot_truncations_total", "zone" => zone.to_owned()).increment(1);
}

/// Alarm: allowlist of a scope above the signed cap (throttled per scope).
pub fn allowlist_over_cap(scope: &str) {
    counter!("swarmblock_allowlist_over_cap_total", "scope" => scope.to_owned()).increment(1);
}

/// Download of a known service (`service` is a configured name, so the label set is bounded).
pub fn known_service_fetch(service: &str, ok: bool) {
    counter!("swarmblock_known_service_fetches_total", "service" => service.to_owned(), "result" => if ok { "ok" } else { "error" })
        .increment(1);
}

/// Enforcer report of a client accepted with a heartbeat (per zone).
pub fn enforcer_report(zone: &str) {
    counter!("swarmblock_enforcer_reports_total", "zone" => zone.to_owned()).increment(1);
}

/// Enforcer report dropped as invalid (per zone and reason).
pub fn enforcer_report_dropped(zone: &str, reason: &'static str) {
    counter!("swarmblock_enforcer_reports_dropped_total", "zone" => zone.to_owned(), "reason" => reason)
        .increment(1);
}

/// Cases skipped from a valid enforcer report because their time is implausible (per zone and
/// reason).
pub fn enforcer_cases_skipped(zone: &str, reason: &'static str, n: u64) {
    counter!("swarmblock_enforcer_cases_skipped_total", "zone" => zone.to_owned(), "reason" => reason)
        .increment(n);
}

/// Heartbeat rejected before its message is decoded, because the request is larger than the
/// heartbeat limit (reason: `too_large`).
pub fn heartbeat_rejected(reason: &'static str) {
    counter!("swarmblock_heartbeat_rejected_total", "reason" => reason).increment(1);
}

/// Alarm raised from an enforcer report or from a missing enforcer answer (per zone and
/// condition, after the one-hour dedupe per client).
pub fn enforcer_alarm(zone: &str, condition: &'static str) {
    counter!("swarmblock_enforcer_alarms_total", "zone" => zone.to_owned(), "condition" => condition)
        .increment(1);
}

/// Trust deduction (reason: `false_positive`, `rate_limit_violation`, `invalid_signature`).
pub fn trust_penalty(zone: &str, reason: &'static str) {
    counter!("swarmblock_trust_penalties_total", "zone" => zone.to_owned(), "reason" => reason)
        .increment(1);
}

/// Discarded client addresses because the address table is full (own-client protection missing).
pub fn client_ip_overflow(dropped: u64) {
    counter!("swarmblock_client_ip_overflow_total").increment(dropped);
}

/// Result of an enrollment (`success`, `rate_limited`, `invalid`, `denied`, `internal`).
pub fn enrollment(result: &'static str) {
    counter!("swarmblock_enrollments_total", "result" => result).increment(1);
}

/// Result of a certificate renewal (`kind`: `client`/`bouncer`; `result`: `success`,
/// `rate_limited`, `invalid`, `denied`, `internal`).
pub fn cert_renewal(kind: &'static str, result: &'static str) {
    counter!("swarmblock_cert_renewals_total", "kind" => kind, "result" => result).increment(1);
}

/// The server certificate of the master was reissued.
pub fn server_cert_renewed() {
    counter!("swarmblock_server_cert_renewals_total").increment(1);
}

/// Remaining lifetime of the master CA and the server certificate in seconds (negative: expired).
pub fn cert_expiry(ca_expires_in_s: i64, server_cert_expires_in_s: i64) {
    gauge!("swarmblock_ca_expires_in_seconds").set(ca_expires_in_s as f64);
    gauge!("swarmblock_server_cert_expires_in_seconds").set(server_cert_expires_in_s as f64);
}

/// Admin API request by HTTP status.
pub fn api_request(status: u16) {
    counter!("swarmblock_api_requests_total", "status" => status.to_string()).increment(1);
}

/// Failed authentication of the admin API.
pub fn api_auth_failure(reason: &'static str) {
    counter!("swarmblock_api_auth_failures_total", "reason" => reason).increment(1);
}

/// Request from a source IP that is not allowed (403).
pub fn api_source_denied() {
    counter!("swarmblock_api_source_denied_total").increment(1);
}

/// Invalid `X-Forwarded-For` of a trusted proxy.
pub fn api_xff_invalid() {
    counter!("swarmblock_api_xff_invalid_total").increment(1);
}

/// Portal request by HTTP status (without personal labels).
pub fn portal_request(status: u16) {
    counter!("swarmblock_portal_requests_total", "status" => status.to_string()).increment(1);
}

/// Newly created account via the portal.
pub fn portal_registration() {
    counter!("swarmblock_portal_registrations_total").increment(1);
}

/// Successful sign-in at the portal.
pub fn portal_login() {
    counter!("swarmblock_portal_logins_total").increment(1);
}

/// Mail dispatch of the portal (`sent`, `failed`, `dropped` = queue full,
/// `limited` = hourly limit, `limited_new` = share for registrations exhausted,
/// `evicted` = a login link gave way to a notification).
pub fn portal_mail(result: &'static str) {
    counter!("swarmblock_portal_mails_total", "result" => result).increment(1);
}

/// Alarm event of the portal (`limiter_full`, `link_domain`, `links_evicted`,
/// `mail_limited`, `mail_new_limited`, `mail_queue_full`, `mail_evicted`, `maintenance_stuck`);
/// every event is counted, the log line is throttled.
pub fn portal_alarm(kind: &'static str) {
    counter!("swarmblock_portal_alarms_total", "kind" => kind).increment(1);
}

/// Rate-limit hits of the portal (`link_ip`, `link_net`, `link_address`,
/// `token_account`, `token_ip`, `request_ip`).
pub fn portal_rate_limited(kind: &'static str) {
    counter!("swarmblock_portal_rate_limited_total", "limit" => kind).increment(1);
}

/// Peer connected (`true`) or disconnected (`false`); gauge per peer ID.
pub fn peer_connected(peer: &str, connected: bool) {
    gauge!("swarmblock_peer_connected", "peer" => peer.to_owned())
        .set(f64::from(u8::from(connected)));
    counter!("swarmblock_peer_connection_events_total", "peer" => peer.to_owned(), "event" => if connected { "connected" } else { "disconnected" })
        .increment(1);
}

/// Accepted (checked and stored) message of a peer.
pub fn peer_message_received(peer: &str) {
    counter!("swarmblock_peer_messages_received_total", "peer" => peer.to_owned()).increment(1);
}

/// Message sent to a peer.
pub fn peer_message_sent(peer: &str) {
    counter!("swarmblock_peer_messages_sent_total", "peer" => peer.to_owned()).increment(1);
}

/// Discarded incoming peer message (reason e.g. `receive_mode_none`, `rate_limited`,
/// `too_large`, `malformed`, `hop_limit`, `replay`, `expired`, `bad_signature`).
pub fn peer_message_dropped(peer: &str, reason: &'static str) {
    counter!("swarmblock_peer_messages_dropped_total", "peer" => peer.to_owned(), "reason" => reason)
        .increment(1);
}

/// Sequence or window error of an incoming peer message.
pub fn peer_sequence_error(peer: &str) {
    counter!("swarmblock_peer_sequence_errors_total", "peer" => peer.to_owned()).increment(1);
}

/// Evaluated incoming peer decision by result (`applied`, `observed`, `pending`,
/// `duplicate` or rejection reason).
pub fn peer_decision_received(peer: &str, result: &'static str) {
    counter!("swarmblock_peer_decisions_received_total", "peer" => peer.to_owned(), "result" => result)
        .increment(1);
}

/// Peer decisions adopted into a zone.
pub fn peer_decision_applied(zone: &str) {
    counter!("swarmblock_peer_decisions_applied_total", "zone" => zone.to_owned()).increment(1);
}

/// Decisions sent to a peer.
pub fn peer_decision_sent(peer: &str) {
    counter!("swarmblock_peer_decisions_sent_total", "peer" => peer.to_owned()).increment(1);
}

/// A peer has exceeded its source limit.
pub fn peer_source_limit_exceeded(peer: &str) {
    counter!("swarmblock_peer_source_limit_exceeded_total", "peer" => peer.to_owned()).increment(1);
}

/// Run of a background job.
/// One run of the adjustment of existing block decisions (never-block or allowlist): duration
/// and number of planned decisions per trigger.
pub fn adjustment_run(trigger: &str, elapsed: Duration, decisions: usize) {
    histogram!("swarmblock_adjustment_duration_seconds", "trigger" => trigger.to_owned())
        .record(elapsed.as_secs_f64());
    counter!("swarmblock_adjustment_decisions_total", "trigger" => trigger.to_owned())
        .increment(u64::try_from(decisions).unwrap_or(u64::MAX));
}

pub fn job_run(job: &'static str, elapsed: Duration, ok: bool) {
    histogram!("swarmblock_job_duration_seconds", "job" => job).record(elapsed.as_secs_f64());
    counter!("swarmblock_job_runs_total", "job" => job, "result" => if ok { "ok" } else { "error" })
        .increment(1);
}

/// Keeps the counter `swarmblock_streams_active` up for the lifetime of a stream.
#[derive(Debug)]
pub struct StreamGauge(());

impl StreamGauge {
    /// Stream opened.
    #[must_use]
    pub fn open() -> Self {
        gauge!("swarmblock_streams_active").increment(1.0);
        Self(())
    }
}

impl Drop for StreamGauge {
    fn drop(&mut self) {
        gauge!("swarmblock_streams_active").decrement(1.0);
    }
}

// -------------------------------------------------------------------- Gauges

/// Updates the gauges that are computed from the state (on scrape,
/// at most every 15 seconds):
/// active decisions per zone and dry-run status of master, zones and clients.
pub async fn refresh_gauges<S: MasterStore>(state: &MasterState<S>) {
    let now = state.now();
    state.publish_cert_expiry();
    let active = |enabled: bool, until: Option<i64>| enabled && until.is_none_or(|u| u > now);
    match state.master_dry_run().await {
        Ok(m) => {
            gauge!("swarmblock_dry_run_active", "scope" => "master")
                .set(f64::from(u8::from(active(m.enabled, m.until))));
        }
        Err(e) => tracing::warn!(error = %e, "metrics: master dry-run unavailable"),
    }
    let zones = match state.store.list_zones().await {
        Ok(z) => z,
        Err(e) => {
            tracing::warn!(error = %e, "metrics: cannot list zones");
            return;
        }
    };
    for z in zones {
        gauge!("swarmblock_dry_run_active", "scope" => "zone", "zone" => z.zone_id.clone())
            .set(f64::from(u8::from(active(z.dry_run, z.dry_run_until))));
        match state.store.active_decisions(&z.zone_id, now).await {
            Ok(d) => {
                gauge!("swarmblock_decisions_active", "zone" => z.zone_id.clone())
                    .set(d.len() as f64);
            }
            Err(e) => tracing::warn!(error = %e, "metrics: cannot count decisions"),
        }
        match state.store.list_clients(&z.zone_id).await {
            Ok(c) => {
                let n = c
                    .iter()
                    .filter(|c| active(c.dry_run, c.dry_run_until))
                    .count();
                gauge!("swarmblock_dry_run_clients", "zone" => z.zone_id.clone()).set(n as f64);
            }
            Err(e) => tracing::warn!(error = %e, "metrics: cannot list clients"),
        }
    }
}

// ------------------------------------------------------------------ Listener

/// Checks whether `addr` may be bound: loopback always, otherwise only in `networks`.
pub fn check_bind_allowed(addr: SocketAddr, networks: &[ipnet::IpNet]) -> Result<(), String> {
    let ip = swarmblock_core::net::normalize_ip(addr.ip());
    if ip.is_loopback() || networks.iter().any(|n| n.contains(&ip)) {
        Ok(())
    } else {
        Err(format!(
            "metrics_listen {addr} is not a loopback address and not inside admin_allowed_networks"
        ))
    }
}

/// Binds the metrics listener (checked against `admin_allowed_networks`).
pub async fn bind_metrics(
    addr: SocketAddr,
    networks: &[ipnet::IpNet],
) -> Result<TcpListener, MasterError> {
    check_bind_allowed(addr, networks).map_err(MasterError::Invalid)?;
    Ok(TcpListener::bind(addr).await?)
}

/// Bearer token of the metrics listener (only as a hash in memory).
#[derive(Clone)]
pub struct MetricsToken(blake3::Hash);

impl std::fmt::Debug for MetricsToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MetricsToken(..)")
    }
}

impl MetricsToken {
    /// Token from text (only visible ASCII characters, 16 to 512 characters).
    pub fn new(token: &str) -> Result<Self, MasterError> {
        let ok = (MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&token.len())
            && token.bytes().all(|b| b.is_ascii_graphic());
        if !ok {
            return Err(MasterError::Invalid(format!(
                "metrics token must be {MIN_TOKEN_LEN} to {MAX_TOKEN_LEN} visible ASCII characters"
            )));
        }
        Ok(Self(blake3::hash(token.as_bytes())))
    }

    /// Reads the token from a file (permissions `0600`, no rights for group/others).
    pub fn from_file(path: &Path) -> Result<Self, MasterError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)?.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(MasterError::Invalid(format!(
                    "metrics_token_file {} must not be accessible by group or others",
                    path.display()
                )));
            }
        }
        Self::new(std::fs::read_to_string(path)?.trim())
    }

    /// Constant-time comparison (via the hash of the presented token).
    fn matches(&self, presented: &str) -> bool {
        blake3::hash(presented.as_bytes()) == self.0
    }
}

/// Minimum interval between two DB-backed gauge computations.
const GAUGE_REFRESH_INTERVAL: Duration = Duration::from_secs(15);

/// Timestamp of the last gauge computation (limits DB load from scrapes).
#[derive(Default)]
struct GaugeCache {
    last: tokio::sync::Mutex<Option<std::time::Instant>>,
}

impl GaugeCache {
    /// Runs `f` only if the last run lies at least `interval` back;
    /// concurrent callers wait and share the result.
    async fn refresh_if_due<F, Fut>(&self, interval: Duration, f: F) -> bool
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = ()>,
    {
        let mut last = self.last.lock().await;
        if last.is_some_and(|t| t.elapsed() < interval) {
            return false;
        }
        f().await;
        *last = Some(std::time::Instant::now());
        true
    }
}

struct App<S> {
    gauges: GaugeCache,
    handle: PrometheusHandle,
    token: Option<MetricsToken>,
    state: Arc<MasterState<S>>,
}

fn authorized<S>(app: &App<S>, headers: &HeaderMap) -> bool {
    let Some(token) = &app.token else {
        return true;
    };
    headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|presented| token.matches(presented.trim()))
}

async fn metrics_handler<S: MasterStore>(
    State(app): State<Arc<App<S>>>,
    headers: HeaderMap,
) -> Response {
    if !authorized(&app, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            [(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"))],
        )
            .into_response();
    }
    app.gauges
        .refresh_if_due(GAUGE_REFRESH_INTERVAL, || refresh_gauges(&app.state))
        .await;
    (
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        app.handle.render(),
    )
        .into_response()
}

async fn healthz() -> &'static str {
    "ok"
}

/// Runs the metrics listener until `shutdown` completes.
pub async fn serve_metrics<S: MasterStore>(
    listener: TcpListener,
    handle: PrometheusHandle,
    token: Option<MetricsToken>,
    state: Arc<MasterState<S>>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), MasterError> {
    let app = Arc::new(App {
        gauges: GaugeCache::default(),
        handle,
        token,
        state,
    });
    let router = Router::new()
        .route("/metrics", get(metrics_handler::<S>))
        .route("/healthz", get(healthz))
        .layer(tower_http::set_header::SetResponseHeaderLayer::overriding(
            CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .with_state(app);
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_rules() {
        assert!(MetricsToken::new("short").is_err());
        assert!(MetricsToken::new("has space in it 1234567").is_err());
        let t = MetricsToken::new("0123456789abcdef").unwrap();
        assert!(t.matches("0123456789abcdef"));
        assert!(!t.matches("0123456789abcdeg"));
        assert!(!t.matches(""));
    }

    #[tokio::test]
    async fn gauge_refresh_is_rate_limited() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let cache = GaugeCache::default();
        let n = AtomicU32::new(0);
        let run = |interval| {
            cache.refresh_if_due(interval, || async {
                n.fetch_add(1, Ordering::SeqCst);
            })
        };
        assert!(run(Duration::from_secs(60)).await);
        assert!(!run(Duration::from_secs(60)).await);
        assert!(!run(Duration::from_secs(60)).await);
        assert_eq!(n.load(Ordering::SeqCst), 1);
        assert!(run(Duration::ZERO).await);
        assert_eq!(n.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn bind_rules() {
        let any: SocketAddr = "0.0.0.0:9464".parse().unwrap();
        assert!(check_bind_allowed(any, &[]).is_err());
        assert!(check_bind_allowed(any, &["0.0.0.0/0".parse().unwrap()]).is_ok());
        assert!(check_bind_allowed("127.0.0.1:9464".parse().unwrap(), &[]).is_ok());
    }
}
