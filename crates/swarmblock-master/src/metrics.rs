//! Metriken und Health (TECH_STACK 2.7, 3): Prometheus-Export auf eigenem Listener.
//!
//! Der Listener `metrics_listen` liefert `/metrics` (optional mit Bearer-Token, wenn
//! `metrics_token_file` gesetzt ist) und das unauthentifizierte `/healthz` (nur `ok`).
//! Metriken tragen nie IP-Adressen als Label, nur Zone, Grund, Ergebnis oder Status.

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

/// Zeitlimit je Anfrage an den Metriken-Listener.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Kuerzeste Laenge des Metriken-Tokens.
const MIN_TOKEN_LEN: usize = 16;
/// Laengste Laenge des Metriken-Tokens.
const MAX_TOKEN_LEN: usize = 512;
/// Histogramm-Grenzen der Job-Laufzeiten (Sekunden).
const JOB_BUCKETS: &[f64] = &[0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 30.0, 120.0];

// ------------------------------------------------------------------ Recorder

static INSTALLED: Mutex<Option<PrometheusHandle>> = Mutex::new(None);

/// Installiert den globalen Prometheus-Recorder (idempotent) und liefert das Handle.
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

// ------------------------------------------------------------------ Zaehler

/// Angenommene Signale einer Zone.
pub fn signals_accepted(zone: &str, n: u64) {
    counter!("swarmblock_signals_accepted_total", "zone" => zone.to_owned()).increment(n);
}

/// Verworfene Signale (Grund: `malformed`, `window`, `protected`, `unknown_scenario`,
/// `observation`, `duplicate`).
pub fn signals_rejected(zone: &str, reason: &'static str, n: u64) {
    if n > 0 {
        counter!("swarmblock_signals_rejected_total", "zone" => zone.to_owned(), "reason" => reason)
            .increment(n);
    }
}

/// Abgelehnter Batch (Grund z. B. `rate_limited`, `too_large`, `replay`).
pub fn batch_rejected(zone: &str, reason: &'static str) {
    counter!("swarmblock_batches_rejected_total", "zone" => zone.to_owned(), "reason" => reason)
        .increment(1);
}

/// Erzeugte Decision (Bewertung, nicht manuell).
pub fn decision_created(zone: &str) {
    counter!("swarmblock_decisions_created_total", "zone" => zone.to_owned()).increment(1);
}

/// Abgelaufene Decision.
pub fn decision_expired(zone: &str) {
    counter!("swarmblock_decisions_expired_total", "zone" => zone.to_owned()).increment(1);
}

/// Gesendeter Snapshot.
pub fn snapshot_sent(zone: &str) {
    counter!("swarmblock_snapshots_sent_total", "zone" => zone.to_owned()).increment(1);
}

/// Gesendetes Delta.
pub fn delta_sent(zone: &str) {
    counter!("swarmblock_deltas_sent_total", "zone" => zone.to_owned()).increment(1);
}

/// Gekuerzter Snapshot.
pub fn snapshot_truncated(zone: &str) {
    counter!("swarmblock_snapshot_truncations_total", "zone" => zone.to_owned()).increment(1);
}

/// Alarm: Allowlist eines Scopes ueber der signierten Obergrenze (gedrosselt je Scope).
pub fn allowlist_over_cap(scope: &str) {
    counter!("swarmblock_allowlist_over_cap_total", "scope" => scope.to_owned()).increment(1);
}

/// Trust-Abzug (Grund: `false_positive`, `rate_limit_violation`, `invalid_signature`).
pub fn trust_penalty(zone: &str, reason: &'static str) {
    counter!("swarmblock_trust_penalties_total", "zone" => zone.to_owned(), "reason" => reason)
        .increment(1);
}

/// Verworfene Client-Adressen, weil die Adresstabelle voll ist (Schutz eigener Clients fehlt).
pub fn client_ip_overflow(dropped: u64) {
    counter!("swarmblock_client_ip_overflow_total").increment(dropped);
}

/// Ergebnis eines Enrollments (`success`, `rate_limited`, `invalid`, `denied`, `internal`).
pub fn enrollment(result: &'static str) {
    counter!("swarmblock_enrollments_total", "result" => result).increment(1);
}

/// Ergebnis einer Zertifikatserneuerung (`kind`: `client`/`bouncer`; `result`: `success`,
/// `rate_limited`, `invalid`, `denied`, `internal`).
pub fn cert_renewal(kind: &'static str, result: &'static str) {
    counter!("swarmblock_cert_renewals_total", "kind" => kind, "result" => result).increment(1);
}

/// Das Serverzertifikat des Masters wurde neu ausgestellt.
pub fn server_cert_renewed() {
    counter!("swarmblock_server_cert_renewals_total").increment(1);
}

/// Restlaufzeit der Master-CA und des Serverzertifikats in Sekunden (negativ: abgelaufen).
pub fn cert_expiry(ca_expires_in_s: i64, server_cert_expires_in_s: i64) {
    gauge!("swarmblock_ca_expires_in_seconds").set(ca_expires_in_s as f64);
    gauge!("swarmblock_server_cert_expires_in_seconds").set(server_cert_expires_in_s as f64);
}

/// Admin-API-Anfrage nach HTTP-Status.
pub fn api_request(status: u16) {
    counter!("swarmblock_api_requests_total", "status" => status.to_string()).increment(1);
}

/// Fehlgeschlagene Authentifizierung der Admin-API.
pub fn api_auth_failure(reason: &'static str) {
    counter!("swarmblock_api_auth_failures_total", "reason" => reason).increment(1);
}

/// Anfrage von einer nicht erlaubten Quell-IP (403).
pub fn api_source_denied() {
    counter!("swarmblock_api_source_denied_total").increment(1);
}

/// Ungueltiger `X-Forwarded-For` eines vertrauten Proxys.
pub fn api_xff_invalid() {
    counter!("swarmblock_api_xff_invalid_total").increment(1);
}

/// Portal-Anfrage nach HTTP-Status (ohne personenbezogene Labels).
pub fn portal_request(status: u16) {
    counter!("swarmblock_portal_requests_total", "status" => status.to_string()).increment(1);
}

/// Neu angelegter Account ueber das Portal.
pub fn portal_registration() {
    counter!("swarmblock_portal_registrations_total").increment(1);
}

/// Erfolgreiche Anmeldung im Portal.
pub fn portal_login() {
    counter!("swarmblock_portal_logins_total").increment(1);
}

/// Mail-Versand des Portals (`sent`, `failed`, `dropped` = Warteschlange voll,
/// `limited` = Stundenlimit, `limited_new` = Anteil fuer Registrierungen ausgeschoepft,
/// `evicted` = ein Anmelde-Link wich einer Benachrichtigung).
pub fn portal_mail(result: &'static str) {
    counter!("swarmblock_portal_mails_total", "result" => result).increment(1);
}

/// Alarmereignis des Portals (`limiter_full`, `link_domain`, `links_evicted`,
/// `mail_limited`, `mail_new_limited`, `mail_queue_full`, `mail_evicted`, `maintenance_stuck`); jedes Ereignis wird gezaehlt, die
/// Logzeile ist gedrosselt.
pub fn portal_alarm(kind: &'static str) {
    counter!("swarmblock_portal_alarms_total", "kind" => kind).increment(1);
}

/// Rate-Limit-Treffer des Portals (`link_ip`, `link_net`, `link_address`,
/// `token_account`, `token_ip`, `request_ip`).
pub fn portal_rate_limited(kind: &'static str) {
    counter!("swarmblock_portal_rate_limited_total", "limit" => kind).increment(1);
}

/// Peer verbunden (`true`) bzw. getrennt (`false`); Gauge je Peer-ID.
pub fn peer_connected(peer: &str, connected: bool) {
    gauge!("swarmblock_peer_connected", "peer" => peer.to_owned())
        .set(f64::from(u8::from(connected)));
    counter!("swarmblock_peer_connection_events_total", "peer" => peer.to_owned(), "event" => if connected { "connected" } else { "disconnected" })
        .increment(1);
}

/// Akzeptierte (geprueft und abgelegte) Nachricht eines Peers.
pub fn peer_message_received(peer: &str) {
    counter!("swarmblock_peer_messages_received_total", "peer" => peer.to_owned()).increment(1);
}

/// An einen Peer gesendete Nachricht.
pub fn peer_message_sent(peer: &str) {
    counter!("swarmblock_peer_messages_sent_total", "peer" => peer.to_owned()).increment(1);
}

/// Verworfene eingehende Peer-Nachricht (Grund z. B. `receive_mode_none`, `rate_limited`,
/// `too_large`, `malformed`, `hop_limit`, `replay`, `expired`, `bad_signature`).
pub fn peer_message_dropped(peer: &str, reason: &'static str) {
    counter!("swarmblock_peer_messages_dropped_total", "peer" => peer.to_owned(), "reason" => reason)
        .increment(1);
}

/// Sequenz- oder Fensterfehler einer eingehenden Peer-Nachricht.
pub fn peer_sequence_error(peer: &str) {
    counter!("swarmblock_peer_sequence_errors_total", "peer" => peer.to_owned()).increment(1);
}

/// Bewertete eingehende Peer-Decision nach Ergebnis (`applied`, `observed`, `pending`,
/// `duplicate` oder Ablehnungsgrund).
pub fn peer_decision_received(peer: &str, result: &'static str) {
    counter!("swarmblock_peer_decisions_received_total", "peer" => peer.to_owned(), "result" => result)
        .increment(1);
}

/// In eine Zone uebernommene Peer-Decisions.
pub fn peer_decision_applied(zone: &str) {
    counter!("swarmblock_peer_decisions_applied_total", "zone" => zone.to_owned()).increment(1);
}

/// An einen Peer gesendete Decisions.
pub fn peer_decision_sent(peer: &str) {
    counter!("swarmblock_peer_decisions_sent_total", "peer" => peer.to_owned()).increment(1);
}

/// Ein Peer hat sein Quellen-Limit ueberschritten.
pub fn peer_source_limit_exceeded(peer: &str) {
    counter!("swarmblock_peer_source_limit_exceeded_total", "peer" => peer.to_owned()).increment(1);
}

/// Lauf eines Hintergrundjobs.
pub fn job_run(job: &'static str, elapsed: Duration, ok: bool) {
    histogram!("swarmblock_job_duration_seconds", "job" => job).record(elapsed.as_secs_f64());
    counter!("swarmblock_job_runs_total", "job" => job, "result" => if ok { "ok" } else { "error" })
        .increment(1);
}

/// Haelt den Zaehler `swarmblock_streams_active` fuer die Lebensdauer eines Streams hoch.
#[derive(Debug)]
pub struct StreamGauge(());

impl StreamGauge {
    /// Stream geoeffnet.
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

/// Aktualisiert die Gauges, die aus dem Zustand berechnet werden (beim Abruf,
/// hoechstens alle 15 Sekunden):
/// aktive Decisions je Zone und Dry-Run-Status von Master, Zonen und Clients.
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

/// Prueft, ob `addr` gebunden werden darf: Loopback immer, sonst nur in `networks`.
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

/// Bindet den Metriken-Listener (mit Pruefung gegen `admin_allowed_networks`).
pub async fn bind_metrics(
    addr: SocketAddr,
    networks: &[ipnet::IpNet],
) -> Result<TcpListener, MasterError> {
    check_bind_allowed(addr, networks).map_err(MasterError::Invalid)?;
    Ok(TcpListener::bind(addr).await?)
}

/// Bearer-Token des Metriken-Listeners (nur als Hash im Speicher).
#[derive(Clone)]
pub struct MetricsToken(blake3::Hash);

impl std::fmt::Debug for MetricsToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MetricsToken(..)")
    }
}

impl MetricsToken {
    /// Token aus Text (nur sichtbare ASCII-Zeichen, 16 bis 512 Zeichen).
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

    /// Liest das Token aus einer Datei (Rechte `0600`, keine Rechte fuer Gruppe/Andere).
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

    /// Konstantzeitiger Vergleich (ueber den Hash des vorgelegten Tokens).
    fn matches(&self, presented: &str) -> bool {
        blake3::hash(presented.as_bytes()) == self.0
    }
}

/// Mindestabstand zwischen zwei DB-gestuetzten Gauge-Berechnungen.
const GAUGE_REFRESH_INTERVAL: Duration = Duration::from_secs(15);

/// Zeitstempel der letzten Gauge-Berechnung (begrenzt die DB-Last durch Scrapes).
#[derive(Default)]
struct GaugeCache {
    last: tokio::sync::Mutex<Option<std::time::Instant>>,
}

impl GaugeCache {
    /// Fuehrt `f` nur aus, wenn die letzte Ausfuehrung mindestens `interval`
    /// zurueckliegt; gleichzeitige Aufrufer warten und nutzen das Ergebnis mit.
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

/// Betreibt den Metriken-Listener bis `shutdown` fertig ist.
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
