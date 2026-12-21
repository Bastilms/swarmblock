//! TLS-Listener der Admin-API (TLS 1.3, nur X25519MLKEM768, kein Client-Zertifikat,
//! keine Session-Wiederaufnahme, kein 0-RTT).

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::http::header::{CACHE_CONTROL, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS};
use axum::http::{HeaderValue, StatusCode};
use axum::routing::{delete, get, post, put};
use axum::{Extension, Json, Router};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as ConnBuilder;
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio_rustls::rustls::server::NoServerSessionStorage;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;
use utoipa::OpenApi;

use super::auth::{ApiState, ClientAddr};
use super::handlers as h;
use super::openapi::ApiDoc;
use crate::error::MasterError;
use crate::identity::MasterIdentity;

/// Hoechstgroesse eines Request-Bodys.
const MAX_BODY_BYTES: usize = 256 * 1024;
/// Zeitlimit je Anfrage.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Gleichzeitig offene Verbindungen.
const MAX_CONNECTIONS: usize = 256;
/// Gleichzeitig offene Verbindungen je Peer-IP.
const MAX_CONNECTIONS_PER_IP: usize = 32;
/// Intervall der Limiter-Bereinigung.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(300);

async fn openapi_json() -> Json<utoipa::openapi::OpenApi> {
    Json(ApiDoc::openapi())
}

/// Router der Admin-API.
pub fn router(state: Arc<ApiState>) -> Router {
    Router::new()
        .route("/api/v1/openapi.json", get(openapi_json))
        .route("/api/v1/health", get(h::health))
        .route("/api/v1/zones", get(h::list_zones).post(h::create_zone))
        .route(
            "/api/v1/zones/{zone}/policy",
            get(h::get_policy).put(h::put_policy),
        )
        .route("/api/v1/zones/{zone}/dry-run", put(h::put_zone_dry_run))
        .route(
            "/api/v1/master/dry-run",
            get(h::get_master_dry_run).put(h::put_master_dry_run),
        )
        .route("/api/v1/me", get(super::session::me))
        .route("/api/v1/session/login", post(super::session::login))
        .route("/api/v1/session/logout", post(super::session::logout))
        .route(
            "/api/v1/users",
            get(super::user_admin::list_users).post(super::user_admin::create_user_handler),
        )
        .route(
            "/api/v1/users/{name}",
            delete(super::user_admin::delete_user),
        )
        .route(
            "/api/v1/users/{name}/disabled",
            put(super::user_admin::put_user_disabled),
        )
        .route("/api/v1/zones/{zone}/clients", get(h::list_clients))
        .route(
            "/api/v1/zones/{zone}/clients/{client}/approve",
            post(h::approve_client),
        )
        .route(
            "/api/v1/zones/{zone}/clients/{client}/suspend",
            post(h::suspend_client),
        )
        .route(
            "/api/v1/zones/{zone}/clients/{client}",
            delete(h::remove_client),
        )
        .route(
            "/api/v1/zones/{zone}/clients/{client}/dry-run",
            put(h::put_client_dry_run),
        )
        .route(
            "/api/v1/zones/{zone}/enrollment-tokens",
            post(h::create_enrollment_token),
        )
        .route("/api/v1/zones/{zone}/decisions", get(h::list_decisions))
        .route("/api/v1/zones/{zone}/decisions/block", post(h::block))
        .route("/api/v1/zones/{zone}/decisions/allow", post(h::allow))
        .route(
            "/api/v1/zones/{zone}/decisions/{decision}",
            delete(h::remove_decision),
        )
        .route(
            "/api/v1/allowlist/global",
            get(h::get_global_allowlist).put(h::put_global_allowlist),
        )
        .route(
            "/api/v1/zones/{zone}/allowlist",
            get(h::get_zone_allowlist).put(h::put_zone_allowlist),
        )
        .route("/api/v1/zones/{zone}/stats", get(h::zone_stats))
        .route("/api/v1/audit", get(h::list_audit))
        .route(
            "/api/v1/api-tokens",
            get(h::list_api_tokens).post(h::create_api_token_handler),
        )
        .route("/api/v1/api-tokens/{token_id}", delete(h::revoke_api_token))
        .route("/api/v1/peers", get(h::list_peers).post(h::import_peer))
        .route(
            "/api/v1/peers/{id}",
            get(h::get_peer).put(h::update_peer).delete(h::remove_peer),
        )
        .route("/api/v1/peers/{id}/enabled", put(h::put_peer_enabled))
        .route("/api/v1/peers/{id}/withdraw", post(h::withdraw_peer))
        .route("/api/v1/peers/{id}/dispute", post(h::send_peer_dispute))
        .route("/api/v1/community", get(h::community_status))
        .route(
            "/api/v1/community/decisions/{id}/withdraw",
            post(h::withdraw_community_decision),
        )
        .route(
            "/api/v1/community/join",
            post(super::access::community_join).delete(super::access::community_leave),
        )
        .route(
            "/api/v1/access/accounts",
            get(super::access::list_accounts).post(super::access::create_account),
        )
        .route(
            "/api/v1/access/accounts/{id}",
            get(super::access::get_account).delete(super::access::remove_account),
        )
        .route(
            "/api/v1/access/accounts/{id}/identity",
            post(super::access::set_identity),
        )
        .route(
            "/api/v1/access/accounts/{id}/stats",
            get(super::access::account_stats),
        )
        .route(
            "/api/v1/access/accounts/{id}/tokens",
            post(super::access::issue_token).delete(super::access::invalidate_tokens),
        )
        .route(
            "/api/v1/access/accounts/{id}/suspend",
            post(super::access::suspend_account),
        )
        .route(
            "/api/v1/access/accounts/{id}/resume",
            post(super::access::resume_account),
        )
        .route(
            "/api/v1/access/accounts/{id}/keys/{key_id}",
            delete(super::access::revoke_key),
        )
        .route("/api/v1/access/bans/unban", post(super::access::unban))
        .fallback(super::panel::serve)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            super::source::source_filter,
        ))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(SetResponseHeaderLayer::if_not_present(
            CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .layer(tower::util::MapResponseLayer::new(
            |resp: axum::response::Response| {
                crate::metrics::api_request(resp.status().as_u16());
                resp
            },
        ))
        .with_state(state)
}

/// Prueft, ob `addr` gebunden werden darf: Loopback immer, sonst nur in `networks`.
pub fn check_bind_allowed(addr: SocketAddr, networks: &[ipnet::IpNet]) -> Result<(), String> {
    let ip = swarmblock_core::net::normalize_ip(addr.ip());
    if ip.is_loopback() || networks.iter().any(|n| n.contains(&ip)) {
        Ok(())
    } else {
        Err(format!(
            "admin_listen {addr} is not a loopback address and not inside admin_allowed_networks"
        ))
    }
}

/// TLS-Konfiguration der Admin-API: Serverzertifikat des Masters, ohne Client-Zertifikat.
pub fn admin_tls_config(identity: &MasterIdentity) -> Result<Arc<ServerConfig>, MasterError> {
    let provider = Arc::new(swarmblock_core::tls::crypto_provider());
    // Austauschbares Zertifikat: neue Handshakes nutzen nach einer Erneuerung das neue.
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .map_err(swarmblock_core::tls::TlsError::from)?
        .with_no_client_auth()
        .with_cert_resolver(identity.tls_cert());
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok(Arc::new(config))
}

/// Bindet den Admin-Listener (mit Pruefung gegen `admin_allowed_networks`).
pub async fn bind_admin(
    addr: SocketAddr,
    networks: &[ipnet::IpNet],
) -> Result<TcpListener, MasterError> {
    check_bind_allowed(addr, networks).map_err(MasterError::Invalid)?;
    Ok(TcpListener::bind(addr).await?)
}

/// Verbindungs-Timeouts und -Grenzen des Admin-Listeners.
#[derive(Debug, Clone, Copy)]
pub struct AdminListenerOptions {
    /// Zeitlimit des TLS-Handshakes.
    pub handshake_timeout: Duration,
    /// HTTP/1: Zeitlimit fuer das Lesen der Request-Header.
    pub header_read_timeout: Duration,
    /// Verbindung ohne laufende Anfrage wird nach dieser Zeit geschlossen.
    pub idle_timeout: Duration,
    /// HTTP/2: Intervall der Keepalive-Pings.
    pub h2_keepalive_interval: Duration,
    /// HTTP/2: Zeitlimit der Antwort auf einen Keepalive-Ping.
    pub h2_keepalive_timeout: Duration,
    /// Gleichzeitige Verbindungen je Peer-IP.
    pub max_connections_per_ip: usize,
}

impl Default for AdminListenerOptions {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(10),
            header_read_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            h2_keepalive_interval: Duration::from_secs(20),
            h2_keepalive_timeout: Duration::from_secs(10),
            max_connections_per_ip: MAX_CONNECTIONS_PER_IP,
        }
    }
}

/// Offene Verbindungen je Peer-IP.
#[derive(Default)]
struct IpConnections(Mutex<HashMap<IpAddr, usize>>);

/// Gibt den Platz einer Verbindung beim Drop frei.
struct IpSlot {
    conns: Arc<IpConnections>,
    ip: IpAddr,
}

impl IpConnections {
    fn acquire(self: &Arc<Self>, ip: IpAddr, max: usize) -> Option<IpSlot> {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let n = map.entry(ip).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(IpSlot {
            conns: self.clone(),
            ip,
        })
    }
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut map = self.conns.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = map.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

/// Aktivitaet einer Verbindung: laufende Anfragen und Zeitpunkt der letzten Aktivitaet.
struct Activity {
    started: Instant,
    inflight: AtomicUsize,
    last_ms: AtomicU64,
}

impl Activity {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            started: Instant::now(),
            inflight: AtomicUsize::new(0),
            last_ms: AtomicU64::new(0),
        })
    }

    fn touch(&self) {
        let ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.store(ms, Ordering::Relaxed);
    }

    fn idle_for(&self) -> Option<Duration> {
        if self.inflight.load(Ordering::Relaxed) > 0 {
            return None;
        }
        let now = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Some(Duration::from_millis(
            now.saturating_sub(self.last_ms.load(Ordering::Relaxed)),
        ))
    }
}

struct InflightGuard(Arc<Activity>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.inflight.fetch_sub(1, Ordering::Relaxed);
        self.0.touch();
    }
}

async fn track_activity(
    axum::extract::State(activity): axum::extract::State<Arc<Activity>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    activity.inflight.fetch_add(1, Ordering::Relaxed);
    let _guard = InflightGuard(activity);
    next.run(req).await
}

/// Betreibt die Admin-API auf `listener`, bis `shutdown` fertig ist.
pub async fn serve_admin(
    listener: TcpListener,
    state: Arc<ApiState>,
    tls: Arc<ServerConfig>,
    handshake_timeout: Duration,
    shutdown: impl Future<Output = ()>,
) -> Result<(), MasterError> {
    let opts = AdminListenerOptions {
        handshake_timeout,
        ..AdminListenerOptions::default()
    };
    serve_admin_with(listener, state, tls, opts, shutdown).await
}

/// Verbindungsgrenzen eines TLS-HTTP-Listeners (gemeinsam fuer Admin-API und Portal).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ListenerLimits {
    /// Name fuer Logs.
    pub name: &'static str,
    /// Gleichzeitige Verbindungen insgesamt.
    pub max_connections: usize,
    /// Abstand des periodischen Wartungslaufs ([`ListenerHooks::tick`]).
    pub tick_interval: Duration,
}

/// Anpassungen eines TLS-HTTP-Listeners: Vorpruefung je Quelladresse und Wartung.
#[async_trait::async_trait]
pub(crate) trait ListenerHooks: Send + Sync {
    /// Vor dem TLS-Handshake: `None` schliesst die Verbindung; sonst Schluessel und
    /// Hoechstzahl gleichzeitiger Verbindungen dieses Schluessels.
    fn admit(&self, peer: IpAddr) -> Option<(IpAddr, usize)>;
    /// Periodische Wartung.
    async fn tick(&self);
}

struct AdminHooks {
    state: Arc<ApiState>,
    max_per_ip: usize,
}

#[async_trait::async_trait]
impl ListenerHooks for AdminHooks {
    fn admit(&self, peer_ip: IpAddr) -> Option<(IpAddr, usize)> {
        // Vor dem Handshake: nur Trusted Proxys und erlaubte Quellen duerfen
        // ueberhaupt TLS sprechen (die genaue Pruefung folgt je Anfrage).
        let known = self
            .state
            .trusted_proxies
            .iter()
            .any(|n| n.contains(&peer_ip))
            || self
                .state
                .allowed_sources
                .iter()
                .any(|n| n.contains(&peer_ip));
        if !known {
            crate::metrics::api_source_denied();
            tracing::warn!(ip = %peer_ip, "admin api: connection from disallowed source closed");
            return None;
        }
        Some((peer_ip, self.max_per_ip))
    }

    async fn tick(&self) {
        self.state.cleanup();
        self.state.prune_sessions().await;
    }
}

/// Wie [`serve_admin`] mit einstellbaren Verbindungs-Timeouts und -Grenzen.
///
/// Reihenfolge je Verbindung: Quell-IP-Vorpruefung (vor dem TLS-Handshake), Limit je
/// Peer-IP, globale Obergrenze, TLS-Handshake mit Zeitlimit, dann HTTP mit
/// Header-Read-Timeout (HTTP/1), Keepalive (HTTP/2) und Leerlauf-Timeout.
pub async fn serve_admin_with(
    listener: TcpListener,
    state: Arc<ApiState>,
    tls: Arc<ServerConfig>,
    opts: AdminListenerOptions,
    shutdown: impl Future<Output = ()>,
) -> Result<(), MasterError> {
    let app = router(state.clone());
    let hooks = AdminHooks {
        state,
        max_per_ip: opts.max_connections_per_ip,
    };
    let limits = ListenerLimits {
        name: "admin api",
        max_connections: MAX_CONNECTIONS,
        tick_interval: CLEANUP_INTERVAL,
    };
    serve_tls_http(listener, app, tls, opts, limits, &hooks, shutdown).await
}

/// Gemeinsame Annahmeschleife: Vorpruefung, Verbindungslimits, TLS-Handshake mit
/// Zeitlimit, HTTP mit Header-Read-Timeout, Keepalive und Leerlauf-Timeout.
pub(crate) async fn serve_tls_http(
    listener: TcpListener,
    app: Router,
    tls: Arc<ServerConfig>,
    opts: AdminListenerOptions,
    limits: ListenerLimits,
    hooks: &dyn ListenerHooks,
    shutdown: impl Future<Output = ()>,
) -> Result<(), MasterError> {
    let acceptor = TlsAcceptor::from(tls);
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let per_ip = Arc::new(IpConnections::default());
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut cleanup = tokio::time::interval(limits.tick_interval);
    let name = limits.name;
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            _ = cleanup.tick() => hooks.tick().await,
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(error = %e, listener = name, "listener accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let peer_ip = swarmblock_core::net::normalize_ip(peer.ip());
                let Some((key, max_per_key)) = hooks.admit(peer_ip) else {
                    continue;
                };
                let Some(ip_slot) = per_ip.acquire(key, max_per_key) else {
                    tracing::warn!(ip = %peer_ip, listener = name, "too many connections from one address");
                    continue;
                };
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    continue;
                };
                let (acceptor, mut stop) = (acceptor.clone(), stop_rx.clone());
                let activity = Activity::new();
                let app = app
                    .clone()
                    .layer(axum::middleware::from_fn_with_state(activity.clone(), track_activity))
                    .layer(Extension(ClientAddr(peer)));
                tokio::spawn(async move {
                    let (_permit, _ip_slot) = (permit, ip_slot);
                    let Ok(Ok(tls)) = tokio::time::timeout(opts.handshake_timeout, acceptor.accept(tcp)).await else {
                        return;
                    };
                    activity.touch();
                    let service = TowerToHyperService::new(app);
                    let mut builder = ConnBuilder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(opts.header_read_timeout);
                    builder
                        .http2()
                        .timer(TokioTimer::new())
                        .keep_alive_interval(opts.h2_keepalive_interval)
                        .keep_alive_timeout(opts.h2_keepalive_timeout);
                    let conn = builder.serve_connection(TokioIo::new(tls), service);
                    tokio::pin!(conn);
                    let period = (opts.idle_timeout / 4).max(Duration::from_millis(10));
                    let mut check = tokio::time::interval(period);
                    loop {
                        tokio::select! {
                            _ = &mut conn => break,
                            _ = stop.wait_for(|s| *s) => break,
                            _ = check.tick() => {
                                if activity.idle_for().is_some_and(|d| d >= opts.idle_timeout) {
                                    tracing::debug!(listener = name, "idle connection closed");
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        }
    }
    stop_tx.send_replace(true);
    Ok(())
}
