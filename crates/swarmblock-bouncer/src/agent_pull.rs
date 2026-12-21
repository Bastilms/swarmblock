//! Pull listener for bouncer agents (TECH_STACK 2.10 "Security of the pull endpoint",
//! 3, 5.11).
//!
//! * TLS 1.3, exclusively `X25519MLKEM768` (like the token endpoint).
//! * Authentication: mTLS with a certificate of the own CA of the remote bouncer
//!   (`crate::agents::AgentPki`) **and** hybrid channel binding
//!   (`swarmblock_core::pull_transport`, own context/exporter label) against the
//!   hybrid key registered at enrollment. The binding takes place before the HTTP
//!   start on the raw TLS stream.
//! * For every request it is checked again that the agent is still registered and
//!   not revoked (`Registry::active`, `stat` of the register file): revocation
//!   takes effect immediately, also on open connections.
//! * Routes: `GET /v1/snapshot`, `GET /v1/deltas?from=N` (like the token endpoint,
//!   unchanged, signed), `POST /v1/agent/enroll` (only without client certificate,
//!   one-time token plus proof of possession) and
//!   `POST /v1/agent/renew` (only with certificate, proof over CSR hash and
//!   exporter).
//! * Before the TLS handshake (directly after `accept()`): network filter
//!   (`allowed_networks`) and accept limit per source IP or /64
//!   (token bucket); rejected connections are closed without a handshake and without
//!   channel binding (ML-DSA check).
//! * Rate limit per source IP, per agent and for enrollments (per source IP and
//!   globally); maximum number of simultaneous connections per source IP;
//!   time limits for handshake, headers and connection.
//! * Metric per agent: `agent_last_pull_timestamp_seconds` (last successful pull),
//!   for the alert "bouncer out of sync" (2.7).

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use ipnet::IpNet;
use prost::Message;
use swarmblock_core::crypto::{
    HybridPublicKey, HybridSignature, CTX_AGENT_ENROLL, CTX_AGENT_RENEW,
};
use swarmblock_core::pki::{identity_from_cert_der, validate_csr, Identity};
use swarmblock_core::pull_transport::{
    agent_enroll_proof_message, AgentEnrollRequest, AgentEnrollResponse, AgentRenewRequest,
    AgentRenewResponse, PullAcceptor, PATH_AGENT_ENROLL, PATH_AGENT_RENEW,
};
use swarmblock_core::renewal::renew_proof_message;
use swarmblock_core::tls;
use swarmblock_core::transport::{PeerResolver, ResolvedPeer, TransportError};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use crate::agents::{now_ms, AgentPki, EnrollError, FileSig, Registry};
use crate::config::{parse_nets, AgentPullSection};
use crate::error::{BouncerError, Result};
use crate::metrics::Metrics;
use crate::pull::{
    denied, limit_key, pre_handshake, ConnTracker, DeltaQuery, PeerAddr, Publisher,
    CONNECTION_TIMEOUT, H2_KEEP_ALIVE, HANDSHAKE_TIMEOUT, HEADER_READ_TIMEOUT, MAX_CONNECTIONS,
};

/// Largest accepted request volume (enrollment, renewal).
const MAX_BODY: usize = 64 * 1024;
/// Enrollment attempts per minute and source IP.
const ENROLL_PER_MIN: u32 = 10;
/// Enrollment attempts per minute in total (all sources).
const ENROLL_GLOBAL_PER_MIN: u32 = 30;
const LAST_PULL_METRIC: &str = "agent_last_pull_timestamp_seconds";

/// Maps client certificates to active, registered agents.
struct RegistryResolver {
    registry: Arc<Registry>,
    zone_id: String,
}

#[async_trait]
impl PeerResolver for RegistryResolver {
    async fn resolve(
        &self,
        peer_cert_der: &[u8],
    ) -> std::result::Result<ResolvedPeer, TransportError> {
        let identity = identity_from_cert_der(peer_cert_der)?;
        let Identity::Bouncer {
            zone_id,
            bouncer_id,
        } = &identity
        else {
            return Err(TransportError::UnknownPeer);
        };
        if *zone_id != self.zone_id {
            return Err(TransportError::UnknownPeer);
        }
        let agent = self
            .registry
            .active(bouncer_id)
            .ok_or(TransportError::UnknownPeer)?;
        Ok(ResolvedPeer {
            identity,
            expected_key: agent.key,
        })
    }
}

struct AgentApp {
    publisher: Arc<Publisher>,
    registry: Arc<Registry>,
    pki: Arc<AgentPki>,
    zone_id: String,
    cert_validity: Duration,
    nets: Vec<IpNet>,
    ip_limiter: DefaultKeyedRateLimiter<IpNet>,
    agent_limiter: DefaultKeyedRateLimiter<String>,
    enroll_limiter: DefaultKeyedRateLimiter<IpNet>,
    /// Enrollment attempts in total (all sources), against distributed attempts.
    enroll_global: governor::DefaultDirectRateLimiter,
    metrics: Arc<Metrics>,
    last_pull: Mutex<HashMap<String, i64>>,
    /// Register stamp of the last full gauge rebuild.
    gauge_sig: Mutex<Option<Option<FileSig>>>,
}

/// Checked connection data (from the channel binding).
#[derive(Clone)]
struct Conn {
    /// Agent ID from the certificate; `None` in the enrollment state.
    agent_id: Option<String>,
    key: HybridPublicKey,
    exporter: [u8; 32],
}

impl AgentApp {
    fn pre_auth(&self, peer: IpAddr) -> std::result::Result<IpAddr, StatusCode> {
        let peer = swarmblock_core::net::normalize_ip(peer);
        if !self.nets.is_empty() && !self.nets.iter().any(|n| n.contains(&peer)) {
            return Err(StatusCode::FORBIDDEN);
        }
        if self.ip_limiter.check_key(&limit_key(peer)).is_err() {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        Ok(peer)
    }

    /// Checks network, rate limit and the (still valid) registration of the
    /// agent. Returns the agent ID.
    fn guard(&self, peer: IpAddr, conn: &Conn) -> std::result::Result<String, StatusCode> {
        self.pre_auth(peer)?;
        let id = conn.agent_id.clone().ok_or(StatusCode::UNAUTHORIZED)?;
        match self.registry.active(&id) {
            Some(a) if a.key == conn.key => {}
            _ => {
                // Revoked: remove from the metric (otherwise only at the next
                // cleanup run); only if the register has changed.
                self.publish_gauges_if_changed();
                return Err(StatusCode::UNAUTHORIZED);
            }
        }
        if self.agent_limiter.check_key(&id).is_err() {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        Ok(id)
    }

    fn respond(&self, endpoint: &str, r: Response) -> Response {
        self.metrics.inc(
            "agent_pull_requests_total",
            &[("endpoint", endpoint), ("status", r.status().as_str())],
            1,
        );
        r
    }

    /// Records the pull and updates only the gauge of this agent (O(1));
    /// the full rebuild takes place on register changes and in the cleanup run.
    fn note_pull(&self, agent_id: &str) {
        let ts = now_ms() / 1000;
        if let Ok(mut m) = self.last_pull.lock() {
            m.insert(agent_id.to_owned(), ts);
        }
        if let Some(a) = self.registry.active(agent_id) {
            self.metrics.set(
                LAST_PULL_METRIC,
                &[("agent", a.id.as_str()), ("name", a.name.as_str())],
                ts as f64,
            );
        }
    }

    /// Full rebuild, but only if the register file has changed since the last
    /// rebuild.
    fn publish_gauges_if_changed(&self) {
        let sig = self.registry.signature();
        if let Ok(mut last) = self.gauge_sig.lock() {
            if *last == Some(sig) {
                return;
            }
            *last = Some(sig);
        }
        self.publish_gauges();
    }

    /// Sets for each active agent the timestamp of the last successful pull
    /// (0 = never); revoked agents disappear.
    fn publish_gauges(&self) {
        let active = self.registry.active_all();
        let last = self.last_pull.lock().map(|m| m.clone()).unwrap_or_default();
        self.metrics.clear_gauges(LAST_PULL_METRIC);
        for a in &active {
            let v = last.get(&a.id).copied().unwrap_or(0);
            self.metrics.set(
                LAST_PULL_METRIC,
                &[("agent", a.id.as_str()), ("name", a.name.as_str())],
                v as f64,
            );
        }
        self.metrics.set("agents_active", &[], active.len() as f64);
    }
}

async fn snapshot(
    State(app): State<Arc<AgentApp>>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    Extension(conn): Extension<Conn>,
) -> Response {
    let r = match app.guard(peer, &conn) {
        Err(s) => denied(s),
        Ok(id) => {
            let r = app.publisher.snapshot_response();
            if r.status() == StatusCode::OK {
                app.note_pull(&id);
            }
            r
        }
    };
    app.respond("snapshot", r)
}

async fn deltas(
    State(app): State<Arc<AgentApp>>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    Extension(conn): Extension<Conn>,
    uri: Uri,
) -> Response {
    let r = match app.guard(peer, &conn) {
        Err(s) => denied(s),
        // The query is evaluated only after authentication and the rate limit.
        Ok(id) => match Query::<DeltaQuery>::try_from_uri(&uri) {
            Err(_) => StatusCode::BAD_REQUEST.into_response(),
            Ok(Query(q)) => {
                let r = app.publisher.deltas_response(q.from);
                if r.status() == StatusCode::OK {
                    app.note_pull(&id);
                }
                r
            }
        },
    };
    app.respond("deltas", r)
}

async fn enroll(
    State(app): State<Arc<AgentApp>>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    Extension(conn): Extension<Conn>,
    _headers: HeaderMap,
    body: Bytes,
) -> Response {
    let r = match enroll_inner(&app, peer, &conn, &body).await {
        Ok(b) => b.encode_to_vec().into_response(),
        Err(s) => denied(s),
    };
    app.metrics.inc(
        "agent_enrollments_total",
        &[("status", r.status().as_str())],
        1,
    );
    app.respond("enroll", r)
}

async fn enroll_inner(
    app: &Arc<AgentApp>,
    peer: IpAddr,
    conn: &Conn,
    body: &[u8],
) -> std::result::Result<AgentEnrollResponse, StatusCode> {
    let peer = app.pre_auth(peer)?;
    // Enrollment exists only without client certificate.
    if conn.agent_id.is_some() {
        return Err(StatusCode::FORBIDDEN);
    }
    if app.enroll_limiter.check_key(&limit_key(peer)).is_err() || app.enroll_global.check().is_err()
    {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let req = AgentEnrollRequest::decode(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    // The key in the body must be the key that performed the channel binding.
    if req.hybrid_public_key != conn.key.to_bytes() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    validate_csr(&req.csr_der).map_err(|_| StatusCode::BAD_REQUEST)?;
    let sig = HybridSignature::from_bytes(&req.proof).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let msg = agent_enroll_proof_message(
        &req.token,
        &req.csr_der,
        &req.hybrid_public_key,
        &conn.exporter,
    );
    conn.key
        .verify(CTX_AGENT_ENROLL, &msg, &sig)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let (a, key, csr) = (app.clone(), conn.key.clone(), req.csr_der);
    let result = tokio::task::spawn_blocking(move || {
        a.registry
            .enroll(&req.token, &a.zone_id, &key, now_ms(), |id| {
                a.pki
                    .issue_agent_cert(&csr, &a.zone_id, id, a.cert_validity)
            })
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    match result {
        Ok(done) => {
            app.publish_gauges_if_changed();
            Ok(AgentEnrollResponse {
                agent_id: done.agent_id,
                zone_id: app.zone_id.clone(),
                cert_der: done.cert_der,
                ca_der: app.pki.ca_der().to_vec(),
            })
        }
        Err(EnrollError::Rejected) => Err(StatusCode::UNAUTHORIZED),
        Err(EnrollError::Internal(e)) => {
            tracing::error!("agent enrollment failed: {e}");
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

async fn renew(
    State(app): State<Arc<AgentApp>>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    Extension(conn): Extension<Conn>,
    body: Bytes,
) -> Response {
    let r = match renew_inner(&app, peer, &conn, &body).await {
        Ok(b) => b.encode_to_vec().into_response(),
        Err(s) => denied(s),
    };
    app.respond("renew", r)
}

async fn renew_inner(
    app: &Arc<AgentApp>,
    peer: IpAddr,
    conn: &Conn,
    body: &[u8],
) -> std::result::Result<AgentRenewResponse, StatusCode> {
    let id = app.guard(peer, conn)?;
    let req = AgentRenewRequest::decode(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    validate_csr(&req.csr_der).map_err(|_| StatusCode::BAD_REQUEST)?;
    let sig = HybridSignature::from_bytes(&req.proof).map_err(|_| StatusCode::UNAUTHORIZED)?;
    conn.key
        .verify(
            CTX_AGENT_RENEW,
            &renew_proof_message(&req.csr_der, &conn.exporter),
            &sig,
        )
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let (a, csr) = (app.clone(), req.csr_der);
    let id2 = id.clone();
    let cert = tokio::task::spawn_blocking(move || {
        a.registry.renew(&id2, || {
            a.pki
                .issue_agent_cert(&csr, &a.zone_id, &id2, a.cert_validity)
        })
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .map_err(|e| {
        tracing::error!("agent renewal failed: {e}");
        StatusCode::INTERNAL_SERVER_ERROR
    })?
    .ok_or(StatusCode::UNAUTHORIZED)?;
    Ok(AgentRenewResponse {
        cert_der: cert,
        ca_der: app.pki.ca_der().to_vec(),
    })
}

/// Running agent pull server.
pub struct AgentPullServer {
    listener: TcpListener,
    acceptor: PullAcceptor,
    app: Arc<AgentApp>,
    conns: Arc<ConnTracker>,
    /// Accept limit per IP or /64 before the handshake.
    accept_limiter: DefaultKeyedRateLimiter<IpNet>,
    pki: Arc<AgentPki>,
}

impl AgentPullServer {
    /// Binds the listener (PKI and register must already be loaded).
    pub async fn bind(
        cfg: &AgentPullSection,
        zone_id: String,
        pki: Arc<AgentPki>,
        registry: Arc<Registry>,
        publisher: Arc<Publisher>,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        let tls_cfg = tls::pull_server_config_reloadable(pki.ca_der(), pki.server_cert())
            .map_err(|e| BouncerError::Tls(e.to_string()))?;
        let nets = parse_nets("agent_pull.allowed_networks", &cfg.allowed_networks)?;
        let rate = std::num::NonZeroU32::new(cfg.rate_limit_per_min)
            .ok_or_else(|| BouncerError::Config("rate_limit_per_min must be > 0".into()))?;
        let enroll_rate = std::num::NonZeroU32::new(ENROLL_PER_MIN)
            .ok_or_else(|| BouncerError::Config("enrollment rate must be > 0".into()))?;
        let enroll_global = std::num::NonZeroU32::new(ENROLL_GLOBAL_PER_MIN)
            .ok_or_else(|| BouncerError::Config("enrollment rate must be > 0".into()))?;
        let listener = TcpListener::bind(cfg.listen).await?;
        let acceptor = PullAcceptor {
            tls_acceptor: TlsAcceptor::from(tls_cfg),
            own_key: pki.hybrid(),
            own_cert: pki.server_cert(),
            resolver: Arc::new(RegistryResolver {
                registry: registry.clone(),
                zone_id: zone_id.clone(),
            }),
            handshake_timeout: HANDSHAKE_TIMEOUT,
        };
        let app = Arc::new(AgentApp {
            publisher,
            registry,
            pki: pki.clone(),
            zone_id,
            cert_validity: Duration::from_secs(cfg.cert_validity_secs),
            nets,
            ip_limiter: RateLimiter::keyed(Quota::per_minute(rate)),
            agent_limiter: RateLimiter::keyed(Quota::per_minute(rate)),
            enroll_limiter: RateLimiter::keyed(Quota::per_minute(enroll_rate)),
            enroll_global: RateLimiter::direct(Quota::per_minute(enroll_global)),
            metrics,
            last_pull: Mutex::new(HashMap::new()),
            gauge_sig: Mutex::new(None),
        });
        app.publish_gauges_if_changed();
        Ok(Self {
            accept_limiter: RateLimiter::keyed(Quota::per_minute(rate)),
            listener,
            acceptor,
            app,
            conns: Arc::new(ConnTracker {
                max: cfg.max_connections_per_ip,
                map: Mutex::new(HashMap::new()),
            }),
            pki,
        })
    }

    /// Local address.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Serves connections until `shutdown` is complete.
    pub async fn run(self, shutdown: impl Future<Output = ()> + Send) {
        let router = axum::Router::new()
            .route("/v1/snapshot", get(snapshot))
            .route("/v1/deltas", get(deltas))
            .route(PATH_AGENT_ENROLL, post(enroll))
            .route(PATH_AGENT_RENEW, post(renew))
            .layer(DefaultBodyLimit::max(MAX_BODY))
            .with_state(self.app.clone());
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut cleanup = tokio::time::interval(Duration::from_secs(60));
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                _ = cleanup.tick() => {
                    self.app.ip_limiter.retain_recent();
                    self.app.ip_limiter.shrink_to_fit();
                    self.app.agent_limiter.retain_recent();
                    self.app.enroll_limiter.retain_recent();
                    self.accept_limiter.retain_recent();
                    self.accept_limiter.shrink_to_fit();
                    self.app.publish_gauges();
                    match self.pki.renew_server_cert_if_due(now_ms()) {
                        Ok(true) => tracing::info!("agent pull server certificate renewed"),
                        Ok(false) => {}
                        Err(e) => tracing::error!("cannot renew the agent pull server certificate: {e}"),
                    }
                }
                accepted = self.listener.accept() => {
                    let Ok((tcp, peer)) = accepted else { continue };
                    // Before handshake and channel binding: network filter and accept limit
                    // (checking anonymous peers in the hybrid handshake is expensive).
                    let nets = (!self.app.nets.is_empty()).then_some(self.app.nets.as_slice());
                    if let Err(reason) = pre_handshake(nets, &self.accept_limiter, peer.ip()) {
                        self.app.metrics.inc("pull_connections_refused_total", &[("reason", reason)], 1);
                        continue;
                    }
                    let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                    let Some(ip_guard) = self.conns.acquire(limit_key(peer.ip())) else {
                        self.app.metrics.inc("pull_connections_refused_total", &[("reason", "per_ip_agent")], 1);
                        continue;
                    };
                    let acceptor = self.acceptor.clone();
                    let router = router.clone();
                    let metrics = self.app.metrics.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ip_guard = ip_guard;
                        let stream = match acceptor.accept(tcp).await {
                            Ok(s) => s,
                            Err(e) => {
                                metrics.inc("agent_handshake_failures_total", &[], 1);
                                tracing::warn!(remote = %peer.ip(), "agent handshake failed: {e}");
                                return;
                            }
                        };
                        let info = stream.peer_info();
                        let agent_id = match &info.identity {
                            Some(Identity::Bouncer { bouncer_id, .. }) => Some(bouncer_id.clone()),
                            _ => None,
                        };
                        let conn = Conn {
                            agent_id,
                            key: info.public_key.clone(),
                            exporter: info.exporter,
                        };
                        let svc = router
                            .layer(Extension(PeerAddr(peer.ip())))
                            .layer(Extension(conn));
                        let mut builder = Builder::new(TokioExecutor::new());
                        builder
                            .http1()
                            .timer(TokioTimer::new())
                            .header_read_timeout(HEADER_READ_TIMEOUT);
                        builder
                            .http2()
                            .timer(TokioTimer::new())
                            .keep_alive_interval(H2_KEEP_ALIVE)
                            .keep_alive_timeout(H2_KEEP_ALIVE);
                        let conn = builder
                            .serve_connection(TokioIo::new(stream), TowerToHyperService::new(svc));
                        let _ = tokio::time::timeout(CONNECTION_TIMEOUT, conn).await;
                    });
                }
            }
        }
    }
}
