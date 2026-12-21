//! Pull-Endpunkt (nur lesend) für Reverse-Proxys und Bouncer-Agents
//! (TECH_STACK 2.10, 5.11).
//!
//! * HTTPS mit rustls, TLS 1.3 und ausschließlich `X25519MLKEM768`
//!   (`swarmblock_core::tls::crypto_provider`), kein Fallback.
//! * Authentifizierung: Bearer-Token aus dem Token-Speicher
//!   (`crate::pull_tokens`, Verwaltung per `swarmblock-bouncer pull-token`):
//!   je Token Zone, erlaubte Abnehmer-Netze, Ablaufdatum, Name; gespeichert
//!   werden nur Hashes; Widerruf wirkt sofort. Zusätzlich optional nur aus den
//!   konfigurierten Netzen (`allowed_networks`). Bouncer-Agents nutzen diesen
//!   Endpunkt nicht, sondern den mTLS-Listener (`crate::agent_pull`).
//! * Rate-Limit je Quell-IP (vor der Authentifizierung) und je Token (ID); IPv6
//!   zählt je /64. Auth und Rate-Limit laufen vor jeder Auswertung von Pfad-
//!   oder Query-Parametern.
//! * Vor dem TLS-Handshake (direkt nach `accept()`): Netzfilter
//!   (`allowed_networks`, sonst die Vereinigung der Netze aller aktiven Tokens
//!   der Zone) und Accept-Limit je Quell-IP bzw. /64; abgewiesene Verbindungen
//!   werden ohne Handshake geschlossen (`pull_connections_refused_total`).
//! * Höchstzahl gleichzeitiger Verbindungen je Quell-IP (IPv6 je /64), kurze
//!   Handshake-, Header-Lese- und Verbindungs-Zeitlimits.
//! * `GET /v1/snapshot`: letzter akzeptierter, signierter Snapshot unverändert
//!   (`application/x-protobuf`, `swarmblock.v1.Signed`).
//! * `GET /v1/deltas?from=N`: signierte Deltas seit diesem Snapshot mit
//!   `from_version >= N`, unverändert, aneinandergereiht als längenpräfixierte
//!   (`prost`, Varint) `Signed`-Nachrichten.
//! * `GET /v1/blocklist.txt`: Textliste, eine CIDR je Zeile (`text/plain`).
//!   Für Konsumenten, die keine Signaturen prüfen; sie vertrauen dem Bouncer.
//!
//! # Dry-Run
//!
//! Ist für den Bouncer Dry-Run wirksam, werden keine neuen Sperreinträge
//! ausgeliefert: die Protobuf-Nachrichten bleiben auf dem Stand vor Eintritt
//! eingefroren (sie laufen über ihr `valid_until` aus; Entfernungen kommen
//! daher erst mit dem Ablauf bzw. nach dem Verlassen des Dry-Runs), die
//! Textliste enthält nur noch Einträge, die schon vorher ausgeliefert wurden
//! und weiterhin gewünscht sind.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::extract::{Extension, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use ipnet::IpNet;
use prost::Message;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::Deserialize;
use swarmblock_proto::v1::Signed;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use crate::config::{parse_nets, PullSection};
use crate::engine::Published;
use crate::error::{BouncerError, Result};
use crate::fsutil::read_secret_file;
use crate::metrics::Metrics;
use crate::pull_tokens::{Denied, TokenStore};

pub(crate) const MAX_CONNECTIONS: usize = 256;
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Zeit, in der die Anfrage-Header vollständig eintreffen müssen (auch
/// zwischen Anfragen einer Verbindung).
pub(crate) const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Höchstdauer einer Verbindung.
pub(crate) const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const H2_KEEP_ALIVE: Duration = Duration::from_secs(10);

#[derive(Debug, Default)]
struct PullData {
    ready: bool,
    snapshot: Option<(u64, Signed)>,
    deltas: Vec<(u64, u64, Signed)>,
    text: BTreeSet<IpNet>,
}

/// Veröffentlichter Stand für den Pull-Endpunkt.
#[derive(Debug, Default)]
pub struct Publisher {
    data: RwLock<PullData>,
}

impl Publisher {
    /// Neuer, noch leerer Stand (der Endpunkt antwortet 503, bis der erste
    /// gültige Listenstand vorliegt).
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Übernimmt den aktuellen Stand. `list_known`: ob jemals ein gültiger
    /// Stand empfangen wurde. Im Dry-Run (`dry`) bleibt das Veröffentlichte
    /// eingefroren; die Textliste kann nur schrumpfen.
    pub fn update(&self, live: &Published, desired: &BTreeSet<IpNet>, dry: bool, list_known: bool) {
        if !list_known {
            return;
        }
        let Ok(mut d) = self.data.write() else {
            return;
        };
        d.ready = true;
        if dry {
            d.text = d.text.intersection(desired).copied().collect();
        } else {
            d.snapshot.clone_from(&live.snapshot);
            d.deltas = live.deltas.iter().cloned().collect();
            d.text.clone_from(desired);
        }
    }
}

impl Publisher {
    /// Antwort für `GET /v1/snapshot` (ohne Authentifizierung; die ruft der
    /// Aufrufer vorher).
    pub(crate) fn snapshot_response(&self) -> Response {
        let d = self.data.read();
        match d.as_deref() {
            Ok(PullData {
                ready: true,
                snapshot: Some((version, s)),
                ..
            }) => {
                let mut r =
                    with_headers(s.encode_to_vec().into_response(), "application/x-protobuf");
                if let Ok(v) = HeaderValue::from_str(&version.to_string()) {
                    r.headers_mut().insert("x-swarmblock-version", v);
                }
                r
            }
            Ok(PullData { ready: true, .. }) => StatusCode::NOT_FOUND.into_response(),
            _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }

    /// Antwort für `GET /v1/deltas?from=N` (Query bereits ausgewertet).
    pub(crate) fn deltas_response(&self, from: u64) -> Response {
        match self.data.read().as_deref() {
            Ok(PullData {
                ready: true,
                deltas,
                ..
            }) => {
                let mut body = Vec::new();
                for (f, _, s) in deltas {
                    if *f >= from {
                        // Schreiben in einen Vec scheitert nicht.
                        let _ = s.encode_length_delimited(&mut body);
                    }
                }
                with_headers(body.into_response(), "application/x-protobuf")
            }
            _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        }
    }
}

struct App {
    publisher: Arc<Publisher>,
    tokens: Arc<TokenStore>,
    zone_id: String,
    nets: Vec<IpNet>,
    ip_limiter: DefaultKeyedRateLimiter<IpNet>,
    token_limiter: DefaultKeyedRateLimiter<String>,
    metrics: Arc<Metrics>,
}

#[derive(Clone, Copy)]
pub(crate) struct PeerAddr(pub(crate) IpAddr);

/// Schlüssel für Limits: IPv4 je Adresse, IPv6 je /64.
pub(crate) fn limit_key(ip: IpAddr) -> IpNet {
    swarmblock_core::net::aggregation_key(ip)
}

/// Entscheidung vor dem TLS-Handshake (direkt nach `accept()`): erst das
/// Netzfilter (`None` = keine Einschränkung), dann das Accept-Limit je
/// Quell-IP bzw. /64 (Token-Bucket). Abgewiesene Verbindungen werden ohne
/// Handshake geschlossen; der Fehler ist das Label der Metrik
/// `pull_connections_refused_total`.
pub(crate) fn pre_handshake(
    nets: Option<&[IpNet]>,
    accept_limiter: &DefaultKeyedRateLimiter<IpNet>,
    peer: IpAddr,
) -> std::result::Result<(), &'static str> {
    let peer = swarmblock_core::net::normalize_ip(peer);
    if let Some(nets) = nets {
        if !nets.iter().any(|n| n.contains(&peer)) {
            return Err("network");
        }
    }
    if accept_limiter.check_key(&limit_key(peer)).is_err() {
        return Err("accept_rate");
    }
    Ok(())
}

/// Zählt gleichzeitige Verbindungen je Quell-IP (IPv6 je /64).
pub(crate) struct ConnTracker {
    pub(crate) max: usize,
    pub(crate) map: Mutex<HashMap<IpNet, usize>>,
}

pub(crate) struct ConnGuard {
    tracker: Arc<ConnTracker>,
    key: IpNet,
}

impl ConnTracker {
    pub(crate) fn acquire(self: &Arc<Self>, key: IpNet) -> Option<ConnGuard> {
        let mut m = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let n = m.entry(key).or_insert(0);
        if *n >= self.max {
            return None;
        }
        *n += 1;
        Some(ConnGuard {
            tracker: self.clone(),
            key,
        })
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut m = self
            .tracker
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = m.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.key);
            }
        }
    }
}

impl App {
    fn guard(&self, peer: IpAddr, headers: &HeaderMap) -> std::result::Result<(), StatusCode> {
        let peer = swarmblock_core::net::normalize_ip(peer);
        if !self.nets.is_empty() && !self.nets.iter().any(|n| n.contains(&peer)) {
            return Err(StatusCode::FORBIDDEN);
        }
        if self.ip_limiter.check_key(&limit_key(peer)).is_err() {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let presented = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(StatusCode::UNAUTHORIZED)?
            .trim();
        let id = self
            .tokens
            .authenticate(presented, peer, &self.zone_id, crate::agents::now_ms())
            .map_err(|d| match d {
                Denied::Unauthorized => StatusCode::UNAUTHORIZED,
                Denied::Network => StatusCode::FORBIDDEN,
            })?;
        if self.token_limiter.check_key(&id).is_err() {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        Ok(())
    }

    fn respond(&self, endpoint: &str, r: Response) -> Response {
        self.metrics.inc(
            "pull_requests_total",
            &[("endpoint", endpoint), ("status", r.status().as_str())],
            1,
        );
        r
    }
}

pub(crate) fn denied(status: StatusCode) -> Response {
    let mut r = status.into_response();
    if status == StatusCode::UNAUTHORIZED {
        r.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    r
}

fn with_headers(mut r: Response, content_type: &'static str) -> Response {
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

async fn snapshot(
    State(app): State<Arc<App>>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    headers: HeaderMap,
) -> Response {
    let r = match app.guard(peer, &headers) {
        Err(s) => denied(s),
        Ok(()) => app.publisher.snapshot_response(),
    };
    app.respond("snapshot", r)
}

#[derive(Deserialize)]
pub(crate) struct DeltaQuery {
    #[serde(default)]
    pub(crate) from: u64,
}

async fn deltas(
    State(app): State<Arc<App>>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let r = match app.guard(peer, &headers) {
        Err(s) => denied(s),
        // Die Query wird erst nach Auth und Rate-Limit ausgewertet.
        Ok(()) => match Query::<DeltaQuery>::try_from_uri(&uri) {
            Err(_) => StatusCode::BAD_REQUEST.into_response(),
            Ok(Query(q)) => app.publisher.deltas_response(q.from),
        },
    };
    app.respond("deltas", r)
}

async fn text_list(
    State(app): State<Arc<App>>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    headers: HeaderMap,
) -> Response {
    let r = match app.guard(peer, &headers) {
        Err(s) => denied(s),
        Ok(()) => match app.publisher.data.read().as_deref() {
            Ok(PullData {
                ready: true, text, ..
            }) => {
                let mut body = String::new();
                for n in text {
                    body.push_str(&n.to_string());
                    body.push('\n');
                }
                with_headers(body.into_response(), "text/plain; charset=utf-8")
            }
            _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        },
    };
    app.respond("text", r)
}

/// TLS-Konfiguration des Servers: TLS 1.3, nur X25519MLKEM768, keine
/// Sitzungswiederaufnahme.
pub fn server_tls(
    cert_pem: &std::path::Path,
    key_pem: &std::path::Path,
) -> Result<Arc<rustls::ServerConfig>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_pem)
        .map_err(|e| BouncerError::Config(format!("cannot read {}: {e}", cert_pem.display())))?
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| BouncerError::Config(format!("invalid {}: {e}", cert_pem.display())))?;
    // Schlüsselmaterial mit derselben Rechteprüfung wie andere Secrets lesen.
    let key_text = read_secret_file(key_pem)?;
    let key = PrivateKeyDer::from_pem_slice(key_text.as_bytes())
        .map_err(|e| BouncerError::Config(format!("invalid {}: {e}", key_pem.display())))?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        swarmblock_core::tls::crypto_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|e| BouncerError::Tls(e.to_string()))?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| BouncerError::Tls(e.to_string()))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

/// Laufender Pull-Server.
pub struct PullServer {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: Arc<App>,
    conns: Arc<ConnTracker>,
    /// Accept-Limit je IP bzw. /64 vor dem Handshake.
    accept_limiter: DefaultKeyedRateLimiter<IpNet>,
    header_read_timeout: Duration,
}

impl PullServer {
    /// Bindet den Listener gemäß Konfiguration (liest Zertifikat und Schlüssel).
    pub async fn bind(
        cfg: &PullSection,
        tokens: Arc<TokenStore>,
        zone_id: String,
        publisher: Arc<Publisher>,
        metrics: Arc<Metrics>,
    ) -> Result<Self> {
        let tls = server_tls(&cfg.cert_file, &cfg.key_file)?;
        let nets = parse_nets("pull.allowed_networks", &cfg.allowed_networks)?;
        let rate = std::num::NonZeroU32::new(cfg.rate_limit_per_min)
            .ok_or_else(|| BouncerError::Config("rate_limit_per_min must be > 0".into()))?;
        let listener = TcpListener::bind(cfg.listen).await?;
        let quota = Quota::per_minute(rate);
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(tls),
            accept_limiter: RateLimiter::keyed(quota),
            conns: Arc::new(ConnTracker {
                max: cfg.max_connections_per_ip,
                map: Mutex::new(HashMap::new()),
            }),
            header_read_timeout: HEADER_READ_TIMEOUT,
            app: Arc::new(App {
                publisher,
                tokens,
                zone_id,
                nets,
                ip_limiter: RateLimiter::keyed(quota),
                token_limiter: RateLimiter::keyed(quota),
                metrics,
            }),
        })
    }

    /// Lokale Adresse.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Bedient Verbindungen bis `shutdown` fertig ist.
    pub async fn run(self, shutdown: impl Future<Output = ()> + Send) {
        let router = axum::Router::new()
            .route("/v1/snapshot", get(snapshot))
            .route("/v1/deltas", get(deltas))
            .route("/v1/blocklist.txt", get(text_list))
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
                    self.app.token_limiter.retain_recent();
                    self.accept_limiter.retain_recent();
                    self.accept_limiter.shrink_to_fit();
                }
                accepted = self.listener.accept() => {
                    let Ok((tcp, peer)) = accepted else { continue };
                    // Vor Handshake und Auth: Netzfilter und Accept-Limit. Ohne
                    // `allowed_networks` gilt die Vereinigung der Netze aller
                    // aktiven Tokens der Zone (ein Token gilt ohnehin nur aus
                    // seinen Netzen); ohne aktive Tokens wird nichts angenommen.
                    let union;
                    let nets: Option<&[IpNet]> = if self.app.nets.is_empty() {
                        union = self.app.tokens.allowed_union(&self.app.zone_id, crate::agents::now_ms());
                        Some(&union)
                    } else {
                        Some(&self.app.nets)
                    };
                    if let Err(reason) = pre_handshake(nets, &self.accept_limiter, peer.ip()) {
                        self.app.metrics.inc("pull_connections_refused_total", &[("reason", reason)], 1);
                        continue;
                    }
                    let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                    let Some(ip_guard) = self.conns.acquire(limit_key(peer.ip())) else {
                        self.app.metrics.inc("pull_connections_refused_total", &[("reason", "per_ip")], 1);
                        continue;
                    };
                    let acceptor = self.acceptor.clone();
                    let header_timeout = self.header_read_timeout;
                    let svc = router
                        .clone()
                        .layer(Extension(PeerAddr(peer.ip())));
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ip_guard = ip_guard;
                        let Ok(Ok(tls)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await else {
                            return;
                        };
                        let mut builder = Builder::new(TokioExecutor::new());
                        builder
                            .http1()
                            .timer(TokioTimer::new())
                            .header_read_timeout(header_timeout);
                        builder
                            .http2()
                            .timer(TokioTimer::new())
                            .keep_alive_interval(H2_KEEP_ALIVE)
                            .keep_alive_timeout(H2_KEEP_ALIVE);
                        let conn = builder
                            .serve_connection(TokioIo::new(tls), TowerToHyperService::new(svc));
                        let _ = tokio::time::timeout(CONNECTION_TIMEOUT, conn).await;
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::TempDir;
    use std::os::unix::fs::PermissionsExt;
    use swarmblock_proto::v1::{BlocklistDelta, BlocklistSnapshot};

    const ZONE: &str = "z1";

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn signed(version: u64) -> Signed {
        Signed {
            payload: BlocklistSnapshot {
                version,
                ..Default::default()
            }
            .encode_to_vec(),
            key_id: vec![1; 32],
            signature: vec![2; 10],
        }
    }

    fn live(version: u64, deltas: &[(u64, u64)]) -> Published {
        Published {
            snapshot: Some((version, signed(version))),
            deltas: deltas
                .iter()
                .map(|(f, t)| {
                    (
                        *f,
                        *t,
                        Signed {
                            payload: BlocklistDelta {
                                from_version: *f,
                                to_version: *t,
                                ..Default::default()
                            }
                            .encode_to_vec(),
                            ..Default::default()
                        },
                    )
                })
                .collect(),
        }
    }

    fn set(items: &[&str]) -> BTreeSet<IpNet> {
        items.iter().map(|s| net(s)).collect()
    }

    #[test]
    fn dry_run_freezes_messages_and_only_shrinks_the_text_list() {
        let p = Publisher::new();
        p.update(
            &live(1, &[]),
            &set(&["1.1.1.1/32", "2.2.2.2/32"]),
            false,
            true,
        );
        // Dry-Run: neuer Snapshot und neue Einträge werden NICHT ausgeliefert.
        p.update(
            &live(2, &[]),
            &set(&["2.2.2.2/32", "3.3.3.3/32"]),
            true,
            true,
        );
        let d = p.data.read().unwrap();
        assert_eq!(d.snapshot.as_ref().unwrap().0, 1);
        assert_eq!(d.text, set(&["2.2.2.2/32"]));
        drop(d);
        // Nach dem Dry-Run: voller Stand.
        p.update(
            &live(2, &[]),
            &set(&["2.2.2.2/32", "3.3.3.3/32"]),
            false,
            true,
        );
        let d = p.data.read().unwrap();
        assert_eq!(d.snapshot.as_ref().unwrap().0, 2);
        assert_eq!(d.text, set(&["2.2.2.2/32", "3.3.3.3/32"]));
    }

    #[test]
    fn dry_run_from_the_start_publishes_nothing() {
        let p = Publisher::new();
        p.update(&live(1, &[]), &set(&["1.1.1.1/32"]), true, true);
        let d = p.data.read().unwrap();
        assert!(d.ready && d.snapshot.is_none() && d.text.is_empty());
    }

    struct Fixture {
        _dir: TempDir,
        addr: SocketAddr,
        publisher: Arc<Publisher>,
        metrics: Arc<Metrics>,
        cert_der: Vec<u8>,
        store: Arc<TokenStore>,
        tok1: String,
        tok2: String,
        _stop: tokio::sync::oneshot::Sender<()>,
    }

    fn write_secret(path: &std::path::Path, text: &str) {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    async fn start(allowed: &[&str], rate: u32) -> Fixture {
        start_with(allowed, rate, 16, HEADER_READ_TIMEOUT).await
    }

    async fn start_with(
        allowed: &[&str],
        rate: u32,
        max_conns: usize,
        header_timeout: Duration,
    ) -> Fixture {
        let dir = TempDir::new();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        write_secret(&cert, &ck.cert.pem());
        write_secret(&key, &ck.signing_key.serialize_pem());
        let store = Arc::new(TokenStore::open(dir.path()));
        let nets = vec!["127.0.0.0/8".to_owned(), "::1/128".to_owned()];
        let now = crate::agents::now_ms();
        let h = Duration::from_secs(3600);
        let (tok1, _) = store.create("t1", ZONE, &nets, h, now).unwrap();
        let (tok2, _) = store.create("t2", ZONE, &nets, h, now).unwrap();
        let cfg = PullSection {
            listen: "127.0.0.1:0".parse().unwrap(),
            cert_file: cert,
            key_file: key,
            token_file: None,
            allowed_networks: allowed.iter().map(|s| (*s).to_owned()).collect(),
            rate_limit_per_min: rate,
            max_connections_per_ip: max_conns,
        };
        let publisher = Publisher::new();
        let metrics = Metrics::new();
        let mut server = PullServer::bind(
            &cfg,
            store.clone(),
            ZONE.into(),
            publisher.clone(),
            metrics.clone(),
        )
        .await
        .unwrap();
        server.header_read_timeout = header_timeout;
        let addr = server.local_addr().unwrap();
        let (stop, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(server.run(async move {
            let _ = rx.await;
        }));
        Fixture {
            _dir: dir,
            addr,
            publisher,
            metrics,
            cert_der: ck.cert.der().to_vec(),
            store,
            tok1,
            tok2,
            _stop: stop,
        }
    }

    fn client(f: &Fixture, provider: rustls::crypto::CryptoProvider) -> reqwest::Client {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(f.cert_der.clone())).unwrap();
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        reqwest::Client::builder()
            .use_preconfigured_tls(cfg)
            .build()
            .unwrap()
    }

    fn url(f: &Fixture, path: &str) -> String {
        format!("https://localhost:{}{path}", f.addr.port())
    }

    async fn get(
        c: &reqwest::Client,
        f: &Fixture,
        path: &str,
        token: Option<&str>,
    ) -> reqwest::Response {
        let mut rb = c.get(url(f, path)).timeout(Duration::from_secs(5));
        if let Some(t) = token {
            rb = rb.bearer_auth(t);
        }
        rb.send().await.unwrap()
    }

    fn good_client(f: &Fixture) -> reqwest::Client {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(f.cert_der.clone())).unwrap();
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            swarmblock_core::tls::crypto_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        reqwest::Client::builder()
            .use_preconfigured_tls(cfg)
            .resolve("localhost", f.addr)
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn serves_formats_with_token_auth() {
        let f = start(&[], 1000).await;
        let c = good_client(&f);
        // 503 vor dem ersten gültigen Stand
        assert_eq!(
            get(&c, &f, "/v1/blocklist.txt", Some(&f.tok1))
                .await
                .status(),
            503
        );
        // Auth
        assert_eq!(get(&c, &f, "/v1/blocklist.txt", None).await.status(), 401);
        assert_eq!(
            get(
                &c,
                &f,
                "/v1/blocklist.txt",
                Some("wrong-token-wrong-token-wrong-token-xx")
            )
            .await
            .status(),
            401
        );
        // Veröffentlichen
        let l = live(5, &[(5, 6), (6, 7)]);
        f.publisher
            .update(&l, &set(&["1.2.3.4/32", "2001:db8::/64"]), false, true);

        let r = get(&c, &f, "/v1/blocklist.txt", Some(&f.tok2)).await;
        assert_eq!(r.status(), 200);
        assert!(r.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain"));
        assert_eq!(r.text().await.unwrap(), "1.2.3.4/32\n2001:db8::/64\n");

        let r = get(&c, &f, "/v1/snapshot", Some(&f.tok1)).await;
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["content-type"], "application/x-protobuf");
        assert_eq!(r.headers()["x-swarmblock-version"], "5");
        let body = r.bytes().await.unwrap();
        assert_eq!(
            Signed::decode(body.as_ref()).unwrap(),
            l.snapshot.unwrap().1
        );

        let r = get(&c, &f, "/v1/deltas?from=6", Some(&f.tok1)).await;
        let body = r.bytes().await.unwrap();
        let mut buf = body.as_ref();
        let first = Signed::decode_length_delimited(&mut buf).unwrap();
        assert_eq!(
            BlocklistDelta::decode(first.payload.as_slice())
                .unwrap()
                .from_version,
            6
        );
        assert!(buf.is_empty());

        assert!(
            f.metrics.counter(
                "pull_requests_total",
                &[("endpoint", "text"), ("status", "401")]
            ) >= 2
        );
        // nur lesend
        let r = c
            .post(url(&f, "/v1/snapshot"))
            .bearer_auth(&f.tok1)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 405);
    }

    #[tokio::test]
    async fn rate_limit_and_network_restriction() {
        let f = start(&[], 3).await;
        let c = good_client(&f);
        f.publisher.update(&live(1, &[]), &set(&[]), false, true);
        let mut codes = Vec::new();
        for _ in 0..6 {
            codes.push(
                get(&c, &f, "/v1/blocklist.txt", Some(&f.tok1))
                    .await
                    .status()
                    .as_u16(),
            );
        }
        assert_eq!(&codes[..3], &[200, 200, 200]);
        assert!(codes[3..].iter().all(|c| *c == 429), "{codes:?}");

        // Nicht erlaubtes Netz: die Verbindung wird vor dem TLS-Handshake
        // geschlossen (kein HTTP-Status).
        let f2 = start(&["10.0.0.0/8"], 100).await;
        let c2 = good_client(&f2);
        assert!(c2
            .get(url(&f2, "/v1/blocklist.txt"))
            .bearer_auth(&f2.tok1)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .is_err());
        assert!(
            f2.metrics
                .counter("pull_connections_refused_total", &[("reason", "network")])
                >= 1
        );
        let f3 = start(&["127.0.0.0/8"], 100).await;
        f3.publisher.update(&live(1, &[]), &set(&[]), false, true);
        let c3 = good_client(&f3);
        assert_eq!(
            get(&c3, &f3, "/v1/blocklist.txt", Some(&f3.tok1))
                .await
                .status(),
            200
        );
    }

    /// `true`, wenn der Server die Verbindung ohne ein Byte zu senden schließt.
    async fn closed_by_server(addr: SocketAddr) -> bool {
        use tokio::io::AsyncReadExt;
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 16];
        match tokio::time::timeout(Duration::from_millis(500), s.read(&mut buf)).await {
            Ok(Ok(0) | Err(_)) => true,
            Ok(Ok(_)) | Err(_) => false,
        }
    }

    #[tokio::test]
    async fn without_allowed_networks_the_union_of_the_token_networks_applies_before_the_handshake()
    {
        let f = start(&[], 1000).await;
        // Token-Netze enthalten Loopback: Verbindung bleibt offen (wartet auf den
        // ClientHello).
        assert!(!closed_by_server(f.addr).await);
        let now = crate::agents::now_ms();
        f.store.revoke("t1", now).unwrap();
        f.store.revoke("t2", now).unwrap();
        // Keine aktiven Tokens: nichts wird angenommen.
        assert!(closed_by_server(f.addr).await);
        // Ein Token nur für ein anderes Netz: Loopback bleibt ausgeschlossen.
        f.store
            .create(
                "far",
                ZONE,
                &["10.0.0.0/8".to_owned()],
                Duration::from_secs(60),
                now,
            )
            .unwrap();
        assert!(closed_by_server(f.addr).await);
        assert!(
            f.metrics
                .counter("pull_connections_refused_total", &[("reason", "network")])
                >= 2
        );
        f.store
            .create(
                "near",
                ZONE,
                &["127.0.0.0/8".to_owned()],
                Duration::from_secs(60),
                now,
            )
            .unwrap();
        assert!(!closed_by_server(f.addr).await);
    }

    #[tokio::test]
    async fn accept_rate_is_limited_before_the_handshake() {
        let f = start(&[], 2).await;
        let mut open = 0;
        let mut closed = 0;
        for _ in 0..5 {
            if closed_by_server(f.addr).await {
                closed += 1;
            } else {
                open += 1;
            }
        }
        assert_eq!((open, closed), (2, 3));
        assert_eq!(
            f.metrics.counter(
                "pull_connections_refused_total",
                &[("reason", "accept_rate")]
            ),
            3
        );
    }

    #[test]
    fn pre_handshake_checks_network_then_rate() {
        let l: DefaultKeyedRateLimiter<IpNet> =
            RateLimiter::keyed(Quota::per_minute(std::num::NonZeroU32::new(1).unwrap()));
        let nets = [net("192.0.2.0/24")];
        let inside: IpAddr = "192.0.2.5".parse().unwrap();
        let outside: IpAddr = "198.51.100.5".parse().unwrap();
        assert_eq!(pre_handshake(Some(&nets), &l, outside), Err("network"));
        assert_eq!(pre_handshake(Some(&nets), &l, inside), Ok(()));
        assert_eq!(pre_handshake(Some(&nets), &l, inside), Err("accept_rate"));
        assert_eq!(pre_handshake(Some(&[]), &l, inside), Err("network"));
        assert_eq!(pre_handshake(None, &l, outside), Ok(()));
        // IPv4-mapped IPv6 wird wie IPv4 behandelt
        let mapped: IpAddr = "::ffff:192.0.2.5".parse().unwrap();
        assert_eq!(pre_handshake(Some(&nets), &l, mapped), Err("accept_rate"));
    }

    #[tokio::test]
    async fn tls_requires_x25519mlkem768() {
        let f = start(&[], 100).await;
        // Klassischer Handshake (nur X25519) scheitert, es gibt keinen Fallback.
        let mut classic = rustls::crypto::aws_lc_rs::default_provider();
        classic.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let c = client(&f, classic);
        let r = c
            .get(url(&f, "/v1/blocklist.txt"))
            .bearer_auth(&f.tok1)
            .timeout(Duration::from_secs(5))
            .send()
            .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn revoked_and_expired_tokens_are_refused_by_the_running_server() {
        let f = start(&[], 1000).await;
        let c = good_client(&f);
        f.publisher.update(&live(1, &[]), &set(&[]), false, true);
        assert_eq!(
            get(&c, &f, "/v1/blocklist.txt", Some(&f.tok1))
                .await
                .status(),
            200
        );
        // Widerruf per Speicher (wie das CLI): wirkt sofort, ohne Neustart.
        f.store.revoke("t1", crate::agents::now_ms()).unwrap();
        assert_eq!(
            get(&c, &f, "/v1/blocklist.txt", Some(&f.tok1))
                .await
                .status(),
            401
        );
        assert_eq!(
            get(&c, &f, "/v1/blocklist.txt", Some(&f.tok2))
                .await
                .status(),
            200
        );
        // Anderes Netz als das des Tokens: 403.
        let (other, _) = f
            .store
            .create(
                "other",
                ZONE,
                &["10.0.0.0/8".to_owned()],
                Duration::from_secs(60),
                crate::agents::now_ms(),
            )
            .unwrap();
        assert_eq!(
            get(&c, &f, "/v1/blocklist.txt", Some(&other))
                .await
                .status(),
            403
        );
        // Anderer Zone zugeordnet: 401.
        let (wrong_zone, _) = f
            .store
            .create(
                "wz",
                "z2",
                &["127.0.0.0/8".to_owned()],
                Duration::from_secs(60),
                crate::agents::now_ms(),
            )
            .unwrap();
        assert_eq!(
            get(&c, &f, "/v1/blocklist.txt", Some(&wrong_zone))
                .await
                .status(),
            401
        );
        // Abgelaufen: 401.
        let (old, _) = f
            .store
            .create(
                "old",
                ZONE,
                &["127.0.0.0/8".to_owned()],
                Duration::from_millis(1),
                crate::agents::now_ms() - 10_000,
            )
            .unwrap();
        assert_eq!(
            get(&c, &f, "/v1/blocklist.txt", Some(&old)).await.status(),
            401
        );
    }

    #[test]
    fn ipv6_limits_are_keyed_per_64_and_ipv4_per_address() {
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(limit_key(a), limit_key(b));
        assert_ne!(limit_key(a), limit_key(c));
        let v4a: IpAddr = "192.0.2.1".parse().unwrap();
        let v4b: IpAddr = "192.0.2.2".parse().unwrap();
        assert_ne!(limit_key(v4a), limit_key(v4b));
        // Rate-Limit teilen sich alle Adressen eines /64.
        let l: DefaultKeyedRateLimiter<IpNet> =
            RateLimiter::keyed(Quota::per_minute(std::num::NonZeroU32::new(2).unwrap()));
        assert!(l.check_key(&limit_key(a)).is_ok());
        assert!(l.check_key(&limit_key(b)).is_ok());
        assert!(l.check_key(&limit_key(a)).is_err());
    }

    #[test]
    fn connection_tracker_caps_per_key_and_releases() {
        let t = Arc::new(ConnTracker {
            max: 2,
            map: Mutex::new(HashMap::new()),
        });
        let k = limit_key("2001:db8::1".parse().unwrap());
        let other = limit_key("2001:db9::1".parse().unwrap());
        let g1 = t.acquire(k).unwrap();
        let _g2 = t
            .acquire(limit_key("2001:db8::2".parse().unwrap()))
            .unwrap();
        assert!(t.acquire(k).is_none());
        assert!(t.acquire(other).is_some());
        drop(g1);
        assert!(t.acquire(k).is_some());
    }

    #[tokio::test]
    async fn connections_per_source_ip_are_capped() {
        let f = start_with(&[], 100, 2, HEADER_READ_TIMEOUT).await;
        let c1 = tokio::net::TcpStream::connect(f.addr).await.unwrap();
        let c2 = tokio::net::TcpStream::connect(f.addr).await.unwrap();
        // Die ersten beiden bleiben offen (Server wartet auf den Handshake).
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut c3 = tokio::net::TcpStream::connect(f.addr).await.unwrap();
        let mut buf = [0u8; 8];
        let r = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::io::AsyncReadExt::read(&mut c3, &mut buf),
        )
        .await
        .expect("the third connection must be closed promptly");
        assert!(matches!(r, Ok(0) | Err(_)));
        assert_eq!(
            f.metrics
                .counter("pull_connections_refused_total", &[("reason", "per_ip")]),
            1
        );
        // Nach dem Schließen wird wieder angenommen.
        drop(c1);
        drop(c2);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let c = good_client(&f);
        f.publisher.update(&live(1, &[]), &set(&[]), false, true);
        assert_eq!(
            get(&c, &f, "/v1/blocklist.txt", Some(&f.tok1))
                .await
                .status(),
            200
        );
    }

    #[tokio::test]
    async fn slow_headers_are_cut_off_by_the_header_timeout() {
        let f = start_with(&[], 100, 16, Duration::from_millis(300)).await;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(f.cert_der.clone())).unwrap();
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            swarmblock_core::tls::crypto_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let tcp = tokio::net::TcpStream::connect(f.addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(name, tcp)
            .await
            .unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Unvollständige Header, danach Stille.
        tls.write_all(b"GET /v1/blocklist.txt HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let r = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf))
            .await
            .expect("the server must give up on slow headers");
        // 408 oder Verbindungsende, aber nicht ewiges Warten
        if let Ok(n) = r {
            let text = String::from_utf8_lossy(&buf[..n]);
            assert!(n == 0 || text.contains("408"), "{text}");
        }
    }

    #[tokio::test]
    async fn auth_and_rate_limit_come_before_query_parsing() {
        let f = start(&[], 3).await;
        let c = good_client(&f);
        f.publisher
            .update(&live(1, &[(1, 2)]), &set(&[]), false, true);
        // ohne Token: 401, nicht 400, trotz kaputter Query
        assert_eq!(get(&c, &f, "/v1/deltas?from=abc", None).await.status(), 401);
        // mit Token, kaputte Query: 400
        assert_eq!(
            get(&c, &f, "/v1/deltas?from=abc", Some(&f.tok1))
                .await
                .status(),
            400
        );
        assert_eq!(
            get(&c, &f, "/v1/deltas?from=1", Some(&f.tok1))
                .await
                .status(),
            200
        );
        // Kontingent (3) aufgebraucht: kaputte Query wird gar nicht erst geprüft
        assert_eq!(
            get(&c, &f, "/v1/deltas?from=abc", Some(&f.tok1))
                .await
                .status(),
            429
        );
        assert_eq!(
            get(&c, &f, "/v1/deltas?from=1", Some(&f.tok1))
                .await
                .status(),
            429
        );
    }

    #[test]
    fn tls_key_must_pass_the_secret_file_checks() {
        let dir = TempDir::new();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        write_secret(&cert, &ck.cert.pem());
        write_secret(&key, &ck.signing_key.serialize_pem());
        assert!(server_tls(&cert, &key).is_ok());
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = server_tls(&cert, &key).unwrap_err().to_string();
        assert!(e.contains("0600"), "{e}");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link.pem");
        std::os::unix::fs::symlink(&key, &link).unwrap();
        assert!(server_tls(&cert, &link).is_err());
    }
}
