//! Authentifizierung (API-Token), Autorisierung (Rolle und Geltungsbereich),
//! Origin-Pruefung und Rate-Limits der Admin-API.

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::FromRequestParts;
use axum::http::header::{AUTHORIZATION, COOKIE, ORIGIN};
use axum::http::request::Parts;
use axum::http::Method;
use governor::clock::DefaultClock;
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};

use super::error::ApiError;
use super::guard::{LoginGuard, Reservation};
use super::source::RealIp;
use super::tokens::{hash_secret, parse_token};
use crate::admin::{Actor, Admin, Role};
use crate::config::{LimitsConfig, MasterConfig};
use crate::init::open_keystore;
use crate::keystore::FileKeyStore;
use crate::state::MasterState;
use crate::store::{ApiRole, ApiScope, ApiTokenStore, Millis, SqliteStore, UserStore};
use crate::users::UserKey;

/// Mindestabstand zwischen zwei `last_used_at`-Schreibzugriffen je Token.
const TOUCH_INTERVAL_MS: i64 = 60_000;
/// Ab dieser Zahl getrackter Schluessel werden die Schreib-Limiter aufgeraeumt.
const CLEANUP_THRESHOLD: usize = 10_000;

/// Name des Session-Cookies (`__Host-`: nur Secure, Path=/, ohne Domain).
pub const SESSION_COOKIE: &str = "__Host-swb_session";
/// Header mit dem CSRF-Token schreibender Session-Anfragen.
pub const CSRF_HEADER: &str = "x-csrf-token";
/// Absolute Lebensdauer einer Session.
pub const SESSION_ABSOLUTE_MS: Millis = 8 * 60 * 60 * 1000;
/// Inaktivitaet, nach der eine Session ablaeuft.
pub const SESSION_IDLE_MS: Millis = 30 * 60 * 1000;
/// Mindestabstand zwischen zwei `last_seen`-Schreibzugriffen je Session.
const SESSION_TOUCH_MS: Millis = 60_000;
/// Gleichzeitige Argon2-Berechnungen (je 64 MiB Speicher).
const HASH_CONCURRENCY: usize = 4;

/// Quell-Adresse der TLS-Verbindung (vom Listener je Verbindung gesetzt).
#[derive(Debug, Clone, Copy)]
pub struct ClientAddr(pub SocketAddr);

type Keyed<K> = RateLimiter<K, DefaultKeyedStateStore<K>, DefaultClock>;

fn limiter<K: std::hash::Hash + Eq + Clone>(per_minute: u32, burst: u32) -> Option<Keyed<K>> {
    let rate = NonZeroU32::new(per_minute)?;
    let burst = NonZeroU32::new(burst)?;
    Some(RateLimiter::keyed(
        Quota::per_minute(rate).allow_burst(burst),
    ))
}

/// Zustand der Admin-API.
pub struct ApiState {
    /// Gemeinsamer Master-Zustand.
    pub master: Arc<MasterState<SqliteStore>>,
    /// Verwaltungsfunktionen.
    pub admin: Admin<SqliteStore>,
    /// Oeffentlicher Enrollment-Endpunkt (kommt in Enrollment-Tokens).
    pub enroll_endpoint: String,
    /// Erlaubte `Origin`-Werte schreibender Anfragen.
    pub origins: Vec<String>,
    /// Vertrauenswuerdige Reverse-Proxys (`admin_trusted_proxies`).
    pub trusted_proxies: Vec<ipnet::IpNet>,
    /// Erlaubte Quell-Netze (`admin_allowed_sources`, sonst Loopback + `admin_allowed_networks`).
    pub allowed_sources: Vec<ipnet::IpNet>,
    /// Verzeichnis des Webpanels (kanonisch), falls konfiguriert.
    pub panel_dir: Option<std::path::PathBuf>,
    keystore: FileKeyStore,
    user_key: tokio::sync::OnceCell<UserKey>,
    pub(super) hash_slots: tokio::sync::Semaphore,
    pub(super) guard: LoginGuard,
    write_token: Keyed<String>,
    write_ip: Keyed<IpAddr>,
}

impl ApiState {
    /// Erzeugt den Zustand aus Master-Zustand und Konfiguration.
    pub fn new(
        master: Arc<MasterState<SqliteStore>>,
        cfg: &MasterConfig,
    ) -> Result<Arc<Self>, crate::error::MasterError> {
        let LimitsConfig {
            api_auth_fail_per_minute,
            api_auth_fail_burst,
            api_auth_name_fail_per_minute,
            api_auth_name_fail_burst,
            api_write_per_minute,
            api_write_burst,
            ..
        } = cfg.limits;
        let bad = || crate::error::MasterError::Invalid("api limits must be > 0".into());
        let panel_dir = cfg
            .admin_panel_dir
            .as_ref()
            .map(|d| {
                std::fs::canonicalize(d)
                    .ok()
                    .filter(|p| p.is_dir())
                    .ok_or_else(|| {
                        crate::error::MasterError::Invalid(format!(
                            "admin_panel_dir '{}' is not an existing directory",
                            d.display()
                        ))
                    })
            })
            .transpose()?;
        Ok(Arc::new(Self {
            admin: Admin::new(master.clone()),
            master,
            enroll_endpoint: cfg.enroll_public_endpoint.clone(),
            origins: cfg.admin_allowed_origins.clone(),
            trusted_proxies: cfg.admin_trusted_proxy_nets()?,
            allowed_sources: cfg.admin_source_nets()?,
            panel_dir,
            keystore: open_keystore(cfg),
            user_key: tokio::sync::OnceCell::new(),
            hash_slots: tokio::sync::Semaphore::new(HASH_CONCURRENCY),
            guard: {
                if [
                    api_auth_fail_per_minute,
                    api_auth_fail_burst,
                    api_auth_name_fail_per_minute,
                    api_auth_name_fail_burst,
                ]
                .contains(&0)
                {
                    return Err(bad());
                }
                LoginGuard::new(
                    api_auth_fail_per_minute,
                    api_auth_fail_burst,
                    api_auth_name_fail_per_minute,
                    api_auth_name_fail_burst,
                )
            },
            write_token: limiter(api_write_per_minute, api_write_burst).ok_or_else(bad)?,
            write_ip: limiter(api_write_per_minute, api_write_burst).ok_or_else(bad)?,
        }))
    }

    /// Schluessel der TOTP-Geheimnisse (wird beim ersten Zugriff aus dem Keystore
    /// geladen bzw. erzeugt).
    pub async fn user_key(&self) -> Result<&UserKey, crate::error::MasterError> {
        self.user_key
            .get_or_try_init(|| UserKey::load_or_create(&self.keystore))
            .await
    }

    /// Ist die Anmeldung als `name` (leer bei ungueltigem Namen) von `ip` gesperrt?
    pub(super) fn login_locked(&self, name: &str, ip: IpAddr) -> bool {
        self.guard
            .login_locked(name, ip, Instant::now(), self.master.now())
    }

    /// Zaehlt einen Login-Versuch vor dem Hashen; `None`: Budget erschoepft (Sperre).
    pub(super) fn reserve_login(&self, name: &str, ip: IpAddr) -> Option<Reservation> {
        let r = self
            .guard
            .reserve(name, ip, Instant::now(), self.master.now());
        if r.is_none() {
            tracing::warn!(%ip, "admin api: too many failed logins, source or name locked");
            crate::metrics::api_auth_failure("lockout_started");
        }
        r
    }

    /// Gibt die Zaehlung eines Versuchs zurueck, der kein Fehlversuch war (503).
    pub(super) fn login_refund(&self, r: &Reservation) {
        self.guard.refund(r, Instant::now());
    }

    /// Gibt die Zaehlung eines erfolgreichen Logins zurueck und merkt die Adresse.
    pub(super) fn login_succeeded(&self, r: &Reservation) {
        self.guard.succeed(r, Instant::now(), self.master.now());
    }

    /// Ist `Origin` einer der konfigurierten Werte?
    pub(super) fn origin_allowed(&self, origin: &axum::http::HeaderValue) -> bool {
        origin
            .to_str()
            .is_ok_and(|o| self.origins.iter().any(|a| a == o))
    }

    /// Loescht abgelaufene Sessions.
    pub async fn prune_sessions(&self) {
        let now = self.master.now();
        if let Err(e) = self
            .master
            .store
            .prune_sessions(now, now.saturating_sub(SESSION_IDLE_MS))
            .await
        {
            tracing::warn!(error = %e, "cannot prune sessions");
        }
    }

    pub(super) fn locked_out(&self, ip: IpAddr) -> bool {
        self.guard.ip_locked(ip, Instant::now())
    }

    /// Zaehlt einen fehlgeschlagenen Versuch der Quell-IP; ist das Budget erschoepft,
    /// wird die IP fuer 60 s gesperrt (auch gueltige Tokens werden dann nicht
    /// mehr geprueft).
    pub(super) fn register_failure(&self, ip: IpAddr) -> ApiError {
        if !self.guard.charge_ip(ip, Instant::now()) {
            tracing::warn!(%ip, "admin api: too many failed authentications, source locked");
            crate::metrics::api_auth_failure("lockout_started");
            return ApiError::too_many_requests();
        }
        crate::metrics::api_auth_failure("invalid_credentials");
        ApiError::unauthorized()
    }

    /// Raeumt die Limiter auf (periodisch aufgerufen).
    pub fn cleanup(&self) {
        if self.write_token.len() > CLEANUP_THRESHOLD / 10 {
            self.write_token.retain_recent();
        }
        if self.write_ip.len() > CLEANUP_THRESHOLD / 10 {
            self.write_ip.retain_recent();
        }
        self.guard.cleanup(Instant::now(), self.master.now());
    }
}

/// Art der Authentifizierung.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthKind {
    /// API-Token (`Authorization: Bearer`).
    Token,
    /// Browser-Session (Cookie).
    Session,
}

impl AuthKind {
    /// Textform (`token`, `session`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::Session => "session",
        }
    }
}

/// Authentifizierter Aufrufer.
#[derive(Debug, Clone)]
pub struct Principal {
    /// Schluessel fuer das Schreib-Rate-Limit (Token-ID bzw. `user:<name>`).
    pub limit_key: String,
    /// Art der Authentifizierung.
    pub kind: AuthKind,
    /// Ablauf des Tokens bzw. der Session (Unix-ms).
    pub expires_at: Millis,
    /// CSRF-Token (nur Sessions).
    pub csrf_token: Option<String>,
    /// Hash der Session-ID (nur Sessions).
    pub session_hash: Option<[u8; 32]>,
    /// Token- bzw. Benutzername (Audit-Akteur).
    pub name: String,
    /// Rolle.
    pub role: ApiRole,
    /// Geltungsbereich.
    pub scope: ApiScope,
    /// Echte Client-IP der Anfrage (nach der Trusted-Proxy-Auswertung).
    pub source_ip: IpAddr,
}

impl Principal {
    /// Mindestrolle (403).
    pub fn require(&self, min: ApiRole) -> Result<(), ApiError> {
        if self.role >= min {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }

    /// Zugriff auf eine Zone: ausserhalb des Geltungsbereichs 404 (die Existenz anderer
    /// Zonen wird nicht verraten), sonst Mindestrolle (403).
    pub fn require_zone(&self, zone_id: &str, min: ApiRole) -> Result<(), ApiError> {
        if crate::store::validate_id(zone_id).is_err() || !self.scope.covers_zone(zone_id) {
            return Err(ApiError::not_found());
        }
        self.require(min)
    }

    /// Master-weiter Geltungsbereich mit Mindestrolle (zonengebundene Tokens: 403).
    pub fn require_master(&self, min: ApiRole) -> Result<(), ApiError> {
        if self.scope == ApiScope::Master && self.role >= min {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }

    /// Nur `admin@master`.
    pub fn require_master_admin(&self) -> Result<(), ApiError> {
        if self.role == ApiRole::Admin && self.scope == ApiScope::Master {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }

    /// Handelnder fuer die Verwaltungsfunktionen (nur fuer `operator` und `admin`).
    #[must_use]
    pub fn actor(&self) -> Actor {
        Actor {
            name: self.name.clone(),
            role: if self.role == ApiRole::Admin {
                Role::Admin
            } else {
                Role::Operator
            },
            source_ip: Some(self.source_ip),
        }
    }

    /// Ist der Aufrufer master-weit?
    #[must_use]
    pub fn is_master_scope(&self) -> bool {
        self.scope == ApiScope::Master
    }
}

/// Extractor: authentifiziert die Anfrage (Bearer-Token oder Session-Cookie);
/// schreibende Anfragen unterliegen zusaetzlich Rate-Limit und Origin-Pruefung,
/// Session-Anfragen ausserdem der CSRF-Pruefung.
pub struct Auth(pub Principal);

/// Extractor: echte Client-IP (nach der Trusted-Proxy-Auswertung).
pub struct SourceIp(pub IpAddr);

fn is_write(m: &Method) -> bool {
    !matches!(*m, Method::GET | Method::HEAD | Method::OPTIONS)
}

fn client_ip(parts: &Parts) -> IpAddr {
    parts.extensions.get::<RealIp>().map_or_else(
        || {
            parts
                .extensions
                .get::<ClientAddr>()
                .map_or(IpAddr::from([0, 0, 0, 0]), |a| {
                    swarmblock_core::net::normalize_ip(a.0.ip())
                })
        },
        |r| r.0,
    )
}

impl FromRequestParts<Arc<ApiState>> for SourceIp {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        _st: &Arc<ApiState>,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(client_ip(parts)))
    }
}

/// Wert des Session-Cookies. `Err(())`, wenn der Cookie mehrfach vorkommt.
fn session_cookie(parts: &Parts) -> Result<Option<&str>, ()> {
    let mut found = None;
    for h in parts.headers.get_all(COOKIE) {
        let Ok(text) = h.to_str() else { continue };
        for pair in text.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=') {
                if k == SESSION_COOKIE {
                    if found.is_some() {
                        return Err(());
                    }
                    found = Some(v);
                }
            }
        }
    }
    Ok(found)
}

impl FromRequestParts<Arc<ApiState>> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        st: &Arc<ApiState>,
    ) -> Result<Self, Self::Rejection> {
        let ip = client_ip(parts);
        if st.locked_out(ip) {
            crate::metrics::api_auth_failure("locked_out");
            return Err(ApiError::too_many_requests());
        }
        let cookie = session_cookie(parts).map_err(|()| st.register_failure(ip))?;
        let principal = match cookie {
            Some(value) => {
                if parts.headers.contains_key(AUTHORIZATION) {
                    return Err(ApiError::bad_request(
                        "send either an Authorization header or a session cookie, not both",
                    ));
                }
                super::session::authenticate(st, value, ip).await?
            }
            // Ganz ohne Credentials (z. B. `/me` des Panels vor dem Login): 401, ohne
            // das Fehlversuchs-Budget der IP zu belasten.
            None if !parts.headers.contains_key(AUTHORIZATION) => {
                return Err(ApiError::unauthorized())
            }
            None => authenticate_token(st, &parts.headers, ip).await?,
        };

        if is_write(&parts.method) {
            if st.write_ip.check_key(&ip).is_err()
                || st.write_token.check_key(&principal.limit_key).is_err()
            {
                return Err(ApiError::too_many_requests());
            }
            match parts.headers.get(ORIGIN) {
                Some(origin) if !st.origin_allowed(origin) => return Err(ApiError::forbidden()),
                // Sessions: der Browser sendet bei schreibenden Anfragen immer `Origin`.
                None if principal.kind == AuthKind::Session => return Err(ApiError::forbidden()),
                _ => {}
            }
            if let Some(expected) = &principal.csrf_token {
                let presented = parts
                    .headers
                    .get(CSRF_HEADER)
                    .map_or(&b""[..], axum::http::HeaderValue::as_bytes);
                if aws_lc_rs::constant_time::verify_slices_are_equal(expected.as_bytes(), presented)
                    .is_err()
                {
                    return Err(ApiError::forbidden());
                }
            }
        }
        Ok(Self(principal))
    }
}

async fn authenticate_token(
    st: &Arc<ApiState>,
    headers: &axum::http::HeaderMap,
    ip: IpAddr,
) -> Result<Principal, ApiError> {
    let header = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);
    let Some((token_id, secret)) = header.and_then(parse_token) else {
        return Err(st.register_failure(ip));
    };
    let record = st
        .master
        .store
        .get_api_token(&token_id)
        .await
        .map_err(|e| ApiError::internal(&e))?;
    // Immer hashen und konstantzeitig vergleichen (auch bei unbekannter ID).
    let presented = blake3::Hash::from(hash_secret(&secret));
    let stored = blake3::Hash::from(record.as_ref().map_or([0u8; 32], |r| r.hash));
    let hash_ok = presented == stored;
    let now = st.master.now();
    let Some(rec) = record.filter(|r| hash_ok && r.revoked_at.is_none() && r.expires_at > now)
    else {
        return Err(st.register_failure(ip));
    };
    if rec
        .last_used_at
        .is_none_or(|t| now.saturating_sub(t) >= TOUCH_INTERVAL_MS)
    {
        if let Err(e) = st.master.store.touch_api_token(&rec.token_id, now).await {
            tracing::warn!(error = %e, "cannot update api token usage");
        }
    }
    Ok(Principal {
        limit_key: rec.token_id,
        kind: AuthKind::Token,
        expires_at: rec.expires_at,
        csrf_token: None,
        session_hash: None,
        name: rec.name,
        role: rec.role,
        scope: rec.scope,
        source_ip: ip,
    })
}

impl ApiState {
    /// Prueft eine Session anhand des Cookie-Werts (Absolut- und Idle-Ablauf,
    /// gesperrter Benutzer); Fehlschlaege zaehlen hier nicht als Fehlversuch.
    pub(super) async fn session_principal(
        &self,
        hash: [u8; 32],
        ip: IpAddr,
    ) -> Result<Principal, ApiError> {
        let rec = self
            .master
            .store
            .get_session(&hash)
            .await
            .map_err(|e| ApiError::internal(&e))?;
        let now = self.master.now();
        let Some(rec) = rec.filter(|r| {
            !r.disabled && r.expires_at > now && now.saturating_sub(r.last_seen) < SESSION_IDLE_MS
        }) else {
            // Abgelaufene Sessions werden beim naechsten Aufraeumen geloescht. Eine
            // formal gueltige, aber unbekannte oder abgelaufene Session-ID zaehlt nicht
            // als Fehlversuch (Raten ist bei 256 Bit aussichtslos; Panel-Nutzer mit
            // altem Cookie wuerden sich sonst selbst sperren).
            return Err(ApiError::unauthorized());
        };
        if now.saturating_sub(rec.last_seen) >= SESSION_TOUCH_MS {
            if let Err(e) = self.master.store.touch_session(&hash, now).await {
                tracing::warn!(error = %e, "cannot update session activity");
            }
        }
        Ok(Principal {
            limit_key: format!("user:{}", rec.user_name),
            kind: AuthKind::Session,
            expires_at: rec.expires_at,
            csrf_token: Some(rec.csrf_token),
            session_hash: Some(hash),
            name: rec.user_name,
            role: rec.role,
            scope: rec.scope,
            source_ip: ip,
        })
    }
}
