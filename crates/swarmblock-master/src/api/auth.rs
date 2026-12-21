//! Authentication (API token), authorization (role and scope),
//! origin check and rate limits of the admin API.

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

/// Minimum interval between two `last_used_at` writes per token.
const TOUCH_INTERVAL_MS: i64 = 60_000;
/// From this number of tracked keys on, the write limiters are cleaned up.
const CLEANUP_THRESHOLD: usize = 10_000;

/// Name of the session cookie (`__Host-`: only Secure, Path=/, no domain).
pub const SESSION_COOKIE: &str = "__Host-swb_session";
/// Header with the CSRF token of write session requests.
pub const CSRF_HEADER: &str = "x-csrf-token";
/// Absolute lifetime of a session.
pub const SESSION_ABSOLUTE_MS: Millis = 8 * 60 * 60 * 1000;
/// Inactivity after which a session expires.
pub const SESSION_IDLE_MS: Millis = 30 * 60 * 1000;
/// Minimum interval between two `last_seen` writes per session.
const SESSION_TOUCH_MS: Millis = 60_000;
/// Concurrent Argon2 computations (64 MiB of memory each).
const HASH_CONCURRENCY: usize = 4;

/// Source address of the TLS connection (set by the listener per connection).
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

/// State of the admin API.
pub struct ApiState {
    /// Shared master state.
    pub master: Arc<MasterState<SqliteStore>>,
    /// Administration functions.
    pub admin: Admin<SqliteStore>,
    /// Public enrollment endpoint (comes in enrollment tokens).
    pub enroll_endpoint: String,
    /// Allowed `Origin` values of write requests.
    pub origins: Vec<String>,
    /// Trusted reverse proxies (`admin_trusted_proxies`).
    pub trusted_proxies: Vec<ipnet::IpNet>,
    /// Allowed sources (`admin_allowed_sources`, else loopback + `admin_allowed_networks`).
    pub allowed_sources: Vec<ipnet::IpNet>,
    /// Directory of the web panel (canonical), if configured.
    pub panel_dir: Option<std::path::PathBuf>,
    keystore: FileKeyStore,
    user_key: tokio::sync::OnceCell<UserKey>,
    pub(super) hash_slots: tokio::sync::Semaphore,
    pub(super) guard: LoginGuard,
    write_token: Keyed<String>,
    write_ip: Keyed<IpAddr>,
}

impl ApiState {
    /// Creates the state from master state and configuration.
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

    /// Key of the TOTP secrets (loaded from the key store or created on first access).
    /// geladen bzw. erzeugt).
    pub async fn user_key(&self) -> Result<&UserKey, crate::error::MasterError> {
        self.user_key
            .get_or_try_init(|| UserKey::load_or_create(&self.keystore))
            .await
    }

    /// Is login as `name` (empty for an invalid name) blocked from `ip`?
    pub(super) fn login_locked(&self, name: &str, ip: IpAddr) -> bool {
        self.guard
            .login_locked(name, ip, Instant::now(), self.master.now())
    }

    /// Counts a login attempt before hashing; `None`: budget exhausted (block).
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

    /// Returns the count of an attempt that was not a failed attempt (503).
    pub(super) fn login_refund(&self, r: &Reservation) {
        self.guard.refund(r, Instant::now());
    }

    /// Returns the count of a successful login and records the address.
    pub(super) fn login_succeeded(&self, r: &Reservation) {
        self.guard.succeed(r, Instant::now(), self.master.now());
    }

    /// Is `Origin` one of the configured values?
    pub(super) fn origin_allowed(&self, origin: &axum::http::HeaderValue) -> bool {
        origin
            .to_str()
            .is_ok_and(|o| self.origins.iter().any(|a| a == o))
    }

    /// Deletes expired sessions.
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

    /// Counts a failed attempt from the source IP; if the budget is exhausted,
    /// the IP is blocked for 60 s (valid tokens are then not checked either
    /// anymore).
    pub(super) fn register_failure(&self, ip: IpAddr) -> ApiError {
        if !self.guard.charge_ip(ip, Instant::now()) {
            tracing::warn!(%ip, "admin api: too many failed authentications, source locked");
            crate::metrics::api_auth_failure("lockout_started");
            return ApiError::too_many_requests();
        }
        crate::metrics::api_auth_failure("invalid_credentials");
        ApiError::unauthorized()
    }

    /// Cleans up the limiters (called periodically).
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

/// Kind of authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthKind {
    /// API token (`Authorization: Bearer`).
    Token,
    /// Browser session (cookie).
    Session,
}

impl AuthKind {
    /// Text form (`token`, `session`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::Session => "session",
        }
    }
}

/// Authenticated caller.
#[derive(Debug, Clone)]
pub struct Principal {
    /// Key for the write rate limit (token ID or `user:<name>`).
    pub limit_key: String,
    /// Kind of authentication.
    pub kind: AuthKind,
    /// Expiry of the token or session (Unix ms).
    pub expires_at: Millis,
    /// CSRF token (sessions only).
    pub csrf_token: Option<String>,
    /// Hash of the session ID (sessions only).
    pub session_hash: Option<[u8; 32]>,
    /// Token or user name (audit actor).
    pub name: String,
    /// Role.
    pub role: ApiRole,
    /// Scope.
    pub scope: ApiScope,
    /// Real client IP of the request (after trusted-proxy evaluation).
    pub source_ip: IpAddr,
}

impl Principal {
    /// Minimum role (403).
    pub fn require(&self, min: ApiRole) -> Result<(), ApiError> {
        if self.role >= min {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }

    /// Access to a zone: outside the scope 404 (the existence of other
    /// zones is not revealed), otherwise minimum role (403).
    pub fn require_zone(&self, zone_id: &str, min: ApiRole) -> Result<(), ApiError> {
        if crate::store::validate_id(zone_id).is_err() || !self.scope.covers_zone(zone_id) {
            return Err(ApiError::not_found());
        }
        self.require(min)
    }

    /// Master-wide scope with minimum role (zone-bound tokens: 403).
    pub fn require_master(&self, min: ApiRole) -> Result<(), ApiError> {
        if self.scope == ApiScope::Master && self.role >= min {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }

    /// Only `admin@master`.
    pub fn require_master_admin(&self) -> Result<(), ApiError> {
        if self.role == ApiRole::Admin && self.scope == ApiScope::Master {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }

    /// Acting party for the administration functions (only for `operator` and `admin`).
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

    /// Is the caller master-wide?
    #[must_use]
    pub fn is_master_scope(&self) -> bool {
        self.scope == ApiScope::Master
    }
}

/// Extractor: authenticates the request (bearer token or session cookie);
/// write requests are additionally subject to rate limit and origin check,
/// session requests additionally to the CSRF check.
pub struct Auth(pub Principal);

/// Extractor: real client IP (after trusted-proxy evaluation).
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

/// Value of the session cookie. `Err(())` if the cookie occurs more than once.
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
            // Without any credentials at all (e.g. `/me` of the panel before login): 401, without
            // charging the IP's failed-attempt budget.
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
                // Sessions: the browser always sends `Origin` on write requests.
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
    // Always hash and compare in constant time (also for an unknown ID).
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
    /// Checks a session by cookie value (absolute and idle expiry,
    /// blocked user); failures are not counted as failed attempts here.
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
            // Expired sessions are deleted at the next cleanup. A
            // formally valid but unknown or expired session ID does not count
            // as a failed attempt (guessing is hopeless with 256 bits; panel users
            // with an old cookie would otherwise lock themselves out).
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
