//! Browser-Sessions (TECH_STACK 5.9): Login mit Passwort + TOTP, Logout, `/me`.
//!
//! Die Session-ID (256 Bit Zufall) steht nur im Cookie `__Host-swb_session`
//! (`HttpOnly; Secure; SameSite=Strict; Path=/`); gespeichert wird nur ihr
//! BLAKE3-Hash. Schreibende Session-Anfragen brauchen `X-CSRF-Token` und einen
//! erlaubten `Origin` (siehe `Auth`).

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::State;
use axum::http::header::{SET_COOKIE, USER_AGENT};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use zeroize::Zeroizing;

use super::auth::{
    ApiState, Auth, AuthKind, SourceIp, SESSION_ABSOLUTE_MS, SESSION_COOKIE, SESSION_IDLE_MS,
};
use super::error::{ApiError, ErrorBody};
use super::types::{ApiJson, LoginRequest, Me};
use crate::store::{NewSession, UserStore};
use crate::totp;
use crate::users::{validate_user_name, verify_password_blocking, MAX_PASSWORD_BYTES};

const SESSION_ID_LEN: usize = 32;
const KDF_CONTEXT: &str = "swarmblock session v1";
const MAX_USER_AGENT_LEN: usize = 200;
const MAX_TOTP_INPUT_LEN: usize = 16;
/// Hoechste Wartezeit auf einen freien Argon2-Platz, danach 503.
const HASH_SLOT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
const HASH_SLOT_RETRY_AFTER_SECS: u32 = 2;
/// Praefix des Audit-Ziels von Benutzer- und Session-Ereignissen (eigener Namensraum,
/// getrennt von Zonen-IDs).
const USER_TARGET_PREFIX: &str = "user:";

/// Audit-Ziel fuer einen Benutzernamen.
#[must_use]
pub(super) fn user_target(name: &str) -> String {
    format!("{USER_TARGET_PREFIX}{name}")
}

/// Wartet hoechstens `timeout` auf einen freien Hash-Platz, sonst 503 mit `Retry-After`.
async fn acquire_hash_slot(
    slots: &tokio::sync::Semaphore,
    timeout: std::time::Duration,
) -> Result<tokio::sync::SemaphorePermit<'_>, ApiError> {
    match tokio::time::timeout(timeout, slots.acquire()).await {
        Ok(Ok(p)) => Ok(p),
        Ok(Err(e)) => Err(ApiError::internal(&e)),
        Err(_) => Err(ApiError::unavailable(HASH_SLOT_RETRY_AFTER_SECS)),
    }
}

fn hash_session_id(raw: &[u8]) -> [u8; 32] {
    blake3::derive_key(KDF_CONTEXT, raw)
}

/// Prueft den Cookie-Wert und liefert den Aufrufer.
pub(super) async fn authenticate(
    st: &Arc<ApiState>,
    cookie_value: &str,
    ip: IpAddr,
) -> Result<super::auth::Principal, ApiError> {
    let raw = (cookie_value.len() <= 64)
        .then(|| URL_SAFE_NO_PAD.decode(cookie_value).ok())
        .flatten()
        .filter(|r| r.len() == SESSION_ID_LEN);
    let Some(raw) = raw else {
        return Err(st.register_failure(ip));
    };
    st.session_principal(hash_session_id(&raw), ip).await
}

fn session_cookie(value: &str, max_age_secs: i64) -> Result<HeaderValue, ApiError> {
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={value}; Max-Age={max_age_secs}; Path=/; HttpOnly; Secure; SameSite=Strict"
    ))
    .map_err(|e| ApiError::internal(&e))
}

fn random_token() -> Result<String, ApiError> {
    let mut raw = Zeroizing::new([0u8; SESSION_ID_LEN]);
    aws_lc_rs::rand::fill(raw.as_mut())
        .map_err(|_| ApiError::internal(&"random generator failed"))?;
    Ok(URL_SAFE_NO_PAD.encode(*raw))
}

/// User-Agent fuer das Audit: nur druckbares ASCII, gekuerzt.
fn user_agent(headers: &HeaderMap) -> String {
    headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii() && !c.is_ascii_control())
        .take(MAX_USER_AGENT_LEN)
        .collect()
}

/// Meldet sich mit Benutzername, Passwort und TOTP-Code an.
#[utoipa::path(post, path = "/api/v1/session/login", tag = "session",
    request_body = LoginRequest,
    responses((status = 200, body = Me, description = "Set-Cookie: __Host-swb_session; Body enthaelt das CSRF-Token"),
        (status = 401, body = ErrorBody, description = "invalid credentials (generic)"),
        (status = 403, body = ErrorBody, description = "origin not allowed"),
        (status = 429, body = ErrorBody, description = "rate limited or locked"),
        (status = 503, body = ErrorBody, description = "password hashing busy; see Retry-After")))]
pub async fn login(
    State(st): State<Arc<ApiState>>,
    SourceIp(ip): SourceIp,
    headers: HeaderMap,
    ApiJson(req): ApiJson<LoginRequest>,
) -> Result<Response, ApiError> {
    if st.locked_out(ip) {
        crate::metrics::api_auth_failure("locked_out");
        return Err(ApiError::too_many_requests());
    }
    // Login-CSRF: ein Browser sendet bei POST immer `Origin`.
    if !headers
        .get(axum::http::header::ORIGIN)
        .is_some_and(|o| st.origin_allowed(o))
    {
        return Err(ApiError::forbidden());
    }
    let name_valid = validate_user_name(&req.name).is_ok();
    let key = if name_valid { req.name.as_str() } else { "" };
    if st.login_locked(key, ip) {
        crate::metrics::api_auth_failure("user_locked_out");
        return Err(ApiError::too_many_requests());
    }
    // Der Versuch wird vor dem (teuren) Hashen gezaehlt, damit parallele Anfragen das
    // Fehlerbudget nicht ueberholen; ein erfolgreicher Login gibt die Zaehlung zurueck.
    let Some(reservation) = st.reserve_login(key, ip) else {
        return Err(ApiError::too_many_requests());
    };
    let user = if name_valid {
        st.master.store.get_user(&req.name).await?
    } else {
        None
    };
    let input_ok =
        req.password.len() <= MAX_PASSWORD_BYTES && req.totp_code.len() <= MAX_TOTP_INPUT_LEN;

    // Passwort (immer Argon2 rechnen, auch bei unbekanntem Benutzer).
    let pw_ok = if input_ok {
        // Wartezeit auf einen Hash-Platz begrenzen: sonst waechst die Warteschlange
        // (samt Request-Bodies) unbegrenzt.
        let _permit = match acquire_hash_slot(&st.hash_slots, HASH_SLOT_TIMEOUT).await {
            Ok(p) => p,
            Err(e) => {
                st.login_refund(&reservation);
                return Err(e);
            }
        };
        let password = Zeroizing::new(req.password);
        let stored = user.as_ref().map(|u| u.password_hash.clone());
        tokio::task::spawn_blocking(move || verify_password_blocking(&password, stored.as_deref()))
            .await
            .map_err(|e| ApiError::internal(&e))?
    } else {
        false
    };
    let now = st.master.now();
    let step = match &user {
        Some(u) if input_ok => st
            .user_key()
            .await
            .map_err(|e| ApiError::internal(&e))?
            .open(&u.name, &u.totp_secret)
            .and_then(|secret| totp::verify(&secret, &req.totp_code, now)),
        _ => None,
    };
    let reason = match (&user, pw_ok, step) {
        (None, ..) => Some("unknown_user"),
        (_, false, _) => Some("bad_password"),
        (_, _, None) => Some("bad_totp"),
        (Some(u), ..) if u.disabled => Some("disabled"),
        (Some(u), _, Some(step)) => {
            if st.master.store.consume_totp_step(&u.name, step).await? {
                None
            } else {
                Some("totp_replay")
            }
        }
    };
    let (Some(u), None) = (user, reason) else {
        return Err(
            login_failed(&st, ip, &req.name, name_valid, reason.unwrap_or("unknown")).await,
        );
    };
    st.login_succeeded(&reservation);

    // Erfolg: Audit zuerst (fail-closed), dann Session anlegen.
    let ua = user_agent(&headers);
    st.master
        .audit_checked(
            &u.name,
            "session.login",
            Some(user_target(&u.name)),
            serde_json::json!({
                "role": u.role.as_str(),
                "scope": u.scope.to_text(),
                "source_ip": ip.to_string(),
                "user_agent": ua,
            }),
        )
        .await?;
    let session_id = random_token()?;
    let csrf = random_token()?;
    let raw = URL_SAFE_NO_PAD
        .decode(&session_id)
        .map_err(|e| ApiError::internal(&e))?;
    let expires_at = now.saturating_add(SESSION_ABSOLUTE_MS);
    st.master
        .store
        .create_session(&NewSession {
            session_hash: hash_session_id(&raw),
            user_name: u.name.clone(),
            csrf_token: csrf.clone(),
            created_at: now,
            expires_at,
            ip: ip.to_string(),
            user_agent: ua,
        })
        .await?;
    st.master.store.record_login(&u.name, now).await?;
    let body = Me {
        kind: AuthKind::Session.as_str().into(),
        name: u.name,
        role: u.role.as_str().into(),
        scope: u.scope.to_text(),
        expires_at,
        idle_timeout_secs: Some(SESSION_IDLE_MS / 1000),
        csrf_token: Some(csrf),
    };
    let cookie = session_cookie(&session_id, SESSION_ABSOLUTE_MS / 1000)?;
    Ok((StatusCode::OK, [(SET_COOKIE, cookie)], Json(body)).into_response())
}

/// Schreibt den Fehlversuch ins Audit und liefert die generische Antwort. Gezaehlt wurde
/// er bereits vor dem Hashen (`reserve_login`).
async fn login_failed(
    st: &Arc<ApiState>,
    ip: IpAddr,
    name: &str,
    name_valid: bool,
    reason: &str,
) -> ApiError {
    crate::metrics::api_auth_failure("login_failed");
    crate::metrics::api_auth_failure("invalid_credentials");
    let target = name_valid.then(|| user_target(name));
    st.master
        .audit(
            "anonymous",
            "session.login_failed",
            target,
            serde_json::json!({ "source_ip": ip.to_string(), "reason": reason }),
        )
        .await;
    ApiError::unauthorized()
}

/// Beendet die Session (nur Cookie-Authentifizierung).
#[utoipa::path(post, path = "/api/v1/session/logout", tag = "session",
    responses((status = 204, description = "session ended; cookie cleared"),
        (status = 400, body = ErrorBody, description = "not a session"),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)))]
pub async fn logout(State(st): State<Arc<ApiState>>, Auth(p): Auth) -> Result<Response, ApiError> {
    let Some(hash) = p.session_hash.filter(|_| p.kind == AuthKind::Session) else {
        return Err(ApiError::bad_request("not a session"));
    };
    st.master.store.delete_session(&hash).await?;
    st.master
        .audit(
            &p.name,
            "session.logout",
            Some(user_target(&p.name)),
            serde_json::json!({
                "role": p.role.as_str(),
                "scope": p.scope.to_text(),
                "source_ip": p.source_ip.to_string(),
            }),
        )
        .await;
    Ok((
        StatusCode::NO_CONTENT,
        [(SET_COOKIE, session_cookie("", 0)?)],
    )
        .into_response())
}

/// Der authentifizierte Aufrufer (Token oder Session).
#[utoipa::path(get, path = "/api/v1/me", tag = "session",
    responses((status = 200, body = Me), (status = 401, body = ErrorBody), (status = 429, body = ErrorBody)),
    security(("bearer" = []), ("session" = [])))]
pub async fn me(Auth(p): Auth) -> Json<Me> {
    Json(Me {
        kind: p.kind.as_str().into(),
        name: p.name,
        role: p.role.as_str().into(),
        scope: p.scope.to_text(),
        expires_at: p.expires_at,
        idle_timeout_secs: (p.kind == AuthKind::Session).then_some(SESSION_IDLE_MS / 1000),
        csrf_token: p.csrf_token,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn busy_hash_slots_yield_503_with_retry_after() {
        let slots = tokio::sync::Semaphore::new(1);
        let held = acquire_hash_slot(&slots, std::time::Duration::from_millis(50))
            .await
            .unwrap();
        let err = acquire_hash_slot(&slots, std::time::Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
        let resp = err.into_response();
        assert_eq!(
            resp.headers().get(axum::http::header::RETRY_AFTER).unwrap(),
            "2"
        );
        drop(held);
        assert!(
            acquire_hash_slot(&slots, std::time::Duration::from_millis(50))
                .await
                .is_ok()
        );
    }
}
