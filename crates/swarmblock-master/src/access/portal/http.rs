//! Router of the public portal: forms + POST, server-rendered, without
//! admin routes. Every writing request checks `Origin` (and `Sec-Fetch-Site`, if
//! sent); every request with a session additionally checks the session's CSRF token.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN,
    REFERRER_POLICY, RETRY_AFTER, SET_COOKIE, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use serde::Deserialize;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;

use super::html::{self, Tone};
use super::oidc::{OidcError, OIDC_COOKIE, STATE_TTL_MS};
use super::service::{LinkOutcome, Login, PortalError};
use super::{ip_key, LimitKind, PortalState, Session, SESSION_COOKIE};
use crate::api::source::{resolve_client_ip, RealIp};
use crate::api::ClientAddr;

/// Maximum size of a request body (forms are tiny).
const MAX_BODY_BYTES: usize = 16 * 1024;
/// Time limit per request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

type St = State<Arc<PortalState>>;

fn page(status: StatusCode, body: String) -> Response {
    (status, [(CONTENT_TYPE, "text/html; charset=utf-8")], body).into_response()
}

fn unavailable() -> Response {
    page(
        StatusCode::SERVICE_UNAVAILABLE,
        html::message(
            "Nicht verfügbar",
            Tone::Error,
            "Die Aktion ist vorübergehend nicht verfügbar. Bitte versuchen Sie es später erneut.",
            Some(("/", "Zur Startseite")),
        ),
    )
}

fn forbidden() -> Response {
    page(
        StatusCode::FORBIDDEN,
        html::message(
            "Anfrage abgelehnt",
            Tone::Error,
            "Die Anfrage wurde abgelehnt (Herkunft oder Formular-Token ungültig). Laden Sie die Seite neu.",
            Some(("/", "Zur Startseite")),
        ),
    )
}

fn redirect(to: &'static str) -> Response {
    (StatusCode::SEE_OTHER, [(LOCATION, to)]).into_response()
}

fn cookie_header(value: &str, max_age_secs: i64) -> HeaderValue {
    // The values are Base64url or empty; an error would be a programming error.
    HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}={value}; Max-Age={max_age_secs}; Path=/; HttpOnly; Secure; SameSite=Strict"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// Allowed `Origin` (exactly `public_url`); a browser sends it with every POST.
fn origin_ok(st: &PortalState, headers: &HeaderMap) -> bool {
    let origin_ok = headers
        .get(ORIGIN)
        .and_then(|o| o.to_str().ok())
        .is_some_and(|o| o == st.cfg.public_url);
    let fetch_site_ok = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_none_or(|v| v == "same-origin" || v == "none");
    origin_ok && fetch_site_ok
}

/// Value of the portal cookie; `None` if the cookie is missing or present more than once.
fn portal_cookie(headers: &HeaderMap) -> Option<String> {
    cookie_named(headers, SESSION_COOKIE)
}

/// Value of a cookie; `None` if the cookie is missing or present more than once.
fn cookie_named(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found = None;
    for h in headers.get_all(COOKIE) {
        let Ok(text) = h.to_str() else { continue };
        for pair in text.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=') {
                if k == name {
                    if found.is_some() {
                        return None;
                    }
                    found = Some(v.to_owned());
                }
            }
        }
    }
    found
}

fn session_of(st: &PortalState, headers: &HeaderMap) -> Option<Session> {
    let cookie = portal_cookie(headers)?;
    st.sessions.get(&cookie, st.master.now())
}

/// Session of the cookie; in addition the account must still exist (not removed). A
/// session of a removed account ends here, even if the sign-out of the admin action was
/// missed.
async fn live_session(st: &PortalState, headers: &HeaderMap) -> Option<Session> {
    let session = session_of(st, headers)?;
    if st.session_account_ok(&session.account_id).await {
        Some(session)
    } else {
        st.sessions.delete_account(&session.account_id);
        None
    }
}

fn csrf_ok(session: &Session, presented: &str) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(session.csrf.as_bytes(), presented.as_bytes())
        .is_ok()
}

/// Origin, session and CSRF token of a writing request with a session.
async fn authed_post(
    st: &PortalState,
    headers: &HeaderMap,
    csrf: &str,
) -> Result<Session, Response> {
    if !origin_ok(st, headers) {
        return Err(forbidden());
    }
    let Some(session) = live_session(st, headers).await else {
        return Err(redirect("/"));
    };
    if !csrf_ok(&session, csrf) {
        return Err(forbidden());
    }
    Ok(session)
}

async fn account_page(
    st: &PortalState,
    session: &Session,
    status: StatusCode,
    note: Option<(Tone, &str)>,
) -> Response {
    match st.account_view(&session.account_id).await {
        Ok(v) => page(status, html::account(&v, &session.csrf, note)),
        Err(PortalError::Gone) => (
            StatusCode::SEE_OTHER,
            [
                (LOCATION, HeaderValue::from_static("/")),
                (SET_COOKIE, cookie_header("", 0)),
            ],
        )
            .into_response(),
        Err(_) => unavailable(),
    }
}

fn failure(e: PortalError) -> (StatusCode, &'static str) {
    match e {
        PortalError::Rejected(m) => (StatusCode::CONFLICT, m),
        PortalError::Gone | PortalError::Internal => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Die Aktion ist vorübergehend nicht verfügbar.",
        ),
    }
}

// ----------------------------------------------------------------- Handler

async fn index(State(st): St, headers: HeaderMap) -> Response {
    if live_session(&st, &headers).await.is_some() {
        return redirect("/account");
    }
    page(StatusCode::OK, html::index(None, "", &st.oidc.names()))
}

async fn stylesheet() -> Response {
    (
        [
            (CONTENT_TYPE, "text/css; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=3600"),
        ],
        html::CSS,
    )
        .into_response()
}

#[derive(Deserialize)]
struct LoginForm {
    email: String,
}

async fn login(
    State(st): St,
    Extension(RealIp(ip)): Extension<RealIp>,
    headers: HeaderMap,
    Form(f): Form<LoginForm>,
) -> Response {
    if !origin_ok(&st, &headers) {
        return forbidden();
    }
    match st.request_link(ip, &f.email).await {
        LinkOutcome::InvalidAddress => page(
            StatusCode::BAD_REQUEST,
            html::index(
                Some((Tone::Error, "Bitte geben Sie eine gültige E-Mail-Adresse ein.")),
                f.email.chars().take(254).collect::<String>().as_str(),
                &st.oidc.names(),
            ),
        ),
        LinkOutcome::Disposable => page(
            StatusCode::BAD_REQUEST,
            html::index(
                Some((
                    Tone::Error,
                    "Wegwerf-Adressen werden nicht akzeptiert. Bitte verwenden Sie eine dauerhafte Adresse.",
                )),
                "",
                &st.oidc.names(),
            ),
        ),
        LinkOutcome::Neutral => page(
            StatusCode::OK,
            html::link_requested(st.cfg.link_ttl.as_secs() / 60),
        ),
    }
}

#[derive(Deserialize)]
struct ConfirmQuery {
    #[serde(default)]
    t: String,
}

/// The link from the email only shows the confirmation page: mail scanners that
/// open links via GET trigger nothing (no database access, no consumption).
async fn confirm_get(Query(q): Query<ConfirmQuery>) -> Response {
    if PortalState::link_shape_ok(&q.t) {
        page(StatusCode::OK, html::confirm(&q.t))
    } else {
        page(StatusCode::BAD_REQUEST, html::invalid_link())
    }
}

#[derive(Deserialize)]
struct ConfirmForm {
    #[serde(default)]
    t: String,
}

async fn confirm_post(State(st): St, headers: HeaderMap, Form(f): Form<ConfirmForm>) -> Response {
    if !origin_ok(&st, &headers) {
        return forbidden();
    }
    // An old session sent along ends; a new ID is always created.
    if let Some(old) = portal_cookie(&headers) {
        st.sessions.delete(&old);
    }
    match st.confirm_link(&f.t).await {
        Ok(Some(login)) => {
            let max_age = i64::try_from(st.cfg.session_ttl.as_secs()).unwrap_or(i64::MAX);
            (
                StatusCode::SEE_OTHER,
                [
                    (LOCATION, HeaderValue::from_static("/account")),
                    (SET_COOKIE, cookie_header(&login.cookie, max_age)),
                ],
            )
                .into_response()
        }
        Ok(None) => page(StatusCode::BAD_REQUEST, html::invalid_link()),
        Err(PortalError::Rejected(m)) => page(
            StatusCode::CONFLICT,
            html::message(
                "Registrierung noch nicht möglich",
                Tone::Error,
                m,
                Some(("/", "Zur Startseite")),
            ),
        ),
        Err(_) => unavailable(),
    }
}

/// Cookie of the sign-in attempt. `SameSite=Lax`, not `Strict`: the return from the provider is
/// a top-level GET from a foreign site; only then does the browser send a `Lax` cookie. The
/// cookie is only a binding value (not a login) and applies for ten minutes, like the attempt.
fn oidc_cookie_header(value: &str, max_age_secs: i64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{OIDC_COOKIE}={value}; Max-Age={max_age_secs}; Path=/; HttpOnly; Secure; SameSite=Lax"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// Starts the login at a provider (`/oidc/<name>/start`): redirect to the provider
/// and binding cookie. Unknown name: 404.
async fn oidc_start(
    State(st): St,
    Extension(RealIp(ip)): Extension<RealIp>,
    Path(name): Path<String>,
) -> Response {
    if !st.oidc.names().contains(&name.as_str()) {
        return not_found().await;
    }
    let start = match st.oidc_start(&name, ip).await {
        Ok(s) => s,
        Err(e) => return oidc_failure(e),
    };
    let Ok(location) = HeaderValue::from_str(&start.url) else {
        return unavailable();
    };
    let mut resp = (StatusCode::SEE_OTHER, [(LOCATION, location)]).into_response();
    resp.headers_mut().append(
        SET_COOKIE,
        oidc_cookie_header(&start.binding, STATE_TTL_MS / 1_000),
    );
    resp
}

#[derive(Deserialize)]
struct OidcCallbackQuery {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    /// Abort reported by the provider (e.g. consent refused).
    #[serde(default)]
    error: String,
}

/// Return from the provider (`/oidc/<name>/callback`): checks the sign-in attempt, redeems the code
/// and signs in the confirmed account.
async fn oidc_callback(
    State(st): St,
    Extension(RealIp(ip)): Extension<RealIp>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Query(q): Query<OidcCallbackQuery>,
) -> Response {
    if !st.oidc.names().contains(&name.as_str()) {
        return not_found().await;
    }
    if !q.error.is_empty() {
        st.oidc_note_failure(&name, "provider_error").await;
        return oidc_failure(OidcError::Failed);
    }
    if q.code.is_empty() || q.state.is_empty() {
        st.oidc_note_failure(&name, "parameters_missing").await;
        return oidc_failure(OidcError::Failed);
    }
    let binding = cookie_named(&headers, OIDC_COOKIE);
    match st
        .oidc_finish(&name, ip, binding.as_deref(), &q.state, &q.code)
        .await
    {
        Ok(login) => {
            // An old session sent along ends; a new ID is always created.
            if let Some(old) = portal_cookie(&headers) {
                st.sessions.delete(&old);
            }
            login_response(&st, &login)
        }
        Err(e) => oidc_failure(e),
    }
}

/// Response to a successful OIDC sign-in: session cookie; the binding cookie is deleted.
fn login_response(st: &PortalState, login: &Login) -> Response {
    let max_age = i64::try_from(st.cfg.session_ttl.as_secs()).unwrap_or(i64::MAX);
    let mut resp = (
        StatusCode::SEE_OTHER,
        [(LOCATION, HeaderValue::from_static("/account"))],
    )
        .into_response();
    resp.headers_mut()
        .append(SET_COOKIE, cookie_header(&login.cookie, max_age));
    resp.headers_mut()
        .append(SET_COOKIE, oidc_cookie_header("", 0));
    resp
}

/// Error response of the OIDC login; the attempt is used up, the binding cookie is
/// geloescht.
fn oidc_failure(e: OidcError) -> Response {
    let mut resp = match e {
        OidcError::Failed => page(StatusCode::BAD_REQUEST, html::oidc_failed()),
        OidcError::Rejected(m) => page(
            StatusCode::CONFLICT,
            html::message(
                "Anmeldung nicht möglich",
                Tone::Error,
                m,
                Some(("/", "Zur Startseite")),
            ),
        ),
        OidcError::Unavailable | OidcError::Internal => unavailable(),
    };
    resp.headers_mut()
        .append(SET_COOKIE, oidc_cookie_header("", 0));
    resp
}

async fn account_get(State(st): St, headers: HeaderMap) -> Response {
    match live_session(&st, &headers).await {
        Some(s) => account_page(&st, &s, StatusCode::OK, None).await,
        None => redirect("/"),
    }
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(default)]
    csrf: String,
}

async fn token_post(
    State(st): St,
    Extension(RealIp(ip)): Extension<RealIp>,
    headers: HeaderMap,
    Form(f): Form<CsrfForm>,
) -> Response {
    let session = match authed_post(&st, &headers, &f.csrf).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match st.issue_token(&session.account_id, ip).await {
        Ok(t) => page(StatusCode::OK, html::token_issued(&t.token, t.expires_at)),
        Err(e) => {
            let (status, msg) = failure(e);
            account_page(&st, &session, status, Some((Tone::Error, msg))).await
        }
    }
}

async fn invalidate_post(State(st): St, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    let session = match authed_post(&st, &headers, &f.csrf).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match st.invalidate_tokens(&session.account_id).await {
        Ok(n) => {
            let msg = format!("{n} offene(s) Token(s) ungültig gemacht.");
            account_page(&st, &session, StatusCode::OK, Some((Tone::Info, &msg))).await
        }
        Err(e) => {
            let (status, msg) = failure(e);
            account_page(&st, &session, status, Some((Tone::Error, msg))).await
        }
    }
}

#[derive(Deserialize)]
struct RevokeForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    key_id: String,
}

async fn revoke_post(State(st): St, headers: HeaderMap, Form(f): Form<RevokeForm>) -> Response {
    let session = match authed_post(&st, &headers, &f.csrf).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match st.revoke_key(&session.account_id, &f.key_id).await {
        Ok(()) => {
            account_page(
                &st,
                &session,
                StatusCode::OK,
                Some((Tone::Info, "Der Schlüssel wurde widerrufen.")),
            )
            .await
        }
        Err(e) => {
            let (status, msg) = failure(e);
            account_page(&st, &session, status, Some((Tone::Error, msg))).await
        }
    }
}

async fn delete_get(State(st): St, headers: HeaderMap) -> Response {
    match live_session(&st, &headers).await {
        Some(s) => page(StatusCode::OK, html::delete_confirm(&s.csrf)),
        None => redirect("/"),
    }
}

#[derive(Deserialize)]
struct DeleteForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    confirm: String,
}

async fn delete_post(State(st): St, headers: HeaderMap, Form(f): Form<DeleteForm>) -> Response {
    let session = match authed_post(&st, &headers, &f.csrf).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if f.confirm != "yes" {
        return page(StatusCode::BAD_REQUEST, html::delete_confirm(&session.csrf));
    }
    match st.delete_account(&session.account_id).await {
        Ok(()) => (
            StatusCode::OK,
            [
                (
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                ),
                (SET_COOKIE, cookie_header("", 0)),
            ],
            html::deleted(),
        )
            .into_response(),
        Err(e) => {
            let (status, msg) = failure(e);
            account_page(&st, &session, status, Some((Tone::Error, msg))).await
        }
    }
}

async fn logout_post(State(st): St, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    if let Err(r) = authed_post(&st, &headers, &f.csrf).await {
        return r;
    }
    if let Some(c) = portal_cookie(&headers) {
        st.sessions.delete(&c);
    }
    (
        StatusCode::SEE_OTHER,
        [
            (LOCATION, HeaderValue::from_static("/")),
            (SET_COOKIE, cookie_header("", 0)),
        ],
    )
        .into_response()
}

async fn not_found() -> Response {
    page(
        StatusCode::NOT_FOUND,
        html::message(
            "Nicht gefunden",
            Tone::Error,
            "Diese Seite gibt es nicht.",
            Some(("/", "Zur Startseite")),
        ),
    )
}

// -------------------------------------------------------------- Middleware

/// Real client IP (trusted-proxy rules as in the admin API) and request limit per IP.
async fn gate(State(st): St, mut req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ClientAddr>()
        .map_or(std::net::IpAddr::from([0, 0, 0, 0]), |a| a.0.ip());
    let resolved = resolve_client_ip(peer, req.headers(), &st.trusted_proxies);
    if resolved.invalid_header {
        // Continuing with the proxy address would let an attacker consume the IP limits of the
        // proxy address (and thus of all users behind it): reject before a
        // Limiter zaehlt.
        crate::metrics::api_xff_invalid();
        tracing::warn!("portal: invalid X-Forwarded-For from trusted proxy; request rejected");
        return page(
            StatusCode::BAD_REQUEST,
            html::message(
                "Ungültige Anfrage",
                Tone::Error,
                "Die Anfrage konnte nicht verarbeitet werden.",
                None,
            ),
        );
    }
    if !st
        .limits
        .allow(LimitKind::RequestIp, &ip_key(resolved.ip).to_string())
    {
        let mut resp = page(
            StatusCode::TOO_MANY_REQUESTS,
            html::message(
                "Zu viele Anfragen",
                Tone::Error,
                "Bitte warten Sie einen Moment und versuchen Sie es erneut.",
                None,
            ),
        );
        resp.headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("60"));
        return resp;
    }
    req.extensions_mut().insert(RealIp(resolved.ip));
    next.run(req).await
}

fn header_layer(name: HeaderName, value: &'static str) -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::overriding(name, HeaderValue::from_static(value))
}

/// Router of the portal. It knows exclusively the portal routes: admin API, panel and
/// metrics are not reachable via this listener.
pub fn router(state: Arc<PortalState>) -> Router {
    router_with_timeout(state, REQUEST_TIMEOUT)
}

/// As [`router`] with an adjustable time limit per request (for tests).
///
/// The order of the layers is important: the time limit lies INSIDE, all header layers
/// OUTSIDE. Then the 408 responses of the `TimeoutLayer`, the 429 responses of the
/// `gate` middleware and all error pages also carry the same security headers.
pub fn router_with_timeout(state: Arc<PortalState>, timeout: Duration) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/portal.css", get(stylesheet))
        .route("/login", post(login))
        .route("/confirm", get(confirm_get).post(confirm_post))
        .route("/oidc/{name}/start", get(oidc_start))
        .route("/oidc/{name}/callback", get(oidc_callback))
        .route("/account", get(account_get))
        .route("/account/token", post(token_post))
        .route("/account/tokens/invalidate", post(invalidate_post))
        .route("/account/keys/revoke", post(revoke_post))
        .route("/account/delete", get(delete_get).post(delete_post))
        .route("/logout", post(logout_post))
        .fallback(not_found)
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            timeout,
        ))
        .layer(axum::middleware::from_fn_with_state(state.clone(), gate))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(SetResponseHeaderLayer::if_not_present(
            CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(header_layer(CONTENT_SECURITY_POLICY, html::CSP))
        .layer(header_layer(X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .layer(header_layer(REFERRER_POLICY, "no-referrer"))
        .layer(header_layer(X_FRAME_OPTIONS, "DENY"))
        // HSTS deliberately without `includeSubDomains` and without `preload`: whether the other
        // subdomains of the operator must also be reachable only via HTTPS is decided by the
        // operator (operator decision), not by the portal.
        .layer(header_layer(
            HeaderName::from_static("strict-transport-security"),
            "max-age=63072000",
        ))
        .layer(header_layer(
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ))
        .layer(header_layer(
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ))
        .layer(header_layer(
            HeaderName::from_static("permissions-policy"),
            "camera=(), microphone=(), geolocation=()",
        ))
        .layer(tower::util::MapResponseLayer::new(
            |resp: axum::response::Response| {
                crate::metrics::portal_request(resp.status().as_u16());
                resp
            },
        ))
        .with_state(state)
}
