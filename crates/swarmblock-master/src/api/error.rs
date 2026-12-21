//! Fehlerantworten der Admin-API: generisch, ohne interne Details.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use utoipa::ToSchema;

use crate::admin::AdminError;
use crate::error::MasterError;
use crate::store::StoreError;

/// Maximale Laenge (Bytes) des Hinweistexts.
const MAX_MESSAGE_LEN: usize = 300;

/// Kuerzt `s` auf hoechstens `max` Bytes an einer Zeichengrenze (kein Panic bei
/// Mehrbyte-Zeichen).
fn truncate_at_char_boundary(s: &mut String, max: usize) {
    if s.len() <= max {
        return;
    }
    let cut = s
        .char_indices()
        .map(|(i, _)| i)
        .take_while(|&i| i <= max)
        .last()
        .unwrap_or(0);
    s.truncate(cut);
}

/// Fehlerkoerper.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorBody {
    /// Maschinenlesbarer Code.
    pub error: &'static str,
    /// Kurzer, unkritischer Hinweis (nur bei Eingabefehlern).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Durch Allowlists vollstaendig geschuetzte Netze (nur bei `target_protected`,
    /// nur fuer Rollen ab `operator`, die alle schreibenden Endpunkte erreichen).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protected: Option<Vec<String>>,
}

/// Fehler eines Endpunkts.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    body: ErrorBody,
    retry_after_secs: Option<u32>,
}

impl ApiError {
    fn new(status: StatusCode, error: &'static str) -> Self {
        Self {
            status,
            body: ErrorBody {
                error,
                message: None,
                protected: None,
            },
            retry_after_secs: None,
        }
    }

    fn with_message(mut self, message: impl Into<String>) -> Self {
        let mut m: String = message.into();
        truncate_at_char_boundary(&mut m, MAX_MESSAGE_LEN);
        self.body.message = Some(m);
        self
    }

    /// 401.
    #[must_use]
    pub fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized")
    }

    /// 403.
    #[must_use]
    pub fn forbidden() -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden")
    }

    /// 422 `target_protected`; `protected` ist bereits fuer den Aufrufer gefiltert.
    #[must_use]
    pub fn target_protected(protected: Vec<String>) -> Self {
        let mut err = Self::new(StatusCode::UNPROCESSABLE_ENTITY, "target_protected")
            .with_message("target is fully covered by protected networks");
        err.body.protected = Some(protected);
        err
    }

    /// 422 `admin_block_fragmented`: die Allowlist-Aenderung wuerde den `admin_wide`-Block
    /// `decision_id` in zu viele Teile zerlegen; sie wird vollstaendig abgelehnt.
    #[must_use]
    pub fn admin_block_fragmented(decision_id: &str) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, "admin_block_fragmented").with_message(
            format!("allowlist change would split admin_wide decision {decision_id} into too many parts; nothing was changed"),
        )
    }

    /// 404.
    #[must_use]
    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found")
    }

    /// 429.
    #[must_use]
    pub fn too_many_requests() -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited")
    }

    /// 503 mit `Retry-After` (Server ueberlastet).
    #[must_use]
    pub fn unavailable(retry_after_secs: u32) -> Self {
        let mut e = Self::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        e.retry_after_secs = Some(retry_after_secs);
        e
    }

    /// 400 mit Hinweis.
    #[must_use]
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request").with_message(message)
    }

    /// 422 mit Hinweis.
    #[must_use]
    pub fn unprocessable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, "unprocessable").with_message(message)
    }

    /// 409 mit Hinweis.
    #[must_use]
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "conflict").with_message(message)
    }

    /// 500 (Ursache wird nur geloggt).
    #[must_use]
    pub fn internal(cause: &dyn std::fmt::Display) -> Self {
        tracing::error!(error = %cause, "admin api internal error");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
    }

    /// HTTP-Status.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.status
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut resp = (self.status, Json(self.body)).into_response();
        if let Some(secs) = self.retry_after_secs {
            resp.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from(secs),
            );
        }
        resp
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => Self::not_found(),
            StoreError::AlreadyExists => Self::conflict("already exists"),
            StoreError::LastAdmin => {
                Self::conflict("this would remove the last active admin with master scope")
            }
            StoreError::InvalidInput(m) => Self::bad_request(m),
            StoreError::LimitReached(m) => Self::conflict(m),
            other => Self::internal(&other),
        }
    }
}

impl From<MasterError> for ApiError {
    fn from(e: MasterError) -> Self {
        match e {
            MasterError::Store(s) => s.into(),
            MasterError::Invalid(m) => Self::bad_request(m),
            other => Self::internal(&other),
        }
    }
}

impl From<AdminError> for ApiError {
    fn from(e: AdminError) -> Self {
        match e {
            AdminError::NotFound => Self::not_found(),
            AdminError::InvalidState(m) => Self::conflict(m),
            AdminError::Forbidden(_) => Self::forbidden(),
            AdminError::Invalid(m) => Self::bad_request(m),
            AdminError::Prefix(e) => Self::bad_request(e.to_string()),
            AdminError::TooManyWideBlocks => Self::conflict("limit of wide admin blocks reached"),
            AdminError::FullyProtected(nets) => {
                Self::target_protected(nets.iter().map(ToString::to_string).collect())
            }
            AdminError::Internal(e) => e.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_respects_char_boundaries() {
        // Mehrbyte-Zeichen ueber der Grenze: Byte 300 liegt mitten im Zeichen.
        for pad in [297, 298, 299, 300, 301] {
            let mut s = "a".repeat(pad);
            s.push_str("\u{00e4}\u{20ac}\u{1F600}xyz");
            let e = ApiError::bad_request(s);
            let m = e.body.message.unwrap_or_default();
            assert!(m.len() <= MAX_MESSAGE_LEN, "pad {pad}");
        }
        let mut s = "a".repeat(299);
        s.push('\u{00e4}');
        let e = ApiError::bad_request(s);
        assert_eq!(e.body.message.unwrap_or_default().len(), 299);
        let mut short = String::from("kurz");
        truncate_at_char_boundary(&mut short, 300);
        assert_eq!(short, "kurz");
    }
}
