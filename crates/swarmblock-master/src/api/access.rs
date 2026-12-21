//! Endpoints of the access master and of joining small masters (TECH_STACK 2.11
//! "Web panel (optional)", 2.12 "Access master", 5.9 "Admin access, roles and sessions").
//! Roles: reading from `viewer` (master-wide); all writing only for `admin@master`;
//! the `login_identity` never appears in plain text (only masked).
//! The audit entry of the action is created in the library functions (before execution,
//! fail-closed).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use super::auth::{ApiState, Auth};
use super::error::{ApiError, ErrorBody};
use super::types::{ApiJson, ApiQuery};
use crate::access::accounts::AccountDetail;
use crate::access::client::JoinParams;
use crate::store::{AccessAccount, AccessKey, AccessStore, ApiRole, ReceiveMode};
use crate::util::hex;

type St = State<Arc<ApiState>>;

/// Account in lists (identity only masked).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AccessAccountView {
    /// Account ID.
    pub account_id: String,
    /// Masked `login_identity`.
    pub login_identity: Option<String>,
    /// Trust.
    pub trust: f64,
    /// `active`, `suspended` or `removed`.
    pub status: String,
    /// Registration time (Unix ms).
    pub created_at: i64,
    /// Time of removal.
    pub removed_at: Option<i64>,
    /// Legacy account: the identity hash was lost during the switch to the secret hash; the
    /// identity can be added via `POST /access/accounts/{id}/identity`
    /// afterwards.
    pub identity_hash_legacy: bool,
}

fn account_view(a: &AccessAccount) -> AccessAccountView {
    AccessAccountView {
        account_id: a.account_id.clone(),
        login_identity: a.identity_masked.clone(),
        trust: a.trust,
        status: a.status.as_str().to_owned(),
        created_at: a.created_at,
        removed_at: a.removed_at,
        identity_hash_legacy: a.identity_hash_legacy,
    }
}

/// Registered key (fingerprint only, never the key itself).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AccessKeyView {
    /// Key ID (fingerprint, hex).
    pub key_id: String,
    /// Registration time.
    pub registered_at: i64,
    /// End of the grace period.
    pub grace_until: i64,
    /// Revoked on.
    pub revoked_at: Option<i64>,
    /// Connection active.
    pub connected: bool,
}

/// Account with keys and counters.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AccessAccountDetailView {
    /// Account.
    #[serde(flatten)]
    pub account: AccessAccountView,
    /// Key.
    pub keys: Vec<AccessKeyView>,
    /// Open tokens.
    pub open_tokens: u64,
    /// Counter.
    pub stats: crate::access::AccountStats,
}

fn key_view(k: &AccessKey, connected: &[String]) -> AccessKeyView {
    let id = hex(&k.key_id);
    AccessKeyView {
        connected: connected.contains(&id),
        key_id: id,
        registered_at: k.registered_at,
        grace_until: k.grace_until,
        revoked_at: k.revoked_at,
    }
}

fn detail_view(d: &AccountDetail) -> AccessAccountDetailView {
    AccessAccountDetailView {
        account: account_view(&d.account),
        keys: d
            .keys
            .iter()
            .map(|k| key_view(k, &d.connected_keys))
            .collect(),
        open_tokens: d.open_tokens,
        stats: d.stats.clone(),
    }
}

/// Request `POST /access/accounts`.
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct CreateAccessAccount {
    /// Optional login identity (hashed, never stored).
    pub login_identity: Option<String>,
    /// Approval despite a block entry.
    #[serde(default)]
    pub approve_banned: bool,
}

/// Response with an access token (plaintext only here).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AccessTokenResponse {
    /// The token.
    pub token: String,
    /// Expiry time (Unix ms).
    pub expires_at: i64,
}

/// Parameters of `DELETE /access/accounts/{id}`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct RemoveQuery {
    /// Creates a block entry from the identity hash.
    #[serde(default)]
    pub ban: bool,
}

/// Optional body of `DELETE /access/accounts/{id}`.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RemoveAccessBody {
    /// Address from which the block hash is computed for `ban=true` (required for legacy accounts
    /// without identity hash; otherwise it must match the account). It is never stored.
    pub login_identity: Option<String>,
}

/// Request `POST /access/accounts/{id}/identity` (add identity).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetAccessIdentity {
    /// The address (hashed, never stored in plaintext).
    pub login_identity: String,
}

/// Request `POST /community/join`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct JoinRequestBody {
    /// Access token (`swba1.`), never as a CLI argument.
    pub token: String,
    /// Send to the access master (default: no).
    #[serde(default)]
    pub send_enabled: bool,
    /// `apply`, `observe` or `none` (default: `none`).
    pub receive_mode: Option<String>,
    /// Acceptance policy (JSON object).
    #[schema(value_type = Option<Object>)]
    pub accept_policy: Option<serde_json::Value>,
}

/// Response to the join.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct JoinResponseBody {
    /// Account.
    pub account_id: String,
    /// Master ID of the access master.
    pub access_master_id: String,
    /// Master ID of the community master.
    pub community_master_id: String,
    /// End of the grace period of the key.
    pub grace_until_ms: i64,
}

/// Lists accounts (from `viewer`, master-wide).
#[utoipa::path(get, path = "/api/v1/access/accounts", tag = "access", responses((status = 200, body = Vec<AccessAccountView>), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn list_accounts(
    State(st): St,
    Auth(p): Auth,
) -> Result<Json<Vec<AccessAccountView>>, ApiError> {
    p.require_master(ApiRole::Viewer)?;
    Ok(Json(
        st.master
            .store
            .list_access_accounts()
            .await?
            .iter()
            .map(account_view)
            .collect(),
    ))
}

/// Creates an account (only `admin@master`).
#[utoipa::path(post, path = "/api/v1/access/accounts", tag = "access", request_body = CreateAccessAccount, responses((status = 201, body = AccessAccountView), (status = 409, body = ErrorBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn create_account(
    State(st): St,
    Auth(p): Auth,
    ApiJson(req): ApiJson<CreateAccessAccount>,
) -> Result<(StatusCode, Json<AccessAccountView>), ApiError> {
    p.require_master_admin()?;
    let a = st
        .master
        .access_create_account(
            &p.actor(),
            req.login_identity.as_deref(),
            req.approve_banned,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(account_view(&a))))
}

/// Account with keys and statistics (from `viewer`).
#[utoipa::path(get, path = "/api/v1/access/accounts/{id}", tag = "access", params(("id" = String, Path, description = "Account-ID")), responses((status = 200, body = AccessAccountDetailView), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn get_account(
    State(st): St,
    Auth(p): Auth,
    Path(id): Path<String>,
) -> Result<Json<AccessAccountDetailView>, ApiError> {
    p.require_master(ApiRole::Viewer)?;
    Ok(Json(detail_view(
        &st.master.access_account_detail(&id).await?,
    )))
}

/// Statistics of an account (from `viewer`).
#[utoipa::path(get, path = "/api/v1/access/accounts/{id}/stats", tag = "access", params(("id" = String, Path, description = "Account-ID")), responses((status = 200, body = crate::access::AccountStats), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn account_stats(
    State(st): St,
    Auth(p): Auth,
    Path(id): Path<String>,
) -> Result<Json<crate::access::AccountStats>, ApiError> {
    p.require_master(ApiRole::Viewer)?;
    Ok(Json(st.master.access_account_detail(&id).await?.stats))
}

/// Issues a token for the account (only `admin@master`).
#[utoipa::path(post, path = "/api/v1/access/accounts/{id}/tokens", tag = "access", params(("id" = String, Path, description = "Account-ID")), responses((status = 201, body = AccessTokenResponse), (status = 409, body = ErrorBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn issue_token(
    State(st): St,
    Auth(p): Auth,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<AccessTokenResponse>), ApiError> {
    p.require_master_admin()?;
    let t = st.master.access_issue_token(&p.actor(), &id).await?;
    Ok((
        StatusCode::CREATED,
        Json(AccessTokenResponse {
            token: t.token,
            expires_at: t.expires_at,
        }),
    ))
}

/// Invalidates open tokens of the account (only `admin@master`).
#[utoipa::path(delete, path = "/api/v1/access/accounts/{id}/tokens", tag = "access", params(("id" = String, Path, description = "Account-ID")), responses((status = 200, description = "number of invalidated tokens", body = Object), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn invalidate_tokens(
    State(st): St,
    Auth(p): Auth,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    p.require_master_admin()?;
    let n = st.master.access_invalidate_tokens(&p.actor(), &id).await?;
    Ok(Json(serde_json::json!({ "invalidated": n })))
}

/// Blocks an account (only `admin@master`).
#[utoipa::path(post, path = "/api/v1/access/accounts/{id}/suspend", tag = "access", params(("id" = String, Path, description = "Account-ID")), responses((status = 204, description = "suspended"), (status = 409, body = ErrorBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn suspend_account(
    State(st): St,
    Auth(p): Auth,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    p.require_master_admin()?;
    st.master.access_suspend(&p.actor(), &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Unblocks a blocked account (only `admin@master`; only from `suspended`).
#[utoipa::path(post, path = "/api/v1/access/accounts/{id}/resume", tag = "access", params(("id" = String, Path, description = "Account-ID")), responses((status = 204, description = "resumed"), (status = 409, body = ErrorBody, description = "account is not suspended"), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn resume_account(
    State(st): St,
    Auth(p): Auth,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    p.require_master_admin()?;
    st.master.access_resume(&p.actor(), &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes an account, optionally with a block entry (only `admin@master`). Optional JSON body
/// `{"login_identity": ...}` gives, for `ban=true`, the address for legacy accounts without hash.
#[utoipa::path(delete, path = "/api/v1/access/accounts/{id}", tag = "access", params(("id" = String, Path, description = "Account-ID"), RemoveQuery), request_body(content = Option<RemoveAccessBody>, description = "optional"), responses((status = 204, description = "removed"), (status = 409, body = ErrorBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn remove_account(
    State(st): St,
    Auth(p): Auth,
    Path(id): Path<String>,
    ApiQuery(q): ApiQuery<RemoveQuery>,
    body: axum::body::Bytes,
) -> Result<StatusCode, ApiError> {
    p.require_master_admin()?;
    let body: RemoveAccessBody = if body.iter().all(u8::is_ascii_whitespace) {
        RemoveAccessBody::default()
    } else {
        serde_json::from_slice(&body).map_err(|_| ApiError::bad_request("invalid json body"))?
    };
    st.master
        .access_remove_with_identity(&p.actor(), &id, q.ban, body.login_identity.as_deref())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Adds the identity of an account without identity (legacy account) (only `admin@master`).
#[utoipa::path(post, path = "/api/v1/access/accounts/{id}/identity", tag = "access", params(("id" = String, Path, description = "Account-ID")), request_body = SetAccessIdentity, responses((status = 200, body = AccessAccountView), (status = 409, body = ErrorBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn set_identity(
    State(st): St,
    Auth(p): Auth,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<SetAccessIdentity>,
) -> Result<Json<AccessAccountView>, ApiError> {
    p.require_master_admin()?;
    let a = st
        .master
        .access_set_identity(&p.actor(), &id, &req.login_identity)
        .await?;
    Ok(Json(account_view(&a)))
}

/// Request `POST /access/bans/unban`: lifts the block entry of an address.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UnbanAccessBody {
    /// The blocked address (canonicalized and hashed, never stored or audited).
    pub login_identity: String,
}

/// Lifts the block entry of an address, including its OIDC assignments (only `admin@master`).
#[utoipa::path(post, path = "/api/v1/access/bans/unban", tag = "access", request_body = UnbanAccessBody, responses((status = 204, description = "unbanned"), (status = 400, body = ErrorBody, description = "invalid login identity"), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "no ban for this login identity"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn unban(
    State(st): St,
    Auth(p): Auth,
    ApiJson(req): ApiJson<UnbanAccessBody>,
) -> Result<StatusCode, ApiError> {
    p.require_master_admin()?;
    st.master
        .access_unban(&p.actor(), &req.login_identity)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Revokes a key of an account (only `admin@master`).
#[utoipa::path(delete, path = "/api/v1/access/accounts/{id}/keys/{key_id}", tag = "access", params(("id" = String, Path, description = "Account-ID"), ("key_id" = String, Path, description = "Key-ID, 64 hex characters")), responses((status = 204, description = "revoked"), (status = 409, body = ErrorBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn revoke_key(
    State(st): St,
    Auth(p): Auth,
    Path((id, key)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    p.require_master_admin()?;
    let mut raw = [0u8; 32];
    if key.len() != 64
        || !key.is_ascii()
        || (0..32).any(|i| {
            u8::from_str_radix(&key[2 * i..2 * i + 2], 16)
                .map(|b| raw[i] = b)
                .is_err()
        })
    {
        return Err(ApiError::bad_request("key id must be 64 hex characters"));
    }
    st.master.access_revoke_key(&p.actor(), &id, &raw).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Joins an access master (only `admin@master`; small master).
#[utoipa::path(post, path = "/api/v1/community/join", tag = "community", request_body = JoinRequestBody, responses((status = 201, body = JoinResponseBody), (status = 409, body = ErrorBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn community_join(
    State(st): St,
    Auth(p): Auth,
    ApiJson(req): ApiJson<JoinRequestBody>,
) -> Result<(StatusCode, Json<JoinResponseBody>), ApiError> {
    p.require_master_admin()?;
    let mut params = JoinParams {
        send_enabled: req.send_enabled,
        ..JoinParams::default()
    };
    if let Some(m) = &req.receive_mode {
        params.receive_mode = m.parse::<ReceiveMode>()?;
    }
    if let Some(v) = req.accept_policy {
        if !v.is_object() {
            return Err(ApiError::bad_request("accept_policy must be a JSON object"));
        }
        params.accept_policy_json = v.to_string();
    }
    let out = st
        .master
        .join_community(&p.actor(), &req.token, params)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(JoinResponseBody {
            account_id: out.account_id,
            access_master_id: out.access_master_id,
            community_master_id: out.community_master_id,
            grace_until_ms: out.grace_until_ms,
        }),
    ))
}

/// Leaves the access master (only `admin@master`).
#[utoipa::path(delete, path = "/api/v1/community/join", tag = "community", responses((status = 204, description = "left"), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn community_leave(State(st): St, Auth(p): Auth) -> Result<StatusCode, ApiError> {
    p.require_master_admin()?;
    st.master.leave_community(&p.actor()).await?;
    Ok(StatusCode::NO_CONTENT)
}
