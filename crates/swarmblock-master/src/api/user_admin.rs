//! Benutzerverwaltung der Admin-API (nur `admin@master`).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;

use super::auth::{ApiState, Auth, AuthKind, Principal};
use super::error::{ApiError, ErrorBody};
use super::handlers::audit;
use super::session::user_target;
use super::types::{ApiJson, CreateUser, CreatedUser, DisabledRequest, UserView};
use crate::store::{ApiRole, ApiScope, UserStore};
use crate::users::{create_user, totp_issuer, validate_password, validate_user_name};

type St = State<Arc<ApiState>>;

fn checked_name(name: &str) -> Result<(), ApiError> {
    validate_user_name(name).map_err(|_| ApiError::not_found())
}

/// Eine Session darf ihren eigenen Benutzer weder loeschen noch sperren.
fn reject_own_account(p: &Principal, name: &str, verb: &str) -> Result<(), ApiError> {
    if p.kind == AuthKind::Session && p.name == name {
        return Err(ApiError::conflict(format!(
            "you cannot {verb} the account you are signed in with"
        )));
    }
    Ok(())
}

/// Alle Panel-Benutzer (nur `admin@master`).
#[utoipa::path(get, path = "/api/v1/users", tag = "users",
    responses((status = 200, body = Vec<UserView>), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody), (status = 429, body = ErrorBody)),
    security(("bearer" = []), ("session" = [])))]
pub async fn list_users(State(st): St, Auth(p): Auth) -> Result<Json<Vec<UserView>>, ApiError> {
    p.require_master_admin()?;
    Ok(Json(
        st.master
            .store
            .list_users()
            .await?
            .into_iter()
            .map(UserView::from)
            .collect(),
    ))
}

/// Legt einen Benutzer an (nur `admin@master`); die TOTP-Daten stehen nur in der Antwort.
#[utoipa::path(post, path = "/api/v1/users", tag = "users", request_body = CreateUser,
    responses((status = 201, body = CreatedUser), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody), (status = 429, body = ErrorBody)),
    security(("bearer" = []), ("session" = [])))]
pub async fn create_user_handler(
    State(st): St,
    Auth(p): Auth,
    ApiJson(req): ApiJson<CreateUser>,
) -> Result<(StatusCode, Json<CreatedUser>), ApiError> {
    p.require_master_admin()?;
    let role: ApiRole = req.role.parse()?;
    let scope: ApiScope = req.scope.parse()?;
    validate_user_name(&req.name)?;
    validate_password(&req.password)?;
    audit(
        &st,
        &p,
        "user.create",
        Some(user_target(&req.name)),
        serde_json::json!({
            "user_role": role.as_str(),
            "user_scope": scope.to_text(),
            "result": "intended",
        }),
    )
    .await?;
    let key = st.user_key().await?;
    let enrollment = create_user(
        st.master.store.as_ref(),
        key,
        &totp_issuer(&st.master.master_id),
        &req.name,
        &req.password,
        role,
        &scope,
        st.master.now(),
    )
    .await?;
    let user = st
        .master
        .store
        .get_user(&req.name)
        .await?
        .ok_or_else(|| ApiError::internal(&"created user missing"))?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedUser {
            user: user.into(),
            totp_uri: enrollment.uri,
            totp_secret: enrollment.secret_base32,
        }),
    ))
}

/// Loescht einen Benutzer samt Sessions (nur `admin@master`).
#[utoipa::path(delete, path = "/api/v1/users/{name}", tag = "users",
    params(("name" = String, Path, description = "Benutzername")),
    responses((status = 204, description = "geloescht"), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody, description = "own account or last active master admin"), (status = 429, body = ErrorBody)),
    security(("bearer" = []), ("session" = [])))]
pub async fn delete_user(
    State(st): St,
    Auth(p): Auth,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    p.require_master_admin()?;
    checked_name(&name)?;
    reject_own_account(&p, &name, "delete")?;
    st.master
        .store
        .get_user(&name)
        .await?
        .ok_or_else(ApiError::not_found)?;
    audit(
        &st,
        &p,
        "user.delete",
        Some(user_target(&name)),
        serde_json::json!({ "result": "intended" }),
    )
    .await?;
    if !st.master.store.delete_user(&name, true).await? {
        return Err(ApiError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Sperrt oder entsperrt einen Benutzer (nur `admin@master`); Sperren beendet seine Sessions.
#[utoipa::path(put, path = "/api/v1/users/{name}/disabled", tag = "users",
    params(("name" = String, Path, description = "Benutzername")),
    request_body = DisabledRequest,
    responses((status = 204, description = "gesetzt"), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody, description = "own account or last active master admin"), (status = 429, body = ErrorBody)),
    security(("bearer" = []), ("session" = [])))]
pub async fn put_user_disabled(
    State(st): St,
    Auth(p): Auth,
    Path(name): Path<String>,
    ApiJson(req): ApiJson<DisabledRequest>,
) -> Result<StatusCode, ApiError> {
    p.require_master_admin()?;
    checked_name(&name)?;
    if req.disabled {
        reject_own_account(&p, &name, "disable")?;
    }
    st.master
        .store
        .get_user(&name)
        .await?
        .ok_or_else(ApiError::not_found)?;
    audit(
        &st,
        &p,
        if req.disabled {
            "user.disable"
        } else {
            "user.enable"
        },
        Some(user_target(&name)),
        serde_json::json!({ "result": "intended" }),
    )
    .await?;
    if !st
        .master
        .store
        .set_user_disabled(&name, req.disabled, true)
        .await?
    {
        return Err(ApiError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}
