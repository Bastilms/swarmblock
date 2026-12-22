//! Endpoints of the admin API. Each handler checks role and scope itself
//! (`Principal::require*`) before it reads or changes anything.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use ipnet::IpNet;
use swarmblock_core::blocklist::ip_prefix_to_net;
use swarmblock_core::scoring::ZonePolicy;
use swarmblock_proto::v1::{Action, DecisionSource, OverrideClass};

use super::auth::{ApiState, Auth, Principal};
use super::error::{ApiError, ErrorBody};
use super::tokens::{create_api_token, validate_name};
use super::types::{
    AllowResponse, AllowlistBody, AllowlistChangeBody, ApiJson, ApiQuery, ApiTokenView,
    ApproveClientRequest, AuditPage, AuditQuery, AuditView, BlockResponse, ClientCounts,
    ClientView, CommunityStatusView, CommunityWithdrawRequest, ConfirmClientAddressRequest,
    ConfirmClientAddressResponse, CreateApiToken, CreateZone, CreatedApiToken, DecisionCounts,
    DecisionPage, DecisionQuery, DecisionView, DisputeRequest, DryRunRequest, EnforcerReportView,
    EnrollmentTokenRequest, EnrollmentTokenResponse, Health, ImportPeerRequest,
    KnownServiceConfirm, KnownServicePending, KnownServiceView, ManualDecisionRequest,
    MasterDryRun, PeerEnabledRequest, PeerView, RemovePeerQuery, SignalCount, StatsQuery,
    StatsView, TopTarget, UpdatePeerRequest, WithdrawResponse, ZoneView,
};
use crate::admin::{AdminError, DryRunScope};
use crate::allowlist::{check_widths, parse_entries, parse_entries_uncapped};
use crate::config::KnownServiceConfig;
use crate::error::MasterError;
use crate::known_services::{diff, hash_entries, ipv4_addresses, Record};
use crate::peer::{ImportParams, PeerUpdate};
use crate::store::{
    AllowlistStore, ApiRole, ApiScope, ApiTokenStore, AuditFilter, AuditLog, ClientKind,
    ClientStatus, ClientStore, CommunityState, CommunityStore, DecisionStore, PeerStore,
    StoreError, ZoneStore,
};
use crate::token::issue_enrollment_token;
use crate::util::hex;

type St = State<Arc<ApiState>>;
type Res<T> = Result<Json<T>, ApiError>;

/// Maximum validity of enrollment tokens via the API.
const MAX_ENROLL_TTL_SECS: u64 = 7 * 86_400;
const AUDIT_PAGE_SIZE: u32 = 500;
const AUDIT_MAX_PAGES: u32 = 20;

fn parse_target(text: &str) -> Result<IpNet, ApiError> {
    let text = text.trim();
    text.parse::<IpNet>()
        .or_else(|_| text.parse::<std::net::IpAddr>().map(IpNet::from))
        .map_err(|_| ApiError::bad_request("target must be an address or a CIDR network"))
}

fn parse_decision_id(text: &str) -> Option<Vec<u8>> {
    if text.len() != 32 || !text.is_ascii() {
        return None;
    }
    (0..16)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok())
        .collect()
}

async fn require_zone_exists(st: &ApiState, zone: &str) -> Result<(), ApiError> {
    st.master
        .store
        .get_zone(zone)
        .await?
        .map(|_| ())
        .ok_or_else(ApiError::not_found)
}

pub(super) async fn audit(
    st: &ApiState,
    p: &Principal,
    action: &str,
    target: Option<String>,
    mut details: serde_json::Value,
) -> Result<(), ApiError> {
    if let Some(o) = details.as_object_mut() {
        o.insert("auth".into(), p.kind.as_str().into());
        o.insert("role".into(), p.role.as_str().into());
        o.insert("scope".into(), p.scope.to_text().into());
        o.insert("source_ip".into(), p.source_ip.to_string().into());
    }
    st.master
        .audit_checked(&p.name, action, target, details)
        .await?;
    Ok(())
}

// ------------------------------------------------------------------ Health

/// State of the master.
#[utoipa::path(get, path = "/api/v1/health", tag = "master",
    responses((status = 200, body = Health), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn health(State(st): St, Auth(p): Auth) -> Res<Health> {
    p.require(ApiRole::Viewer)?;
    Ok(Json(Health {
        status: "ok".into(),
        master_id: st.master.master_id.clone(),
    }))
}

// ------------------------------------------------------------------- Zones

/// Zones in the scope of the token.
#[utoipa::path(get, path = "/api/v1/zones", tag = "zones",
    responses((status = 200, body = Vec<ZoneView>), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn list_zones(State(st): St, Auth(p): Auth) -> Res<Vec<ZoneView>> {
    p.require(ApiRole::Viewer)?;
    let zones = st.master.store.list_zones().await?;
    Ok(Json(
        zones
            .into_iter()
            .filter(|z| p.scope.covers_zone(&z.zone_id))
            .map(ZoneView::from)
            .collect(),
    ))
}

/// Creates a zone (only `admin@master`).
#[utoipa::path(post, path = "/api/v1/zones", tag = "zones", request_body = CreateZone,
    responses((status = 201, body = ZoneView), (status = 409, body = ErrorBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn create_zone(
    State(st): St,
    Auth(p): Auth,
    ApiJson(req): ApiJson<CreateZone>,
) -> Result<(StatusCode, Json<ZoneView>), ApiError> {
    p.require_master_admin()?;
    crate::store::validate_id(&req.zone_id)?;
    let policy = match req.policy {
        Some(v) => serde_json::from_value::<ZonePolicy>(v)
            .map_err(|e| ApiError::bad_request(format!("invalid policy: {e}")))?,
        None => ZonePolicy::default(),
    };
    policy
        .validate()
        .map_err(|e| ApiError::bad_request(format!("invalid policy: {e}")))?;
    let json = serde_json::to_string(&policy).map_err(|e| ApiError::internal(&e))?;
    audit(
        &st,
        &p,
        "zone.create",
        Some(req.zone_id.clone()),
        serde_json::json!({
            "policy_blake3": hex(blake3::hash(json.as_bytes()).as_bytes()),
            "allow_single_client": policy.allow_single_client,
            "result": "intended"
        }),
    )
    .await?;
    st.master
        .store
        .create_zone(&req.zone_id, &json, st.master.now())
        .await?;
    let zone = st
        .master
        .store
        .get_zone(&req.zone_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok((StatusCode::CREATED, Json(zone.into())))
}

/// Reads the policy of a zone (from `operator`).
#[utoipa::path(get, path = "/api/v1/zones/{zone}/policy", tag = "zones",
    params(("zone" = String, Path, description = "Zone-ID")),
    responses((status = 200, description = "ZonePolicy as JSON", body = Object), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn get_policy(
    State(st): St,
    Auth(p): Auth,
    Path(zone): Path<String>,
) -> Res<serde_json::Value> {
    p.require_zone(&zone, ApiRole::Operator)?;
    let z = st
        .master
        .store
        .get_zone(&zone)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let policy: ZonePolicy =
        serde_json::from_str(&z.policy_json).map_err(|e| ApiError::internal(&e))?;
    Ok(Json(
        serde_json::to_value(policy).map_err(|e| ApiError::internal(&e))?,
    ))
}

/// Sets the policy of a zone (`admin`); takes effect immediately for the next evaluation.
#[utoipa::path(put, path = "/api/v1/zones/{zone}/policy", tag = "zones",
    params(("zone" = String, Path, description = "Zone-ID")),
    request_body(content = Object, description = "ZonePolicy as JSON"),
    responses((status = 200, description = "policy that was set", body = Object), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn put_policy(
    State(st): St,
    Auth(p): Auth,
    Path(zone): Path<String>,
    ApiJson(body): ApiJson<serde_json::Value>,
) -> Res<serde_json::Value> {
    p.require_zone(&zone, ApiRole::Admin)?;
    require_zone_exists(&st, &zone).await?;
    let policy: ZonePolicy = serde_json::from_value(body)
        .map_err(|e| ApiError::bad_request(format!("invalid policy: {e}")))?;
    let json = serde_json::to_vec(&policy).map_err(|e| ApiError::internal(&e))?;
    let current = st
        .master
        .store
        .get_zone(&zone)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let previous: ZonePolicy =
        serde_json::from_str(&current.policy_json).map_err(|e| ApiError::internal(&e))?;
    audit(
        &st,
        &p,
        "zone.policy_set",
        Some(zone.clone()),
        serde_json::json!({ "policy_blake3": hex(blake3::hash(&json).as_bytes()), "allow_single_client": policy.allow_single_client, "allow_single_client_previous": previous.allow_single_client, "peer.community_counts_as_quorum": policy.peer.community_counts_as_quorum, "peer.community_counts_as_quorum_previous": previous.peer.community_counts_as_quorum, "result": "intended" }),
    )
    .await?;
    st.master.set_zone_policy(&zone, policy.clone()).await?;
    Ok(Json(
        serde_json::to_value(policy).map_err(|e| ApiError::internal(&e))?,
    ))
}

/// Switches zone dry run (`admin` of the zone or master-wide).
#[utoipa::path(put, path = "/api/v1/zones/{zone}/dry-run", tag = "dry-run",
    params(("zone" = String, Path, description = "Zone-ID")),
    request_body = DryRunRequest,
    responses((status = 204, description = "set"), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn put_zone_dry_run(
    State(st): St,
    Auth(p): Auth,
    Path(zone): Path<String>,
    ApiJson(req): ApiJson<DryRunRequest>,
) -> Result<StatusCode, ApiError> {
    p.require_zone(&zone, ApiRole::Admin)?;
    st.admin
        .set_dry_run(
            &DryRunScope::Zone(zone),
            req.enabled,
            req.until_ms,
            &p.actor(),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Switches master dry run (only `admin@master`).
#[utoipa::path(put, path = "/api/v1/master/dry-run", tag = "dry-run",
    request_body = DryRunRequest,
    responses((status = 204, description = "set"), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn put_master_dry_run(
    State(st): St,
    Auth(p): Auth,
    ApiJson(req): ApiJson<DryRunRequest>,
) -> Result<StatusCode, ApiError> {
    p.require_master_admin()?;
    st.admin
        .set_dry_run(&DryRunScope::Master, req.enabled, req.until_ms, &p.actor())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Current master dry run including deadline (`viewer@master`).
#[utoipa::path(get, path = "/api/v1/master/dry-run", tag = "dry-run",
    responses((status = 200, body = MasterDryRun), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn get_master_dry_run(State(st): St, Auth(p): Auth) -> Res<MasterDryRun> {
    p.require_master(ApiRole::Viewer)?;
    let state = st.master.master_dry_run().await?;
    Ok(Json(MasterDryRun {
        enabled: state.enabled,
        until_ms: if state.enabled { state.until } else { None },
    }))
}

// ----------------------------------------------------------------- Clients

/// Clients and bouncers of a zone.
#[utoipa::path(get, path = "/api/v1/zones/{zone}/clients", tag = "clients",
    params(("zone" = String, Path, description = "Zone-ID")),
    responses((status = 200, body = Vec<ClientView>), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn list_clients(
    State(st): St,
    Auth(p): Auth,
    Path(zone): Path<String>,
) -> Res<Vec<ClientView>> {
    p.require_zone(&zone, ApiRole::Viewer)?;
    require_zone_exists(&st, &zone).await?;
    let with_addr = p.role >= ApiRole::Operator;
    let mut views = Vec::new();
    for c in st.master.store.list_clients(&zone).await? {
        let mut view = ClientView::new(c, with_addr);
        if with_addr {
            let alarm = st.master.open_address_alarm(&zone, &view.client_id);
            let current = st.master.client_ip(&zone, &view.client_id);
            let open = alarm.is_some() && alarm == current;
            view.address_alarm_open = open;
            view.confirmed_address = st
                .master
                .confirmed_address(&zone, &view.client_id)
                .map(|ip| swarmblock_core::net::normalize_ip(ip).to_string());
            // Counted only for an open alarm: the operator sees what confirming it cuts. A failed
            // count leaves the field empty and does not fail the whole list.
            if let (true, Some(ip)) = (open, alarm) {
                match st.master.covering_block_count(&zone, ip).await {
                    Ok(n) => view.covering_blocks = Some(u32::try_from(n).unwrap_or(u32::MAX)),
                    Err(e) => {
                        tracing::error!(zone = %zone, client = %view.client_id, error = %e, "cannot count the blocks covering an open client address alarm")
                    }
                }
            }
            // Enforcer report: same role as the client's address (operator and above).
            if let Some(snap) = st.master.enforcer_reports.snapshot(&zone, &view.client_id) {
                view.enforcer_unreachable = Some(snap.unreachable);
                view.enforcer_report = snap
                    .report
                    .as_ref()
                    .map(|r| EnforcerReportView::from_proto(r, snap.received_ms));
            }
        }
        views.push(view);
    }
    Ok(Json(views))
}

/// Approves a waiting client (`operator`). An explicit `trust` in the body requires `admin`.
#[utoipa::path(post, path = "/api/v1/zones/{zone}/clients/{client}/approve", tag = "clients",
    params(("zone" = String, Path, description = "Zone-ID"), ("client" = String, Path, description = "Client-ID")),
    request_body(content = ApproveClientRequest, description = "optional; an empty body approves with the zone's default starting trust"),
    responses((status = 204, description = "approved"), (status = 400, body = ErrorBody, description = "invalid json body"), (status = 409, body = ErrorBody, description = "client not pending, or its current address is not expected_address"), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 422, body = ErrorBody, description = "trust is not a number, not finite, not greater than 0 or above the zone's max_trust"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn approve_client(
    State(st): St,
    Auth(p): Auth,
    Path((zone, client)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> Result<StatusCode, ApiError> {
    p.require_zone(&zone, ApiRole::Operator)?;
    // An empty body is allowed so that existing callers without a body keep working.
    let req: ApproveClientRequest = if body.iter().all(u8::is_ascii_whitespace) {
        ApproveClientRequest::default()
    } else {
        serde_json::from_slice(&body).map_err(|_| ApiError::bad_request("invalid json body"))?
    };
    if req.trust.is_some() {
        p.require_zone(&zone, ApiRole::Admin)?;
    }
    let trust = match req.trust {
        None => None,
        // Not finite or out of range numbers are rejected by the admin service.
        Some(serde_json::Value::Number(n)) => Some(n.as_f64().unwrap_or(f64::NAN)),
        Some(_) => return Err(ApiError::unprocessable("trust must be a number")),
    };
    let expected = match req.expected_address {
        None => None,
        Some(text) => Some(
            text.parse::<IpAddr>()
                .map_err(|_| ApiError::bad_request("expected_address is not an IP address"))?,
        ),
    };
    st.admin
        .approve_client_expecting(&zone, &client, &p.actor(), trust, expected)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Confirms the current address of an active client (`operator`, the same role that approves
/// clients and changes zone allowlists). If the address changed and active blocks cover it, the
/// blocks stay until this call: then they are cut around the address or withdrawn (revocations
/// to the peers), as at approval. `address` must be the client's current address, else 409.
#[utoipa::path(post, path = "/api/v1/zones/{zone}/clients/{client}/protect-address", tag = "clients",
    params(("zone" = String, Path, description = "Zone-ID"), ("client" = String, Path, description = "Client-ID")),
    request_body = ConfirmClientAddressRequest,
    responses((status = 200, body = ConfirmClientAddressResponse), (status = 400, body = ErrorBody, description = "invalid json body or address"), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 409, body = ErrorBody, description = "client not active, or its current address is not the given one"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn confirm_client_address(
    State(st): St,
    Auth(p): Auth,
    Path((zone, client)): Path<(String, String)>,
    ApiJson(req): ApiJson<ConfirmClientAddressRequest>,
) -> Res<ConfirmClientAddressResponse> {
    p.require_zone(&zone, ApiRole::Operator)?;
    let address: IpAddr = req
        .address
        .parse()
        .map_err(|_| ApiError::bad_request("address is not an IP address"))?;
    let adjustment = st
        .admin
        .confirm_client_address(&zone, &client, address, &p.actor())
        .await?;
    Ok(Json(ConfirmClientAddressResponse {
        revoked: adjustment.revoked,
        cut: adjustment.cut,
        decisions_failed: adjustment.decisions_failed,
        kept_admin_wide: adjustment.kept_admin_wide,
    }))
}

/// Blocks a client (`operator`).
#[utoipa::path(post, path = "/api/v1/zones/{zone}/clients/{client}/suspend", tag = "clients",
    params(("zone" = String, Path, description = "Zone-ID"), ("client" = String, Path, description = "Client-ID")),
    responses((status = 204, description = "blocked"), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn suspend_client(
    State(st): St,
    Auth(p): Auth,
    Path((zone, client)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    p.require_zone(&zone, ApiRole::Operator)?;
    st.admin.suspend_client(&zone, &client, &p.actor()).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Lifts the suspension of a client (`operator`): it returns to `pending` and must be approved again.
#[utoipa::path(post, path = "/api/v1/zones/{zone}/clients/{client}/unsuspend", tag = "clients",
    params(("zone" = String, Path, description = "Zone-ID"), ("client" = String, Path, description = "Client-ID")),
    responses((status = 204, description = "unsuspended, pending approval"), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 409, body = ErrorBody, description = "client is not suspended"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn unsuspend_client(
    State(st): St,
    Auth(p): Auth,
    Path((zone, client)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    p.require_zone(&zone, ApiRole::Operator)?;
    st.admin
        .unsuspend_client(&zone, &client, &p.actor())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a client (`operator`).
#[utoipa::path(delete, path = "/api/v1/zones/{zone}/clients/{client}", tag = "clients",
    params(("zone" = String, Path, description = "Zone-ID"), ("client" = String, Path, description = "Client-ID")),
    responses((status = 204, description = "removed"), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn remove_client(
    State(st): St,
    Auth(p): Auth,
    Path((zone, client)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    p.require_zone(&zone, ApiRole::Operator)?;
    st.admin.remove_client(&zone, &client, &p.actor()).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Switches client/bouncer dry run (`admin` of the zone or master-wide).
#[utoipa::path(put, path = "/api/v1/zones/{zone}/clients/{client}/dry-run", tag = "dry-run",
    params(("zone" = String, Path, description = "Zone-ID"), ("client" = String, Path, description = "Client-ID")),
    request_body = DryRunRequest,
    responses((status = 204, description = "set"), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn put_client_dry_run(
    State(st): St,
    Auth(p): Auth,
    Path((zone, client)): Path<(String, String)>,
    ApiJson(req): ApiJson<DryRunRequest>,
) -> Result<StatusCode, ApiError> {
    p.require_zone(&zone, ApiRole::Admin)?;
    st.admin
        .set_dry_run(
            &DryRunScope::Client {
                zone_id: zone,
                client_id: client,
            },
            req.enabled,
            req.until_ms,
            &p.actor(),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Creates an enrollment token (`operator`); the plaintext is only in this response.
#[utoipa::path(post, path = "/api/v1/zones/{zone}/enrollment-tokens", tag = "clients",
    params(("zone" = String, Path, description = "Zone-ID")),
    request_body = EnrollmentTokenRequest,
    responses((status = 201, body = EnrollmentTokenResponse), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn create_enrollment_token(
    State(st): St,
    Auth(p): Auth,
    Path(zone): Path<String>,
    ApiJson(req): ApiJson<EnrollmentTokenRequest>,
) -> Result<(StatusCode, Json<EnrollmentTokenResponse>), ApiError> {
    p.require_zone(&zone, ApiRole::Operator)?;
    let kind = match req.kind.as_str() {
        "client" => ClientKind::Client,
        "bouncer" => ClientKind::Bouncer,
        _ => return Err(ApiError::bad_request("kind must be client or bouncer")),
    };
    if req.ttl_secs == 0 || req.ttl_secs > MAX_ENROLL_TTL_SECS {
        return Err(ApiError::bad_request(
            "ttl_secs must be between 1 and 604800",
        ));
    }
    require_zone_exists(&st, &zone).await?;
    let now = st.master.now();
    let token = issue_enrollment_token(
        st.master.store.as_ref(),
        &st.master.identity,
        &st.enroll_endpoint,
        &zone,
        kind,
        Duration::from_secs(req.ttl_secs),
        &p.name,
        now,
    )
    .await?;
    let expires = i64::try_from(req.ttl_secs)
        .unwrap_or(i64::MAX)
        .saturating_mul(1000)
        .saturating_add(now);
    Ok((
        StatusCode::CREATED,
        Json(EnrollmentTokenResponse {
            token,
            expires_at_ms: expires,
        }),
    ))
}

// --------------------------------------------------------------- Decisions

fn action_code(text: &str) -> Result<i32, ApiError> {
    Ok(match text {
        "block" => Action::Block,
        "allow" => Action::Allow,
        "observe" => Action::Observe,
        _ => return Err(ApiError::bad_request("unknown action filter")),
    }
    .into())
}

fn source_code(text: &str) -> Result<i32, ApiError> {
    Ok(match text {
        "local" => DecisionSource::Local,
        "peer" => DecisionSource::Peer,
        "community" => DecisionSource::Community,
        "manual" => DecisionSource::Manual,
        _ => return Err(ApiError::bad_request("unknown source filter")),
    }
    .into())
}

/// Active decisions of a zone (filter, paging by version).
#[utoipa::path(get, path = "/api/v1/zones/{zone}/decisions", tag = "decisions",
    params(("zone" = String, Path, description = "Zone-ID"), DecisionQuery),
    responses((status = 200, body = DecisionPage), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn list_decisions(
    State(st): St,
    Auth(p): Auth,
    Path(zone): Path<String>,
    ApiQuery(q): ApiQuery<DecisionQuery>,
) -> Res<DecisionPage> {
    p.require_zone(&zone, ApiRole::Viewer)?;
    require_zone_exists(&st, &zone).await?;
    let action = q.action.as_deref().map(action_code).transpose()?;
    let source = q.source.as_deref().map(source_code).transpose()?;
    let target = q.target.as_deref().map(parse_target).transpose()?;
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let after = q.after_version.unwrap_or(0);
    let mut all = st
        .master
        .store
        .active_decisions(&zone, st.master.now())
        .await?;
    all.retain(|d| {
        d.version > after
            && action.is_none_or(|a| d.action == a)
            && source.is_none_or(|s| d.source == s)
            && target.is_none_or(|t| {
                d.target
                    .as_ref()
                    .and_then(|x| ip_prefix_to_net(x).ok())
                    .is_some_and(|n| n.contains(&t) || t.contains(&n))
            })
    });
    all.sort_by_key(|d| d.version);
    let more = all.len() > limit;
    all.truncate(limit);
    // Observed decisions have no version; they appear on the first page.
    let mut observed: Vec<DecisionView> = Vec::new();
    if after == 0
        && q.enforced != Some(true)
        && source.is_none_or(|s| s == i32::from(DecisionSource::Peer))
        && action.is_none_or(|a| a == i32::from(swarmblock_proto::v1::Action::Block))
    {
        for (_, b) in st.master.observed_decisions(&zone).await? {
            let net_ok = target.is_none_or(|t| {
                b.target
                    .as_ref()
                    .and_then(|x| ip_prefix_to_net(x).ok())
                    .is_some_and(|n| n.contains(&t) || t.contains(&n))
            });
            if net_ok {
                let mut v = DecisionView::from(b);
                v.enforced = false;
                observed.push(v);
            }
        }
    }
    if q.enforced == Some(false) {
        all.clear();
    }
    let next = if more {
        all.last().map(|d| d.version)
    } else {
        None
    };
    Ok(Json(DecisionPage {
        decisions: all
            .into_iter()
            .map(DecisionView::from)
            .chain(observed)
            .collect(),
        next_after_version: next,
    }))
}

/// Manual block (`operator` up to /24 or /64, `admin` broader with reason and TTL).
#[utoipa::path(post, path = "/api/v1/zones/{zone}/decisions/block", tag = "decisions",
    params(("zone" = String, Path, description = "Zone-ID")),
    request_body = ManualDecisionRequest,
    responses((status = 201, body = BlockResponse), (status = 400, body = ErrorBody),
        (status = 422, description = "target completely protected", body = ErrorBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn block(
    State(st): St,
    Auth(p): Auth,
    Path(zone): Path<String>,
    ApiJson(req): ApiJson<ManualDecisionRequest>,
) -> Result<(StatusCode, Json<BlockResponse>), ApiError> {
    p.require_zone(&zone, ApiRole::Operator)?;
    // Only master admins see all protected networks; others only zone allowlist entries.
    let full = p.require_master_admin().is_ok();
    let target = parse_target(&req.target)?;
    let res = st
        .admin
        .add_manual_block(
            &zone,
            target,
            Duration::from_secs(req.ttl_secs),
            &p.actor(),
            &req.reason,
        )
        .await
        .map_err(|e| match e {
            AdminError::FullyProtected(nets) => {
                ApiError::target_protected(st.admin.disclose_protected(&zone, &target, &nets, full))
            }
            other => ApiError::from(other),
        })?;
    Ok((
        StatusCode::CREATED,
        Json(BlockResponse {
            decisions: res.decisions.into_iter().map(DecisionView::from).collect(),
            cut_out: st
                .admin
                .disclose_protected(&zone, &target, &res.cut_out, full),
            audit_id: res.audit_id,
        }),
    ))
}

/// Manual allow with precedence (`operator`, prefix limits as for blocks).
#[utoipa::path(post, path = "/api/v1/zones/{zone}/decisions/allow", tag = "decisions",
    params(("zone" = String, Path, description = "Zone-ID")),
    request_body = ManualDecisionRequest,
    responses((status = 201, body = AllowResponse), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn allow(
    State(st): St,
    Auth(p): Auth,
    Path(zone): Path<String>,
    ApiJson(req): ApiJson<ManualDecisionRequest>,
) -> Result<(StatusCode, Json<AllowResponse>), ApiError> {
    p.require_zone(&zone, ApiRole::Operator)?;
    let target = parse_target(&req.target)?;
    let res = st
        .admin
        .add_allow(
            &zone,
            target,
            Duration::from_secs(req.ttl_secs),
            &p.actor(),
            &req.reason,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(AllowResponse {
            decision: res.decision.into(),
            removed_blocks: res.removed_blocks.iter().map(|id| hex(id)).collect(),
            audit_id: res.audit_id,
        }),
    ))
}

/// Removes an active decision (`operator`).
#[utoipa::path(delete, path = "/api/v1/zones/{zone}/decisions/{decision}", tag = "decisions",
    params(("zone" = String, Path, description = "Zone-ID"), ("decision" = String, Path, description = "Decision-ID (hex)")),
    responses((status = 204, description = "removed"), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn remove_decision(
    State(st): St,
    Auth(p): Auth,
    Path((zone, decision)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    p.require_zone(&zone, ApiRole::Operator)?;
    require_zone_exists(&st, &zone).await?;
    let id = parse_decision_id(&decision).ok_or_else(ApiError::not_found)?;
    if st.admin.remove_decision(&zone, &id, &p.actor()).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found())
    }
}

// --------------------------------------------------------------- Allowlist

/// Checks the width of the entries (5.6): `operator` at most /24 or /64; broader
/// entries only `admin` and with a reason; for all roles the hard
/// floor applies (/16 or /32, the same as for `admin_wide` blocks).
fn check_allowlist_widths(
    st: &ApiState,
    p: &Principal,
    nets: &[IpNet],
    reason: Option<&str>,
) -> Result<bool, ApiError> {
    let admin = p.role == ApiRole::Admin;
    let wide = check_widths(&st.master.limits.prefix, nets, admin).map_err(|e| {
        // Failed only because of the role (permitted with admin rights): 403.
        if e.forbidden {
            ApiError::forbidden()
        } else {
            ApiError::unprocessable(format!("{}: {}", e.net, e.source))
        }
    })?;
    if wide && reason.is_none_or(|r| r.trim().is_empty()) {
        return Err(ApiError::unprocessable(
            "a reason is required for entries wider than the standard prefix width",
        ));
    }
    if reason.is_some_and(|r| r.len() > 500) {
        return Err(ApiError::unprocessable("reason too long"));
    }
    Ok(wide)
}

async fn put_allowlist(
    st: &ApiState,
    p: &Principal,
    zone: Option<&str>,
    entries: &[String],
    reason: Option<&str>,
) -> Result<AllowlistChangeBody, ApiError> {
    let nets = parse_entries(entries).map_err(ApiError::bad_request)?;
    let wide = check_allowlist_widths(st, p, &nets, reason)?;
    let scope = zone.map_or_else(|| "global".to_owned(), |z| format!("zone:{z}"));
    // Saving, applying and signaling of an allowlist change run one after another.
    let _guard = st.master.allowlist_lock.write().await;
    // Plan in advance against the new list: an admin_wide block that would result in too many
    // parts, or would be removed entirely, rejects the whole change before anything is saved.
    let next = {
        let mut next = (*st.master.allow()).clone();
        match zone {
            None => next.set_global(nets.clone()),
            Some(z) => next.set_zone(z, nets.clone()),
        }
        next
    };
    if let Some(id) = st.master.admin_block_fragmented_by(zone, &next).await? {
        return Err(ApiError::admin_block_fragmented(&hex(&id)));
    }
    let (len, current) = (next.max_signed_len(), st.master.allow().max_signed_len());
    if crate::allowlist::refuses_signed_growth(current, len) {
        return Err(ApiError::unprocessable(format!(
            "the effective allowlist would exceed {} entries",
            swarmblock_core::blocklist::MAX_SIGNED_ALLOWLIST_ENTRIES
        )));
    }
    let text: Vec<String> = nets.iter().map(ToString::to_string).collect();
    let before: Vec<String> = {
        let allow = st.master.allow();
        match zone {
            None => allow.global_nets(),
            Some(z) => allow.zone_nets(z),
        }
        .iter()
        .map(ToString::to_string)
        .collect()
    };
    let added: Vec<&String> = text
        .iter()
        .filter(|e| !before.contains(e))
        .take(50)
        .collect();
    let removed: Vec<&String> = before
        .iter()
        .filter(|e| !text.contains(e))
        .take(50)
        .collect();
    audit(
        st,
        p,
        "allowlist.set",
        Some(zone.map_or_else(|| "master".to_owned(), ToOwned::to_owned)),
        serde_json::json!({
            "count": text.len(), "added": added, "removed": removed,
            "wide": wide, "reason": reason, "result": "intended",
        }),
    )
    .await?;
    st.master
        .store
        .set_allowlist(&scope, &text, st.master.now(), &p.name)
        .await?;
    st.master.replace_allowlist(zone, nets);
    // Adjusts existing block decisions in the scope to the new allowlist. The
    // allowlist is saved, so signaling also happens if the adjustment fails.
    let adjusted = st.master.apply_allowlist_change(zone, &p.name).await;
    // Every effective change gets a new version before snapshots with the new state go out:
    // reusing the version with a different allowlist would let a replay be accepted.
    let bumped = st.master.bump_allowlist_versions(zone).await;
    // Running subscriptions check the allowlist and send a new snapshot.
    st.master.bump_control();
    let adjusted = adjusted?;
    bumped?;
    Ok(AllowlistChangeBody {
        entries: text,
        decisions_revoked: adjusted.revoked,
        decisions_cut: adjusted.cut,
        decisions_failed: adjusted.decisions_failed,
    })
}

/// Reads the global allowlist (only `admin@master`).
#[utoipa::path(get, path = "/api/v1/allowlist/global", tag = "allowlist",
    responses((status = 200, body = AllowlistBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn get_global_allowlist(State(st): St, Auth(p): Auth) -> Res<AllowlistBody> {
    p.require_master_admin()?;
    let entries = st
        .master
        .allow()
        .global_nets()
        .iter()
        .map(ToString::to_string)
        .collect();
    Ok(Json(AllowlistBody {
        entries,
        reason: None,
    }))
}

/// Replaces the global allowlist (only `admin@master`); takes effect immediately.
#[utoipa::path(put, path = "/api/v1/allowlist/global", tag = "allowlist",
    request_body = AllowlistBody,
    responses((status = 200, body = AllowlistChangeBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn put_global_allowlist(
    State(st): St,
    Auth(p): Auth,
    ApiJson(body): ApiJson<AllowlistBody>,
) -> Res<AllowlistChangeBody> {
    p.require_master_admin()?;
    Ok(Json(
        put_allowlist(&st, &p, None, &body.entries, body.reason.as_deref()).await?,
    ))
}

/// State of the known services (`viewer` of the master): entries in force, last download and
/// the pending state with its difference.
#[utoipa::path(get, path = "/api/v1/known-services", tag = "allowlist",
    responses((status = 200, body = Vec<KnownServiceView>), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn list_known_services(State(st): St, Auth(p): Auth) -> Res<Vec<KnownServiceView>> {
    p.require_master(ApiRole::Viewer)?;
    let mut out = Vec::new();
    for svc in &st.master.known_services {
        let rec = st.master.known_record(&svc.name).await?;
        out.push(known_service_view(svc, rec)?);
    }
    Ok(Json(out))
}

fn known_service_view(
    svc: &KnownServiceConfig,
    rec: Record,
) -> Result<KnownServiceView, MasterError> {
    let adopted = rec.adopted.unwrap_or_default();
    let ipv4_before = ipv4_addresses(&adopted)?;
    let pending = match rec.pending.as_ref() {
        None => None,
        Some(entries) => {
            let (added, removed) = diff(&adopted, entries);
            Some(KnownServicePending {
                hash: hash_entries(entries),
                found_at: rec.pending_at,
                entries: entries.len() as u64,
                added_count: added.len() as u64,
                removed_count: removed.len() as u64,
                added,
                removed,
                ipv4_before,
                ipv4_after: ipv4_addresses(entries)?,
            })
        }
    };
    Ok(KnownServiceView {
        name: svc.name.clone(),
        scope: svc.scope.as_str().to_owned(),
        entries: adopted.len() as u64,
        adopted_at: rec.adopted_at,
        last_success_at: rec.last_success_at,
        last_error: rec.last_error,
        last_error_at: rec.last_error_at,
        pending,
    })
}

/// Confirms the pending state of a known service (`admin@master`). `hash` names the state that
/// was reviewed: if the pending state changed or does not exist, the request is refused (409).
/// Adopted like any other change, with the audit entry written first.
#[utoipa::path(post, path = "/api/v1/known-services/{name}/confirm", tag = "allowlist",
    params(("name" = String, Path, description = "Name of the known service")),
    request_body = KnownServiceConfirm,
    responses((status = 200, body = KnownServiceView), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "unknown service"), (status = 409, body = ErrorBody, description = "pending state changed or does not exist"), (status = 422, body = ErrorBody, description = "adoption refused"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn confirm_known_service(
    State(st): St,
    Auth(p): Auth,
    Path(name): Path<String>,
    ApiJson(body): ApiJson<KnownServiceConfirm>,
) -> Res<KnownServiceView> {
    p.require_master_admin()?;
    let svc = st
        .master
        .known_services
        .iter()
        .find(|s| s.name == name)
        .cloned()
        .ok_or_else(ApiError::not_found)?;
    // The community file is read before the lock; read, check, audit and adopt under its write side.
    let file = st.master.read_community_file().await;
    let _guard = st.master.allowlist_lock.write().await;
    let mut rec = st.master.known_record(&name).await?;
    let pending = match &rec.pending {
        Some(entries) if hash_entries(entries) == body.hash => entries.clone(),
        _ => {
            return Err(ApiError::conflict(
                "the pending state changed or does not exist; review the list again",
            ))
        }
    };
    audit(
        &st,
        &p,
        "known_service.confirm",
        Some(name.clone()),
        serde_json::json!({ "hash": body.hash, "entries": pending.len() }),
    )
    .await?;
    let nets = parse_entries_uncapped(&pending).map_err(ApiError::bad_request)?;
    if !st
        .master
        .adopt_known_service(&svc, &nets, &mut rec, &p.name, true, file)
        .await?
    {
        let reason = st
            .master
            .known_record(&name)
            .await?
            .last_error
            .unwrap_or_default();
        return Err(ApiError::unprocessable(reason));
    }
    let rec = st.master.known_record(&name).await?;
    Ok(Json(known_service_view(&svc, rec)?))
}

/// Reads the zone allowlist (`operator`).
#[utoipa::path(get, path = "/api/v1/zones/{zone}/allowlist", tag = "allowlist",
    params(("zone" = String, Path, description = "Zone-ID")),
    responses((status = 200, body = AllowlistBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn get_zone_allowlist(
    State(st): St,
    Auth(p): Auth,
    Path(zone): Path<String>,
) -> Res<AllowlistBody> {
    p.require_zone(&zone, ApiRole::Operator)?;
    require_zone_exists(&st, &zone).await?;
    let entries = st
        .master
        .allow()
        .zone_nets(&zone)
        .iter()
        .map(ToString::to_string)
        .collect();
    Ok(Json(AllowlistBody {
        entries,
        reason: None,
    }))
}

/// Replaces the zone allowlist (`operator`); takes effect immediately.
#[utoipa::path(put, path = "/api/v1/zones/{zone}/allowlist", tag = "allowlist",
    params(("zone" = String, Path, description = "Zone-ID")),
    request_body = AllowlistBody,
    responses((status = 200, body = AllowlistChangeBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn put_zone_allowlist(
    State(st): St,
    Auth(p): Auth,
    Path(zone): Path<String>,
    ApiJson(body): ApiJson<AllowlistBody>,
) -> Res<AllowlistChangeBody> {
    p.require_zone(&zone, ApiRole::Operator)?;
    require_zone_exists(&st, &zone).await?;
    Ok(Json(
        put_allowlist(&st, &p, Some(&zone), &body.entries, body.reason.as_deref()).await?,
    ))
}

// --------------------------------------------------------------- Statistics

/// Statistics of a zone: clients per status, active decisions, top targets (from `operator`)
/// and accepted signals per client and scenario (in memory, at most 24 hours).
#[utoipa::path(get, path = "/api/v1/zones/{zone}/stats", tag = "stats",
    params(("zone" = String, Path, description = "Zone-ID"), StatsQuery),
    responses((status = 200, body = StatsView), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn zone_stats(
    State(st): St,
    Auth(p): Auth,
    Path(zone): Path<String>,
    ApiQuery(q): ApiQuery<StatsQuery>,
) -> Res<StatsView> {
    p.require_zone(&zone, ApiRole::Viewer)?;
    require_zone_exists(&st, &zone).await?;
    let now = st.master.now();
    let since_secs = q.since_secs.unwrap_or(86_400).clamp(1, 86_400);
    let since = now.saturating_sub(i64::try_from(since_secs).unwrap_or(86_400) * 1000);

    let mut clients = ClientCounts {
        pending: 0,
        active: 0,
        suspended: 0,
    };
    for c in st.master.store.list_clients(&zone).await? {
        let slot = match c.status {
            ClientStatus::Pending => &mut clients.pending,
            ClientStatus::Active => &mut clients.active,
            ClientStatus::Suspended => &mut clients.suspended,
        };
        *slot += 1;
    }

    let active = st.master.store.active_decisions(&zone, now).await?;
    let block = i32::from(Action::Block);
    let allow = i32::from(Action::Allow);
    let wide = i32::from(OverrideClass::AdminWide);
    let count = |f: &dyn Fn(&swarmblock_proto::v1::DecisionBody) -> bool| {
        u32::try_from(active.iter().filter(|d| f(d)).count()).unwrap_or(u32::MAX)
    };
    let decisions = DecisionCounts {
        total: u32::try_from(active.len()).unwrap_or(u32::MAX),
        block: count(&|d| d.action == block),
        allow: count(&|d| d.action == allow),
        admin_wide: count(&|d| d.override_class == wide && d.action == block),
    };
    let top_targets = if p.role >= ApiRole::Operator {
        let mut blocks: Vec<&swarmblock_proto::v1::DecisionBody> =
            active.iter().filter(|d| d.action == block).collect();
        blocks.sort_by(|a, b| b.score.total_cmp(&a.score));
        blocks
            .into_iter()
            .take(10)
            .map(|d| TopTarget {
                target: DecisionView::from(d.clone()).target,
                score: d.score,
                expires_at_ms: d.expires_at_ms,
                scenarios: d.scenarios.clone(),
            })
            .collect()
    } else {
        Vec::new()
    };
    let signals: Vec<SignalCount> = st
        .master
        .signal_counts(&zone, since)
        .into_iter()
        .map(|(client_id, scenario, count)| SignalCount {
            client_id,
            scenario,
            count,
        })
        .collect();
    let signals_total = signals.iter().map(|s| s.count).sum();
    Ok(Json(StatsView {
        zone_id: zone,
        generated_at_ms: now,
        since_ms: since,
        clients,
        decisions,
        top_targets,
        signals,
        signals_total,
    }))
}

// ------------------------------------------------------------------- Audit

/// Visibility of an audit entry. User and session events (`user.*`,
/// `session.*`) are master-wide: their target is a user name (new entries:
/// `user:<name>`, older ones without prefix) and must never be read as a zone ID.
fn audit_visible(scope: &ApiScope, action: &str, target: Option<&str>) -> bool {
    match scope {
        ApiScope::Master => true,
        ApiScope::Zone(_) if action.starts_with("session.") || action.starts_with("user.") => false,
        ApiScope::Zone(z) => target.is_some_and(|t| {
            t == z
                || t.strip_prefix(z.as_str())
                    .is_some_and(|r| r.starts_with('/'))
        }),
    }
}

/// Audit log (only `admin`; zone-bound tokens only see entries of their zone).
#[utoipa::path(get, path = "/api/v1/audit", tag = "audit",
    params(AuditQuery),
    responses((status = 200, body = AuditPage), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn list_audit(
    State(st): St,
    Auth(p): Auth,
    ApiQuery(q): ApiQuery<AuditQuery>,
) -> Res<AuditPage> {
    p.require(ApiRole::Admin)?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500) as usize;
    let mut cursor = q.before_id;
    if let Some(zone) = &q.zone {
        // Zone-bound callers: foreign zones are not visible (404).
        p.require_zone(zone, ApiRole::Admin)?;
    }
    let too_long = |t: &Option<String>| t.as_ref().is_some_and(|v| v.is_empty() || v.len() > 256);
    if too_long(&q.action) || too_long(&q.actor) {
        return Err(ApiError::bad_request("invalid audit filter"));
    }
    // Zone-bound callers only see their zone, even without a zone filter.
    let zone = q.zone.clone().or_else(|| match &p.scope {
        ApiScope::Zone(z) => Some(z.clone()),
        ApiScope::Master => None,
    });
    let filter = AuditFilter {
        action: q.action,
        actor: q.actor,
        zone,
        since: q.since,
        until: q.until,
    };
    let mut events: Vec<AuditView> = Vec::new();
    let mut exhausted = false;
    for _ in 0..AUDIT_MAX_PAGES {
        let page = st
            .master
            .store
            .list_filtered(&filter, AUDIT_PAGE_SIZE, cursor)
            .await?;
        let short = page.len() < AUDIT_PAGE_SIZE as usize;
        cursor = page.last().map(|e| e.id).or(cursor);
        for e in page {
            if audit_visible(&p.scope, &e.action, e.target.as_deref()) {
                events.push(AuditView {
                    id: e.id,
                    at: e.at,
                    actor: e.actor,
                    action: e.action,
                    target: e.target,
                    details: e.details,
                });
            }
        }
        if short {
            exhausted = true;
            break;
        }
        if events.len() > limit {
            break;
        }
    }
    let next = if events.len() > limit {
        events.truncate(limit);
        events.last().map(|e| e.id)
    } else if exhausted {
        None
    } else {
        cursor
    };
    Ok(Json(AuditPage {
        events,
        next_before_id: next,
    }))
}

// -------------------------------------------------------------- API tokens

/// All API tokens (only `admin@master`).
#[utoipa::path(get, path = "/api/v1/api-tokens", tag = "api-tokens",
    responses((status = 200, body = Vec<ApiTokenView>), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn list_api_tokens(State(st): St, Auth(p): Auth) -> Res<Vec<ApiTokenView>> {
    p.require_master_admin()?;
    Ok(Json(
        st.master
            .store
            .list_api_tokens()
            .await?
            .into_iter()
            .map(ApiTokenView::from)
            .collect(),
    ))
}

/// Creates an API token (only `admin@master`); the plaintext is only in the response.
#[utoipa::path(post, path = "/api/v1/api-tokens", tag = "api-tokens",
    request_body = CreateApiToken,
    responses((status = 201, body = CreatedApiToken), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn create_api_token_handler(
    State(st): St,
    Auth(p): Auth,
    ApiJson(req): ApiJson<CreateApiToken>,
) -> Result<(StatusCode, Json<CreatedApiToken>), ApiError> {
    p.require_master_admin()?;
    let role: ApiRole = req.role.parse()?;
    let scope: ApiScope = req.scope.parse()?;
    validate_name(&req.name)?;
    audit(
        &st,
        &p,
        "api_token.create",
        Some(req.name.clone()),
        serde_json::json!({
            "token_role": role.as_str(),
            "token_scope": scope.to_text(),
            "ttl_secs": req.ttl_secs,
            "result": "intended",
        }),
    )
    .await?;
    let now = st.master.now();
    let token = create_api_token(
        st.master.store.as_ref(),
        &req.name,
        role,
        &scope,
        Duration::from_secs(req.ttl_secs),
        now,
    )
    .await?;
    let token_id = token.split('.').nth(1).unwrap_or_default().to_owned();
    let record = st
        .master
        .store
        .get_api_token(&token_id)
        .await?
        .ok_or_else(|| ApiError::internal(&"created token missing"))?;
    Ok((
        StatusCode::CREATED,
        Json(CreatedApiToken {
            token,
            info: record.into(),
        }),
    ))
}

/// Revokes an API token (only `admin@master`).
#[utoipa::path(delete, path = "/api/v1/api-tokens/{token_id}", tag = "api-tokens",
    params(("token_id" = String, Path, description = "Token-ID")),
    responses((status = 204, description = "revoked"), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found or outside scope"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn revoke_api_token(
    State(st): St,
    Auth(p): Auth,
    Path(token_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    p.require_master_admin()?;
    let record = match st.master.store.get_api_token(&token_id).await {
        Ok(r) => r,
        Err(StoreError::InvalidInput(_)) => None,
        Err(e) => return Err(e.into()),
    }
    .ok_or_else(ApiError::not_found)?;
    audit(
        &st,
        &p,
        "api_token.revoke",
        Some(record.name),
        serde_json::json!({ "token_id": token_id, "result": "intended" }),
    )
    .await?;
    if !st
        .master
        .store
        .revoke_api_token(&token_id, st.master.now())
        .await?
    {
        return Err(ApiError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------- Peers

async fn peer_view(st: &ApiState, p: &crate::store::PeerRecord) -> Result<PeerView, ApiError> {
    let seq = st.master.store.get_peer_seq(&p.peer_id).await?;
    let active = st.master.peer_decision_counts(&p.peer_id).await?;
    Ok(PeerView::new(
        p,
        st.master.peers.is_connected(&p.peer_id),
        seq,
        &st.master.peers.stats(&p.peer_id),
        active,
    ))
}

fn policy_text(v: Option<serde_json::Value>) -> Result<Option<String>, ApiError> {
    v.map(|v| serde_json::to_string(&v).map_err(|e| ApiError::internal(&e)))
        .transpose()
}

fn fingerprints(p: &crate::store::PeerRecord) -> serde_json::Value {
    serde_json::json!({
        "ca_fingerprint": hex(&swarmblock_core::channel_binding::cert_fingerprint(&p.ca_cert_der)),
        "key_id": hex(&p.key_id),
        "cert_fingerprint": p.cert_fingerprint.as_ref().map(|f| hex(f)),
    })
}

/// Old/new values of the fields actually changed by `upd`.
fn peer_changes(before: &crate::store::PeerRecord, upd: &PeerUpdate) -> serde_json::Value {
    let json = |t: &str| serde_json::from_str(t).unwrap_or(serde_json::Value::Null);
    let mut out = serde_json::Map::new();
    let mut put = |name: &str, old: serde_json::Value, new: serde_json::Value| {
        if old != new {
            out.insert(name.into(), serde_json::json!({ "old": old, "new": new }));
        }
    };
    if let Some(v) = &upd.endpoint {
        put("endpoint", before.endpoint.clone().into(), v.clone().into());
    }
    if let Some(v) = &upd.tls_server_name {
        put(
            "tls_server_name",
            before.tls_server_name.clone().into(),
            v.clone().into(),
        );
    }
    if let Some(v) = &upd.operator_id {
        put(
            "operator_id",
            serde_json::json!(before.operator_id),
            serde_json::json!(v),
        );
    }
    if let Some(v) = upd.canary {
        put("canary", before.canary.into(), v.into());
    }
    if let Some(v) = upd.role {
        put("role", before.role.as_str().into(), v.as_str().into());
    }
    if let Some(v) = upd.trust_level {
        put(
            "trust_level",
            before.trust_level.as_str().into(),
            v.as_str().into(),
        );
    }
    if let Some(v) = upd.trust_score {
        put("trust_score", before.trust_score.into(), v.into());
    }
    if let Some(v) = upd.send_enabled {
        put("send_enabled", before.send_enabled.into(), v.into());
    }
    if let Some(v) = upd.receive_mode {
        put(
            "receive_mode",
            before.receive_mode.as_str().into(),
            v.as_str().into(),
        );
    }
    if let Some(v) = &upd.accept_policy_json {
        put("accept_policy", json(&before.accept_policy_json), json(v));
    }
    if let Some(v) = &upd.forward_policy_json {
        put("forward_policy", json(&before.forward_policy_json), json(v));
    }
    if let Some(v) = &upd.rate_limits_json {
        put("rate_limits", json(&before.rate_limits_json), json(v));
    }
    serde_json::Value::Object(out)
}

/// Writes (fail-closed, before the change) the audit hint that a peer with
/// `receive_mode = apply` without `operator_id` counts as its own vote in the quorum.
async fn audit_apply_without_operator(
    st: &ApiState,
    p: &Principal,
    peer_id: &str,
) -> Result<(), ApiError> {
    audit(
        st,
        p,
        "peer.warning",
        Some(peer_id.to_owned()),
        serde_json::json!({ "warning": "apply_without_operator_id", "result": "intended" }),
    )
    .await
}

/// Lists peers (master-wide, from `viewer`).
#[utoipa::path(get, path = "/api/v1/peers", tag = "peers",
    responses((status = 200, body = Vec<PeerView>), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn list_peers(State(st): St, Auth(p): Auth) -> Res<Vec<PeerView>> {
    p.require_master(ApiRole::Viewer)?;
    let mut out = Vec::new();
    for peer in st.master.store.list_peers().await? {
        out.push(peer_view(&st, &peer).await?);
    }
    Ok(Json(out))
}

/// Shows a peer (master-wide, from `viewer`).
#[utoipa::path(get, path = "/api/v1/peers/{id}", tag = "peers",
    params(("id" = String, Path, description = "Peer-ID")),
    responses((status = 200, body = PeerView), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn get_peer(State(st): St, Auth(p): Auth, Path(id): Path<String>) -> Res<PeerView> {
    p.require_master(ApiRole::Viewer)?;
    let peer = st
        .master
        .store
        .get_peer(&id)
        .await
        .map_err(|_| ApiError::not_found())?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(peer_view(&st, &peer).await?))
}

/// Imports a peer offer (only `admin@master`). The response shows the
/// pinned fingerprints for out-of-band comparison with the peer's operator.
#[utoipa::path(post, path = "/api/v1/peers", tag = "peers", request_body = ImportPeerRequest,
    responses((status = 201, body = PeerView), (status = 400, body = ErrorBody), (status = 409, body = ErrorBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn import_peer(
    State(st): St,
    Auth(p): Auth,
    ApiJson(req): ApiJson<ImportPeerRequest>,
) -> Result<(StatusCode, Json<PeerView>), ApiError> {
    p.require_master_admin()?;
    let mut params = ImportParams::default();
    if let Some(v) = &req.role {
        params.role = v.parse()?;
    }
    if let Some(v) = &req.trust_level {
        params.trust_level = v.parse()?;
    }
    if let Some(v) = req.trust_score {
        params.trust_score = v;
    }
    if let Some(v) = req.send_enabled {
        params.send_enabled = v;
    }
    if let Some(v) = &req.receive_mode {
        params.receive_mode = v.parse()?;
    }
    params.operator_id = req.operator_id.filter(|o| !o.is_empty());
    if let Some(v) = req.canary {
        params.canary = v;
    }
    if let Some(v) = policy_text(req.accept_policy)? {
        params.accept_policy_json = v;
    }
    if let Some(v) = policy_text(req.forward_policy)? {
        params.forward_policy_json = v;
    }
    if let Some(v) = policy_text(req.rate_limits)? {
        params.rate_limits_json = v;
    }
    if let Some(v) = req.enabled {
        params.enabled = v;
    }
    // Audit before the change (fail-closed); the details still come unchecked from
    // the offer and are validated on import.
    let offer = crate::peer::PeerOffer::decode(&req.offer)?;
    let will_apply_without_operator =
        params.receive_mode == crate::store::ReceiveMode::Apply && params.operator_id.is_none();
    audit(
        &st,
        &p,
        "peer.import",
        Some(offer.master_id.clone()),
        serde_json::json!({
            "result": "intended",
            "ca_fingerprint": offer.ca_fingerprint,
            "key_id": offer.key_id,
            "endpoint": offer.endpoint,
            "role": params.role.as_str(),
            "trust_level": params.trust_level.as_str(),
            "send_enabled": params.send_enabled,
            "receive_mode": params.receive_mode.as_str(),
            "enabled": params.enabled,
        }),
    )
    .await?;
    if will_apply_without_operator {
        audit_apply_without_operator(&st, &p, &offer.master_id).await?;
    }
    let peer = st.master.import_peer(&req.offer, params).await?;
    let mut details = fingerprints(&peer);
    if let Some(o) = details.as_object_mut() {
        o.insert("endpoint".into(), peer.endpoint.clone().into());
        o.insert("role".into(), peer.role.as_str().into());
        o.insert("trust_level".into(), peer.trust_level.as_str().into());
        o.insert("send_enabled".into(), peer.send_enabled.into());
        o.insert("receive_mode".into(), peer.receive_mode.as_str().into());
        o.insert("enabled".into(), peer.enabled.into());
    }
    if let Some(o) = details.as_object_mut() {
        o.insert("result".into(), "applied".into());
    }
    st.master
        .audit(&p.name, "peer.import", Some(peer.peer_id.clone()), details)
        .await;
    Ok((StatusCode::CREATED, Json(peer_view(&st, &peer).await?)))
}

/// Changes settings of a peer (only `admin@master`); pins cannot be changed.
#[utoipa::path(put, path = "/api/v1/peers/{id}", tag = "peers", request_body = UpdatePeerRequest,
    params(("id" = String, Path, description = "Peer-ID")),
    responses((status = 200, body = PeerView), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn update_peer(
    State(st): St,
    Auth(p): Auth,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<UpdatePeerRequest>,
) -> Res<PeerView> {
    p.require_master_admin()?;
    let upd = PeerUpdate {
        endpoint: req.endpoint,
        tls_server_name: req.tls_server_name,
        operator_id: req
            .operator_id
            .map(|o| if o.is_empty() { None } else { Some(o) }),
        canary: req.canary,
        role: req.role.as_deref().map(str::parse).transpose()?,
        trust_level: req.trust_level.as_deref().map(str::parse).transpose()?,
        trust_score: req.trust_score,
        send_enabled: req.send_enabled,
        receive_mode: req.receive_mode.as_deref().map(str::parse).transpose()?,
        accept_policy_json: policy_text(req.accept_policy)?,
        forward_policy_json: policy_text(req.forward_policy)?,
        rate_limits_json: policy_text(req.rate_limits)?,
        enabled: None,
    };
    let before = st
        .master
        .store
        .get_peer(&id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let changed: Vec<&str> = [
        ("endpoint", upd.endpoint.is_some()),
        ("tls_server_name", upd.tls_server_name.is_some()),
        ("operator_id", upd.operator_id.is_some()),
        ("canary", upd.canary.is_some()),
        ("role", upd.role.is_some()),
        ("trust_level", upd.trust_level.is_some()),
        ("trust_score", upd.trust_score.is_some()),
        ("send_enabled", upd.send_enabled.is_some()),
        ("receive_mode", upd.receive_mode.is_some()),
        ("accept_policy", upd.accept_policy_json.is_some()),
        ("forward_policy", upd.forward_policy_json.is_some()),
        ("rate_limits", upd.rate_limits_json.is_some()),
    ]
    .into_iter()
    .filter_map(|(n, set)| set.then_some(n))
    .collect();
    let next_mode = upd.receive_mode.unwrap_or(before.receive_mode);
    let next_operator = upd
        .operator_id
        .clone()
        .unwrap_or_else(|| before.operator_id.clone());
    // Audit before the change (fail-closed), including old/new values.
    audit(
        &st,
        &p,
        "peer.update",
        Some(id.clone()),
        serde_json::json!({
            "result": "intended",
            "fields": changed,
            "changes": peer_changes(&before, &upd),
            "role": upd.role.unwrap_or(before.role).as_str(),
            "trust_level": upd.trust_level.unwrap_or(before.trust_level).as_str(),
            "send_enabled": upd.send_enabled.unwrap_or(before.send_enabled),
            "receive_mode": next_mode.as_str(),
        }),
    )
    .await?;
    let sets_apply = next_mode == crate::store::ReceiveMode::Apply
        && next_operator.is_none()
        && (before.receive_mode != next_mode || before.operator_id.is_some());
    if sets_apply {
        audit_apply_without_operator(&st, &p, &id).await?;
    }
    let peer = st.master.update_peer(&id, upd).await?;
    Ok(Json(peer_view(&st, &peer).await?))
}

/// Enables or disables a peer (only `admin@master`); disabling ends
/// running streams immediately.
#[utoipa::path(put, path = "/api/v1/peers/{id}/enabled", tag = "peers", request_body = PeerEnabledRequest,
    params(("id" = String, Path, description = "Peer-ID")),
    responses((status = 204, description = "set"), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn put_peer_enabled(
    State(st): St,
    Auth(p): Auth,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<PeerEnabledRequest>,
) -> Result<StatusCode, ApiError> {
    p.require_master_admin()?;
    let before = st
        .master
        .store
        .get_peer(&id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    audit(
        &st,
        &p,
        if req.enabled {
            "peer.enable"
        } else {
            "peer.disable"
        },
        Some(id.clone()),
        serde_json::json!({ "result": "intended", "old": before.enabled, "new": req.enabled }),
    )
    .await?;
    st.master
        .update_peer(
            &id,
            PeerUpdate {
                enabled: Some(req.enabled),
                ..PeerUpdate::default()
            },
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Emergency stop: withdraws all decisions adopted from this peer (or origin)
/// (only `admin@master`). The clients receive the removal as a delta.
#[utoipa::path(post, path = "/api/v1/peers/{id}/withdraw", tag = "peers",
    params(("id" = String, Path, description = "Peer-ID")),
    responses((status = 200, body = WithdrawResponse), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn withdraw_peer(
    State(st): St,
    Auth(p): Auth,
    Path(id): Path<String>,
) -> Res<WithdrawResponse> {
    p.require_master_admin()?;
    if st.master.store.get_peer(&id).await?.is_none() {
        return Err(ApiError::not_found());
    }
    audit(
        &st,
        &p,
        "peer.withdraw_requested",
        Some(id.clone()),
        serde_json::json!({ "result": "intended" }),
    )
    .await?;
    let withdrawn = st
        .master
        .withdraw_peer_decisions(&id, &p.actor().name)
        .await?;
    Ok(Json(WithdrawResponse { withdrawn }))
}

/// Sends an origin-signed dispute (`dispute`) against a community decision
/// to an `upstream_community` peer (only `admin@master`).
#[utoipa::path(post, path = "/api/v1/peers/{id}/dispute", tag = "peers", request_body = DisputeRequest,
    params(("id" = String, Path, description = "Peer ID of the community master")),
    responses((status = 204, description = "sent"), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found"), (status = 409, body = ErrorBody), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn send_peer_dispute(
    State(st): St,
    Auth(p): Auth,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<DisputeRequest>,
) -> Result<StatusCode, ApiError> {
    p.require_master_admin()?;
    let target = parse_target(&req.target)?;
    let decision_id = parse_hex16(&req.community_decision_id)
        .ok_or_else(|| ApiError::bad_request("community_decision_id must be 32 hex characters"))?;
    let reason = req.reason.unwrap_or_default();
    if st.master.store.get_peer(&id).await?.is_none() {
        return Err(ApiError::not_found());
    }
    audit(
        &st,
        &p,
        "peer.dispute",
        Some(id.clone()),
        serde_json::json!({
            "result": "intended",
            "target": target.to_string(),
            "community_decision_id": req.community_decision_id,
            "reason": reason,
        }),
    )
    .await?;
    st.master
        .send_dispute(&id, target, decision_id.to_vec(), &reason)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Community status: open candidates, canary and distributed decisions and disputes
/// (master-wide, from `viewer`).
#[utoipa::path(get, path = "/api/v1/community", tag = "peers",
    responses((status = 200, body = CommunityStatusView), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn community_status(State(st): St, Auth(p): Auth) -> Res<CommunityStatusView> {
    p.require_master(ApiRole::Viewer)?;
    Ok(Json(st.master.community_status(200).await?.into()))
}

/// Admin withdrawal of a community decision, confirmed or not (only `admin@master`).
/// Contributors keep their trust. `id` is the wire `decision_id` (canary or block
/// version), as shown by `GET /community`.
#[utoipa::path(post, path = "/api/v1/community/decisions/{id}/withdraw", tag = "community",
    request_body = CommunityWithdrawRequest,
    params(("id" = String, Path, description = "decision_id of the community decision (hex, 16 bytes)")),
    responses((status = 204, description = "withdrawn"), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found: unknown or expired decision, or community role inactive"), (status = 409, body = ErrorBody, description = "already withdrawn"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn withdraw_community_decision(
    State(st): St,
    Auth(p): Auth,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<CommunityWithdrawRequest>,
) -> Result<StatusCode, ApiError> {
    p.require_master_admin()?;
    let wire_id = parse_hex16(&id)
        .ok_or_else(|| ApiError::bad_request("decision id must be 32 hex characters"))?;
    let reason = req.reason.unwrap_or_default();
    if reason.chars().count() > 256 {
        return Err(ApiError::bad_request(
            "reason must be at most 256 characters",
        ));
    }
    if !st.master.community_enabled() {
        return Err(ApiError::not_found());
    }
    let now = st.master.now();
    let Some(rec) = st
        .master
        .store
        .get_community_decision_by_wire_id(&wire_id, now)
        .await?
    else {
        return Err(ApiError::not_found());
    };
    if matches!(rec.state, CommunityState::Withdrawn) {
        return Err(ApiError::conflict(
            "community decision is already withdrawn",
        ));
    }
    audit(
        &st,
        &p,
        "community.withdraw_requested",
        Some(rec.target.clone()),
        serde_json::json!({
            "result": "intended",
            "decision_id": hex(&rec.observe_id),
            "reason": reason,
        }),
    )
    .await?;
    if !st.master.withdraw_community_by_admin(rec.id).await? {
        return Err(ApiError::conflict("community decision is no longer active"));
    }
    Ok(StatusCode::NO_CONTENT)
}

fn parse_hex16(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 || !text.is_ascii() {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Removes a peer (only `admin@master`): streams are ended, and the
/// key goes on the revocation list (unless `keep_key=true`).
#[utoipa::path(delete, path = "/api/v1/peers/{id}", tag = "peers",
    params(("id" = String, Path, description = "Peer-ID"), RemovePeerQuery),
    responses((status = 204, description = "removed"), (status = 401, body = ErrorBody, description = "unauthenticated"), (status = 403, body = ErrorBody, description = "forbidden"), (status = 404, body = ErrorBody, description = "not found"), (status = 429, body = ErrorBody, description = "rate limited")),
    security(("bearer" = [])))]
pub async fn remove_peer(
    State(st): St,
    Auth(p): Auth,
    Path(id): Path<String>,
    ApiQuery(q): ApiQuery<RemovePeerQuery>,
) -> Result<StatusCode, ApiError> {
    p.require_master_admin()?;
    let peer = st
        .master
        .store
        .get_peer(&id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    audit(
        &st,
        &p,
        "peer.remove",
        Some(id.clone()),
        serde_json::json!({
            "result": "intended",
            "key_id": hex(&peer.key_id),
            "key_revoked": !q.keep_key,
            "keep_key": q.keep_key,
        }),
    )
    .await?;
    st.master.remove_peer_with(&id, q.keep_key).await?;
    Ok(StatusCode::NO_CONTENT)
}
