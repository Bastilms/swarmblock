//! OpenAPI description of the admin API (`utoipa`).

use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

use super::access::{
    AccessAccountDetailView, AccessAccountView, AccessKeyView, AccessTokenResponse,
    CreateAccessAccount, JoinRequestBody, JoinResponseBody, RemoveAccessBody, SetAccessIdentity,
    UnbanAccessBody,
};
use super::error::ErrorBody;
use super::types::{
    AllowResponse, AllowlistBody, AllowlistChangeBody, ApiTokenView, ApproveClientRequest,
    AuditPage, AuditView, BlockResponse, ClientCounts, ClientView, CommunityCandidateView,
    CommunityDecisionView, CommunityDisputeView, CommunityStatusView, CommunityWithdrawRequest,
    ConfirmClientAddressRequest, ConfirmClientAddressResponse, CreateApiToken, CreateUser,
    CreateZone, CreatedApiToken, CreatedUser, DecisionCounts, DecisionPage, DecisionView,
    DisabledRequest, DisputeRequest, DryRunRequest, EnforcerCaseView, EnforcerCountersView,
    EnforcerReportView, EnforcerStateView, EnrollmentTokenRequest, EnrollmentTokenResponse, Health,
    ImportPeerRequest, KnownServiceConfirm, KnownServicePending, KnownServiceView, LoginRequest,
    ManualDecisionRequest, MasterDryRun, Me, PeerEnabledRequest, PeerView, SignalCount, StatsView,
    TopTarget, UpdatePeerRequest, UserView, WithdrawResponse, ZoneView,
};
use super::{access, handlers, session, user_admin};

struct BearerAuth;

impl Modify for BearerAuth {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new("__Host-swb_session"))),
        );
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("swbt1")
                    .build(),
            ),
        );
    }
}

/// OpenAPI document of the admin API.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "swarmblock admin API",
        description = "REST admin API of the swarmblock master. Authentication: `Authorization: Bearer swbt1.<id>.<secret>` or a browser session cookie from `POST /session/login` (writes then need `X-CSRF-Token` and an allowed `Origin`; sending both credentials is rejected); every endpoint checks role (viewer < operator < admin) and scope (master or zone:<id>) server side.",
        version = "1"
    ),
    paths(
        handlers::health,
        handlers::list_zones,
        handlers::create_zone,
        handlers::get_policy,
        handlers::put_policy,
        handlers::put_zone_dry_run,
        handlers::get_master_dry_run,
        handlers::put_master_dry_run,
        handlers::list_clients,
        handlers::approve_client,
        handlers::confirm_client_address,
        handlers::suspend_client,
        handlers::unsuspend_client,
        handlers::remove_client,
        handlers::put_client_dry_run,
        handlers::create_enrollment_token,
        handlers::list_decisions,
        handlers::block,
        handlers::allow,
        handlers::remove_decision,
        handlers::get_global_allowlist,
        handlers::put_global_allowlist,
        handlers::get_zone_allowlist,
        handlers::put_zone_allowlist,
        handlers::list_known_services,
        handlers::confirm_known_service,
        handlers::zone_stats,
        handlers::list_audit,
        handlers::list_api_tokens,
        handlers::create_api_token_handler,
        handlers::revoke_api_token,
        session::login,
        session::logout,
        session::me,
        user_admin::list_users,
        user_admin::create_user_handler,
        user_admin::delete_user,
        user_admin::put_user_disabled,
        handlers::list_peers,
        handlers::get_peer,
        handlers::import_peer,
        handlers::update_peer,
        handlers::put_peer_enabled,
        handlers::withdraw_peer,
        handlers::send_peer_dispute,
        handlers::community_status,
        handlers::withdraw_community_decision,
        handlers::remove_peer,
        access::list_accounts,
        access::create_account,
        access::get_account,
        access::account_stats,
        access::issue_token,
        access::invalidate_tokens,
        access::suspend_account,
        access::resume_account,
        access::remove_account,
        access::set_identity,
        access::revoke_key,
        access::unban,
        access::community_join,
        access::community_leave,
    ),
    components(schemas(
        ErrorBody, Health, ZoneView, CreateZone, DryRunRequest, ApproveClientRequest, ConfirmClientAddressRequest, ConfirmClientAddressResponse, ClientView,
        EnforcerReportView, EnforcerCountersView, EnforcerStateView, EnforcerCaseView,
        EnrollmentTokenRequest, EnrollmentTokenResponse, DecisionView, DecisionPage,
        ManualDecisionRequest, BlockResponse, AllowResponse, AllowlistBody, AllowlistChangeBody, KnownServiceView, KnownServicePending, KnownServiceConfirm, ClientCounts,
        DecisionCounts, TopTarget, SignalCount, StatsView, AuditView, AuditPage,
        ApiTokenView, CreateApiToken, CreatedApiToken, PeerView, ImportPeerRequest,
        UpdatePeerRequest, PeerEnabledRequest, WithdrawResponse, DisputeRequest,
        CommunityStatusView, CommunityDecisionView, CommunityCandidateView, CommunityDisputeView, CommunityWithdrawRequest, LoginRequest, Me, MasterDryRun,
        UserView, CreateUser, CreatedUser, DisabledRequest,
        AccessAccountView, AccessKeyView, AccessAccountDetailView, CreateAccessAccount, RemoveAccessBody, SetAccessIdentity, UnbanAccessBody,
        AccessTokenResponse, JoinRequestBody, JoinResponseBody, crate::access::AccountStats,
    )),
    modifiers(&BearerAuth)
)]
pub struct ApiDoc;
