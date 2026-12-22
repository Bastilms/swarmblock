//! Request and response types of the admin API (JSON, OpenAPI schemas).

use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use super::error::ApiError;
use crate::store::{
    ApiTokenRecord, ClientKind, ClientRecord, ClientStatus, PeerRecord, PeerSeq, UserRecord,
    ZoneRecord,
};
use crate::util::hex;

/// JSON body with generic error response.
pub struct ApiJson<T>(pub T);

impl<S: Send + Sync, T: serde::de::DeserializeOwned> FromRequest<S> for ApiJson<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(req, state).await {
            Ok(axum::Json(v)) => Ok(Self(v)),
            Err(JsonRejection::MissingJsonContentType(_)) => Err(ApiError::bad_request(
                "content-type must be application/json",
            )),
            Err(_) => Err(ApiError::bad_request("invalid json body")),
        }
    }
}

/// Query parameters with generic error response.
pub struct ApiQuery<T>(pub T);

impl<S: Send + Sync, T: serde::de::DeserializeOwned> FromRequestParts<S> for ApiQuery<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match axum::extract::Query::<T>::from_request_parts(parts, state).await {
            Ok(axum::extract::Query(v)) => Ok(Self(v)),
            Err(_) => Err(ApiError::bad_request("invalid query parameters")),
        }
    }
}

/// Response of `GET /health`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct Health {
    /// Always `ok` when the master responds.
    pub status: String,
    /// Master ID.
    pub master_id: String,
}

/// Zone.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ZoneView {
    /// Zone ID.
    pub zone_id: String,
    /// Zone dry run.
    pub dry_run: bool,
    /// Expiry of the dry run (Unix ms).
    pub dry_run_until: Option<i64>,
    /// Creation time (Unix ms).
    pub created_at: i64,
    /// Current decision version.
    pub version: u64,
}

impl From<ZoneRecord> for ZoneView {
    fn from(z: ZoneRecord) -> Self {
        Self {
            zone_id: z.zone_id,
            dry_run: z.dry_run,
            dry_run_until: z.dry_run_until,
            created_at: z.created_at,
            version: z.version,
        }
    }
}

/// Request `POST /zones`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CreateZone {
    /// New zone ID (`[a-z0-9-]{1,64}`).
    pub zone_id: String,
    /// Policy (default policy if omitted).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub policy: Option<serde_json::Value>,
}

/// Body of `POST .../clients/{client}/protect-address`: the address the administrator reviewed.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ConfirmClientAddressRequest {
    /// Current address of the client (IPv4 or IPv6). Must equal the address the server holds,
    /// otherwise the request is refused with 409.
    #[schema(example = "203.0.113.7")]
    pub address: String,
}

/// Result of `POST .../clients/{client}/protect-address`: the counts of the adjustment.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ConfirmClientAddressResponse {
    /// Decisions withdrawn completely.
    pub revoked: u64,
    /// Decisions cut around the address.
    pub cut: u64,
    /// Decisions left unchanged because their revocation or replacement failed; retried later.
    pub decisions_failed: u64,
    /// `admin_wide` blocks left unchanged (see the audit `alarm.admin_wide_block_kept`).
    pub kept_admin_wide: u64,
}

/// Optional body of `POST .../clients/{client}/approve`. An empty body approves with the
/// zone's default starting trust.
#[derive(Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct ApproveClientRequest {
    /// Starting trust: a number greater than 0 and at most the zone's `max_trust`.
    /// Replaces the current trust. Requires the `admin` role; `operator` gets 403.
    #[serde(default)]
    #[schema(value_type = Option<f64>, example = 0.5)]
    pub trust: Option<serde_json::Value>,
    /// Address the approver reviewed. If the client's current address differs, the client stays
    /// pending and the request is refused with 409. Without it, the current address is confirmed.
    #[serde(default)]
    #[schema(example = "203.0.113.7")]
    pub expected_address: Option<String>,
}

/// Request of the dry-run endpoints.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DryRunRequest {
    /// Switch on or off.
    pub enabled: bool,
    /// Expiry time when switching on (Unix ms, in the future).
    #[serde(default)]
    pub until_ms: Option<i64>,
}

/// Client or bouncer.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ClientView {
    /// ID.
    pub client_id: String,
    /// `client` or `bouncer`.
    pub kind: String,
    /// `pending`, `active` or `suspended`.
    pub status: String,
    /// Trust value.
    pub trust: f64,
    /// Dry run of the client.
    pub dry_run: bool,
    /// Expiry of the client dry run (Unix ms).
    pub dry_run_until: Option<i64>,
    /// Enrollment time (Unix ms).
    pub enrolled_at: i64,
    /// Last seen (Unix ms).
    pub last_seen: Option<i64>,
    /// Last seen address (only from role `operator`).
    pub last_addr: Option<String>,
    /// An address alarm is open for the current address: it changed and active blocks cover it
    /// (only from role `operator`). Confirm with `protect-address`.
    pub address_alarm_open: bool,
    /// Address the client is confirmed with, if any (only from role `operator`). It protects
    /// existing blocks while the client is at it.
    pub confirmed_address: Option<String>,
    /// Active block decisions that cover the address of an open address alarm (only from role
    /// `operator`, and only if the alarm is open).
    pub covering_blocks: Option<u32>,
    /// Latest report of the client's enforcer, from its heartbeat: counters, state and the most
    /// recent cases (only from role `operator`; absent for viewers).
    pub enforcer_report: Option<EnforcerReportView>,
    /// The enforcer did not answer the client's last heartbeat (only from role `operator`).
    pub enforcer_unreachable: Option<bool>,
}

impl ClientView {
    pub(crate) fn new(c: ClientRecord, with_addr: bool) -> Self {
        Self {
            client_id: c.client_id,
            kind: match c.kind {
                ClientKind::Client => "client",
                ClientKind::Bouncer => "bouncer",
            }
            .into(),
            status: match c.status {
                ClientStatus::Pending => "pending",
                ClientStatus::Active => "active",
                ClientStatus::Suspended => "suspended",
            }
            .into(),
            trust: c.trust,
            dry_run: c.dry_run,
            dry_run_until: c.dry_run_until,
            enrolled_at: c.enrolled_at,
            last_seen: c.last_seen,
            last_addr: if with_addr { c.last_addr } else { None },
            address_alarm_open: false,
            confirmed_address: None,
            covering_blocks: None,
            enforcer_report: None,
            enforcer_unreachable: None,
        }
    }
}

/// Latest enforcer report of a client, as the master stores it (from the heartbeat).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct EnforcerReportView {
    /// Time of the report on the client (Unix ms).
    pub report_time_ms: i64,
    /// Time the master received the report (Unix ms).
    pub received_at_ms: i64,
    /// Counters of the enforcer.
    pub counters: EnforcerCountersView,
    /// State of the enforcer.
    pub state: EnforcerStateView,
    /// Most recent cases, oldest first (at most 20).
    pub cases: Vec<EnforcerCaseView>,
}

/// Counters of the enforcer. Cumulative unless the name says "current" or "set".
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct EnforcerCountersView {
    /// Local immediate blocks set (cumulative).
    pub immediate_blocked: u64,
    /// Rejected immediate blocks, invalid or too broad (cumulative).
    pub immediate_rejected_invalid: u64,
    /// Rejected immediate blocks, address protected (cumulative).
    pub immediate_rejected_protected: u64,
    /// Rejected immediate blocks, rate or count limit (cumulative).
    pub immediate_rejected_limit: u64,
    /// Dry run: would-block decisions (cumulative).
    pub would_block_total: u64,
    /// Dry run: would-reject decisions (cumulative).
    pub would_reject_total: u64,
    /// Rejected signed messages from the master (cumulative).
    pub forwards_rejected: u64,
    /// Invalid entries discarded from signed lists (cumulative).
    pub discarded_entries: u64,
    /// Decisions evicted by the receiver because of its limit (cumulative).
    pub receiver_evicted: u64,
    /// Failed backend reconciliations (cumulative).
    pub sync_errors: u64,
    /// Peers rejected by the local IPC (cumulative).
    pub peers_rejected: u64,
    /// Dry run: entries that would be blocked now (current).
    pub would_block_current: u64,
    /// Entries cut out at the last reconciliation (current).
    pub cut_entries: u64,
    /// Entries rejected at the last reconciliation, sub-prefix budget (current).
    pub rejected_entries: u64,
    /// Entries rejected at the last reconciliation, limit for broad blocks (current).
    pub rejected_wide_blocks: u64,
    /// Entries evicted at the last reconciliation because of the set limit (current).
    pub evicted_set_entries: u64,
    /// Entries in the firewall set after the last reconciliation (current).
    pub set_entries: u64,
}

/// State of the enforcer.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct EnforcerStateView {
    /// Firewall backend, for example `nftables`.
    pub backend: String,
    /// Dry run is in effect (from any source).
    pub dry_run_active: bool,
    /// Version of the blocklist (0 = none).
    pub list_version: u64,
    /// The last valid state is enforced after a dry run.
    pub fallback_active: bool,
    /// The signed list has expired.
    pub list_expired: bool,
}

/// One recent case of the enforcer.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct EnforcerCaseView {
    /// `cut`, `rejected_budget`, `rejected_wide_limit`, `immediate_rejected_protected`,
    /// `immediate_rejected_limit` or `would_block`.
    pub kind: String,
    /// Target prefix (CIDR).
    pub target: String,
    /// Decision ID (hex), absent for local immediate blocks.
    pub decision_id: Option<String>,
    /// Time of the case on the client (Unix ms).
    pub time_ms: i64,
}

impl EnforcerReportView {
    /// View of a validated report received at `received_at_ms`.
    pub(crate) fn from_proto(
        r: &swarmblock_proto::v1::EnforcerReport,
        received_at_ms: i64,
    ) -> Self {
        // Validated reports carry both sections; the defaults only guard against a missing one.
        let (default_counters, default_state) = (Default::default(), Default::default());
        let c = r.counters.as_ref().unwrap_or(&default_counters);
        let st = r.state.as_ref().unwrap_or(&default_state);
        Self {
            report_time_ms: r.report_time_ms,
            received_at_ms,
            counters: EnforcerCountersView {
                immediate_blocked: c.immediate_blocked,
                immediate_rejected_invalid: c.immediate_rejected_invalid,
                immediate_rejected_protected: c.immediate_rejected_protected,
                immediate_rejected_limit: c.immediate_rejected_limit,
                would_block_total: c.would_block_total,
                would_reject_total: c.would_reject_total,
                forwards_rejected: c.forwards_rejected,
                discarded_entries: c.discarded_entries,
                receiver_evicted: c.receiver_evicted,
                sync_errors: c.sync_errors,
                peers_rejected: c.peers_rejected,
                would_block_current: c.would_block_current,
                cut_entries: c.cut_entries,
                rejected_entries: c.rejected_entries,
                rejected_wide_blocks: c.rejected_wide_blocks,
                evicted_set_entries: c.evicted_set_entries,
                set_entries: c.set_entries,
            },
            state: EnforcerStateView {
                backend: st.backend.clone(),
                dry_run_active: st.dry_run_active,
                list_version: st.list_version,
                fallback_active: st.fallback_active,
                list_expired: st.list_expired,
            },
            cases: r
                .cases
                .iter()
                .filter_map(|c| {
                    let kind = match swarmblock_proto::v1::CaseKind::try_from(c.kind).ok()? {
                        swarmblock_proto::v1::CaseKind::Unspecified => return None,
                        swarmblock_proto::v1::CaseKind::Cut => "cut",
                        swarmblock_proto::v1::CaseKind::RejectedBudget => "rejected_budget",
                        swarmblock_proto::v1::CaseKind::RejectedWideLimit => "rejected_wide_limit",
                        swarmblock_proto::v1::CaseKind::ImmediateRejectedProtected => {
                            "immediate_rejected_protected"
                        }
                        swarmblock_proto::v1::CaseKind::ImmediateRejectedLimit => {
                            "immediate_rejected_limit"
                        }
                        swarmblock_proto::v1::CaseKind::WouldBlock => "would_block",
                    };
                    let target = crate::enforcer_report::prefix_net(c.target.as_ref()?)?;
                    Some(EnforcerCaseView {
                        kind: kind.into(),
                        target: target.to_string(),
                        decision_id: (!c.decision_id.is_empty())
                            .then(|| crate::util::hex(&c.decision_id)),
                        time_ms: c.time_ms,
                    })
                })
                .collect(),
        }
    }
}

/// Request `POST /zones/{zone}/enrollment-tokens`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct EnrollmentTokenRequest {
    /// `client` or `bouncer`.
    pub kind: String,
    /// Validity in seconds (at most 7 days).
    pub ttl_secs: u64,
}

/// Response with a token (the plaintext is contained only in this response).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct EnrollmentTokenResponse {
    /// The enrollment token.
    pub token: String,
    /// Expiry time (Unix ms).
    pub expires_at_ms: i64,
}

/// Decision.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DecisionView {
    /// Decision ID (hex, 16 bytes).
    pub decision_id: String,
    /// Zone version.
    pub version: u64,
    /// Target (`ip/prefix length`).
    pub target: String,
    /// `block`, `allow` or `observe`.
    pub action: String,
    /// `local`, `peer`, `community` or `manual`.
    pub source: String,
    /// `none` or `admin_wide`.
    pub override_class: String,
    /// Score.
    pub score: f32,
    /// Confidence.
    pub confidence: f32,
    /// Involved scenarios.
    pub scenarios: Vec<String>,
    /// Created (Unix ms).
    pub created_at_ms: i64,
    /// Expiry (Unix ms).
    pub expires_at_ms: i64,
    /// Backoff level.
    pub strike: u32,
    /// Audit entry (for manual decisions).
    pub audit_id: String,
    /// Origin master.
    pub origin_master_id: String,
    /// `false` for observed (`receive_mode = observe`) peer decisions: they are
    /// never enforced or distributed.
    pub enforced: bool,
}

impl From<swarmblock_proto::v1::DecisionBody> for DecisionView {
    fn from(d: swarmblock_proto::v1::DecisionBody) -> Self {
        use swarmblock_proto::v1::{Action, DecisionSource, OverrideClass};
        let target = d
            .target
            .as_ref()
            .and_then(|t| swarmblock_core::blocklist::ip_prefix_to_net(t).ok())
            .map_or_else(String::new, |n| n.to_string());
        Self {
            decision_id: hex(&d.decision_id),
            version: d.version,
            target,
            action: match Action::try_from(d.action) {
                Ok(Action::Block) => "block",
                Ok(Action::Allow) => "allow",
                Ok(Action::Observe) => "observe",
                _ => "unspecified",
            }
            .into(),
            source: match DecisionSource::try_from(d.source) {
                Ok(DecisionSource::Local) => "local",
                Ok(DecisionSource::Peer) => "peer",
                Ok(DecisionSource::Community) => "community",
                Ok(DecisionSource::Manual) => "manual",
                _ => "unspecified",
            }
            .into(),
            override_class: match OverrideClass::try_from(d.override_class) {
                Ok(OverrideClass::AdminWide) => "admin_wide",
                _ => "none",
            }
            .into(),
            score: d.score,
            confidence: d.confidence,
            scenarios: d.scenarios,
            created_at_ms: d.created_at_ms,
            expires_at_ms: d.expires_at_ms,
            strike: d.strike,
            audit_id: d.audit_id,
            origin_master_id: d.origin_master_id,
            enforced: true,
        }
    }
}

/// Filter and paging for `GET /zones/{zone}/decisions`.
#[derive(Debug, Deserialize, IntoParams)]
pub struct DecisionQuery {
    /// Only `block`, `allow` or `observe`.
    pub action: Option<String>,
    /// Only `local`, `peer`, `community` or `manual`.
    pub source: Option<String>,
    /// Only decisions that contain this network (CIDR or address) or lie within it.
    pub target: Option<String>,
    /// Only enforced (`true`) or only observed (`false`) decisions.
    pub enforced: Option<bool>,
    /// Only decisions with a higher version (cursor from `next_after_version`).
    pub after_version: Option<u64>,
    /// Page size (default 100, at most 1000).
    pub limit: Option<usize>,
}

/// Page of decisions (ascending by version).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DecisionPage {
    /// Decisions of the page.
    pub decisions: Vec<DecisionView>,
    /// Cursor for the next page, if there are more.
    pub next_after_version: Option<u64>,
}

/// Request for manual blocks and allows.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ManualDecisionRequest {
    /// Address or CIDR network.
    pub target: String,
    /// Validity in seconds (required).
    pub ttl_secs: u64,
    /// Reason (required for broad blocks).
    #[serde(default)]
    pub reason: String,
}

/// Response to `POST .../decisions/block`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct BlockResponse {
    /// Created decisions (several if protected ranges were carved out).
    pub decisions: Vec<DecisionView>,
    /// Carved-out (protected) ranges.
    pub cut_out: Vec<String>,
    /// Audit entry.
    pub audit_id: i64,
}

/// Response to `PUT /allowlist` (global and zonal): the new allowlist and the number of
/// existing block decisions adjusted as a result.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AllowlistChangeBody {
    /// Entries.
    pub entries: Vec<String>,
    /// Withdrawn decisions (completely protected, too many parts, or peer source).
    pub decisions_revoked: u64,
    /// Decisions replaced by subnetworks.
    pub decisions_cut: u64,
    /// Existing decisions left unchanged because their revocation could not be persisted or
    /// their replacement could not be stored (see audit `allowlist.adjust_decision_failed`).
    pub decisions_failed: u64,
}

/// A known service with its state (`GET /known-services`).
#[derive(Debug, Serialize, ToSchema)]
pub struct KnownServiceView {
    /// Name from the configuration.
    pub name: String,
    /// `global` (allowlist of all zones) or `community`.
    pub scope: String,
    /// Entries in force (0 before the first adoption).
    pub entries: u64,
    /// Time of the adoption of the entries in force (milliseconds since the epoch).
    pub adopted_at: Option<i64>,
    /// Time of the last download that succeeded.
    pub last_success_at: Option<i64>,
    /// Reason of the last failure (download, check or refused adoption).
    pub last_error: Option<String>,
    /// Time of the last failure.
    pub last_error_at: Option<i64>,
    /// Downloaded state waiting for confirmation.
    pub pending: Option<KnownServicePending>,
}

/// Downloaded state of a known service that waits for confirmation, with its difference to the
/// entries in force.
#[derive(Debug, Serialize, ToSchema)]
pub struct KnownServicePending {
    /// Fingerprint (BLAKE3, hex) of the pending state. The confirmation must send it back.
    pub hash: String,
    /// Time the pending state was downloaded.
    pub found_at: Option<i64>,
    /// Entries of the pending state.
    pub entries: u64,
    /// Entries that the pending state adds.
    pub added_count: u64,
    /// Entries that the pending state removes.
    pub removed_count: u64,
    /// All added entries (bounded by the signed list limit).
    pub added: Vec<String>,
    /// All removed entries.
    pub removed: Vec<String>,
    /// Covered IPv4 addresses of the entries in force.
    pub ipv4_before: u64,
    /// Covered IPv4 addresses of the pending state.
    pub ipv4_after: u64,
}

/// Body of `POST /known-services/{name}/confirm`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct KnownServiceConfirm {
    /// Fingerprint of the pending state that was reviewed (`pending.hash`).
    pub hash: String,
}

/// Response to `POST .../decisions/allow`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AllowResponse {
    /// The allow decision.
    pub decision: DecisionView,
    /// IDs (hex) of the removed blocks that are completely covered.
    pub removed_blocks: Vec<String>,
    /// Audit entry.
    pub audit_id: i64,
}

/// Allowlist (IP addresses or CIDR networks).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AllowlistBody {
    /// Entries.
    pub entries: Vec<String>,
    /// Reason (request only; required for entries broader than /24 or /64,
    /// which only `admin` may set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Parameters for `GET /zones/{zone}/stats`.
#[derive(Debug, Deserialize, IntoParams)]
pub struct StatsQuery {
    /// Period of the signal counters in seconds (default and maximum 86400).
    pub since_secs: Option<u64>,
}

/// Number of clients per status.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ClientCounts {
    /// Waiting for approval.
    pub pending: u32,
    /// Approved.
    pub active: u32,
    /// Blocked.
    pub suspended: u32,
}

/// Number of active decisions.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DecisionCounts {
    /// All active decisions.
    pub total: u32,
    /// Of which blocks.
    pub block: u32,
    /// Of which allows.
    pub allow: u32,
    /// Of which broad admin blocks.
    pub admin_wide: u32,
}

/// Entry of the top list.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct TopTarget {
    /// Target.
    pub target: String,
    /// Score.
    pub score: f32,
    /// Expiry (Unix ms).
    pub expires_at_ms: i64,
    /// Scenarios.
    pub scenarios: Vec<String>,
}

/// Signal counter.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct SignalCount {
    /// Client.
    pub client_id: String,
    /// Scenario.
    pub scenario: String,
    /// Number of accepted signals in the period.
    pub count: u64,
}

/// Statistics of a zone.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct StatsView {
    /// Zone.
    pub zone_id: String,
    /// Created (Unix ms).
    pub generated_at_ms: i64,
    /// Start of the signal counter period (Unix ms, exact to the bucket).
    pub since_ms: i64,
    /// Clients per status.
    pub clients: ClientCounts,
    /// Active decisions.
    pub decisions: DecisionCounts,
    /// Top targets of active blocks by score (empty for `viewer`: counters only).
    pub top_targets: Vec<TopTarget>,
    /// Accepted signals per client and scenario (in memory, 10-minute buckets, at most
    /// 24 hours; lost on restart).
    pub signals: Vec<SignalCount>,
    /// Sum of the signals.
    pub signals_total: u64,
}

/// Audit entry.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AuditView {
    /// ID.
    pub id: i64,
    /// Time (Unix ms).
    pub at: i64,
    /// Actor (token name, `cli`, `system`).
    pub actor: String,
    /// Action.
    pub action: String,
    /// Affected object.
    pub target: Option<String>,
    /// Details.
    #[schema(value_type = Object)]
    pub details: serde_json::Value,
}

/// Parameters for `DELETE /peers/{id}`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct RemovePeerQuery {
    /// Do not block the key (provisional disconnect; a new import is possible afterwards).
    #[serde(default)]
    pub keep_key: bool,
}

/// Parameters for `GET /audit`.
#[derive(Debug, Deserialize, IntoParams)]
pub struct AuditQuery {
    /// Count (default 100, at most 500).
    pub limit: Option<u32>,
    /// Only entries with a smaller ID (cursor from `next_before_id`).
    pub before_id: Option<i64>,
    /// Only this action (exact, e.g. `decision.block`).
    pub action: Option<String>,
    /// Only this actor (exact).
    pub actor: Option<String>,
    /// Only entries of this zone (target is the zone or lies below it).
    pub zone: Option<String>,
    /// Only entries from this time on (Unix ms, inclusive).
    pub since: Option<i64>,
    /// Only entries up to this time (Unix ms, inclusive).
    pub until: Option<i64>,
}

/// Page of the audit log (newest first).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AuditPage {
    /// Entries.
    pub events: Vec<AuditView>,
    /// Cursor for the next page.
    pub next_before_id: Option<i64>,
}

/// API token (without secret).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ApiTokenView {
    /// Token ID.
    pub token_id: String,
    /// Name.
    pub name: String,
    /// `viewer`, `operator` or `admin`.
    pub role: String,
    /// `master` or `zone:<id>`.
    pub scope: String,
    /// Expiry (Unix ms).
    pub expires_at: i64,
    /// Created (Unix ms).
    pub created_at: i64,
    /// Last used (Unix ms).
    pub last_used_at: Option<i64>,
    /// Revoked (Unix ms).
    pub revoked_at: Option<i64>,
}

impl From<ApiTokenRecord> for ApiTokenView {
    fn from(t: ApiTokenRecord) -> Self {
        Self {
            token_id: t.token_id,
            name: t.name,
            role: t.role.as_str().into(),
            scope: t.scope.to_text(),
            expires_at: t.expires_at,
            created_at: t.created_at,
            last_used_at: t.last_used_at,
            revoked_at: t.revoked_at,
        }
    }
}

/// Request `POST /api-tokens`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CreateApiToken {
    /// Name (`[a-z0-9][a-z0-9._-]{0,63}`, audit actor).
    pub name: String,
    /// `viewer`, `operator` or `admin`.
    pub role: String,
    /// `master` or `zone:<id>`.
    pub scope: String,
    /// Validity in seconds (at most 365 days).
    pub ttl_secs: u64,
}

/// Response to `POST /api-tokens` (the plaintext is contained only here).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CreatedApiToken {
    /// The token plaintext.
    pub token: String,
    /// Metadata.
    pub info: ApiTokenView,
}

/// Peer (master-to-master connection, 6.4). The pinned data (CA, public key)
/// appear only as fingerprints for out-of-band comparison.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PeerView {
    /// Peer ID (= master ID of the peer).
    pub peer_id: String,
    /// `host:port` of the peer listener.
    pub endpoint: String,
    /// Expected TLS server name.
    pub tls_server_name: String,
    /// Operator ID.
    pub operator_id: Option<String>,
    /// Voluntary canary subset (only `downstream_submaster`, 5.8).
    #[serde(default)]
    pub canary: bool,
    /// `peer`, `upstream_community` or `downstream_submaster`.
    pub role: String,
    /// `untrusted`, `observer`, `trusted` or `core`.
    pub trust_level: String,
    /// Dynamic trust value.
    pub trust_score: f64,
    /// Send to the peer.
    pub send_enabled: bool,
    /// `apply`, `observe` or `none`.
    pub receive_mode: String,
    /// Acceptance policy.
    #[schema(value_type = Object)]
    pub accept_policy: serde_json::Value,
    /// Forwarding policy.
    #[schema(value_type = Object)]
    pub forward_policy: serde_json::Value,
    /// Rate limits.
    #[schema(value_type = Object)]
    pub rate_limits: serde_json::Value,
    /// Enabled.
    pub enabled: bool,
    /// Import time (Unix ms).
    pub created_at: i64,
    /// BLAKE3 fingerprint of the pinned CA (hex) for out-of-band comparison.
    pub ca_fingerprint: String,
    /// Key ID of the pinned hybrid public key (hex) for out-of-band comparison.
    pub key_id: String,
    /// Fingerprint of the leaf certificate from the offer (hex; informational).
    pub cert_fingerprint: Option<String>,
    /// Is a session currently active?
    pub connected: bool,
    /// Last outgoing sequence number assigned.
    pub out_seq: u64,
    /// Highest incoming sequence number seen.
    pub in_seq: u64,
    /// Evaluated incoming decisions since start, by result (`applied`,
    /// `observed`, `pending`, `duplicate` or rejection reason).
    pub decision_results: std::collections::BTreeMap<String, u64>,
    /// Active decisions enforced from this peer.
    pub active_applied: u64,
    /// Active, only observed decisions of this peer.
    pub active_observed: u64,
    /// Configuration hints, e.g. `receive_mode = apply` without `operator_id`
    /// (the peer counts as its own vote in the quorum).
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl PeerView {
    /// View of a peer including runtime information.
    #[must_use]
    pub fn new(
        p: &PeerRecord,
        connected: bool,
        seq: PeerSeq,
        stats: &crate::peer::PeerStats,
        active: (u64, u64),
    ) -> Self {
        let json = |t: &str| serde_json::from_str(t).unwrap_or(serde_json::Value::Null);
        Self {
            peer_id: p.peer_id.clone(),
            endpoint: p.endpoint.clone(),
            tls_server_name: p.tls_server_name.clone(),
            operator_id: p.operator_id.clone(),
            canary: p.canary,
            role: p.role.as_str().into(),
            trust_level: p.trust_level.as_str().into(),
            trust_score: p.trust_score,
            send_enabled: p.send_enabled,
            receive_mode: p.receive_mode.as_str().into(),
            accept_policy: json(&p.accept_policy_json),
            forward_policy: json(&p.forward_policy_json),
            rate_limits: json(&p.rate_limits_json),
            enabled: p.enabled,
            created_at: p.created_at,
            ca_fingerprint: hex(&swarmblock_core::channel_binding::cert_fingerprint(
                &p.ca_cert_der,
            )),
            key_id: hex(&p.key_id),
            cert_fingerprint: p.cert_fingerprint.as_ref().map(|f| hex(f)),
            connected,
            out_seq: seq.out_seq,
            in_seq: seq.in_seq,
            decision_results: stats
                .decisions
                .iter()
                .map(|(k, v)| ((*k).to_owned(), *v))
                .collect(),
            active_applied: active.0,
            active_observed: active.1,
            warnings: crate::peer::apply_without_operator(p)
                .map(str::to_owned)
                .into_iter()
                .collect(),
        }
    }
}

/// Request `POST /peers`: imports a peer offer (`swarmblock-master peer export`).
/// Settings that are not given are restrictive: role `peer`, `untrusted`,
/// no sending, receive `none`; `enabled` defaults to `true`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ImportPeerRequest {
    /// The peer offer (base64 JSON or JSON); public, not secret.
    pub offer: String,
    /// Role.
    #[serde(default)]
    pub role: Option<String>,
    /// Trust level.
    #[serde(default)]
    pub trust_level: Option<String>,
    /// Trust value.
    #[serde(default)]
    pub trust_score: Option<f64>,
    /// Send to the peer.
    #[serde(default)]
    pub send_enabled: Option<bool>,
    /// Receive mode.
    #[serde(default)]
    pub receive_mode: Option<String>,
    /// Operator ID.
    #[serde(default)]
    pub operator_id: Option<String>,
    /// Canary subset (only `downstream_submaster`).
    #[serde(default)]
    pub canary: Option<bool>,
    /// Acceptance policy (JSON object).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub accept_policy: Option<serde_json::Value>,
    /// Forwarding policy (JSON object).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub forward_policy: Option<serde_json::Value>,
    /// Rate limits (JSON object).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub rate_limits: Option<serde_json::Value>,
    /// Enabled.
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// Request `PUT /peers/{id}`: only the given fields are changed. An empty
/// `operator_id` deletes the operator ID.
#[derive(Debug, Default, Serialize, Deserialize, ToSchema)]
pub struct UpdatePeerRequest {
    /// New endpoint `host:port`.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// New TLS server name.
    #[serde(default)]
    pub tls_server_name: Option<String>,
    /// Operator ID.
    #[serde(default)]
    pub operator_id: Option<String>,
    /// Canary subset (only `downstream_submaster`).
    #[serde(default)]
    pub canary: Option<bool>,
    /// Role.
    #[serde(default)]
    pub role: Option<String>,
    /// Trust level.
    #[serde(default)]
    pub trust_level: Option<String>,
    /// Trust value.
    #[serde(default)]
    pub trust_score: Option<f64>,
    /// Send.
    #[serde(default)]
    pub send_enabled: Option<bool>,
    /// Receive mode.
    #[serde(default)]
    pub receive_mode: Option<String>,
    /// Acceptance policy.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub accept_policy: Option<serde_json::Value>,
    /// Forwarding policy.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub forward_policy: Option<serde_json::Value>,
    /// Rate limits.
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub rate_limits: Option<serde_json::Value>,
}

/// Request `POST /peers/{id}/dispute`: dispute against a community decision
/// (counter-evidence, 5.8); the peer must have the role `upstream_community`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DisputeRequest {
    /// Affected IP or CIDR network (must lie within the target of the community decision).
    pub target: String,
    /// `decision_id` of the community decision (hex, 16 bytes).
    pub community_decision_id: String,
    /// Reason (at most 256 characters).
    #[serde(default)]
    pub reason: Option<String>,
}

/// Request for `POST /community/decisions/{id}/withdraw`: admin withdrawal of a
/// community decision (without trust penalties for the contributors).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CommunityWithdrawRequest {
    /// Reason recorded in the audit log (at most 256 characters).
    #[serde(default)]
    pub reason: Option<String>,
}

/// Open community candidate (no quorum yet).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CommunityCandidateView {
    /// Target.
    pub target: String,
    /// Number of independent votes.
    pub voters: usize,
    /// Sum of the weighted votes.
    pub weight: f64,
}

/// A dispute about a community decision.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CommunityDisputeView {
    /// Operator of the dispute.
    pub operator_id: String,
    /// Direct sender.
    pub peer_id: String,
    /// Time (Unix ms).
    pub at: i64,
    /// Reason.
    pub reason: String,
    /// Weight of the vote.
    pub weight: f64,
    /// Penalized with a trust deduction for a false dispute.
    pub penalized: bool,
    /// Automatic dispute (local hit of the sender): hint only, does not count.
    #[serde(default)]
    pub automatic: bool,
}

/// Community decision (canary, distributed or withdrawn).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CommunityDecisionView {
    /// `decision_id` of the canary version (hex).
    pub observe_id: String,
    /// `decision_id` of the promoted version (hex).
    pub block_id: String,
    /// Target.
    pub target: String,
    /// `canary`, `distributed` or `withdrawn`.
    pub state: String,
    /// Creation (Unix ms).
    pub created_at: i64,
    /// End of the observation period (Unix ms).
    pub canary_until: i64,
    /// Promotion (Unix ms).
    pub promoted_at: Option<i64>,
    /// Expiry (Unix ms).
    pub expires_at: i64,
    /// Score.
    pub score: f32,
    /// Confidence.
    pub confidence: f32,
    /// Scenarios.
    pub scenarios: Vec<String>,
    /// `operator_id`s of the participating votes.
    pub contributors: Vec<String>,
    /// First dispute (Unix ms).
    pub disputed_at: Option<i64>,
    /// Distribution paused until (Unix ms; 0 = not paused).
    pub paused_until: i64,
    /// Late independent confirmation after a dispute (Unix ms).
    pub confirmed_at: Option<i64>,
    /// Withdrawn (Unix ms).
    pub withdrawn_at: Option<i64>,
    /// Reason for the withdrawal.
    pub withdrawn_reason: Option<String>,
    /// Disputes.
    pub disputes: Vec<CommunityDisputeView>,
    /// Number of late confirmations.
    pub confirmations: usize,
    /// Confirmed, but marked by a manual dispute quorum: admin review required.
    #[serde(default)]
    pub review_needed: bool,
}

/// Response to `GET /community`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CommunityStatusView {
    /// Is the role `community` active?
    pub enabled: bool,
    /// Open candidates.
    pub candidates: Vec<CommunityCandidateView>,
    /// Community decisions (newest first).
    pub decisions: Vec<CommunityDecisionView>,
}

impl From<crate::peer::CommunityStatus> for CommunityStatusView {
    fn from(s: crate::peer::CommunityStatus) -> Self {
        Self {
            enabled: s.enabled,
            candidates: s
                .candidates
                .into_iter()
                .map(|c| CommunityCandidateView {
                    target: c.target,
                    voters: c.voters,
                    weight: c.weight,
                })
                .collect(),
            decisions: s
                .decisions
                .into_iter()
                .map(|d| CommunityDecisionView {
                    observe_id: hex(&d.record.observe_id),
                    block_id: hex(&d.record.block_id),
                    target: d.record.target,
                    state: d.record.state.as_str().into(),
                    created_at: d.record.created_at,
                    canary_until: d.record.canary_until,
                    promoted_at: d.record.promoted_at,
                    expires_at: d.record.expires_at,
                    score: d.record.score,
                    confidence: d.record.confidence,
                    scenarios: d.record.scenarios,
                    contributors: d.record.contributors,
                    disputed_at: d.record.disputed_at,
                    paused_until: d.record.paused_until,
                    confirmed_at: d.record.confirmed_at,
                    withdrawn_at: d.record.withdrawn_at,
                    withdrawn_reason: d.record.withdrawn_reason,
                    disputes: d
                        .disputes
                        .into_iter()
                        .map(|e| CommunityDisputeView {
                            operator_id: e.operator_id,
                            peer_id: e.peer_id,
                            at: e.at,
                            reason: e.reason,
                            weight: e.weight,
                            penalized: e.penalized,
                            automatic: e.automatic,
                        })
                        .collect(),
                    confirmations: d.confirmations,
                    review_needed: d.record.review_needed,
                })
                .collect(),
        }
    }
}

/// Response to `POST /peers/{id}/withdraw`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct WithdrawResponse {
    /// Number of withdrawn decisions.
    pub withdrawn: usize,
}

/// Request `PUT /peers/{id}/enabled`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PeerEnabledRequest {
    /// Enable or disable (disabling ends running streams).
    pub enabled: bool,
}

/// Login credentials (`POST /session/login`).
#[derive(Deserialize, ToSchema)]
pub struct LoginRequest {
    /// User name.
    pub name: String,
    /// Password.
    pub password: String,
    /// TOTP code (6 digits).
    pub totp_code: String,
}

/// The authenticated caller (`GET /me`, response of `POST /session/login`).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct Me {
    /// `token` or `session`.
    pub kind: String,
    /// Token or user name.
    pub name: String,
    /// `viewer`, `operator` or `admin`.
    pub role: String,
    /// `master` or `zone:<id>`.
    pub scope: String,
    /// Expiry of the token or (absolute) of the session (Unix ms).
    pub expires_at: i64,
    /// Inactivity timeout of the session in seconds (sessions only).
    pub idle_timeout_secs: Option<i64>,
    /// CSRF token for write requests (sessions only): header `X-CSRF-Token`.
    pub csrf_token: Option<String>,
}

/// Effective master dry run (`GET /master/dry-run`).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MasterDryRun {
    /// Switched on.
    pub enabled: bool,
    /// Expiry time (Unix ms), if set.
    pub until_ms: Option<i64>,
}

/// Panel user (without secrets).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct UserView {
    /// Name.
    pub name: String,
    /// `viewer`, `operator` or `admin`.
    pub role: String,
    /// `master` or `zone:<id>`.
    pub scope: String,
    /// Blocked.
    pub disabled: bool,
    /// Created (Unix ms).
    pub created_at: i64,
    /// Last login (Unix ms).
    pub last_login: Option<i64>,
}

impl From<UserRecord> for UserView {
    fn from(u: UserRecord) -> Self {
        Self {
            name: u.name,
            role: u.role.as_str().into(),
            scope: u.scope.to_text(),
            disabled: u.disabled,
            created_at: u.created_at,
            last_login: u.last_login,
        }
    }
}

/// Request `POST /users`.
#[derive(Deserialize, ToSchema)]
pub struct CreateUser {
    /// Name (`[a-z0-9._-]{1,64}`).
    pub name: String,
    /// Initial password (at least 12 characters).
    pub password: String,
    /// `viewer`, `operator` or `admin`.
    pub role: String,
    /// `master` or `zone:<id>`.
    pub scope: String,
}

/// Response to `POST /users` (TOTP data is only visible here).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CreatedUser {
    /// The created user.
    pub user: UserView,
    /// `otpauth://` URI for the authenticator app.
    pub totp_uri: String,
    /// TOTP secret in Base32.
    pub totp_secret: String,
}

/// Request `PUT /users/{name}/disabled`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DisabledRequest {
    /// Block (`true`) or unblock (`false`) the user.
    pub disabled: bool,
}
