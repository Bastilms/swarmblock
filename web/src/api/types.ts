// Types of the master admin API (/api/v1), derived from crates/swarmblock-master/src/api/types.rs.

export interface Health { status: string; master_id: string }

export interface ZoneView {
  zone_id: string;
  dry_run: boolean;
  dry_run_until: number | null;
  created_at: number;
  version: number;
}

export interface ClientView {
  client_id: string;
  kind: 'client' | 'bouncer';
  status: 'pending' | 'active' | 'suspended';
  trust: number;
  dry_run: boolean;
  dry_run_until: number | null;
  enrolled_at: number;
  last_seen: number | null;
  last_addr: string | null;
  /** Address alarm open for the current address (role operator only): confirm it. */
  address_alarm_open: boolean;
  /** Address the client is confirmed with, if any (role operator only). */
  confirmed_address: string | null;
  /** Active blocks that cover the address of an open alarm (role operator only). */
  covering_blocks: number | null;
  /** Latest report of the client's enforcer (role operator only; null for viewers). */
  enforcer_report: EnforcerReportView | null;
  /** The enforcer did not answer the last heartbeat (role operator only; null if unknown). */
  enforcer_unreachable: boolean | null;
}

/** Latest enforcer report of a client, as the master stores it. */
export interface EnforcerReportView {
  report_time_ms: number;
  received_at_ms: number;
  counters: EnforcerCountersView;
  state: EnforcerStateView;
  /** Most recent cases, oldest first (at most 20). */
  cases: EnforcerCaseView[];
}

/** Counters of the enforcer; cumulative unless the name says current or set. */
export interface EnforcerCountersView {
  immediate_blocked: number;
  immediate_rejected_invalid: number;
  immediate_rejected_protected: number;
  immediate_rejected_limit: number;
  would_block_total: number;
  would_reject_total: number;
  forwards_rejected: number;
  discarded_entries: number;
  receiver_evicted: number;
  sync_errors: number;
  peers_rejected: number;
  would_block_current: number;
  cut_entries: number;
  rejected_entries: number;
  rejected_wide_blocks: number;
  evicted_set_entries: number;
  set_entries: number;
}

/** State of the enforcer. */
export interface EnforcerStateView {
  backend: string;
  dry_run_active: boolean;
  list_version: number;
  fallback_active: boolean;
  list_expired: boolean;
}

/** One recent case of the enforcer. */
export interface EnforcerCaseView {
  kind: 'cut' | 'rejected_budget' | 'rejected_wide_limit' | 'immediate_rejected_protected' | 'immediate_rejected_limit' | 'would_block';
  /** Target prefix (CIDR). */
  target: string;
  /** Decision ID (hex); null for local immediate blocks. */
  decision_id: string | null;
  time_ms: number;
}

/**
 * Optional body of POST .../clients/{client}/approve. `trust` requires the admin role.
 * `expected_address`: the address the approver saw; a different current address gives 409.
 */
export interface ApproveClientRequest { trust?: number; expected_address?: string }

/** Body of POST .../clients/{client}/protect-address: the address the reviewer saw. */
export interface ConfirmClientAddressRequest { address: string }

/** Result of POST .../clients/{client}/protect-address (adjustment counts). */
export interface ConfirmClientAddressResponse {
  revoked: number;
  cut: number;
  decisions_failed: number;
  kept_admin_wide: number;
}

export interface EnrollmentTokenResponse { token: string; expires_at_ms: number }

export interface DecisionView {
  decision_id: string;
  version: number;
  target: string;
  action: string;
  source: string;
  override_class: string;
  score: number;
  confidence: number;
  scenarios: string[];
  created_at_ms: number;
  expires_at_ms: number;
  strike: number;
  audit_id: string;
  origin_master_id: string;
  enforced: boolean;
}

export interface DecisionPage { decisions: DecisionView[]; next_after_version: number | null }
export interface DecisionFilter { action?: string; source?: string; target?: string; enforced?: boolean }
export interface BlockResponse { decisions: DecisionView[]; cut_out: string[]; audit_id: number }
export interface AllowResponse { decision: DecisionView; removed_blocks: string[]; audit_id: number }
export interface AllowlistBody { entries: string[]; reason?: string; decisions_revoked?: number; decisions_cut?: number }

/** Downloaded state of a known service that waits for confirmation. */
export interface KnownServicePending {
  /** Fingerprint of the pending state; the confirmation sends it back. */
  hash: string;
  found_at: number | null;
  entries: number;
  added_count: number;
  removed_count: number;
  /** All networks that the pending state adds. */
  added: string[];
  /** All networks that the pending state removes. */
  removed: string[];
  /** Covered IPv4 addresses of the entries in force. */
  ipv4_before: number;
  /** Covered IPv4 addresses of the pending state. */
  ipv4_after: number;
}

export interface KnownServiceView {
  name: string;
  /** `global` (all zones) or `community`. */
  scope: string;
  entries: number;
  adopted_at: number | null;
  last_success_at: number | null;
  last_error: string | null;
  last_error_at: number | null;
  pending: KnownServicePending | null;
}

export interface StatsView {
  zone_id: string;
  generated_at_ms: number;
  since_ms: number;
  clients: { pending: number; active: number; suspended: number };
  decisions: { total: number; block: number; allow: number; admin_wide: number };
  top_targets: { target: string; score: number; expires_at_ms: number; scenarios: string[] }[];
  signals: { client_id: string; scenario: string; count: number }[];
  signals_total: number;
}

export interface AuditView {
  id: number;
  at: number;
  actor: string;
  action: string;
  target: string | null;
  details: unknown;
}
export interface AuditPage { events: AuditView[]; next_before_id: number | null }

export interface ApiTokenView {
  token_id: string;
  name: string;
  role: 'viewer' | 'operator' | 'admin';
  scope: string;
  expires_at: number;
  created_at: number;
  last_used_at: number | null;
  revoked_at: number | null;
}
export interface CreateApiToken { name: string; role: string; scope: string; ttl_secs: number }
export interface CreatedApiToken { token: string; info: ApiTokenView }

export interface PeerView {
  peer_id: string;
  endpoint: string;
  tls_server_name: string;
  operator_id: string | null;
  canary: boolean;
  role: string;
  trust_level: string;
  trust_score: number;
  send_enabled: boolean;
  receive_mode: string;
  accept_policy: unknown;
  forward_policy: unknown;
  rate_limits: unknown;
  enabled: boolean;
  created_at: number;
  ca_fingerprint: string;
  key_id: string;
  cert_fingerprint: string | null;
  connected: boolean;
  out_seq: number;
  in_seq: number;
  decision_results: Record<string, number>;
  active_applied: number;
  active_observed: number;
  warnings?: string[];
}

export interface ImportPeerRequest {
  offer: string;
  role?: string;
  trust_level?: string;
  trust_score?: number;
  send_enabled?: boolean;
  receive_mode?: string;
  operator_id?: string;
  canary?: boolean;
  accept_policy?: unknown;
  forward_policy?: unknown;
  rate_limits?: unknown;
  enabled?: boolean;
}

export interface UpdatePeerRequest {
  endpoint?: string;
  tls_server_name?: string;
  operator_id?: string;
  canary?: boolean;
  role?: string;
  trust_level?: string;
  trust_score?: number;
  send_enabled?: boolean;
  receive_mode?: string;
  accept_policy?: unknown;
  forward_policy?: unknown;
  rate_limits?: unknown;
}

/** Body of POST /peers/{id}/dispute (response 204). */
export interface DisputeRequest {
  target: string;
  /** decision_id of the community decision (32 hex characters). */
  community_decision_id: string;
  /** höchstens 256 Zeichen */
  reason?: string;
}

export interface CommunityCandidateView { target: string; voters: number; weight: number }

export interface CommunityDisputeView {
  operator_id: string;
  peer_id: string;
  at: number;
  reason: string;
  weight: number;
  penalized: boolean;
  /** Automatic hint (display only; does not count toward the quorum). */
  automatic?: boolean;
}

export interface CommunityDecisionView {
  observe_id: string;
  block_id: string;
  target: string;
  state: 'canary' | 'distributed' | 'withdrawn';
  created_at: number;
  canary_until: number;
  promoted_at: number | null;
  expires_at: number;
  score: number;
  confidence: number;
  scenarios: string[];
  contributors: string[];
  disputed_at: number | null;
  /** Unix ms; 0 = not paused */
  paused_until: number;
  confirmed_at: number | null;
  withdrawn_at: number | null;
  withdrawn_reason: string | null;
  disputes: CommunityDisputeView[];
  confirmations: number;
  /** Confirmed, but marked by the manual dispute quorum: admin review needed. */
  review_needed?: boolean;
}

/** Response of GET /community. */
export interface CommunityStatusView {
  enabled: boolean;
  candidates: CommunityCandidateView[];
  decisions: CommunityDecisionView[];
}

/** Request body for POST /community/decisions/{id}/withdraw. */
export interface CommunityWithdrawRequest {
  reason?: string;
}

export type ZonePolicy = Record<string, unknown>;

export type Role = 'viewer' | 'operator' | 'admin';

/** Response of GET /me (and login). */
export interface Me {
  kind: 'token' | 'session';
  name: string;
  role: Role;
  /** `master` or `zone:<id>` */
  scope: string;
  expires_at: number;
  idle_timeout_secs: number | null;
  csrf_token: string | null;
}

export interface MasterDryRunStatus { enabled: boolean; until_ms: number | null }

export interface AuditFilter { action?: string; actor?: string; zone?: string; since?: number; until?: number }

export interface UserView {
  name: string;
  role: Role;
  scope: string;
  disabled: boolean;
  created_at: number;
  last_login: number | null;
}
export interface CreateUser { name: string; password: string; role: string; scope: string }
export interface CreatedUser { user: UserView; totp_uri: string; totp_secret: string }

/** Account in lists (GET /access/accounts); the identity is only masked. */
export interface AccessAccountView {
  account_id: string;
  login_identity: string | null;
  trust: number;
  status: 'active' | 'suspended' | 'removed';
  created_at: number;
  removed_at: number | null;
}

export interface AccessKeyView {
  /** Fingerprint (hex, 64 characters). */
  key_id: string;
  registered_at: number;
  grace_until: number;
  revoked_at: number | null;
  connected: boolean;
}

export interface AccountStats {
  accepted: number;
  rejected: Record<string, number>;
  decisions: number;
  last_accepted_at: number | null;
}

/** GET /access/accounts/{id}: account (flat) with keys and counters. */
export interface AccessAccountDetailView extends AccessAccountView {
  keys: AccessKeyView[];
  open_tokens: number;
  stats: AccountStats;
}

export interface CreateAccessAccount { login_identity?: string; approve_banned?: boolean }

/** Response of POST /access/accounts/{id}/tokens (plaintext token only here). */
export interface AccessTokenResponse { token: string; expires_at: number }

export interface JoinRequest {
  token: string;
  send_enabled: boolean;
  receive_mode: 'apply' | 'observe' | 'none';
}

export interface JoinResponse {
  account_id: string;
  access_master_id: string;
  community_master_id: string;
  grace_until_ms: number;
}
