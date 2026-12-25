// Types of the master admin API (/api/v1), derived from crates/swarmblock-master/src/api/types.rs.

export interface Health { status: string; master_id: string }

export interface ZoneView {
  zone_id: string;
  dry_run: boolean;
  dry_run_until_ms: number | null;
  created_at_ms: number;
  version: number;
}

export interface ClientView {
  client_id: string;
  kind: 'client' | 'bouncer';
  status: 'pending' | 'active' | 'suspended';
  trust: number;
  dry_run: boolean;
  dry_run_until_ms: number | null;
  enrolled_at_ms: number;
  last_seen_ms: number | null;
  last_addr: string | null;
  /** Address alarm open for the current address: confirm it. False for viewers. */
  address_alarm_open: boolean;
  /** Address the client is confirmed with, if any (role operator only). */
  confirmed_address: string | null;
  /** Active blocks that cover the address of an open alarm (role operator only; null for viewers). */
  covering_blocks: number | null;
  /** Latest report of the client's enforcer (role operator only; null for viewers). */
  enforcer_report: EnforcerReportView | null;
  /** Version of the scenario package the client has, as the master sends it (role operator only). */
  scenario_version: number | null;
  /** Program version the client reported, e.g. "0.4.0"; null if it reported none (older than 0.4.0). */
  version: string | null;
  /** The enforcer did not answer the last heartbeat (role operator only; null for viewers). */
  enforcer_unreachable: boolean | null;
}

/** Latest report of a client's enforcer, as the master received it (operator and above). */
export interface EnforcerReportView {
  time_ms: number;
  /** When the master received the report (Unix ms). */
  received_at_ms: number;
  backend: string;
  dry_run: boolean;
  dry_sources?: string[];
  list_version: number;
  list_expired?: boolean;
  fallback?: boolean;
  /** Counters by name (cumulative unless the label says current); see COUNTER_LABELS. */
  counters: Record<string, number>;
  /** Most recent cases, oldest first. */
  cases?: EnforcerCaseView[];
}

/** One recent case of the enforcer. */
export interface EnforcerCaseView {
  kind: string;
  /** Target prefix (CIDR). */
  target: string;
  /** Decision ID (hex); absent for local immediate blocks. */
  decision_id?: string;
  time_ms: number;
}

/**
 * Optional body of POST .../clients/{client}/approve. `trust` requires the admin role.
 * `expected_address`: the address the approver saw; a different current address gives 409.
 */
export interface ApproveClientRequest { trust?: number; expected_address?: string }

/** Body of POST .../clients/{client}/protect-address: the address the reviewer saw. */
export interface ConfirmClientAddressRequest { address: string }

/** What a change did to the existing blocks of its zone (approve, protect-address, allowlist). */
export interface AdjustCounts {
  cut: number;
  lifted: number;
  kept: number;
  failed: number;
}

export interface EnrollmentTokenResponse { token: string; expires_at_ms: number }

export interface DecisionView {
  decision_id: string;
  version: number;
  target: string;
  action: string;
  source: string;
  admin_wide: boolean;
  score: number;
  confidence: number;
  scenarios: string[];
  created_at_ms: number;
  expires_at_ms: number;
  strike: number;
  audit_id: number;
  origin: string;
}

export interface DecisionPage { decisions: DecisionView[]; next_after_version: number | null }
export interface DecisionFilter { action?: string; source?: string; target?: string }
/** Response of POST .../decisions/block: the prefixes that are now blocked (protected parts are cut out). */
export interface BlockResponse { blocked: string[] }
/** Body and state of an allowlist: the complete list of entries of a scope. */
export interface AllowlistBody { entries: string[]; reason?: string; adjust?: AdjustCounts }

/** Downloaded state of a known service that waits for confirmation. */
export interface KnownServicePending {
  /** Fingerprint of the pending state; the confirmation sends it back. */
  hash: string;
  found_at_ms: number | null;
  entries: number;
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
  adopted_at_ms: number | null;
  last_success_ms: number | null;
  last_error: string | null;
  last_error_ms: number | null;
  pending: KnownServicePending | null;
}

/** Statistics of a zone; top_targets is for operator and above only (empty for viewers). */
export interface StatsView {
  zone_id: string;
  generated_at_ms: number;
  since_ms: number;
  version: number;
  clients: { pending: number; active: number; suspended: number };
  decisions: { total: number; block: number; allow: number; admin_wide: number };
  top_targets: { target: string; score: number; expires_at_ms: number; scenarios: string[] }[];
  signals: { client_id: string; scenario: string; count: number }[];
  signals_total: number;
}

export interface AuditView {
  id: number;
  at_ms: number;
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
  expires_at_ms: number;
  created_at_ms: number;
  last_used_at_ms: number | null;
  revoked_at_ms: number | null;
}
export interface CreateApiToken { name: string; role: string; scope: string; ttl_secs: number }
export interface CreatedApiToken { token: string; info: ApiTokenView }

/** Scenario package in force. Version 0 means that none was distributed. The TOML source is not returned. */
export interface ScenarioPackageView { version: number; issued_at_ms: number; scenarios: string[] }

/** A signed offer as the other master exports it (wire.Signed; the payload is base64 of the offer JSON). */
export interface SignedOffer { key_id: string; payload: string; ed25519: string; mldsa65: string }

/** What the operator compares before an import: identity and both fingerprints. Nothing is stored. */
export interface PeerPreview {
  master_id: string;
  operator_id: string;
  endpoint: string;
  tls_server_name: string;
  ca_fingerprint: string;
  key_id: string;
}

/** The fingerprints the operator confirmed; the import is refused when they differ from the offer. */
export interface PeerConfirm { ca_fingerprint: string; key_id: string }

/** A policy or rate-limit object; the master checks its fields. */
export type PolicyObject = Record<string, unknown>;

/** A peer as the admin API shows it: no keys, only fingerprints. */
export interface PeerView {
  peer_id: string;
  operator_id: string;
  endpoint: string;
  tls_server_name: string;
  enabled: boolean;
  send_enabled: boolean;
  receive_mode: string;
  role: string;
  canary: boolean;
  trust_score: number;
  trust_level: string;
  accept_policy: PolicyObject | null;
  forward_policy: PolicyObject | null;
  rate_limits: PolicyObject | null;
  in_seq: number;
  out_seq: number;
  created_at_ms: number;
  connected: boolean;
  /** Unix ms of the last exchange; 0 if there was none since the start. */
  last_exchange_ms: number;
  active_applied: number;
  active_observed: number;
  /** Rejections per reason since the start. */
  decision_results: Record<string, number>;
  ca_fingerprint: string;
  key_id: string;
}

/** Body of POST /peers. Policies are JSON objects; an absent field takes the default. */
export interface ImportPeerRequest {
  offer: SignedOffer;
  confirm: PeerConfirm;
  role?: string;
  canary?: boolean;
  enabled?: boolean;
  receive_mode?: string;
  send_enabled?: boolean;
  trust_level?: string;
  trust_score?: number;
  operator_id?: string;
  endpoint?: string;
  tls_server_name?: string;
  accept_policy?: PolicyObject;
  forward_policy?: PolicyObject;
  rate_limits?: PolicyObject;
}

/** Body of PUT /peers/{id}: only the given fields change. */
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
  accept_policy?: PolicyObject;
  forward_policy?: PolicyObject;
  rate_limits?: PolicyObject;
}

export interface CommunityCandidateView { target: string; voters: number; weight: number }

export interface CommunityDisputeView {
  operator_id: string;
  peer_id: string;
  at_ms: number;
  reason: string;
  weight: number;
  penalized: boolean;
  /** Automatic hint (display only; does not count toward the quorum). */
  automatic: boolean;
}

/** Active community decision; withdrawn decisions are not listed. */
export interface CommunityDecisionView {
  /** Wire ID of the canary version; also accepted by the withdraw endpoint. */
  observe_id: string;
  block_id: string;
  target: string;
  state: 'canary' | 'distributed';
  created_at_ms: number;
  canary_until_ms: number;
  /** Unix ms; 0 = not set */
  promoted_at_ms: number;
  expires_at_ms: number;
  score: number;
  confidence: number;
  scenarios: string[];
  contributors: string[];
  /** Unix ms; 0 = not set */
  disputed_at_ms: number;
  /** Unix ms; 0 = not paused */
  paused_until_ms: number;
  /** Unix ms; 0 = not set */
  confirmed_at_ms: number;
  confirmations: number;
  disputes: CommunityDisputeView[];
  /** Confirmed, but marked by the manual dispute quorum: admin review needed. */
  review_needed: boolean;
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
  expires_at_ms: number;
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
  created_at_ms: number;
  last_login_ms: number | null;
}
export interface CreateUser { name: string; password: string; role: string; scope: string }
export interface CreatedUser { user: UserView; totp_uri: string; totp_secret: string }
/** Response of POST /users/{name}/totp-reset: the new secret, shown once. */
export interface TOTPReset { totp_uri: string; totp_secret: string }

/** Account (GET /access/accounts, POST /access/accounts); the identity is only masked. */
export interface AccessAccountView {
  account_id: string;
  /** Masked address, null without identity. */
  login_identity: string | null;
  trust: number;
  status: 'active' | 'suspended' | 'removed';
  created_at_ms: number;
  updated_at_ms: number;
  /** Account without identity: set-identity can add one. */
  identity_hash_legacy: boolean;
}

export interface AccessKeyView {
  /** Fingerprint (hex, 64 characters). */
  key_id: string;
  registered_at_ms: number;
  grace_until_ms: number;
  revoked_at_ms: number | null;
}

export interface AccountStats {
  accepted: number;
  rejected: Record<string, number>;
  decisions: number;
  last_accepted_ms: number;
}

/** GET /access/accounts/{id}: account (flat) with keys and counters. */
export interface AccessAccountDetailView extends AccessAccountView {
  keys: AccessKeyView[];
  stats: AccountStats;
}

export interface CreateAccessAccount { login_identity?: string; approve_banned?: boolean }

/** Response of POST /access/accounts/{id}/tokens (plaintext token only here). */
export interface AccessTokenResponse { token: string; expires_at_ms: number }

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

/** One point series of GET .../series. `points`: null is unknown (before since_ms, or no sample). */
export interface SeriesRow { metric: string; label: string; points: (number | null)[] }

/** Totals of one client over the range (zone series without `client`). */
export interface SeriesClientTotal { client_id: string; accepted: number; rejected: number }

/** Response of GET /zones/{zone}/series and GET /peer-series. */
export interface SeriesView {
  range: '24h' | '7d' | '30d';
  bucket_ms: number;
  from_ms: number;
  to_ms: number;
  since_ms: number;
  series: SeriesRow[];
  /** Only in zone series without `client`, largest accepted first. */
  clients?: SeriesClientTotal[];
}
