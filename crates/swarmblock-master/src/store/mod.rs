//! Persistence layer of the master: traits and shared types.
//! The small implementation (SQLite) lives in [`sqlite`].

use async_trait::async_trait;
use swarmblock_proto::v1::{DecisionBody, IpPrefix};

mod sqlite;

pub use sqlite::{SqliteOptions, SqliteStore};

/// Unix milliseconds.
pub type Millis = i64;

/// Maximum length of IDs (as in `swarmblock_core::pki`).
pub const MAX_ID_LEN: usize = 64;

/// Errors of the persistence layer.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Database error.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    /// Migration error.
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    /// File system error when opening the database.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Input invalid (validation).
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    /// Record not found.
    #[error("not found")]
    NotFound,
    /// Record already exists.
    #[error("already exists")]
    AlreadyExists,
    /// The action would remove the last active user with `admin@master`.
    #[error("operation would remove the last active master admin")]
    LastAdmin,
    /// Token unknown, expired, already used, revoked or wrong zone.
    #[error("token invalid")]
    TokenInvalid,
    /// Stored data cannot be decoded.
    #[error("stored data corrupt: {0}")]
    Corrupt(&'static str),
    /// A configured cap has been reached (e.g. open tokens, keys).
    #[error("limit reached: {0}")]
    LimitReached(&'static str),
    /// The login identity is on the block list and the creation is not approved.
    #[error("login identity is banned")]
    Banned,
}

/// Result of the persistence layer.
pub type Result<T> = std::result::Result<T, StoreError>;

/// Checks an ID against `[a-z0-9-]{1,64}`.
pub fn validate_id(id: &str) -> Result<()> {
    let ok = (1..=MAX_ID_LEN).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(StoreError::InvalidInput("id must match [a-z0-9-]{1,64}"))
    }
}

/// Kind of participant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientKind {
    /// Client daemon.
    Client,
    /// Remote bouncer.
    Bouncer,
}

/// Approval status of a participant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientStatus {
    /// After enrollment, not yet approved.
    Pending,
    /// Approved.
    Active,
    /// Blocked.
    Suspended,
}

/// Result of [`TokenStore::redeem_token`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedeemedToken {
    /// Zone to which the token is bound.
    pub zone_id: String,
    /// Kind of participant.
    pub kind: ClientKind,
}

/// Zone.
#[derive(Debug, Clone, PartialEq)]
pub struct ZoneRecord {
    /// Zone ID.
    pub zone_id: String,
    /// Policy as JSON text.
    pub policy_json: String,
    /// Dry run of the zone.
    pub dry_run: bool,
    /// Expiry of the dry run.
    pub dry_run_until: Option<Millis>,
    /// Creation time.
    pub created_at: Millis,
    /// Current (last assigned) decision version.
    pub version: u64,
}

/// New participant (status is always `pending`).
#[derive(Debug, Clone)]
pub struct NewClient {
    /// Zone.
    pub zone_id: String,
    /// Client/bouncer ID.
    pub client_id: String,
    /// Kind.
    pub kind: ClientKind,
    /// Serialized hybrid public key (`HybridPublicKey::to_bytes`).
    pub hybrid_public_key: Vec<u8>,
    /// Serial number of the issued certificate.
    pub cert_serial: Option<Vec<u8>>,
    /// Enrollment time.
    pub enrolled_at: Millis,
}

/// Stored participant.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientRecord {
    /// Zone.
    pub zone_id: String,
    /// Client/bouncer ID.
    pub client_id: String,
    /// Kind.
    pub kind: ClientKind,
    /// Serialized hybrid public key.
    pub hybrid_public_key: Vec<u8>,
    /// `KeyId` of the public key (32 bytes).
    pub key_id: [u8; 32],
    /// Certificate serial number.
    pub cert_serial: Option<Vec<u8>>,
    /// Serial number of the certificate before the last renewal; valid as a transition
    /// until its expiry.
    pub prev_cert_serial: Option<Vec<u8>>,
    /// Time of the last certificate renewal.
    pub cert_renewed_at: Option<Millis>,
    /// Status.
    pub status: ClientStatus,
    /// Trust value.
    pub trust: f64,
    /// Dry run of the client.
    pub dry_run: bool,
    /// Expiry of the client dry run.
    pub dry_run_until: Option<Millis>,
    /// Enrollment time.
    pub enrolled_at: Millis,
    /// Last seen.
    pub last_seen: Option<Millis>,
    /// Last seen remote address (IP only, normalized).
    pub last_addr: Option<String>,
}

/// Result of [`ClientStore::renew_client_cert`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertRenewal {
    /// Serial number exchanged.
    Renewed,
    /// The last renewal is not yet at least the minimum time ago.
    RateLimited,
    /// Status or current serial number do not match (concurrent change).
    Conflict,
}

/// Kind of an entry on the revocation list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationKind {
    /// Certificate serial number.
    CertSerial,
    /// `KeyId` of a hybrid public key.
    KeyId,
    /// BLAKE3 hash of a token.
    TokenHash,
}

/// Entry on the revocation list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    /// Kind.
    pub kind: RevocationKind,
    /// Value (serial number, key ID or token hash).
    pub value: Vec<u8>,
    /// Reason.
    pub reason: String,
    /// Time.
    pub revoked_at: Millis,
}

/// A change in the decision log.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    /// Decision new or changed (with the assigned `version`).
    Upsert(DecisionBody),
    /// Decision removed or expired.
    Remove {
        /// Decision ID (16 bytes).
        decision_id: Vec<u8>,
        /// Version with which the removal was assigned.
        version: u64,
    },
}

impl Change {
    /// Version of the change.
    #[must_use]
    pub fn version(&self) -> u64 {
        match self {
            Self::Upsert(d) => d.version,
            Self::Remove { version, .. } => *version,
        }
    }
}

/// Delta from a cursor (for each decision only the last change, sorted by version).
#[derive(Debug, Clone, PartialEq)]
pub struct Changes {
    /// Zone.
    pub zone_id: String,
    /// Requested cursor.
    pub from_version: u64,
    /// Current zone version (new cursor).
    pub to_version: u64,
    /// Changes with `version > from_version`.
    pub entries: Vec<Change>,
}

/// Result of [`DecisionStore::changes_since`].
#[derive(Debug, Clone, PartialEq)]
pub enum ChangesResult {
    /// Delta available.
    Changes(Changes),
    /// Cursor too old (log compacted) or invalid: fetch a snapshot.
    NeedSnapshot,
}

/// Consistent state of a zone.
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    /// Zone.
    pub zone_id: String,
    /// Zone version at the time of the snapshot (cursor).
    pub version: u64,
    /// Active decisions.
    pub decisions: Vec<DecisionBody>,
}

/// Decision removed by [`DecisionStore::expire`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expired {
    /// Zone.
    pub zone_id: String,
    /// Decision ID.
    pub decision_id: Vec<u8>,
    /// Assigned version of the removal.
    pub version: u64,
}

/// Strike state for the backoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Strike {
    /// Level (0..=255).
    pub strike: u8,
    /// Expiry of the last decision.
    pub last_expires_at: Millis,
}

/// Audit event (to append).
#[derive(Debug, Clone)]
pub struct NewAuditEvent {
    /// Time.
    pub at: Millis,
    /// Actor (admin, token ID, `system`).
    pub actor: String,
    /// Action.
    pub action: String,
    /// Affected object.
    pub target: Option<String>,
    /// Details.
    pub details: serde_json::Value,
}

/// Stored audit event.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEvent {
    /// Running ID.
    pub id: i64,
    /// Time.
    pub at: Millis,
    /// Actor.
    pub actor: String,
    /// Action.
    pub action: String,
    /// Affected object.
    pub target: Option<String>,
    /// Details.
    pub details: serde_json::Value,
}

/// Zone management.
#[async_trait]
pub trait ZoneStore: Send + Sync {
    /// Creates a zone (version 0). `AlreadyExists` if it exists.
    async fn create_zone(&self, zone_id: &str, policy_json: &str, now: Millis) -> Result<()>;
    /// Reads a zone.
    async fn get_zone(&self, zone_id: &str) -> Result<Option<ZoneRecord>>;
    /// All zones.
    async fn list_zones(&self) -> Result<Vec<ZoneRecord>>;
    /// Sets the dry run of the zone.
    async fn set_zone_dry_run(
        &self,
        zone_id: &str,
        dry_run: bool,
        until: Option<Millis>,
    ) -> Result<()>;
    /// Replaces the policy (JSON text) of a zone. `NotFound` if unknown.
    async fn set_zone_policy(&self, zone_id: &str, policy_json: &str) -> Result<()>;
}

/// Client/bouncer management.
#[async_trait]
pub trait ClientStore: Send + Sync {
    /// Creates a participant with status `pending`; the key ID is derived from the
    /// public key. `AlreadyExists` for a duplicate ID or a duplicate key.
    async fn add_client(&self, new: &NewClient) -> Result<ClientRecord>;
    /// Reads a participant.
    async fn get_client(&self, zone_id: &str, client_id: &str) -> Result<Option<ClientRecord>>;
    /// Reads a participant by its key ID.
    async fn get_client_by_key_id(&self, key_id: &[u8; 32]) -> Result<Option<ClientRecord>>;
    /// All participants of a zone.
    async fn list_clients(&self, zone_id: &str) -> Result<Vec<ClientRecord>>;
    /// Sets the status. `NotFound` if unknown.
    async fn set_client_status(
        &self,
        zone_id: &str,
        client_id: &str,
        status: ClientStatus,
    ) -> Result<()>;
    /// Sets the dry run of the participant.
    async fn set_client_dry_run(
        &self,
        zone_id: &str,
        client_id: &str,
        dry_run: bool,
        until: Option<Millis>,
    ) -> Result<()>;
    /// Sets the certificate serial number.
    async fn set_client_cert_serial(
        &self,
        zone_id: &str,
        client_id: &str,
        serial: &[u8],
    ) -> Result<()>;
    /// Renews the certificate serial number atomically: `cert_serial` becomes `new_serial`,
    /// the previous one becomes `prev_cert_serial`. Only if the participant is `active`,
    /// its current serial number is `expected_serial`, and the last renewal
    /// lies at least `min_interval_ms` back. `NotFound` if unknown.
    async fn renew_client_cert(
        &self,
        zone_id: &str,
        client_id: &str,
        expected_serial: &[u8],
        new_serial: &[u8],
        now: Millis,
        min_interval_ms: Millis,
    ) -> Result<CertRenewal>;
    /// Deletes `prev_cert_serial`, provided the current serial number is `current_serial`
    /// (the participant has connected with the new certificate). Returns `true`
    /// if a value was deleted.
    async fn clear_prev_cert_serial(
        &self,
        zone_id: &str,
        client_id: &str,
        current_serial: &[u8],
    ) -> Result<bool>;
    /// Sets the trust value (must be finite and >= 0).
    async fn set_client_trust(&self, zone_id: &str, client_id: &str, trust: f64) -> Result<()>;
    /// Stores the last seen remote address (IP text).
    async fn set_client_last_addr(&self, zone_id: &str, client_id: &str, addr: &str) -> Result<()>;
    /// Updates `last_seen`.
    async fn touch_client(&self, zone_id: &str, client_id: &str, now: Millis) -> Result<()>;
    /// Removes a participant (the caller sets the revocation list entry).
    async fn remove_client(&self, zone_id: &str, client_id: &str) -> Result<()>;
}

/// Enrollment tokens.
#[async_trait]
pub trait TokenStore: Send + Sync {
    /// Creates a token (only the BLAKE3 hash is stored).
    async fn create_token(
        &self,
        token_hash: &[u8; 32],
        zone_id: &str,
        kind: ClientKind,
        expires_at: Millis,
        created_by: &str,
    ) -> Result<()>;
    /// Redeems a token atomically and exactly once; takes zone and kind from
    /// the stored token record (never from the request).
    /// `TokenInvalid` if unknown, expired, used or revoked.
    async fn redeem_token(&self, token_hash: &[u8; 32], now: Millis) -> Result<RedeemedToken>;
    /// Deletes tokens that expired before `before`. Returns the count.
    async fn prune_tokens(&self, before: Millis) -> Result<u64>;
}

/// Revocation list.
#[async_trait]
pub trait RevocationStore: Send + Sync {
    /// Enters a value (idempotent).
    async fn revoke(
        &self,
        kind: RevocationKind,
        value: &[u8],
        reason: &str,
        now: Millis,
    ) -> Result<()>;
    /// Is the value blocked?
    async fn is_revoked(&self, kind: RevocationKind, value: &[u8]) -> Result<bool>;
    /// All entries.
    async fn list_revocations(&self) -> Result<Vec<Revocation>>;
}

/// Result of [`DecisionStore::replace_decision`].
#[derive(Debug, Clone)]
pub struct DecisionReplacement {
    /// Version assigned to the removal of the original decision.
    pub removed_version: u64,
    /// The stored parts, with `zone_id` and `version` set.
    pub stored: Vec<DecisionBody>,
}

/// Decisions (trait `DecisionStore`, 4.1).
#[async_trait]
pub trait DecisionStore: Send + Sync {
    /// Stores a decision (new or replacement for the same `decision_id`) and
    /// atomically assigns the next version of the zone. `zone_id` and `version`
    /// of the return value are set.
    async fn put_decision(&self, zone_id: &str, body: DecisionBody) -> Result<DecisionBody>;
    /// Removes an active decision; returns the assigned version or `None`.
    async fn remove_decision(
        &self,
        zone_id: &str,
        decision_id: &[u8],
        now: Millis,
    ) -> Result<Option<u64>>;
    /// Removes an active (not withdrawn and not expired at `now`) decision and stores `parts`
    /// as new decisions in ONE transaction; each removal and store takes the next version of the
    /// zone and writes its log entry, as [`Self::remove_decision`] and [`Self::put_decision`] do.
    /// If the decision is no longer active, nothing is changed and `None` is returned, so a
    /// withdrawn or expired decision does not reappear as parts.
    async fn replace_decision(
        &self,
        zone_id: &str,
        decision_id: &[u8],
        parts: Vec<DecisionBody>,
        now: Millis,
    ) -> Result<Option<DecisionReplacement>>;
    /// Active (not removed, not expired) decisions.
    async fn active_decisions(&self, zone_id: &str, now: Millis) -> Result<Vec<DecisionBody>>;
    /// Active decisions that overlap the network `net` (equal, containing or
    /// contained), as well as all active allow decisions of the zone. Only the
    /// candidate rows are decoded (no full scan of the bodies).
    async fn active_decisions_overlapping(
        &self,
        zone_id: &str,
        now: Millis,
        net: &ipnet::IpNet,
    ) -> Result<Vec<DecisionBody>>;
    /// Assigns the next version of the zone without a decision row and without a log entry.
    /// Used for every effective allowlist change, so receivers see the new state at a higher
    /// version (the same version is never reused for different content).
    async fn bump_version(&self, zone_id: &str) -> Result<u64>;
    /// Consistent snapshot (version + active decisions).
    async fn snapshot(&self, zone_id: &str, now: Millis) -> Result<Snapshot>;
    /// Delta from cursor; cursors that are too old or invalid return `NeedSnapshot`.
    async fn changes_since(&self, zone_id: &str, from_version: u64) -> Result<ChangesResult>;
    /// Removes expired decisions (with a log entry per zone).
    async fn expire(&self, now: Millis) -> Result<Vec<Expired>>;
    /// Compacts the log of all zones according to retention; returns deleted log entries.
    async fn compact_log(&self) -> Result<u64>;
}

/// Strikes for the backoff.
#[async_trait]
pub trait StrikeStore: Send + Sync {
    /// Reads the strike of a target.
    async fn get_strike(&self, target: &IpPrefix) -> Result<Option<Strike>>;
    /// Sets the strike of a target.
    async fn set_strike(&self, target: &IpPrefix, strike: Strike) -> Result<()>;
    /// Deletes strikes whose `last_expires_at` lies before `before`.
    async fn prune_strikes(&self, before: Millis) -> Result<u64>;
}

/// Replay protection for signal batches.
#[async_trait]
pub trait ReplayStore: Send + Sync {
    /// Read-only: has the batch already been seen?
    async fn has_seen_batch(&self, client_id: &str, batch_id: &[u8]) -> Result<bool>;
    /// Records the batch (after successful signature verification); `true` if new.
    async fn record_batch(&self, client_id: &str, batch_id: &[u8], now: Millis) -> Result<bool>;
    /// Removes the marking of a batch again (after an internal error in the
    /// processing, so that a retry is not rejected as a replay); `true` if an
    /// entry was removed.
    async fn forget_batch(&self, client_id: &str, batch_id: &[u8]) -> Result<bool>;
    /// Deletes entries with `seen_at < before`.
    async fn prune_seen_batches(&self, before: Millis) -> Result<u64>;
}

/// Server-side filters for the audit log (all set filters apply at the same time).
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    /// Exactly this action.
    pub action: Option<String>,
    /// Exactly this actor.
    pub actor: Option<String>,
    /// Zone: the target is the zone itself or lies below `<zone>/...`.
    pub zone: Option<String>,
    /// Only events with `at >= since`.
    pub since: Option<Millis>,
    /// Only events with `at <= until`.
    pub until: Option<Millis>,
}

/// Append-only audit log.
#[async_trait]
pub trait AuditLog: Send + Sync {
    /// Appends an event; returns the ID.
    async fn append(&self, event: &NewAuditEvent) -> Result<i64>;
    /// Newest first; `before_id` for pagination.
    async fn list(&self, limit: u32, before_id: Option<i64>) -> Result<Vec<AuditEvent>> {
        self.list_filtered(&AuditFilter::default(), limit, before_id)
            .await
    }
    /// As [`Self::list`], with server-side filters.
    async fn list_filtered(
        &self,
        filter: &AuditFilter,
        limit: u32,
        before_id: Option<i64>,
    ) -> Result<Vec<AuditEvent>>;
    /// Retention: deletes events with `at < before`.
    async fn prune(&self, before: Millis) -> Result<u64>;
}

/// Key/value state of the master (e.g. `master_id`).
#[async_trait]
pub trait StateStore: Send + Sync {
    /// Reads a value.
    async fn get_state(&self, key: &str) -> Result<Option<String>>;
    /// Sets a value.
    async fn set_state(&self, key: &str, value: &str) -> Result<()>;
    /// Deletes a value (no error if it does not exist).
    async fn delete_state(&self, key: &str) -> Result<()>;
}

/// Role of an API token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ApiRole {
    /// Read only.
    Viewer,
    /// Decisions, overrides, client approval.
    Operator,
    /// Zones, configuration, tokens.
    Admin,
}

impl ApiRole {
    /// Text form (`viewer`, `operator`, `admin`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }
}

impl std::str::FromStr for ApiRole {
    type Err = StoreError;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "viewer" => Ok(Self::Viewer),
            "operator" => Ok(Self::Operator),
            "admin" => Ok(Self::Admin),
            _ => Err(StoreError::InvalidInput(
                "role must be viewer, operator or admin",
            )),
        }
    }
}

/// Scope of an API token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiScope {
    /// Master-wide.
    Master,
    /// One zone.
    Zone(String),
}

impl ApiScope {
    /// Text form (`master` or `zone:<id>`).
    #[must_use]
    pub fn to_text(&self) -> String {
        match self {
            Self::Master => "master".to_owned(),
            Self::Zone(z) => format!("zone:{z}"),
        }
    }

    /// May the scope access `zone_id`?
    #[must_use]
    pub fn covers_zone(&self, zone_id: &str) -> bool {
        match self {
            Self::Master => true,
            Self::Zone(z) => z == zone_id,
        }
    }
}

impl std::str::FromStr for ApiScope {
    type Err = StoreError;
    fn from_str(s: &str) -> Result<Self> {
        if s == "master" {
            return Ok(Self::Master);
        }
        match s.strip_prefix("zone:") {
            Some(z) => {
                validate_id(z)?;
                Ok(Self::Zone(z.to_owned()))
            }
            None => Err(StoreError::InvalidInput(
                "scope must be master or zone:<id>",
            )),
        }
    }
}

/// New API token (only the hash is stored).
#[derive(Debug, Clone)]
pub struct NewApiToken {
    /// Public token ID.
    pub token_id: String,
    /// BLAKE3 `derive_key` hash of the secret.
    pub hash: [u8; 32],
    /// Name (audit actor).
    pub name: String,
    /// Role.
    pub role: ApiRole,
    /// Scope.
    pub scope: ApiScope,
    /// Expiry time.
    pub expires_at: Millis,
    /// Creation time.
    pub created_at: Millis,
}

/// Stored API token.
#[derive(Debug, Clone)]
pub struct ApiTokenRecord {
    /// Token ID.
    pub token_id: String,
    /// Hash of the secret.
    pub hash: [u8; 32],
    /// Name.
    pub name: String,
    /// Role.
    pub role: ApiRole,
    /// Scope.
    pub scope: ApiScope,
    /// Expiry time.
    pub expires_at: Millis,
    /// Creation time.
    pub created_at: Millis,
    /// Last use.
    pub last_used_at: Option<Millis>,
    /// Revocation.
    pub revoked_at: Option<Millis>,
}

/// API tokens of the admin API.
#[async_trait]
pub trait ApiTokenStore: Send + Sync {
    /// Creates a token. `AlreadyExists` for a duplicate ID or a duplicate active name.
    async fn create_api_token(&self, token: &NewApiToken) -> Result<()>;
    /// Reads a token.
    async fn get_api_token(&self, token_id: &str) -> Result<Option<ApiTokenRecord>>;
    /// All tokens (newest first).
    async fn list_api_tokens(&self) -> Result<Vec<ApiTokenRecord>>;
    /// Revokes a token; `false` if unknown or already revoked.
    async fn revoke_api_token(&self, token_id: &str, now: Millis) -> Result<bool>;
    /// Sets `last_used_at`.
    async fn touch_api_token(&self, token_id: &str, now: Millis) -> Result<()>;
}

/// New panel user.
#[derive(Debug, Clone)]
pub struct NewUser {
    /// Name (`[a-z0-9._-]{1,64}`).
    pub name: String,
    /// Argon2id hash of the password.
    pub password_hash: String,
    /// Role.
    pub role: ApiRole,
    /// Scope.
    pub scope: ApiScope,
    /// Encrypted TOTP secret.
    pub totp_secret: Vec<u8>,
    /// Creation time.
    pub created_at: Millis,
}

/// Stored panel user.
#[derive(Debug, Clone)]
pub struct UserRecord {
    /// Name.
    pub name: String,
    /// Argon2id hash of the password.
    pub password_hash: String,
    /// Role.
    pub role: ApiRole,
    /// Scope.
    pub scope: ApiScope,
    /// Encrypted TOTP secret.
    pub totp_secret: Vec<u8>,
    /// Last accepted TOTP time step.
    pub totp_last_step: i64,
    /// Blocked.
    pub disabled: bool,
    /// Creation time.
    pub created_at: Millis,
    /// Last successful login.
    pub last_login: Option<Millis>,
}

/// New browser session (only the hash of the session ID is stored).
#[derive(Debug, Clone)]
pub struct NewSession {
    /// BLAKE3 hash of the session ID.
    pub session_hash: [u8; 32],
    /// User.
    pub user_name: String,
    /// CSRF token.
    pub csrf_token: String,
    /// Start.
    pub created_at: Millis,
    /// Absolute expiry date.
    pub expires_at: Millis,
    /// Source IP at login.
    pub ip: String,
    /// User agent at login (truncated).
    pub user_agent: String,
}

/// Session including the role and status of the user.
#[derive(Debug, Clone)]
pub struct SessionRecord {
    /// BLAKE3 hash of the session ID.
    pub session_hash: [u8; 32],
    /// User.
    pub user_name: String,
    /// CSRF token.
    pub csrf_token: String,
    /// Start.
    pub created_at: Millis,
    /// Last activity.
    pub last_seen: Millis,
    /// Absolute expiry date.
    pub expires_at: Millis,
    /// Role of the user.
    pub role: ApiRole,
    /// Scope of the user.
    pub scope: ApiScope,
    /// User blocked.
    pub disabled: bool,
}

/// Panel users and browser sessions.
#[async_trait]
pub trait UserStore: Send + Sync {
    /// Creates a user (`AlreadyExists` for a duplicate name).
    async fn create_user(&self, user: &NewUser) -> Result<()>;
    /// Reads a user.
    async fn get_user(&self, name: &str) -> Result<Option<UserRecord>>;
    /// All users (by name).
    async fn list_users(&self) -> Result<Vec<UserRecord>>;
    /// Deletes a user including sessions; `false` if unknown. With `keep_admin`,
    /// `LastAdmin` is returned atomically (one transaction) if no active user with role `admin`
    /// and scope `master` would remain afterwards.
    async fn delete_user(&self, name: &str, keep_admin: bool) -> Result<bool>;
    /// Blocks/unblocks a user (blocking ends all sessions); `false` if
    /// unknown. `keep_admin` as for [`UserStore::delete_user`] (only when blocking).
    async fn set_user_disabled(&self, name: &str, disabled: bool, keep_admin: bool)
        -> Result<bool>;
    /// Replaces the TOTP secret, resets the replay counter and ends all
    /// sessions; `false` if unknown.
    async fn replace_user_totp(&self, name: &str, secret: &[u8]) -> Result<bool>;
    /// Records the TOTP time step if it is greater than the last accepted one;
    /// `false` on replay.
    async fn consume_totp_step(&self, name: &str, step: i64) -> Result<bool>;
    /// Sets `last_login`.
    async fn record_login(&self, name: &str, now: Millis) -> Result<()>;
    /// Creates a session.
    async fn create_session(&self, session: &NewSession) -> Result<()>;
    /// Reads a session including user data.
    async fn get_session(&self, session_hash: &[u8; 32]) -> Result<Option<SessionRecord>>;
    /// Sets `last_seen`.
    async fn touch_session(&self, session_hash: &[u8; 32], now: Millis) -> Result<()>;
    /// Ends a session; `false` if unknown.
    async fn delete_session(&self, session_hash: &[u8; 32]) -> Result<bool>;
    /// Deletes expired sessions (absolute or `last_seen < idle_before`).
    async fn prune_sessions(&self, now: Millis, idle_before: Millis) -> Result<u64>;
}

/// Allowlists maintained via the API (`global` or `zone:<id>`).
#[async_trait]
pub trait AllowlistStore: Send + Sync {
    /// Entries of the scope; `None` if never set via the API.
    async fn get_allowlist(&self, scope: &str) -> Result<Option<Vec<String>>>;
    /// Replaces the entries of a scope.
    async fn set_allowlist(
        &self,
        scope: &str,
        entries: &[String],
        now: Millis,
        updated_by: &str,
    ) -> Result<()>;
    /// All lists set via the API.
    async fn list_allowlists(&self) -> Result<Vec<(String, Vec<String>)>>;
}

/// Role of a peer (6.4); only from the local peer table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRole {
    /// Peer on an equal footing.
    Peer,
    /// Community master above this master.
    UpstreamCommunity,
    /// Sub-master below this (community) master.
    DownstreamSubmaster,
    /// Access master (from the point of view of the small master, 2.12).
    Access,
    /// Small master of an access account (from the point of view of the access master, 2.12).
    SmallSetup,
}

impl PeerRole {
    /// Text form (`peer`, `upstream_community`, `downstream_submaster`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Peer => "peer",
            Self::UpstreamCommunity => "upstream_community",
            Self::DownstreamSubmaster => "downstream_submaster",
            Self::Access => "access",
            Self::SmallSetup => "small_setup",
        }
    }
}

impl std::str::FromStr for PeerRole {
    type Err = StoreError;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "peer" => Ok(Self::Peer),
            "upstream_community" => Ok(Self::UpstreamCommunity),
            "downstream_submaster" => Ok(Self::DownstreamSubmaster),
            "access" => Ok(Self::Access),
            "small_setup" => Ok(Self::SmallSetup),
            _ => Err(StoreError::InvalidInput(
                "role must be peer, upstream_community, downstream_submaster, access or small_setup",
            )),
        }
    }
}

/// Trust level of a peer (6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrustLevel {
    /// Not trusted.
    Untrusted,
    /// Only observed.
    Observer,
    /// Trusted.
    Trusted,
    /// Core.
    Core,
}

impl TrustLevel {
    /// Text form.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::Observer => "observer",
            Self::Trusted => "trusted",
            Self::Core => "core",
        }
    }
}

impl std::str::FromStr for TrustLevel {
    type Err = StoreError;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "untrusted" => Ok(Self::Untrusted),
            "observer" => Ok(Self::Observer),
            "trusted" => Ok(Self::Trusted),
            "core" => Ok(Self::Core),
            _ => Err(StoreError::InvalidInput(
                "trust_level must be untrusted, observer, trusted or core",
            )),
        }
    }
}

/// Receive mode of a peer (5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveMode {
    /// Apply (input for the own evaluation).
    Apply,
    /// Only store/display.
    Observe,
    /// Not subscribed: incoming items are discarded immediately (text form `none`).
    Off,
}

impl ReceiveMode {
    /// Text form (`apply`, `observe`, `none`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Observe => "observe",
            Self::Off => "none",
        }
    }
}

impl std::str::FromStr for ReceiveMode {
    type Err = StoreError;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "apply" => Ok(Self::Apply),
            "observe" => Ok(Self::Observe),
            "none" => Ok(Self::Off),
            _ => Err(StoreError::InvalidInput(
                "receive_mode must be apply, observe or none",
            )),
        }
    }
}

/// Peer (row of the table `peers`).
#[derive(Debug, Clone, PartialEq)]
pub struct PeerRecord {
    /// Peer ID = `master_id` of the peer.
    pub peer_id: String,
    /// `host:port` of the peer listener.
    pub endpoint: String,
    /// Expected TLS server name.
    pub tls_server_name: String,
    /// Pinned CA (DER).
    pub ca_cert_der: Vec<u8>,
    /// Optional fingerprint of the leaf certificate (informational).
    pub cert_fingerprint: Option<[u8; 32]>,
    /// Pinned hybrid public key (`HybridPublicKey::to_bytes`).
    pub public_key: Vec<u8>,
    /// Key ID of the public key.
    pub key_id: [u8; 32],
    /// Operator ID (optional).
    pub operator_id: Option<String>,
    /// Voluntary canary subset (only `downstream_submaster`): receives new
    /// community decisions first with `action = observe` (5.8).
    pub canary: bool,
    /// Role.
    pub role: PeerRole,
    /// Trust level.
    pub trust_level: TrustLevel,
    /// Dynamic trust value.
    pub trust_score: f64,
    /// Send to this peer.
    pub send_enabled: bool,
    /// Receive mode.
    pub receive_mode: ReceiveMode,
    /// Acceptance policy (JSON object; evaluated in 7b).
    pub accept_policy_json: String,
    /// Forwarding policy (JSON object; evaluated in 7b).
    pub forward_policy_json: String,
    /// Rate limits (JSON object).
    pub rate_limits_json: String,
    /// Enabled.
    pub enabled: bool,
    /// Import time.
    pub created_at: Millis,
    /// Only for `role = small_setup`: access account (6.7).
    pub account_id: Option<String>,
}

/// Sequence numbers of a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerSeq {
    /// Last own outgoing sequence number assigned.
    pub out_seq: u64,
    /// Highest incoming sequence number seen.
    pub in_seq: u64,
}

/// Kind of a message in the incoming queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboxKind {
    /// `PeerEnvelope.decision`.
    Decision,
    /// `PeerEnvelope.aggregates`.
    Aggregates,
}

impl InboxKind {
    /// Text form.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Decision => "decision",
            Self::Aggregates => "aggregates",
        }
    }
}

/// New entry of the incoming queue.
#[derive(Debug, Clone)]
pub struct NewInboxEntry {
    /// Sender per the peer table.
    pub peer_id: String,
    /// Time of receipt.
    pub received_at: Millis,
    /// Sequence number of the envelope.
    pub sequence: u64,
    /// Kind.
    pub kind: InboxKind,
    /// Unchecked origin claim from the payload.
    pub origin_claimed: String,
    /// Number of hops of the origin chain.
    pub hops: u32,
    /// Receive mode of the peer at the time of receipt.
    pub receive_mode: ReceiveMode,
    /// Size of the prost encoding of `Decision` or `AggregateBatch`.
    pub payload_size: u64,
    /// BLAKE3 hash of the prost encoding.
    pub payload_hash: [u8; 32],
    /// Full prost encoding; only for adopted or observed decisions,
    /// otherwise `None` (metadata only).
    pub payload: Option<Vec<u8>>,
}

/// Stored entry of the incoming queue.
#[derive(Debug, Clone, PartialEq)]
pub struct InboxEntry {
    /// Running ID.
    pub id: i64,
    /// Sender per the peer table.
    pub peer_id: String,
    /// Time of receipt.
    pub received_at: Millis,
    /// Sequence number.
    pub sequence: u64,
    /// Kind (`decision` or `aggregates`).
    pub kind: String,
    /// Unchecked origin claim.
    pub origin_claimed: String,
    /// Number of hops.
    pub hops: u32,
    /// Receive mode at receipt.
    pub receive_mode: String,
    /// prost encoding of the message; empty if only metadata was stored.
    pub payload: Vec<u8>,
    /// Size of the original payload in bytes.
    pub payload_size: u64,
    /// BLAKE3 hash of the original payload (`None` for old rows).
    pub payload_hash: Option<Vec<u8>>,
}

/// Peers, sequence numbers and incoming queue.
#[async_trait]
pub trait PeerStore: Send + Sync {
    /// Creates a peer with its sequence row. `AlreadyExists` for a duplicate ID or key.
    async fn add_peer(&self, peer: &PeerRecord) -> Result<()>;
    /// Reads a peer.
    async fn get_peer(&self, peer_id: &str) -> Result<Option<PeerRecord>>;
    /// All peers (by ID).
    async fn list_peers(&self) -> Result<Vec<PeerRecord>>;
    /// Replaces the changeable fields (all except identity/pins: ID, CA,
    /// public key, key ID, creation time). `NotFound` if unknown.
    async fn update_peer(&self, peer: &PeerRecord) -> Result<()>;
    /// Removes a peer including sequences (the caller sets the revocation list entry).
    async fn remove_peer(&self, peer_id: &str) -> Result<()>;
    /// Atomically assigns the next outgoing sequence number (starts at 1).
    async fn next_out_seq(&self, peer_id: &str) -> Result<u64>;
    /// Reads the sequence numbers of a peer.
    async fn get_peer_seq(&self, peer_id: &str) -> Result<PeerSeq>;
    /// Raises the incoming sequence number atomically (compare-and-set). `false`
    /// if `seq` is not greater than the stored value.
    async fn advance_in_seq(&self, peer_id: &str, seq: u64) -> Result<bool>;
    /// Stores an incoming message; returns the ID.
    async fn add_peer_inbox(&self, entry: &NewInboxEntry) -> Result<i64>;
    /// Entries of the incoming queue (oldest first), optionally of one peer.
    async fn list_peer_inbox(&self, peer_id: Option<&str>, limit: u32) -> Result<Vec<InboxEntry>>;
    /// Number of entries of a peer.
    async fn count_peer_inbox(&self, peer_id: &str) -> Result<u64>;
    /// Deletes entries with `received_at < before`.
    async fn prune_peer_inbox(&self, before: Millis) -> Result<u64>;
    /// Keeps at most the `keep` newest entries of `peer_id`; returns the
    /// number of displaced rows (oldest first).
    async fn trim_peer_inbox(&self, peer_id: &str, keep: u64) -> Result<u64>;
    /// Moves `trust_score` by `delta`, limited to `[min, max]` (a value
    /// outside the range is only moved in the direction of the range, never
    /// beyond it). Returns the new value; `None` if the peer is missing.
    async fn adjust_peer_trust(
        &self,
        peer_id: &str,
        delta: f64,
        min: f64,
        max: f64,
    ) -> Result<Option<f64>>;
    /// Creates a revocation; `false` if `(origin, decision_id, version)` already exists.
    async fn add_peer_revocation(&self, r: &NewPeerRevocation) -> Result<bool>;
    /// Revocations whose decision has not yet expired (`expires_at > now`).
    async fn active_peer_revocations(&self, now: Millis) -> Result<Vec<PeerRevocationRecord>>;
    /// Deletes revocations and tombstones with `expires_at < before`.
    async fn prune_peer_revocations(&self, before: Millis) -> Result<u64>;
    /// Remembers `(origin, decision_id, version)` of a verified revocation until
    /// `expires_at` (tombstone). Per `source_peer_id` at most `max_per_source`
    /// tombstones remain; beyond that the oldest are displaced. Idempotent.
    async fn add_revocation_tombstone(
        &self,
        t: &NewRevocationTombstone,
        max_per_source: u64,
    ) -> Result<()>;
    /// Is there a non-expired tombstone for `(origin, decision_id, version)`?
    async fn has_revocation_tombstone(
        &self,
        origin_master_id: &str,
        remote_decision_id: &[u8],
        version: u64,
        now: Millis,
    ) -> Result<bool>;
    /// Reads the stored directory of an issuer.
    async fn get_key_directory(&self, issuer: &str) -> Result<Option<StoredKeyDirectory>>;
    /// Stores a directory if `version` is greater than the stored one or
    /// `issuer_key_id` differs from the stored one (compare-and-set);
    /// `false` otherwise.
    async fn put_key_directory(&self, dir: &StoredKeyDirectory, now: Millis) -> Result<bool>;
    /// Deletes the stored directory of an issuer (nothing to do if it is missing).
    async fn delete_key_directory(&self, issuer: &str) -> Result<()>;
}

/// New revocation tombstone (see table `revocation_tombstones`).
#[derive(Debug, Clone)]
pub struct NewRevocationTombstone {
    /// Origin master of the withdrawn decision.
    pub origin_master_id: String,
    /// `decision_id` of the origin decision (16 bytes).
    pub remote_decision_id: Vec<u8>,
    /// `DecisionBody.version` of the origin decision.
    pub version: u64,
    /// Direct sender of the revocation.
    pub source_peer_id: String,
    /// Time of the withdrawal (from the signed revocation).
    pub revoked_at: Millis,
    /// End of the validity of the tombstone.
    pub expires_at: Millis,
}

/// New revocation (see table `peer_revocations`).
#[derive(Debug, Clone)]
pub struct NewPeerRevocation {
    /// Origin master of the withdrawn decision.
    pub origin_master_id: String,
    /// `decision_id` of the origin decision (16 bytes).
    pub remote_decision_id: Vec<u8>,
    /// `DecisionBody.version` of the origin decision.
    pub version: u64,
    /// Sender (`None`: own revocation).
    pub received_from: Option<String>,
    /// Time of the withdrawal.
    pub revoked_at: Millis,
    /// Expiry of the withdrawn decision (not sent afterwards).
    pub expires_at: Millis,
    /// Encoded, origin-signed `Signed`.
    pub signed: Vec<u8>,
    /// Encoded `DecisionBody` (local, for the policy filters).
    pub body: Vec<u8>,
    /// Peer IDs that must never receive the revocation.
    pub exclude: Vec<String>,
}

/// Stored revocation.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerRevocationRecord {
    /// Row ID.
    pub id: i64,
    /// Origin master.
    pub origin_master_id: String,
    /// `decision_id` of the origin decision.
    pub remote_decision_id: Vec<u8>,
    /// Version of the origin decision.
    pub version: u64,
    /// Sender (`None`: own).
    pub received_from: Option<String>,
    /// Time of the withdrawal.
    pub revoked_at: Millis,
    /// Expiry of the withdrawn decision.
    pub expires_at: Millis,
    /// Encoded `Signed`.
    pub signed: Vec<u8>,
    /// Encoded `DecisionBody` (may be empty).
    pub body: Vec<u8>,
    /// Peer IDs that must never receive the revocation.
    pub exclude: Vec<String>,
}

/// Stored key directory of an issuer.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredKeyDirectory {
    /// Issuer (community master).
    pub issuer_master_id: String,
    /// Key ID of the issuer with which the directory was checked (the
    /// rollback protection applies only to the same key); empty for the
    /// own directory.
    pub issuer_key_id: Vec<u8>,
    /// Last accepted version.
    pub version: u64,
    /// End of validity.
    pub valid_until: Millis,
    /// Encoded `Signed`.
    pub signed: Vec<u8>,
}

/// New foreign decision (see table `peer_decisions`).
#[derive(Debug, Clone)]
pub struct NewPeerDecision {
    /// Local zone.
    pub zone_id: String,
    /// Origin master (verified).
    pub origin_master_id: String,
    /// `decision_id` of the origin decision.
    pub remote_decision_id: Vec<u8>,
    /// Sender of the triggering contribution.
    pub peer_id: String,
    /// All involved peer/origin IDs.
    pub contributors: Vec<String>,
    /// Local decision ID (enforced only).
    pub local_decision_id: Option<Vec<u8>>,
    /// Enforced (`apply`) or only observed (`observe`).
    pub enforced: bool,
    /// Target as `ip/length`.
    pub target: String,
    /// Covered address units.
    pub covered: u64,
    /// Time of adoption.
    pub created_at: Millis,
    /// Local expiry.
    pub expires_at: Millis,
    /// Verified `Decision` (encoded) for forwarding.
    pub foreign_decision: Vec<u8>,
    /// Locally stored `DecisionBody` (encoded).
    pub body: Vec<u8>,
}

/// Stored foreign decision.
#[derive(Debug, Clone, PartialEq)]
pub struct PeerDecisionRecord {
    /// Row ID.
    pub id: i64,
    /// Local zone.
    pub zone_id: String,
    /// Origin master.
    pub origin_master_id: String,
    /// `decision_id` of the origin decision.
    pub remote_decision_id: Vec<u8>,
    /// Sender of the triggering contribution.
    pub peer_id: String,
    /// All involved peer/origin IDs.
    pub contributors: Vec<String>,
    /// Local decision ID (enforced only).
    pub local_decision_id: Option<Vec<u8>>,
    /// Enforced or only observed.
    pub enforced: bool,
    /// Target as `ip/length`.
    pub target: String,
    /// Covered address units.
    pub covered: u64,
    /// Time of adoption.
    pub created_at: Millis,
    /// Local expiry.
    pub expires_at: Millis,
    /// Withdrawn on.
    pub removed_at: Option<Millis>,
    /// Reason for the withdrawal.
    pub removed_reason: Option<String>,
    /// Time of the local confirmation (trust increase).
    pub confirmed_at: Option<Millis>,
    /// Verified `Decision` (encoded).
    pub foreign_decision: Vec<u8>,
    /// Locally stored `DecisionBody` (encoded).
    pub body: Vec<u8>,
}

/// Source usage of a sender (see [`PeerDecisionStore::peer_source_usage`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerSourceUsage {
    /// Entries created since the reference time (including withdrawn ones).
    pub new_since: u64,
    /// Covered address units of active entries.
    pub active_units: u64,
}

/// Storage of foreign decisions (milestone 7b).
#[async_trait]
pub trait PeerDecisionStore: Send + Sync {
    /// Creates one; `false` if `(zone, origin, remote_decision_id)` already exists.
    async fn add_peer_decision(&self, d: &NewPeerDecision) -> Result<bool>;
    /// Entry for `(zone, origin, remote_decision_id)` (including withdrawn ones).
    async fn get_peer_decision_by_remote(
        &self,
        zone_id: &str,
        origin_master_id: &str,
        remote_decision_id: &[u8],
    ) -> Result<Option<PeerDecisionRecord>>;
    /// Active enforced entry for the local decision.
    async fn get_peer_decision_by_local(
        &self,
        zone_id: &str,
        local_decision_id: &[u8],
    ) -> Result<Option<PeerDecisionRecord>>;
    /// Active entries (not withdrawn, not expired), optionally of one zone.
    async fn active_peer_decisions(
        &self,
        now: Millis,
        zone_id: Option<&str>,
    ) -> Result<Vec<PeerDecisionRecord>>;
    /// Active entries (not withdrawn, not expired) for `(origin, decision_id)`
    /// across all zones (indexed).
    async fn active_peer_decisions_by_remote(
        &self,
        origin_master_id: &str,
        remote_decision_id: &[u8],
        now: Millis,
    ) -> Result<Vec<PeerDecisionRecord>>;
    /// Number of entries created for `peer_id` since `since` (including withdrawn ones).
    async fn count_peer_decisions_since(&self, peer_id: &str, since: Millis) -> Result<u64>;
    /// Withdraws an active entry; `false` if it was not active.
    async fn mark_peer_decision_removed(&self, id: i64, now: Millis, reason: &str) -> Result<bool>;
    /// Marks the confirmation; `false` if already confirmed.
    async fn mark_peer_decision_confirmed(&self, id: i64, now: Millis) -> Result<bool>;
    /// Deletes expired entries or entries withdrawn before `before`.
    async fn prune_peer_decisions(&self, before: Millis) -> Result<u64>;
    /// Source usage of a sender via an SQL aggregate (without loading BLOBs):
    /// entries created since `since` and the sum of the covered address units of
    /// active entries (not withdrawn, not expired).
    async fn peer_source_usage(
        &self,
        peer_id: &str,
        since: Millis,
        now: Millis,
    ) -> Result<PeerSourceUsage>;
    /// Are there active entries that list `peer_id` as sender, origin or
    /// participant?
    async fn has_active_peer_decisions_involving(&self, peer_id: &str, now: Millis)
        -> Result<bool>;
}

/// State of a community decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommunityState {
    /// Canary stage: only to canary peers (`action = observe`).
    Canary,
    /// Promoted: `action = block` to all sub-masters allowed to send.
    Distributed,
    /// Withdrawn (dispute quorum).
    Withdrawn,
}

impl CommunityState {
    /// Text form.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Canary => "canary",
            Self::Distributed => "distributed",
            Self::Withdrawn => "withdrawn",
        }
    }
}

impl std::str::FromStr for CommunityState {
    type Err = StoreError;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "canary" => Ok(Self::Canary),
            "distributed" => Ok(Self::Distributed),
            "withdrawn" => Ok(Self::Withdrawn),
            _ => Err(StoreError::Corrupt("community state")),
        }
    }
}

/// Kind of a community event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommunityEventKind {
    /// Dispute against the decision.
    Dispute,
    /// Late independent confirmation after a dispute.
    Confirm,
}

impl CommunityEventKind {
    /// Text form.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dispute => "dispute",
            Self::Confirm => "confirm",
        }
    }
}

/// New community decision (table `community_decisions`).
#[derive(Debug, Clone)]
pub struct NewCommunityDecision {
    /// `decision_id` of the canary version.
    pub observe_id: Vec<u8>,
    /// `decision_id` of the promoted version.
    pub block_id: Vec<u8>,
    /// Target as `ip/length`.
    pub target: String,
    /// Time of creation.
    pub created_at: Millis,
    /// End of the observation period.
    pub canary_until: Millis,
    /// Expiry.
    pub expires_at: Millis,
    /// Score.
    pub score: f32,
    /// Confidence.
    pub confidence: f32,
    /// Scenarios.
    pub scenarios: Vec<String>,
    /// `operator_id`s of the participating votes.
    pub contributors: Vec<String>,
    /// The counting votes (operator, weight, sender, origin).
    pub votes: Vec<CommunityVote>,
    /// Covered address units of the target (IPv4 /32 = 1, /24 = 256).
    pub covered: u64,
    /// Encoded, origin-signed canary version (`Signed`).
    pub signed_observe: Vec<u8>,
}

/// A counting vote of a community decision (for re-evaluation when a
/// sub-master drops out).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CommunityVote {
    /// `operator_id` of the vote.
    pub operator: String,
    /// Weight of the vote (already capped).
    pub weight: f64,
    /// Contribution without `single_source` (counts towards `k_c`).
    pub strong: bool,
    /// Direct sender (sub-master).
    pub sender: String,
    /// Verified origin master.
    pub origin: String,
}

/// Usage of the community limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CommunityUsage {
    /// Decisions created since `since` (including withdrawn ones).
    pub new_since: u64,
    /// Covered address units of the active decisions.
    pub active_units: u64,
}

/// Delivery of a community decision to a sub-master (dispatch log).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunityDelivery {
    /// Sub-master.
    pub peer_id: String,
    /// `observe` (canary version) or `block` (promoted version).
    pub kind: String,
    /// Time of delivery.
    pub at: Millis,
}

/// Stored community decision.
#[derive(Debug, Clone, PartialEq)]
pub struct CommunityDecisionRecord {
    /// Row ID.
    pub id: i64,
    /// `decision_id` of the canary version.
    pub observe_id: Vec<u8>,
    /// `decision_id` of the promoted version.
    pub block_id: Vec<u8>,
    /// Target as `ip/length`.
    pub target: String,
    /// State.
    pub state: CommunityState,
    /// Creation.
    pub created_at: Millis,
    /// End of the observation period.
    pub canary_until: Millis,
    /// Promotion.
    pub promoted_at: Option<Millis>,
    /// Expiry.
    pub expires_at: Millis,
    /// Score.
    pub score: f32,
    /// Confidence.
    pub confidence: f32,
    /// Scenarios.
    pub scenarios: Vec<String>,
    /// `operator_id`s of the participating votes.
    pub contributors: Vec<String>,
    /// The counting votes (empty for legacy data).
    pub votes: Vec<CommunityVote>,
    /// Covered address units.
    pub covered: u64,
    /// First dispute.
    pub disputed_at: Option<Millis>,
    /// Distribution paused until.
    pub paused_until: Millis,
    /// Late confirmation.
    pub confirmed_at: Option<Millis>,
    /// Withdrawn on.
    pub withdrawn_at: Option<Millis>,
    /// Reason for the withdrawal.
    pub withdrawn_reason: Option<String>,
    /// Encoded canary version.
    pub signed_observe: Vec<u8>,
    /// Encoded promoted version.
    pub signed_block: Option<Vec<u8>>,
    /// Confirmed, but marked by a manual dispute quorum: admin review required
    /// (not withdrawn).
    pub review_needed: bool,
}

/// New community event (dispute or confirmation).
#[derive(Debug, Clone)]
pub struct NewCommunityEvent {
    /// Row ID of the community decision.
    pub decision_id: i64,
    /// Kind.
    pub kind: CommunityEventKind,
    /// `operator_id` of the vote.
    pub operator_id: String,
    /// Direct sender.
    pub peer_id: String,
    /// Time.
    pub at: Millis,
    /// Reason (dispute only).
    pub reason: String,
    /// Weight of the vote at that time.
    pub weight: f64,
    /// Automatic dispute (hint; only for disputes).
    pub automatic: bool,
}

/// Stored community event.
#[derive(Debug, Clone, PartialEq)]
pub struct CommunityEventRecord {
    /// Row ID.
    pub id: i64,
    /// Row ID of the community decision.
    pub decision_id: i64,
    /// `dispute` or `confirm`.
    pub kind: String,
    /// `operator_id` of the vote.
    pub operator_id: String,
    /// Direct sender.
    pub peer_id: String,
    /// Time.
    pub at: Millis,
    /// Reason.
    pub reason: String,
    /// Weight.
    pub weight: f64,
    /// Already penalized with a trust deduction for a false dispute.
    pub penalized: bool,
    /// Automatic dispute (hint, see `NewCommunityEvent::automatic`).
    pub automatic: bool,
}

/// Storage of the community decisions and their disputes (milestone 7c2).
#[async_trait]
pub trait CommunityStore: Send + Sync {
    /// Creates a decision in state `canary`; returns the row ID.
    async fn add_community_decision(&self, d: &NewCommunityDecision) -> Result<i64>;
    /// Decisions that are not withdrawn and not expired.
    async fn active_community_decisions(&self, now: Millis)
        -> Result<Vec<CommunityDecisionRecord>>;
    /// Newest decisions (including withdrawn and expired ones), newest first.
    async fn list_community_decisions(&self, limit: u32) -> Result<Vec<CommunityDecisionRecord>>;
    /// Decision for one of the two wire `decision_id`s (not expired).
    async fn get_community_decision_by_wire_id(
        &self,
        wire_id: &[u8],
        now: Millis,
    ) -> Result<Option<CommunityDecisionRecord>>;
    /// Promotion `canary` -> `distributed`; `false` if not in state `canary`.
    async fn promote_community_decision(
        &self,
        id: i64,
        now: Millis,
        signed_block: &[u8],
    ) -> Result<bool>;
    /// Marks a dispute: sets `disputed_at` (once) and extends the
    /// pause to at least `paused_until`.
    /// The pause never ends later than `max_total` after the first dispute.
    async fn pause_community_decision(
        &self,
        id: i64,
        now: Millis,
        paused_until: Millis,
        max_total: Millis,
    ) -> Result<()>;
    /// Withdraws; `false` if already withdrawn.
    async fn withdraw_community_decision(&self, id: i64, now: Millis, reason: &str)
        -> Result<bool>;
    /// Marks the late confirmation; `false` if already confirmed.
    async fn confirm_community_decision(&self, id: i64, now: Millis) -> Result<bool>;
    /// Marks a confirmed decision as `review_needed`; `false` if already
    /// marked or withdrawn.
    async fn mark_community_review_needed(&self, id: i64) -> Result<bool>;
    /// Creates an event; `false` if `(decision, kind, operator)` already exists.
    async fn add_community_event(&self, e: &NewCommunityEvent) -> Result<bool>;
    /// Events of a decision.
    async fn community_events(&self, decision_id: i64) -> Result<Vec<CommunityEventRecord>>;
    /// Marks an event as penalized with a trust deduction; `false` if this already happened.
    async fn mark_community_event_penalized(&self, id: i64) -> Result<bool>;
    /// Deletes decisions (including events) that expired or were
    /// withdrawn before `before`.
    async fn prune_community(&self, before: Millis) -> Result<u64>;
    /// Community-wide usage: decisions created since `since` and covered
    /// address units of the active decisions (as of `now`).
    async fn community_usage(&self, since: Millis, now: Millis) -> Result<CommunityUsage>;
    /// Decisions created since `since` in which the operator was involved.
    async fn community_operator_new_since(&self, operator: &str, since: Millis) -> Result<u64>;
    /// Targets of the decisions withdrawn since `since` with the reason `reason`.
    async fn withdrawn_community_targets(&self, since: Millis, reason: &str)
        -> Result<Vec<String>>;
    /// Records the delivery; `false` if already recorded.
    async fn record_community_delivery(
        &self,
        decision_id: i64,
        peer_id: &str,
        kind: &str,
        at: Millis,
    ) -> Result<bool>;
    /// Deliveries of a decision.
    async fn community_deliveries(&self, decision_id: i64) -> Result<Vec<CommunityDelivery>>;
}

// ------------------------------------------------------------ Access master

/// Status of an access account (6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessStatus {
    /// Active.
    Active,
    /// Blocked: connections are rejected.
    Suspended,
    /// Removed (only a tombstone without identity).
    Removed,
}

impl AccessStatus {
    /// Text form.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Removed => "removed",
        }
    }
}

impl std::str::FromStr for AccessStatus {
    type Err = StoreError;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "active" => Ok(Self::Active),
            "suspended" => Ok(Self::Suspended),
            "removed" => Ok(Self::Removed),
            _ => Err(StoreError::InvalidInput(
                "status must be active, suspended or removed",
            )),
        }
    }
}

/// New access account.
#[derive(Debug, Clone)]
pub struct NewAccessAccount {
    /// Account ID (`[a-z0-9-]{1,64}`).
    pub account_id: String,
    /// Hash of the canonicalized `login_identity` (no plaintext).
    pub identity_hash: Option<[u8; 32]>,
    /// Masked display of the `login_identity`.
    pub identity_masked: Option<String>,
    /// Starting trust.
    pub trust: f64,
    /// Time.
    pub created_at: Millis,
    /// Creation despite a block entry of the identity is approved.
    pub approve_banned: bool,
    /// Hash of issuer + subject of an OIDC account (only for OIDC login).
    pub oidc_identity_hash: Option<[u8; 32]>,
}

/// Access account (row of `access_accounts`).
#[derive(Debug, Clone, PartialEq)]
pub struct AccessAccount {
    /// Account ID.
    pub account_id: String,
    /// Hash of the canonicalized `login_identity`.
    pub identity_hash: Option<[u8; 32]>,
    /// Masked display of the `login_identity`.
    pub identity_masked: Option<String>,
    /// Hash of issuer + subject of the bound OIDC account (`None`: none bound).
    pub oidc_identity_hash: Option<[u8; 32]>,
    /// Trust.
    pub trust: f64,
    /// Status.
    pub status: AccessStatus,
    /// Registration time.
    pub created_at: Millis,
    /// Time of removal.
    pub removed_at: Option<Millis>,
    /// Legacy account: its unsalted identity hash was removed during the switch to the
    /// secret hash (migration 0014); the identity can be added later.
    pub identity_hash_legacy: bool,
}

/// Registered hybrid master key of an account.
#[derive(Debug, Clone, PartialEq)]
pub struct AccessKey {
    /// Key ID.
    pub key_id: [u8; 32],
    /// Account.
    pub account_id: String,
    /// Hybrid public key.
    pub public_key: Vec<u8>,
    /// Peer ID of the associated row in `peers`.
    pub peer_id: String,
    /// Current certificate serial number.
    pub cert_serial: Option<Vec<u8>>,
    /// Previous serial number (transition after a renewal).
    pub prev_cert_serial: Option<Vec<u8>>,
    /// Time of the last renewal.
    pub cert_renewed_at: Option<Millis>,
    /// Registration time.
    pub registered_at: Millis,
    /// End of the grace period (minimum weight before it).
    pub grace_until: Millis,
    /// Time of revocation.
    pub revoked_at: Option<Millis>,
}

/// Connection of a small master to the access master (credentials).
#[derive(Debug, Clone, PartialEq)]
pub struct AccessLink {
    /// Peer ID of the access master (row in `peers`, role `access`).
    pub peer_id: String,
    /// Own account.
    pub account_id: String,
    /// Certificate of the access master CA (DER).
    pub cert_der: Vec<u8>,
    /// Encrypted TLS key.
    pub tls_key_sealed: Vec<u8>,
    /// Master ID of the community master (issuer of the passed-on directory).
    pub community_master_id: String,
    /// Pinned hybrid public key of the community master (directory pin).
    pub community_public_key: Vec<u8>,
    /// End of the grace period of the key.
    pub grace_until: Millis,
    /// Time of joining.
    pub joined_at: Millis,
}

/// Result of redeeming an enrollment token.
#[derive(Debug, Clone, PartialEq)]
pub struct AccessRedeem {
    /// Account of the token.
    pub account_id: String,
    /// Effective key row: on a re-join, the existing one (with the new
    /// certificate, original registration and grace period).
    pub key: AccessKey,
    /// `true`: the key was already registered and joins again.
    pub rejoined: bool,
}

/// A vote involved in an access decision (only account ID and weight).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AccessVote {
    /// Account of the vote.
    pub account: String,
    /// Weight of the vote (already capped).
    pub weight: f64,
    /// Independent contribution (not in the grace period, weight above the trust threshold).
    pub strong: bool,
}

/// The votes behind an issued access decision. They are only kept as long as
/// the decision lives (privacy, TECH_STACK 5.10 "Privacy and data minimization").
#[derive(Debug, Clone, PartialEq)]
pub struct AccessDecisionVotes {
    /// Decision ID.
    pub decision_id: Vec<u8>,
    /// Zone of the decision.
    pub zone_id: String,
    /// Expiry of the decision.
    pub expires_at: Millis,
    /// The decision only has the rank `single_source` (no quorum).
    pub single_source: bool,
    /// Involved votes.
    pub votes: Vec<AccessVote>,
}

/// Login link of the portal (only hashes; the delivery address is encrypted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalLink {
    /// Hash of the link token.
    pub token_hash: [u8; 32],
    /// HMAC of the canonicalized address.
    pub email_hash: [u8; 32],
    /// Encrypted delivery address.
    pub email_sealed: Vec<u8>,
    /// Time of issuance.
    pub created_at: Millis,
    /// Expiry time.
    pub expires_at: Millis,
}

/// Event of an account (hint in the portal; without addresses, tokens and IPs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalEvent {
    /// Time.
    pub at: Millis,
    /// Kind (`token_issued`, `token_redeemed`, `key_registered`, ...).
    pub kind: String,
    /// Who triggered the action: `owner`, `admin` or `system`.
    pub actor_kind: String,
}

/// Persistence of the access master (accounts, keys, tokens, block entries) and
/// the connection of small masters (`access_links`).
#[async_trait]
pub trait AccessStore: Send + Sync {
    /// Creates an account. The block list (`Banned`, unless with `approve_banned`) and
    /// uniqueness of the login identity among non-removed accounts
    /// (`AlreadyExists`) are checked in the same transaction as the insert.
    async fn create_access_account(&self, a: &NewAccessAccount) -> Result<()>;
    /// Reads an account.
    async fn get_access_account(&self, account_id: &str) -> Result<Option<AccessAccount>>;
    /// Non-removed account for an identity hash (HMAC).
    async fn find_access_account_by_identity(
        &self,
        identity_hash: &[u8; 32],
    ) -> Result<Option<AccessAccount>>;
    /// Non-removed account with a bound OIDC account (hash of issuer + subject).
    async fn find_access_account_by_oidc(
        &self,
        oidc_identity_hash: &[u8; 32],
    ) -> Result<Option<AccessAccount>>;
    /// Binds an OIDC account (hash of issuer + subject) to an account that does not yet
    /// have one. `AlreadyExists` if another non-removed account has the hash;
    /// `NotFound` if the account is missing, removed, or already has an OIDC account.
    async fn set_access_oidc_identity(
        &self,
        account_id: &str,
        oidc_identity_hash: &[u8; 32],
    ) -> Result<()>;
    /// Sets (or deletes with `None`) the encrypted contact address of the account.
    async fn set_access_contact(&self, account_id: &str, sealed: Option<&[u8]>) -> Result<()>;
    /// Encrypted contact address of the account.
    async fn get_access_contact(&self, account_id: &str) -> Result<Option<Vec<u8>>>;
    /// Creates a login link. Open links for the same address (`email_hash`) remain valid until
    /// their expiry, but at most `max_per_address` (the oldest one gives way), so that
    /// a third party cannot displace the owner's link by their own requests. If
    /// `max_total` links are open in total, expired ones are deleted first, then the
    /// oldest are displaced (never an error: sign-in is not blocked). Returns the
    /// number of still-valid links displaced because the table was full.
    async fn put_portal_link(
        &self,
        link: &PortalLink,
        max_total: u32,
        max_per_address: u32,
    ) -> Result<u64>;
    /// Consumes the link atomically (it is gone afterwards, even if it had expired);
    /// `None` if it is missing, already consumed or expired.
    async fn take_portal_link(
        &self,
        token_hash: &[u8; 32],
        now: Millis,
    ) -> Result<Option<PortalLink>>;
    /// Deletes all links of an address.
    async fn delete_portal_links(&self, email_hash: &[u8; 32]) -> Result<u64>;
    /// Adds the identity of an account without identity (legacy account): hash and mask;
    /// deletes the `identity_hash_legacy` flag. `AlreadyExists` if another non-removed
    /// account has the hash; `NotFound` if the account is missing, removed,
    /// or already has an identity.
    async fn set_access_identity(
        &self,
        account_id: &str,
        identity_hash: &[u8; 32],
        masked: &str,
    ) -> Result<()>;
    /// Records the waiting time after a self-deletion (identity HMAC; not a
    /// block entry). An existing entry is replaced.
    async fn put_access_cooldown(
        &self,
        identity_hash: &[u8; 32],
        now: Millis,
        until: Millis,
    ) -> Result<()>;
    /// End of the running waiting time of the identity (`None` if none is running).
    async fn access_cooldown_until(
        &self,
        identity_hash: &[u8; 32],
        now: Millis,
    ) -> Result<Option<Millis>>;
    /// Deletes expired waiting times; returns the count.
    async fn prune_access_cooldowns(&self, now: Millis) -> Result<u64>;
    /// Deletes expired links; returns the count.
    async fn prune_portal_links(&self, now: Millis) -> Result<u64>;
    /// Appends an event and keeps only the newest `keep` per account.
    async fn add_portal_event(
        &self,
        account_id: &str,
        at: Millis,
        kind: &str,
        actor_kind: &str,
        keep: u32,
    ) -> Result<()>;
    /// Newest events of an account (newest first).
    async fn list_portal_events(&self, account_id: &str, limit: u32) -> Result<Vec<PortalEvent>>;
    /// Deletes the contact address and events of an account (self-deletion).
    async fn purge_access_account_data(&self, account_id: &str) -> Result<()>;
    /// All accounts.
    async fn list_access_accounts(&self) -> Result<Vec<AccessAccount>>;
    /// Number of active accounts.
    async fn count_active_access_accounts(&self) -> Result<u32>;
    /// Sets the status. For `Removed`, `login_identity_*` are deleted and
    /// `removed_at` is set. `false` if the account is missing.
    async fn set_access_account_status(
        &self,
        account_id: &str,
        status: AccessStatus,
        now: Millis,
    ) -> Result<bool>;
    /// Sets the trust of the account.
    async fn set_access_account_trust(&self, account_id: &str, trust: f64) -> Result<()>;
    /// Creates a token hash if the account is active and has fewer than
    /// `max_open` open tokens (`LimitReached`).
    async fn create_access_token(
        &self,
        token_hash: &[u8; 32],
        account_id: &str,
        expires_at: Millis,
        created_by: &str,
        max_open: u32,
        now: Millis,
    ) -> Result<()>;
    /// Account of a token that can still be redeemed (without consuming it).
    async fn peek_access_token(&self, token_hash: &[u8; 32], now: Millis)
        -> Result<Option<String>>;
    /// Redeems the token atomically and registers the key: the token must be valid,
    /// the account active, and the number of non-revoked keys below
    /// `max_keys` (`LimitReached`; the token then remains redeemable). A key of the same
    /// account that is already registered and not revoked joins again:
    /// the existing row gets the new serial number (the previous ones become
    /// invalid), registration and grace period remain, and the key limit is not
    /// affected. A key of another account, or a revoked one, stays
    /// `AlreadyExists`.
    async fn redeem_access_token(
        &self,
        token_hash: &[u8; 32],
        now: Millis,
        key: &AccessKey,
        max_keys: u32,
    ) -> Result<AccessRedeem>;
    /// Deletes the row of a freshly registered key (rollback of a failed join);
    /// only if the serial number is still `cert_serial`.
    async fn delete_access_key(&self, key_id: &[u8; 32], cert_serial: &[u8]) -> Result<bool>;
    /// Makes all open tokens of the account unusable; returns the count.
    async fn invalidate_access_tokens(&self, account_id: &str, now: Millis) -> Result<u64>;
    /// Number of open (not redeemed, not invalidated, not expired) tokens.
    async fn count_open_access_tokens(&self, account_id: &str, now: Millis) -> Result<u64>;
    /// Key by key ID.
    async fn get_access_key(&self, key_id: &[u8; 32]) -> Result<Option<AccessKey>>;
    /// Key whose current or previous certificate serial number is `serial`.
    async fn find_access_key_by_serial(&self, serial: &[u8]) -> Result<Option<AccessKey>>;
    /// Keys of an account (including revoked ones).
    async fn list_access_keys(&self, account_id: &str) -> Result<Vec<AccessKey>>;
    /// Revokes a key; `false` if it is missing or already revoked.
    async fn revoke_access_key(&self, key_id: &[u8; 32], now: Millis) -> Result<bool>;
    /// Replaces the serial number (renewal); semantics as `renew_client_cert`.
    async fn renew_access_key_cert(
        &self,
        key_id: &[u8; 32],
        current_serial: &[u8],
        new_serial: &[u8],
        now: Millis,
        min_interval: Millis,
    ) -> Result<CertRenewal>;
    /// Deletes the previous serial number if the current one is `current`.
    async fn clear_prev_access_cert_serial(&self, key_id: &[u8; 32], current: &[u8]) -> Result<()>;
    /// Creates a block entry (hash of the canonicalized identity, optionally additionally the
    /// OIDC hash of issuer + subject). An existing entry with the same hash is replaced.
    async fn add_access_ban(
        &self,
        identity_hash: &[u8; 32],
        oidc_identity_hash: Option<&[u8; 32]>,
        now: Millis,
        expires_at: Option<Millis>,
        reason: &str,
    ) -> Result<()>;
    /// Removes a block entry including its OIDC assignments (the only place that
    /// lifts a block; a renewed block never shortens one).
    async fn remove_access_ban(&self, identity_hash: &[u8; 32]) -> Result<()>;
    /// Is there a block entry for this hash (including expired ones, until cleanup
    /// deletes it)? Used for the check before lifting, so that missing entries return 404.
    async fn access_ban_exists(&self, identity_hash: &[u8; 32]) -> Result<bool>;
    /// Deletes expired block entries; returns the count.
    async fn prune_access_bans(&self, now: Millis) -> Result<u64>;
    /// Is the identity on the block list (not expired)?
    async fn is_access_banned(&self, identity_hash: &[u8; 32], now: Millis) -> Result<bool>;
    /// Is the OIDC account (hash of issuer + subject) on the block list (not expired)?
    async fn is_access_oidc_banned(
        &self,
        oidc_identity_hash: &[u8; 32],
        now: Millis,
    ) -> Result<bool>;
    /// Records the votes behind an access decision (replaces existing ones).
    async fn put_access_decision_votes(&self, v: &AccessDecisionVotes) -> Result<()>;
    /// Votes of all still active access decisions (not removed, not expired).
    async fn list_access_decision_votes(&self, now: Millis) -> Result<Vec<AccessDecisionVotes>>;
    /// Deletes the votes of a decision.
    async fn delete_access_decision_votes(&self, decision_id: &[u8]) -> Result<()>;
    /// Deletes the votes of all decisions that are no longer active; returns the count.
    async fn prune_access_decision_votes(&self, now: Millis) -> Result<u64>;
    /// Stores the connection to the access master (small master).
    async fn put_access_link(&self, link: &AccessLink) -> Result<()>;
    /// All connections (small masters).
    async fn list_access_links(&self) -> Result<Vec<AccessLink>>;
    /// Replaces certificate and key of a connection (renewal).
    async fn update_access_link_cert(
        &self,
        peer_id: &str,
        cert_der: &[u8],
        tls_key_sealed: &[u8],
    ) -> Result<()>;
    /// Removes a connection.
    async fn remove_access_link(&self, peer_id: &str) -> Result<()>;
}
