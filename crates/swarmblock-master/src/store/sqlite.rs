//! SQLite implementation (small mode) via `sqlx`, WAL mode.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use prost::Message;
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteRow,
    SqliteSynchronous,
};
use sqlx::{Row, Sqlite, Transaction};
use swarmblock_core::crypto::{HybridPublicKey, KEY_ID_LEN};
use swarmblock_proto::v1::{Action, DecisionBody, IpPrefix};

use super::{
    validate_id, AccessAccount, AccessDecisionVotes, AccessKey, AccessLink, AccessRedeem,
    AccessStatus, AccessStore, AccessVote, AllowlistStore, ApiRole, ApiScope, ApiTokenRecord,
    ApiTokenStore, AuditEvent, AuditFilter, AuditLog, CertRenewal, Change, Changes, ChangesResult,
    ClientKind, ClientRecord, ClientStatus, ClientStore, CommunityDecisionRecord,
    CommunityDelivery, CommunityEventRecord, CommunityStore, CommunityUsage, DecisionReplacement,
    DecisionStore, Expired, InboxEntry, Millis, NewAccessAccount, NewApiToken, NewAuditEvent,
    NewClient, NewCommunityDecision, NewCommunityEvent, NewInboxEntry, NewPeerDecision,
    NewPeerRevocation, NewRevocationTombstone, NewSession, NewUser, PeerDecisionRecord,
    PeerDecisionStore, PeerRecord, PeerRevocationRecord, PeerSeq, PeerSourceUsage, PeerStore,
    PortalEvent, PortalLink, ReceiveMode, RedeemedToken, ReplayStore, Result, Revocation,
    RevocationKind, RevocationStore, SessionRecord, Snapshot, StateStore, StoreError,
    StoredKeyDirectory, Strike, StrikeStore, TokenStore, TrustLevel, UserRecord, UserStore,
    ZoneRecord, ZoneStore,
};

const MAX_TEXT_LEN: usize = 256;
const MAX_POLICY_LEN: usize = 64 * 1024;
const MAX_DETAILS_LEN: usize = 16 * 1024;
const MAX_REASON_LEN: usize = 1024;
const MAX_REVOCATION_VALUE_LEN: usize = 128;
const MAX_BATCH_ID_LEN: usize = 64;
const MAX_STATE_VALUE_LEN: usize = 4096;
const MAX_BODY_LEN: usize = 64 * 1024;
const DECISION_ID_LEN: usize = 16;

/// Options of the [`SqliteStore`].
#[derive(Debug, Clone)]
pub struct SqliteOptions {
    /// Number of log versions kept per zone; older cursors receive
    /// `NeedSnapshot` (after `compact_log`).
    pub log_retention_versions: u64,
    /// Maximum connections in the pool.
    pub max_connections: u32,
    /// Wait time when the database is locked.
    pub busy_timeout: Duration,
}

impl Default for SqliteOptions {
    fn default() -> Self {
        Self {
            log_retention_versions: 10_000,
            max_connections: 5,
            busy_timeout: Duration::from_secs(5),
        }
    }
}

/// SQLite-based store (implements all store traits).
#[derive(Debug, Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
    log_retention: u64,
}

impl SqliteStore {
    /// Opens (and, if needed, creates with mode 0600) the database file,
    /// enables WAL and runs the migrations.
    pub async fn open(path: &Path, options: SqliteOptions) -> Result<Self> {
        ensure_private_file(path)?;
        let connect = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true)
            .busy_timeout(options.busy_timeout);
        let pool = SqlitePoolOptions::new()
            .max_connections(options.max_connections.max(1))
            .connect_with(connect)
            .await?;
        Self::finish(pool, options.log_retention_versions).await
    }

    /// In-memory database (a single connection); for tests.
    pub async fn open_in_memory(options: SqliteOptions) -> Result<Self> {
        let connect = SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(connect)
            .await?;
        Self::finish(pool, options.log_retention_versions).await
    }

    async fn finish(pool: SqlitePool, log_retention: u64) -> Result<Self> {
        sqlx::migrate!("./migrations/sqlite").run(&pool).await?;
        Ok(Self {
            pool,
            log_retention,
        })
    }

    /// Closes the pool.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

#[cfg(unix)]
fn ensure_private_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(not(unix))]
fn ensure_private_file(_path: &Path) -> Result<()> {
    Ok(())
}

// ---------------------------------------------------------------- Helpers

fn to_i64(v: u64) -> Result<i64> {
    i64::try_from(v).map_err(|_| StoreError::InvalidInput("value out of range"))
}

fn to_u64(v: i64) -> Result<u64> {
    u64::try_from(v).map_err(|_| StoreError::Corrupt("negative version"))
}

fn check_text(s: &str, max: usize, what: &'static str) -> Result<()> {
    if s.is_empty() || s.len() > max || s.chars().any(char::is_control) {
        Err(StoreError::InvalidInput(what))
    } else {
        Ok(())
    }
}

fn kind_str(k: ClientKind) -> &'static str {
    match k {
        ClientKind::Client => "client",
        ClientKind::Bouncer => "bouncer",
    }
}

fn parse_kind(s: &str) -> Result<ClientKind> {
    match s {
        "client" => Ok(ClientKind::Client),
        "bouncer" => Ok(ClientKind::Bouncer),
        _ => Err(StoreError::Corrupt("client kind")),
    }
}

fn status_str(s: ClientStatus) -> &'static str {
    match s {
        ClientStatus::Pending => "pending",
        ClientStatus::Active => "active",
        ClientStatus::Suspended => "suspended",
    }
}

fn parse_status(s: &str) -> Result<ClientStatus> {
    match s {
        "pending" => Ok(ClientStatus::Pending),
        "active" => Ok(ClientStatus::Active),
        "suspended" => Ok(ClientStatus::Suspended),
        _ => Err(StoreError::Corrupt("client status")),
    }
}

fn revocation_kind_str(k: RevocationKind) -> &'static str {
    match k {
        RevocationKind::CertSerial => "cert_serial",
        RevocationKind::KeyId => "key_id",
        RevocationKind::TokenHash => "token_hash",
    }
}

fn parse_revocation_kind(s: &str) -> Result<RevocationKind> {
    match s {
        "cert_serial" => Ok(RevocationKind::CertSerial),
        "key_id" => Ok(RevocationKind::KeyId),
        "token_hash" => Ok(RevocationKind::TokenHash),
        _ => Err(StoreError::Corrupt("revocation kind")),
    }
}

/// Canonical text form `ip/len` of a target (validates length and prefix).
fn target_string(p: &IpPrefix) -> Result<String> {
    let (ip, max) = match p.addr.len() {
        4 => {
            let mut b = [0u8; 4];
            b.copy_from_slice(&p.addr);
            (IpAddr::V4(Ipv4Addr::from(b)), 32)
        }
        16 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&p.addr);
            (IpAddr::V6(Ipv6Addr::from(b)), 128)
        }
        _ => return Err(StoreError::InvalidInput("target address length")),
    };
    if p.prefix_len > max {
        return Err(StoreError::InvalidInput("target prefix length"));
    }
    Ok(format!("{ip}/{}", p.prefix_len))
}

fn opt_millis(row: &SqliteRow, col: &str) -> Result<Option<Millis>> {
    Ok(row.try_get::<Option<i64>, _>(col)?)
}

fn zone_from_row(row: &SqliteRow) -> Result<ZoneRecord> {
    Ok(ZoneRecord {
        zone_id: row.try_get("zone_id")?,
        policy_json: row.try_get("policy_json")?,
        dry_run: row.try_get("dry_run")?,
        dry_run_until: opt_millis(row, "dry_run_until")?,
        created_at: row.try_get("created_at")?,
        version: to_u64(row.try_get("version")?)?,
    })
}

fn client_from_row(row: &SqliteRow) -> Result<ClientRecord> {
    let key_id_vec: Vec<u8> = row.try_get("key_id")?;
    let key_id: [u8; KEY_ID_LEN] = key_id_vec
        .try_into()
        .map_err(|_| StoreError::Corrupt("key_id length"))?;
    let kind: String = row.try_get("kind")?;
    let status: String = row.try_get("status")?;
    Ok(ClientRecord {
        zone_id: row.try_get("zone_id")?,
        client_id: row.try_get("client_id")?,
        kind: parse_kind(&kind)?,
        hybrid_public_key: row.try_get("hybrid_public_key")?,
        key_id,
        cert_serial: row.try_get("cert_serial")?,
        prev_cert_serial: row.try_get("prev_cert_serial")?,
        cert_renewed_at: opt_millis(row, "cert_renewed_at")?,
        status: parse_status(&status)?,
        trust: row.try_get("trust")?,
        dry_run: row.try_get("dry_run")?,
        dry_run_until: opt_millis(row, "dry_run_until")?,
        enrolled_at: row.try_get("enrolled_at")?,
        last_seen: opt_millis(row, "last_seen")?,
        last_addr: row.try_get("last_addr")?,
    })
}

fn decode_body(bytes: &[u8]) -> Result<DecisionBody> {
    DecisionBody::decode(bytes).map_err(|_| StoreError::Corrupt("decision body"))
}

/// Assigns the next version of the zone. Must be the first (writing)
/// statement of a transaction, so that write access is serialized
/// immediately.
async fn next_version(tx: &mut Transaction<'_, Sqlite>, zone_id: &str) -> Result<u64> {
    let row =
        sqlx::query("UPDATE zones SET version = version + 1 WHERE zone_id = ?1 RETURNING version")
            .bind(zone_id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(StoreError::NotFound)?;
    to_u64(row.try_get("version")?)
}

fn is_unique_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(d) if d.is_unique_violation())
}

// ------------------------------------------------------------------ Zones

#[async_trait]
impl ZoneStore for SqliteStore {
    async fn create_zone(&self, zone_id: &str, policy_json: &str, now: Millis) -> Result<()> {
        validate_id(zone_id)?;
        if policy_json.len() > MAX_POLICY_LEN {
            return Err(StoreError::InvalidInput("policy too large"));
        }
        let res =
            sqlx::query("INSERT INTO zones (zone_id, policy_json, created_at) VALUES (?1, ?2, ?3)")
                .bind(zone_id)
                .bind(policy_json)
                .bind(now)
                .execute(&self.pool)
                .await;
        match res {
            Ok(_) => Ok(()),
            Err(e) if is_unique_violation(&e) => Err(StoreError::AlreadyExists),
            Err(e) => Err(e.into()),
        }
    }

    async fn get_zone(&self, zone_id: &str) -> Result<Option<ZoneRecord>> {
        validate_id(zone_id)?;
        sqlx::query("SELECT * FROM zones WHERE zone_id = ?1")
            .bind(zone_id)
            .fetch_optional(&self.pool)
            .await?
            .map(|r| zone_from_row(&r))
            .transpose()
    }

    async fn list_zones(&self) -> Result<Vec<ZoneRecord>> {
        sqlx::query("SELECT * FROM zones ORDER BY zone_id")
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(zone_from_row)
            .collect()
    }

    async fn set_zone_dry_run(
        &self,
        zone_id: &str,
        dry_run: bool,
        until: Option<Millis>,
    ) -> Result<()> {
        validate_id(zone_id)?;
        let until = if dry_run { until } else { None };
        let res =
            sqlx::query("UPDATE zones SET dry_run = ?2, dry_run_until = ?3 WHERE zone_id = ?1")
                .bind(zone_id)
                .bind(dry_run)
                .bind(until)
                .execute(&self.pool)
                .await?;
        if res.rows_affected() == 1 {
            Ok(())
        } else {
            Err(StoreError::NotFound)
        }
    }

    async fn set_zone_policy(&self, zone_id: &str, policy_json: &str) -> Result<()> {
        validate_id(zone_id)?;
        if policy_json.len() > MAX_POLICY_LEN {
            return Err(StoreError::InvalidInput("policy too large"));
        }
        let res = sqlx::query("UPDATE zones SET policy_json = ?2 WHERE zone_id = ?1")
            .bind(zone_id)
            .bind(policy_json)
            .execute(&self.pool)
            .await?;
        expect_one(res.rows_affected())
    }
}

// ---------------------------------------------------------------- Clients

#[async_trait]
impl ClientStore for SqliteStore {
    async fn add_client(&self, new: &NewClient) -> Result<ClientRecord> {
        validate_id(&new.zone_id)?;
        validate_id(&new.client_id)?;
        let key = HybridPublicKey::from_bytes(&new.hybrid_public_key)
            .map_err(|_| StoreError::InvalidInput("hybrid public key"))?;
        let key_id = *key.key_id().as_bytes();
        if let Some(s) = &new.cert_serial {
            if s.is_empty() || s.len() > MAX_REVOCATION_VALUE_LEN {
                return Err(StoreError::InvalidInput("cert serial"));
            }
        }
        let res = sqlx::query(
            "INSERT INTO clients (zone_id, client_id, kind, hybrid_public_key, key_id, \
             cert_serial, status, enrolled_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7)",
        )
        .bind(&new.zone_id)
        .bind(&new.client_id)
        .bind(kind_str(new.kind))
        .bind(&new.hybrid_public_key)
        .bind(key_id.as_slice())
        .bind(&new.cert_serial)
        .bind(new.enrolled_at)
        .execute(&self.pool)
        .await;
        match res {
            Ok(_) => {}
            Err(e) if is_unique_violation(&e) => return Err(StoreError::AlreadyExists),
            Err(e) => return Err(e.into()),
        }
        self.get_client(&new.zone_id, &new.client_id)
            .await?
            .ok_or(StoreError::NotFound)
    }

    async fn get_client(&self, zone_id: &str, client_id: &str) -> Result<Option<ClientRecord>> {
        validate_id(zone_id)?;
        validate_id(client_id)?;
        sqlx::query("SELECT * FROM clients WHERE zone_id = ?1 AND client_id = ?2")
            .bind(zone_id)
            .bind(client_id)
            .fetch_optional(&self.pool)
            .await?
            .map(|r| client_from_row(&r))
            .transpose()
    }

    async fn get_client_by_key_id(&self, key_id: &[u8; 32]) -> Result<Option<ClientRecord>> {
        sqlx::query("SELECT * FROM clients WHERE key_id = ?1")
            .bind(key_id.as_slice())
            .fetch_optional(&self.pool)
            .await?
            .map(|r| client_from_row(&r))
            .transpose()
    }

    async fn list_clients(&self, zone_id: &str) -> Result<Vec<ClientRecord>> {
        validate_id(zone_id)?;
        sqlx::query("SELECT * FROM clients WHERE zone_id = ?1 ORDER BY client_id")
            .bind(zone_id)
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(client_from_row)
            .collect()
    }

    async fn set_client_status(
        &self,
        zone_id: &str,
        client_id: &str,
        status: ClientStatus,
    ) -> Result<()> {
        validate_id(zone_id)?;
        validate_id(client_id)?;
        let res =
            sqlx::query("UPDATE clients SET status = ?3 WHERE zone_id = ?1 AND client_id = ?2")
                .bind(zone_id)
                .bind(client_id)
                .bind(status_str(status))
                .execute(&self.pool)
                .await?;
        expect_one(res.rows_affected())
    }

    async fn set_client_dry_run(
        &self,
        zone_id: &str,
        client_id: &str,
        dry_run: bool,
        until: Option<Millis>,
    ) -> Result<()> {
        validate_id(zone_id)?;
        validate_id(client_id)?;
        let until = if dry_run { until } else { None };
        let res = sqlx::query(
            "UPDATE clients SET dry_run = ?3, dry_run_until = ?4 WHERE zone_id = ?1 AND client_id = ?2",
        )
        .bind(zone_id)
        .bind(client_id)
        .bind(dry_run)
        .bind(until)
        .execute(&self.pool)
        .await?;
        expect_one(res.rows_affected())
    }

    async fn set_client_cert_serial(
        &self,
        zone_id: &str,
        client_id: &str,
        serial: &[u8],
    ) -> Result<()> {
        validate_id(zone_id)?;
        validate_id(client_id)?;
        if serial.is_empty() || serial.len() > MAX_REVOCATION_VALUE_LEN {
            return Err(StoreError::InvalidInput("cert serial"));
        }
        let res = sqlx::query(
            "UPDATE clients SET cert_serial = ?3 WHERE zone_id = ?1 AND client_id = ?2",
        )
        .bind(zone_id)
        .bind(client_id)
        .bind(serial)
        .execute(&self.pool)
        .await?;
        expect_one(res.rows_affected())
    }

    async fn renew_client_cert(
        &self,
        zone_id: &str,
        client_id: &str,
        expected_serial: &[u8],
        new_serial: &[u8],
        now: Millis,
        min_interval_ms: Millis,
    ) -> Result<CertRenewal> {
        validate_id(zone_id)?;
        validate_id(client_id)?;
        for s in [expected_serial, new_serial] {
            if s.is_empty() || s.len() > MAX_REVOCATION_VALUE_LEN {
                return Err(StoreError::InvalidInput("cert serial"));
            }
        }
        let res = sqlx::query(
            "UPDATE clients SET prev_cert_serial = cert_serial, cert_serial = ?4, \
             cert_renewed_at = ?5 WHERE zone_id = ?1 AND client_id = ?2 AND cert_serial = ?3 \
             AND status = 'active' AND (cert_renewed_at IS NULL OR cert_renewed_at <= ?6)",
        )
        .bind(zone_id)
        .bind(client_id)
        .bind(expected_serial)
        .bind(new_serial)
        .bind(now)
        .bind(now.saturating_sub(min_interval_ms))
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 1 {
            return Ok(CertRenewal::Renewed);
        }
        let rec = self
            .get_client(zone_id, client_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let rate_limited = rec.status == ClientStatus::Active
            && rec.cert_serial.as_deref() == Some(expected_serial)
            && rec.cert_renewed_at.is_some();
        Ok(if rate_limited {
            CertRenewal::RateLimited
        } else {
            CertRenewal::Conflict
        })
    }

    async fn clear_prev_cert_serial(
        &self,
        zone_id: &str,
        client_id: &str,
        current_serial: &[u8],
    ) -> Result<bool> {
        validate_id(zone_id)?;
        validate_id(client_id)?;
        if current_serial.is_empty() || current_serial.len() > MAX_REVOCATION_VALUE_LEN {
            return Err(StoreError::InvalidInput("cert serial"));
        }
        let res = sqlx::query(
            "UPDATE clients SET prev_cert_serial = NULL WHERE zone_id = ?1 AND client_id = ?2 \
             AND cert_serial = ?3 AND prev_cert_serial IS NOT NULL",
        )
        .bind(zone_id)
        .bind(client_id)
        .bind(current_serial)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn set_client_trust(&self, zone_id: &str, client_id: &str, trust: f64) -> Result<()> {
        validate_id(zone_id)?;
        validate_id(client_id)?;
        if !trust.is_finite() || trust < 0.0 {
            return Err(StoreError::InvalidInput("trust"));
        }
        let res =
            sqlx::query("UPDATE clients SET trust = ?3 WHERE zone_id = ?1 AND client_id = ?2")
                .bind(zone_id)
                .bind(client_id)
                .bind(trust)
                .execute(&self.pool)
                .await?;
        expect_one(res.rows_affected())
    }

    async fn touch_client(&self, zone_id: &str, client_id: &str, now: Millis) -> Result<()> {
        validate_id(zone_id)?;
        validate_id(client_id)?;
        let res =
            sqlx::query("UPDATE clients SET last_seen = ?3 WHERE zone_id = ?1 AND client_id = ?2")
                .bind(zone_id)
                .bind(client_id)
                .bind(now)
                .execute(&self.pool)
                .await?;
        expect_one(res.rows_affected())
    }

    async fn set_client_last_addr(&self, zone_id: &str, client_id: &str, addr: &str) -> Result<()> {
        validate_id(zone_id)?;
        validate_id(client_id)?;
        check_text(addr, 64, "client address")?;
        let res =
            sqlx::query("UPDATE clients SET last_addr = ?3 WHERE zone_id = ?1 AND client_id = ?2")
                .bind(zone_id)
                .bind(client_id)
                .bind(addr)
                .execute(&self.pool)
                .await?;
        expect_one(res.rows_affected())
    }

    async fn remove_client(&self, zone_id: &str, client_id: &str) -> Result<()> {
        validate_id(zone_id)?;
        validate_id(client_id)?;
        let res = sqlx::query("DELETE FROM clients WHERE zone_id = ?1 AND client_id = ?2")
            .bind(zone_id)
            .bind(client_id)
            .execute(&self.pool)
            .await?;
        expect_one(res.rows_affected())
    }
}

fn expect_one(rows: u64) -> Result<()> {
    if rows == 1 {
        Ok(())
    } else {
        Err(StoreError::NotFound)
    }
}

// ----------------------------------------------------------------- Tokens

#[async_trait]
impl TokenStore for SqliteStore {
    async fn create_token(
        &self,
        token_hash: &[u8; 32],
        zone_id: &str,
        kind: ClientKind,
        expires_at: Millis,
        created_by: &str,
    ) -> Result<()> {
        validate_id(zone_id)?;
        check_text(created_by, MAX_TEXT_LEN, "created_by")?;
        let res = sqlx::query(
            "INSERT INTO enrollment_tokens (token_hash, zone_id, kind, expires_at, created_by) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(token_hash.as_slice())
        .bind(zone_id)
        .bind(kind_str(kind))
        .bind(expires_at)
        .bind(created_by)
        .execute(&self.pool)
        .await;
        match res {
            Ok(_) => Ok(()),
            Err(e) if is_unique_violation(&e) => Err(StoreError::AlreadyExists),
            Err(e) => Err(e.into()),
        }
    }

    async fn redeem_token(&self, token_hash: &[u8; 32], now: Millis) -> Result<RedeemedToken> {
        let row = sqlx::query(
            "UPDATE enrollment_tokens SET used_at = ?2 \
             WHERE token_hash = ?1 AND used_at IS NULL AND expires_at > ?2 \
             AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.kind = 'token_hash' \
                             AND r.value = enrollment_tokens.token_hash) \
             RETURNING zone_id, kind",
        )
        .bind(token_hash.as_slice())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::TokenInvalid)?;
        let kind: String = row.try_get("kind")?;
        Ok(RedeemedToken {
            zone_id: row.try_get("zone_id")?,
            kind: parse_kind(&kind)?,
        })
    }

    async fn prune_tokens(&self, before: Millis) -> Result<u64> {
        let res = sqlx::query("DELETE FROM enrollment_tokens WHERE expires_at < ?1")
            .bind(before)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }
}

// ------------------------------------------------------------ Revocations

#[async_trait]
impl RevocationStore for SqliteStore {
    async fn revoke(
        &self,
        kind: RevocationKind,
        value: &[u8],
        reason: &str,
        now: Millis,
    ) -> Result<()> {
        if value.is_empty() || value.len() > MAX_REVOCATION_VALUE_LEN {
            return Err(StoreError::InvalidInput("revocation value"));
        }
        if reason.len() > MAX_REASON_LEN {
            return Err(StoreError::InvalidInput("revocation reason"));
        }
        sqlx::query(
            "INSERT INTO revocations (kind, value, reason, revoked_at) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT (kind, value) DO NOTHING",
        )
        .bind(revocation_kind_str(kind))
        .bind(value)
        .bind(reason)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn is_revoked(&self, kind: RevocationKind, value: &[u8]) -> Result<bool> {
        let row = sqlx::query("SELECT 1 FROM revocations WHERE kind = ?1 AND value = ?2")
            .bind(revocation_kind_str(kind))
            .bind(value)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.is_some())
    }

    async fn list_revocations(&self) -> Result<Vec<Revocation>> {
        sqlx::query("SELECT kind, value, reason, revoked_at FROM revocations ORDER BY revoked_at, kind, value")
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(|r| {
                let kind: String = r.try_get("kind")?;
                Ok(Revocation {
                    kind: parse_revocation_kind(&kind)?,
                    value: r.try_get("value")?,
                    reason: r.try_get("reason")?,
                    revoked_at: r.try_get("revoked_at")?,
                })
            })
            .collect()
    }
}

// -------------------------------------------------------------- Decisions

fn action_str(a: Action) -> &'static str {
    match a {
        Action::Unspecified => "unspecified",
        Action::Block => "block",
        Action::Allow => "allow",
        Action::Observe => "observe",
    }
}

/// Checks what a decision needs before it is stored (see [`DecisionStore::put_decision`]).
fn check_decision(zone_id: &str, body: &DecisionBody) -> Result<(String, Action)> {
    validate_id(zone_id)?;
    if body.decision_id.len() != DECISION_ID_LEN {
        return Err(StoreError::InvalidInput("decision_id must be 16 bytes"));
    }
    let target = target_string(
        body.target
            .as_ref()
            .ok_or(StoreError::InvalidInput("decision target missing"))?,
    )?;
    let action =
        Action::try_from(body.action).map_err(|_| StoreError::InvalidInput("decision action"))?;
    if action == Action::Unspecified {
        return Err(StoreError::InvalidInput("decision action unspecified"));
    }
    if body.expires_at_ms <= 0 {
        return Err(StoreError::InvalidInput("decision expires_at"));
    }
    Ok((target, action))
}

/// Stores a checked decision in the open transaction: next version of the zone, upsert of the
/// row and a log entry `upsert`.
async fn store_decision_tx(
    tx: &mut Transaction<'_, Sqlite>,
    zone_id: &str,
    mut body: DecisionBody,
    target: &str,
    action: Action,
) -> Result<DecisionBody> {
    let version = next_version(tx, zone_id).await?;
    body.zone_id = zone_id.to_owned();
    body.version = version;
    let encoded = body.encode_to_vec();
    if encoded.len() > MAX_BODY_LEN {
        return Err(StoreError::InvalidInput("decision too large"));
    }
    let version_i = to_i64(version)?;
    sqlx::query(
        "INSERT INTO decisions (zone_id, decision_id, version, body, target, action, expires_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
         ON CONFLICT (zone_id, decision_id) DO UPDATE SET version = excluded.version, \
         body = excluded.body, target = excluded.target, action = excluded.action, \
         expires_at = excluded.expires_at, removed_at = NULL",
    )
    .bind(zone_id)
    .bind(&body.decision_id)
    .bind(version_i)
    .bind(&encoded)
    .bind(target)
    .bind(action_str(action))
    .bind(body.expires_at_ms)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO decision_log (zone_id, version, op, decision_id) VALUES (?1, ?2, 'upsert', ?3)",
    )
    .bind(zone_id)
    .bind(version_i)
    .bind(&body.decision_id)
    .execute(&mut **tx)
    .await?;
    Ok(body)
}

/// Removes a decision in the open transaction: next version of the zone and a log entry
/// `remove`. Returns the version or `None` if no such decision is active. With
/// `require_unexpired`, a decision whose expiry is at or before `now` also counts as inactive.
async fn remove_decision_tx(
    tx: &mut Transaction<'_, Sqlite>,
    zone_id: &str,
    decision_id: &[u8],
    now: Millis,
    require_unexpired: bool,
) -> Result<Option<u64>> {
    let res = sqlx::query(
        "UPDATE decisions SET removed_at = ?3 \
         WHERE zone_id = ?1 AND decision_id = ?2 AND removed_at IS NULL \
         AND (?4 = 0 OR expires_at > ?3)",
    )
    .bind(zone_id)
    .bind(decision_id)
    .bind(now)
    .bind(i64::from(require_unexpired))
    .execute(&mut **tx)
    .await?;
    if res.rows_affected() == 0 {
        return Ok(None);
    }
    let version = next_version(tx, zone_id).await?;
    log_remove(tx, zone_id, decision_id, version).await?;
    Ok(Some(version))
}

#[async_trait]
impl DecisionStore for SqliteStore {
    async fn put_decision(&self, zone_id: &str, body: DecisionBody) -> Result<DecisionBody> {
        let (target, action) = check_decision(zone_id, &body)?;
        let mut tx = self.pool.begin().await?;
        let stored = store_decision_tx(&mut tx, zone_id, body, &target, action).await?;
        tx.commit().await?;
        Ok(stored)
    }

    async fn remove_decision(
        &self,
        zone_id: &str,
        decision_id: &[u8],
        now: Millis,
    ) -> Result<Option<u64>> {
        validate_id(zone_id)?;
        if decision_id.len() != DECISION_ID_LEN {
            return Err(StoreError::InvalidInput("decision_id must be 16 bytes"));
        }
        let mut tx = self.pool.begin().await?;
        let version = remove_decision_tx(&mut tx, zone_id, decision_id, now, false).await?;
        tx.commit().await?;
        Ok(version)
    }

    async fn replace_decision(
        &self,
        zone_id: &str,
        decision_id: &[u8],
        parts: Vec<DecisionBody>,
        now: Millis,
    ) -> Result<Option<DecisionReplacement>> {
        validate_id(zone_id)?;
        if decision_id.len() != DECISION_ID_LEN {
            return Err(StoreError::InvalidInput("decision_id must be 16 bytes"));
        }
        // Everything is checked before the first write.
        let mut checked = Vec::with_capacity(parts.len());
        for part in parts {
            let (target, action) = check_decision(zone_id, &part)?;
            checked.push((part, target, action));
        }
        let mut tx = self.pool.begin().await?;
        let Some(removed_version) =
            remove_decision_tx(&mut tx, zone_id, decision_id, now, true).await?
        else {
            // Not (or no longer) active: nothing is stored, the transaction is rolled back.
            return Ok(None);
        };
        let mut stored = Vec::with_capacity(checked.len());
        for (part, target, action) in checked {
            stored.push(store_decision_tx(&mut tx, zone_id, part, &target, action).await?);
        }
        tx.commit().await?;
        Ok(Some(DecisionReplacement {
            removed_version,
            stored,
        }))
    }

    async fn bump_version(&self, zone_id: &str) -> Result<u64> {
        validate_id(zone_id)?;
        // Own transaction: the first statement is the write that locks the zone's version row.
        let mut tx = self.pool.begin().await?;
        let version = next_version(&mut tx, zone_id).await?;
        tx.commit().await?;
        Ok(version)
    }

    async fn active_decisions(&self, zone_id: &str, now: Millis) -> Result<Vec<DecisionBody>> {
        validate_id(zone_id)?;
        sqlx::query(
            "SELECT body FROM decisions WHERE zone_id = ?1 AND removed_at IS NULL AND expires_at > ?2 \
             ORDER BY version",
        )
        .bind(zone_id)
        .bind(now)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|r| decode_body(&r.try_get::<Vec<u8>, _>("body")?))
        .collect()
    }

    async fn active_decisions_overlapping(
        &self,
        zone_id: &str,
        now: Millis,
        net: &ipnet::IpNet,
    ) -> Result<Vec<DecisionBody>> {
        validate_id(zone_id)?;
        // Candidates: allow decisions (always), decisions with a prefix length <= that of the
        // target (possible supernets) and, for IPv4 targets, those with the same text prefix
        // of the complete octets (possible subnets). For IPv6 all IPv6 targets qualify.
        // The exact check follows below.
        let (like, v6) = match net {
            ipnet::IpNet::V4(n) => {
                let octets = n.network().octets();
                let full = usize::from(n.prefix_len() / 8);
                let mut text = String::new();
                for o in &octets[..full] {
                    text.push_str(&o.to_string());
                    text.push('.');
                }
                text.push('%');
                (text, 0_i64)
            }
            ipnet::IpNet::V6(_) => ("-".to_owned(), 1_i64),
        };
        let rows = sqlx::query(
            "SELECT body FROM decisions WHERE zone_id = ?1 AND removed_at IS NULL \
             AND expires_at > ?2 AND (action = 'allow' \
             OR CAST(substr(target, instr(target, '/') + 1) AS INTEGER) <= ?3 \
             OR target LIKE ?4 OR (?5 = 1 AND instr(target, ':') > 0)) ORDER BY version",
        )
        .bind(zone_id)
        .bind(now)
        .bind(i64::from(net.prefix_len()))
        .bind(like)
        .bind(v6)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::new();
        for r in &rows {
            let body = decode_body(&r.try_get::<Vec<u8>, _>("body")?)?;
            let overlaps = body.action == i32::from(Action::Allow)
                || body
                    .target
                    .as_ref()
                    .and_then(|t| swarmblock_core::blocklist::ip_prefix_to_net(t).ok())
                    .is_some_and(|dn| dn.contains(net) || net.contains(&dn));
            if overlaps {
                out.push(body);
            }
        }
        Ok(out)
    }

    async fn snapshot(&self, zone_id: &str, now: Millis) -> Result<Snapshot> {
        validate_id(zone_id)?;
        let mut tx = self.pool.begin().await?;
        let version: i64 = sqlx::query("SELECT version FROM zones WHERE zone_id = ?1")
            .bind(zone_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(StoreError::NotFound)?
            .try_get("version")?;
        let decisions = sqlx::query(
            "SELECT body FROM decisions WHERE zone_id = ?1 AND removed_at IS NULL AND expires_at > ?2 \
             ORDER BY version",
        )
        .bind(zone_id)
        .bind(now)
        .fetch_all(&mut *tx)
        .await?
        .iter()
        .map(|r| decode_body(&r.try_get::<Vec<u8>, _>("body")?))
        .collect::<Result<Vec<_>>>()?;
        Ok(Snapshot {
            zone_id: zone_id.to_owned(),
            version: to_u64(version)?,
            decisions,
        })
    }

    async fn changes_since(&self, zone_id: &str, from_version: u64) -> Result<ChangesResult> {
        validate_id(zone_id)?;
        let Ok(from) = i64::try_from(from_version) else {
            return Ok(ChangesResult::NeedSnapshot);
        };
        let mut tx = self.pool.begin().await?;
        let zone = sqlx::query("SELECT version, compacted_through FROM zones WHERE zone_id = ?1")
            .bind(zone_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(StoreError::NotFound)?;
        let current: i64 = zone.try_get("version")?;
        let compacted: i64 = zone.try_get("compacted_through")?;
        if from < compacted || from > current {
            return Ok(ChangesResult::NeedSnapshot);
        }
        let rows = sqlx::query(
            "SELECT l.version AS version, l.op AS op, l.decision_id AS decision_id, d.body AS body \
             FROM decision_log l LEFT JOIN decisions d \
               ON d.zone_id = l.zone_id AND d.decision_id = l.decision_id \
             WHERE l.zone_id = ?1 AND l.version > ?2 ORDER BY l.version",
        )
        .bind(zone_id)
        .bind(from)
        .fetch_all(&mut *tx)
        .await?;

        // Only the last log entry counts per decision.
        let mut last: HashMap<Vec<u8>, usize> = HashMap::new();
        for (i, r) in rows.iter().enumerate() {
            last.insert(r.try_get("decision_id")?, i);
        }
        let mut entries = Vec::new();
        for (i, r) in rows.iter().enumerate() {
            let id: Vec<u8> = r.try_get("decision_id")?;
            if last.get(&id) != Some(&i) {
                continue;
            }
            let op: String = r.try_get("op")?;
            let version = to_u64(r.try_get("version")?)?;
            match op.as_str() {
                "remove" => entries.push(Change::Remove {
                    decision_id: id,
                    version,
                }),
                "upsert" => {
                    let body: Option<Vec<u8>> = r.try_get("body")?;
                    let body = body.ok_or(StoreError::Corrupt("log entry without decision"))?;
                    entries.push(Change::Upsert(decode_body(&body)?));
                }
                _ => return Err(StoreError::Corrupt("log op")),
            }
        }
        Ok(ChangesResult::Changes(Changes {
            zone_id: zone_id.to_owned(),
            from_version,
            to_version: to_u64(current)?,
            entries,
        }))
    }

    async fn expire(&self, now: Millis) -> Result<Vec<Expired>> {
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query(
            "UPDATE decisions SET removed_at = ?1 WHERE removed_at IS NULL AND expires_at <= ?1 \
             RETURNING zone_id, decision_id",
        )
        .bind(now)
        .fetch_all(&mut *tx)
        .await?;
        let mut items: Vec<(String, Vec<u8>)> = rows
            .iter()
            .map(|r| Ok((r.try_get("zone_id")?, r.try_get("decision_id")?)))
            .collect::<Result<_>>()?;
        items.sort();
        let mut out = Vec::with_capacity(items.len());
        for (zone_id, decision_id) in items {
            let version = next_version(&mut tx, &zone_id).await?;
            log_remove(&mut tx, &zone_id, &decision_id, version).await?;
            out.push(Expired {
                zone_id,
                decision_id,
                version,
            });
        }
        tx.commit().await?;
        Ok(out)
    }

    async fn compact_log(&self) -> Result<u64> {
        let retention = to_i64(self.log_retention)?;
        let mut tx = self.pool.begin().await?;
        // Start a write (lock), then compact per zone.
        let zones = sqlx::query(
            "UPDATE zones SET compacted_through = max(compacted_through, version - ?1) \
             WHERE version - ?1 > compacted_through RETURNING zone_id, compacted_through",
        )
        .bind(retention)
        .fetch_all(&mut *tx)
        .await?;
        let mut deleted = 0;
        for z in &zones {
            let zone_id: String = z.try_get("zone_id")?;
            let through: i64 = z.try_get("compacted_through")?;
            deleted += sqlx::query("DELETE FROM decision_log WHERE zone_id = ?1 AND version <= ?2")
                .bind(&zone_id)
                .bind(through)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            // Tombstones that no cursor needs anymore.
            sqlx::query(
                "DELETE FROM decisions WHERE zone_id = ?1 AND removed_at IS NOT NULL AND version <= ?2",
            )
            .bind(&zone_id)
            .bind(through)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(deleted)
    }
}

async fn log_remove(
    tx: &mut Transaction<'_, Sqlite>,
    zone_id: &str,
    decision_id: &[u8],
    version: u64,
) -> Result<()> {
    let v = to_i64(version)?;
    sqlx::query("UPDATE decisions SET version = ?3 WHERE zone_id = ?1 AND decision_id = ?2")
        .bind(zone_id)
        .bind(decision_id)
        .bind(v)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "INSERT INTO decision_log (zone_id, version, op, decision_id) VALUES (?1, ?2, 'remove', ?3)",
    )
    .bind(zone_id)
    .bind(v)
    .bind(decision_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------- Strikes

#[async_trait]
impl StrikeStore for SqliteStore {
    async fn get_strike(&self, target: &IpPrefix) -> Result<Option<Strike>> {
        let t = target_string(target)?;
        sqlx::query("SELECT strike, last_expires_at FROM strikes WHERE target = ?1")
            .bind(t)
            .fetch_optional(&self.pool)
            .await?
            .map(|r| {
                let s: i64 = r.try_get("strike")?;
                Ok(Strike {
                    strike: u8::try_from(s).map_err(|_| StoreError::Corrupt("strike"))?,
                    last_expires_at: r.try_get("last_expires_at")?,
                })
            })
            .transpose()
    }

    async fn set_strike(&self, target: &IpPrefix, strike: Strike) -> Result<()> {
        let t = target_string(target)?;
        sqlx::query(
            "INSERT INTO strikes (target, strike, last_expires_at) VALUES (?1, ?2, ?3) \
             ON CONFLICT (target) DO UPDATE SET strike = excluded.strike, \
             last_expires_at = excluded.last_expires_at",
        )
        .bind(t)
        .bind(i64::from(strike.strike))
        .bind(strike.last_expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn prune_strikes(&self, before: Millis) -> Result<u64> {
        Ok(
            sqlx::query("DELETE FROM strikes WHERE last_expires_at < ?1")
                .bind(before)
                .execute(&self.pool)
                .await?
                .rows_affected(),
        )
    }
}

// ----------------------------------------------------------------- Replay

fn check_batch(client_id: &str, batch_id: &[u8]) -> Result<()> {
    validate_id(client_id)?;
    if batch_id.is_empty() || batch_id.len() > MAX_BATCH_ID_LEN {
        return Err(StoreError::InvalidInput("batch_id length"));
    }
    Ok(())
}

#[async_trait]
impl ReplayStore for SqliteStore {
    async fn has_seen_batch(&self, client_id: &str, batch_id: &[u8]) -> Result<bool> {
        check_batch(client_id, batch_id)?;
        Ok(
            sqlx::query("SELECT 1 FROM seen_batches WHERE client_id = ?1 AND batch_id = ?2")
                .bind(client_id)
                .bind(batch_id)
                .fetch_optional(&self.pool)
                .await?
                .is_some(),
        )
    }

    async fn record_batch(&self, client_id: &str, batch_id: &[u8], now: Millis) -> Result<bool> {
        check_batch(client_id, batch_id)?;
        let res = sqlx::query(
            "INSERT INTO seen_batches (client_id, batch_id, seen_at) VALUES (?1, ?2, ?3) \
             ON CONFLICT (client_id, batch_id) DO NOTHING",
        )
        .bind(client_id)
        .bind(batch_id)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn forget_batch(&self, client_id: &str, batch_id: &[u8]) -> Result<bool> {
        check_batch(client_id, batch_id)?;
        let res = sqlx::query("DELETE FROM seen_batches WHERE client_id = ?1 AND batch_id = ?2")
            .bind(client_id)
            .bind(batch_id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn prune_seen_batches(&self, before: Millis) -> Result<u64> {
        Ok(sqlx::query("DELETE FROM seen_batches WHERE seen_at < ?1")
            .bind(before)
            .execute(&self.pool)
            .await?
            .rows_affected())
    }
}

// ------------------------------------------------------------------ Audit

#[async_trait]
impl AuditLog for SqliteStore {
    async fn append(&self, event: &NewAuditEvent) -> Result<i64> {
        check_text(&event.actor, MAX_TEXT_LEN, "audit actor")?;
        check_text(&event.action, MAX_TEXT_LEN, "audit action")?;
        if let Some(t) = &event.target {
            check_text(t, MAX_TEXT_LEN, "audit target")?;
        }
        let details = serde_json::to_string(&event.details)
            .map_err(|_| StoreError::InvalidInput("audit details"))?;
        if details.len() > MAX_DETAILS_LEN {
            return Err(StoreError::InvalidInput("audit details too large"));
        }
        let row = sqlx::query(
            "INSERT INTO audit_events (at, actor, action, target, details_json) \
             VALUES (?1, ?2, ?3, ?4, ?5) RETURNING id",
        )
        .bind(event.at)
        .bind(&event.actor)
        .bind(&event.action)
        .bind(&event.target)
        .bind(details)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.try_get("id")?)
    }

    async fn list_filtered(
        &self,
        filter: &AuditFilter,
        limit: u32,
        before_id: Option<i64>,
    ) -> Result<Vec<AuditEvent>> {
        for t in [&filter.action, &filter.actor].into_iter().flatten() {
            check_text(t, MAX_TEXT_LEN, "audit filter")?;
        }
        if let Some(z) = &filter.zone {
            validate_id(z)?;
        }
        // Zone IDs consist only of [a-z0-9-]: no LIKE wildcard in the pattern.
        let zone_like = filter.zone.as_ref().map(|z| format!("{z}/%"));
        sqlx::query(
            "SELECT id, at, actor, action, target, details_json FROM audit_events \
             WHERE (?1 IS NULL OR id < ?1) \
               AND (?3 IS NULL OR action = ?3) \
               AND (?4 IS NULL OR actor = ?4) \
               AND (?5 IS NULL OR ((target = ?5 OR target LIKE ?6) \
                    AND action NOT LIKE 'session.%' AND action NOT LIKE 'user.%')) \
               AND (?7 IS NULL OR at >= ?7) \
               AND (?8 IS NULL OR at <= ?8) \
             ORDER BY id DESC LIMIT ?2",
        )
        .bind(before_id)
        .bind(i64::from(limit.min(1000)))
        .bind(&filter.action)
        .bind(&filter.actor)
        .bind(&filter.zone)
        .bind(zone_like)
        .bind(filter.since)
        .bind(filter.until)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|r| {
            let details: String = r.try_get("details_json")?;
            Ok(AuditEvent {
                id: r.try_get("id")?,
                at: r.try_get("at")?,
                actor: r.try_get("actor")?,
                action: r.try_get("action")?,
                target: r.try_get("target")?,
                details: serde_json::from_str(&details)
                    .map_err(|_| StoreError::Corrupt("audit details"))?,
            })
        })
        .collect()
    }

    async fn prune(&self, before: Millis) -> Result<u64> {
        Ok(sqlx::query("DELETE FROM audit_events WHERE at < ?1")
            .bind(before)
            .execute(&self.pool)
            .await?
            .rows_affected())
    }
}

// ------------------------------------------------------------ Master state

#[async_trait]
impl StateStore for SqliteStore {
    async fn get_state(&self, key: &str) -> Result<Option<String>> {
        check_text(key, MAX_TEXT_LEN, "state key")?;
        sqlx::query("SELECT value FROM master_state WHERE key = ?1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?
            .map(|r| Ok(r.try_get("value")?))
            .transpose()
    }

    async fn set_state(&self, key: &str, value: &str) -> Result<()> {
        check_text(key, MAX_TEXT_LEN, "state key")?;
        if value.len() > MAX_STATE_VALUE_LEN {
            return Err(StoreError::InvalidInput("state value too large"));
        }
        sqlx::query(
            "INSERT INTO master_state (key, value) VALUES (?1, ?2) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        )
        .bind(key)
        .bind(value)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn delete_state(&self, key: &str) -> Result<()> {
        check_text(key, MAX_TEXT_LEN, "state key")?;
        sqlx::query("DELETE FROM master_state WHERE key = ?1")
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

// ------------------------------------------------------------- API tokens

fn api_token_from_row(row: &SqliteRow) -> Result<ApiTokenRecord> {
    let hash: Vec<u8> = row.try_get("hash")?;
    let role: String = row.try_get("role")?;
    let scope: String = row.try_get("scope")?;
    Ok(ApiTokenRecord {
        token_id: row.try_get("token_id")?,
        hash: hash
            .try_into()
            .map_err(|_| StoreError::Corrupt("api token hash length"))?,
        name: row.try_get("name")?,
        role: role
            .parse::<ApiRole>()
            .map_err(|_| StoreError::Corrupt("api token role"))?,
        scope: scope
            .parse::<ApiScope>()
            .map_err(|_| StoreError::Corrupt("api token scope"))?,
        expires_at: row.try_get("expires_at")?,
        created_at: row.try_get("created_at")?,
        last_used_at: opt_millis(row, "last_used_at")?,
        revoked_at: opt_millis(row, "revoked_at")?,
    })
}

#[async_trait]
impl ApiTokenStore for SqliteStore {
    async fn create_api_token(&self, token: &NewApiToken) -> Result<()> {
        check_text(&token.token_id, 64, "token id")?;
        check_text(&token.name, 64, "token name")?;
        let res = sqlx::query(
            "INSERT INTO api_tokens (token_id, hash, name, role, scope, expires_at, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(&token.token_id)
        .bind(token.hash.as_slice())
        .bind(&token.name)
        .bind(token.role.as_str())
        .bind(token.scope.to_text())
        .bind(token.expires_at)
        .bind(token.created_at)
        .execute(&self.pool)
        .await;
        match res {
            Ok(_) => Ok(()),
            Err(e) if is_unique_violation(&e) => Err(StoreError::AlreadyExists),
            Err(e) => Err(e.into()),
        }
    }

    async fn get_api_token(&self, token_id: &str) -> Result<Option<ApiTokenRecord>> {
        check_text(token_id, 64, "token id")?;
        sqlx::query("SELECT * FROM api_tokens WHERE token_id = ?1")
            .bind(token_id)
            .fetch_optional(&self.pool)
            .await?
            .map(|r| api_token_from_row(&r))
            .transpose()
    }

    async fn list_api_tokens(&self) -> Result<Vec<ApiTokenRecord>> {
        sqlx::query("SELECT * FROM api_tokens ORDER BY created_at DESC, token_id")
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(api_token_from_row)
            .collect()
    }

    async fn revoke_api_token(&self, token_id: &str, now: Millis) -> Result<bool> {
        check_text(token_id, 64, "token id")?;
        let res = sqlx::query(
            "UPDATE api_tokens SET revoked_at = ?2 WHERE token_id = ?1 AND revoked_at IS NULL",
        )
        .bind(token_id)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn touch_api_token(&self, token_id: &str, now: Millis) -> Result<()> {
        check_text(token_id, 64, "token id")?;
        sqlx::query("UPDATE api_tokens SET last_used_at = ?2 WHERE token_id = ?1")
            .bind(token_id)
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

// ----------------------------------------------------- Users and sessions

fn user_from_row(row: &SqliteRow) -> Result<UserRecord> {
    let role: String = row.try_get("role")?;
    let scope: String = row.try_get("scope")?;
    let disabled: i64 = row.try_get("disabled")?;
    Ok(UserRecord {
        name: row.try_get("name")?,
        password_hash: row.try_get("password_hash")?,
        role: role
            .parse::<ApiRole>()
            .map_err(|_| StoreError::Corrupt("user role"))?,
        scope: scope
            .parse::<ApiScope>()
            .map_err(|_| StoreError::Corrupt("user scope"))?,
        totp_secret: row.try_get("totp_secret")?,
        totp_last_step: row.try_get("totp_last_step")?,
        disabled: disabled != 0,
        created_at: row.try_get("created_at")?,
        last_login: opt_millis(row, "last_login")?,
    })
}

fn session_hash_from(row: &SqliteRow) -> Result<[u8; 32]> {
    let h: Vec<u8> = row.try_get("session_hash")?;
    h.try_into()
        .map_err(|_| StoreError::Corrupt("session hash length"))
}

/// `LastAdmin` if `name` is an active `admin@master` and no other active
/// `admin@master` exists (within the caller's transaction).
async fn ensure_other_admin(tx: &mut sqlx::SqliteConnection, name: &str) -> Result<()> {
    let is_active_admin: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM users \
         WHERE name = ?1 AND role = 'admin' AND scope = 'master' AND disabled = 0",
    )
    .bind(name)
    .fetch_one(&mut *tx)
    .await?;
    if is_active_admin == 0 {
        return Ok(());
    }
    let others: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM users \
         WHERE name <> ?1 AND role = 'admin' AND scope = 'master' AND disabled = 0",
    )
    .bind(name)
    .fetch_one(&mut *tx)
    .await?;
    if others == 0 {
        return Err(StoreError::LastAdmin);
    }
    Ok(())
}

#[async_trait]
impl UserStore for SqliteStore {
    async fn create_user(&self, user: &NewUser) -> Result<()> {
        check_text(&user.name, 64, "user name")?;
        check_text(&user.password_hash, 512, "password hash")?;
        let res = sqlx::query(
            "INSERT INTO users (name, password_hash, role, scope, totp_secret, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(&user.name)
        .bind(&user.password_hash)
        .bind(user.role.as_str())
        .bind(user.scope.to_text())
        .bind(user.totp_secret.as_slice())
        .bind(user.created_at)
        .execute(&self.pool)
        .await;
        match res {
            Ok(_) => Ok(()),
            Err(e) if is_unique_violation(&e) => Err(StoreError::AlreadyExists),
            Err(e) => Err(e.into()),
        }
    }

    async fn get_user(&self, name: &str) -> Result<Option<UserRecord>> {
        check_text(name, 64, "user name")?;
        sqlx::query("SELECT * FROM users WHERE name = ?1")
            .bind(name)
            .fetch_optional(&self.pool)
            .await?
            .map(|r| user_from_row(&r))
            .transpose()
    }

    async fn list_users(&self) -> Result<Vec<UserRecord>> {
        sqlx::query("SELECT * FROM users ORDER BY name")
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(user_from_row)
            .collect()
    }

    async fn delete_user(&self, name: &str, keep_admin: bool) -> Result<bool> {
        check_text(name, 64, "user name")?;
        let mut tx = self.pool.begin().await?;
        if keep_admin {
            ensure_other_admin(&mut tx, name).await?;
        }
        let found = sqlx::query("DELETE FROM users WHERE name = ?1")
            .bind(name)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            == 1;
        tx.commit().await?;
        Ok(found)
    }

    async fn set_user_disabled(
        &self,
        name: &str,
        disabled: bool,
        keep_admin: bool,
    ) -> Result<bool> {
        check_text(name, 64, "user name")?;
        let mut tx = self.pool.begin().await?;
        if keep_admin && disabled {
            ensure_other_admin(&mut tx, name).await?;
        }
        let found = sqlx::query("UPDATE users SET disabled = ?2 WHERE name = ?1")
            .bind(name)
            .bind(i64::from(disabled))
            .execute(&mut *tx)
            .await?
            .rows_affected()
            == 1;
        if found && disabled {
            sqlx::query("DELETE FROM sessions WHERE user_name = ?1")
                .bind(name)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(found)
    }

    async fn replace_user_totp(&self, name: &str, secret: &[u8]) -> Result<bool> {
        check_text(name, 64, "user name")?;
        let mut tx = self.pool.begin().await?;
        let found =
            sqlx::query("UPDATE users SET totp_secret = ?2, totp_last_step = 0 WHERE name = ?1")
                .bind(name)
                .bind(secret)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                == 1;
        if found {
            sqlx::query("DELETE FROM sessions WHERE user_name = ?1")
                .bind(name)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(found)
    }

    async fn consume_totp_step(&self, name: &str, step: i64) -> Result<bool> {
        check_text(name, 64, "user name")?;
        Ok(sqlx::query(
            "UPDATE users SET totp_last_step = ?2 WHERE name = ?1 AND totp_last_step < ?2",
        )
        .bind(name)
        .bind(step)
        .execute(&self.pool)
        .await?
        .rows_affected()
            == 1)
    }

    async fn record_login(&self, name: &str, now: Millis) -> Result<()> {
        check_text(name, 64, "user name")?;
        sqlx::query("UPDATE users SET last_login = ?2 WHERE name = ?1")
            .bind(name)
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn create_session(&self, s: &NewSession) -> Result<()> {
        check_text(&s.user_name, 64, "user name")?;
        check_text(&s.csrf_token, 128, "csrf token")?;
        check_text(&s.ip, 64, "session ip")?;
        if s.user_agent.len() > MAX_TEXT_LEN || s.user_agent.chars().any(char::is_control) {
            return Err(StoreError::InvalidInput("session user agent"));
        }
        sqlx::query(
            "INSERT INTO sessions (session_hash, user_name, csrf_token, created_at, last_seen, \
             expires_at, ip, user_agent) VALUES (?1, ?2, ?3, ?4, ?4, ?5, ?6, ?7)",
        )
        .bind(s.session_hash.as_slice())
        .bind(&s.user_name)
        .bind(&s.csrf_token)
        .bind(s.created_at)
        .bind(s.expires_at)
        .bind(&s.ip)
        .bind(&s.user_agent)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_session(&self, session_hash: &[u8; 32]) -> Result<Option<SessionRecord>> {
        sqlx::query(
            "SELECT s.session_hash, s.user_name, s.csrf_token, s.created_at, s.last_seen, \
             s.expires_at, u.role, u.scope, u.disabled \
             FROM sessions s JOIN users u ON u.name = s.user_name WHERE s.session_hash = ?1",
        )
        .bind(session_hash.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .map(|r| {
            let role: String = r.try_get("role")?;
            let scope: String = r.try_get("scope")?;
            let disabled: i64 = r.try_get("disabled")?;
            Ok(SessionRecord {
                session_hash: session_hash_from(&r)?,
                user_name: r.try_get("user_name")?,
                csrf_token: r.try_get("csrf_token")?,
                created_at: r.try_get("created_at")?,
                last_seen: r.try_get("last_seen")?,
                expires_at: r.try_get("expires_at")?,
                role: role
                    .parse::<ApiRole>()
                    .map_err(|_| StoreError::Corrupt("user role"))?,
                scope: scope
                    .parse::<ApiScope>()
                    .map_err(|_| StoreError::Corrupt("user scope"))?,
                disabled: disabled != 0,
            })
        })
        .transpose()
    }

    async fn touch_session(&self, session_hash: &[u8; 32], now: Millis) -> Result<()> {
        sqlx::query("UPDATE sessions SET last_seen = ?2 WHERE session_hash = ?1")
            .bind(session_hash.as_slice())
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn delete_session(&self, session_hash: &[u8; 32]) -> Result<bool> {
        Ok(sqlx::query("DELETE FROM sessions WHERE session_hash = ?1")
            .bind(session_hash.as_slice())
            .execute(&self.pool)
            .await?
            .rows_affected()
            == 1)
    }

    async fn prune_sessions(&self, now: Millis, idle_before: Millis) -> Result<u64> {
        Ok(
            sqlx::query("DELETE FROM sessions WHERE expires_at <= ?1 OR last_seen < ?2")
                .bind(now)
                .bind(idle_before)
                .execute(&self.pool)
                .await?
                .rows_affected(),
        )
    }
}

// -------------------------------------------------------------- Allowlists

#[async_trait]
impl AllowlistStore for SqliteStore {
    async fn get_allowlist(&self, scope: &str) -> Result<Option<Vec<String>>> {
        check_text(scope, 70, "allowlist scope")?;
        sqlx::query("SELECT entries_json FROM allowlists WHERE scope = ?1")
            .bind(scope)
            .fetch_optional(&self.pool)
            .await?
            .map(|r| {
                let text: String = r.try_get("entries_json")?;
                serde_json::from_str(&text).map_err(|_| StoreError::Corrupt("allowlist entries"))
            })
            .transpose()
    }

    async fn set_allowlist(
        &self,
        scope: &str,
        entries: &[String],
        now: Millis,
        updated_by: &str,
    ) -> Result<()> {
        check_text(scope, 70, "allowlist scope")?;
        check_text(updated_by, MAX_TEXT_LEN, "allowlist updater")?;
        let text = serde_json::to_string(entries)
            .map_err(|_| StoreError::InvalidInput("allowlist entries"))?;
        if text.len() > MAX_POLICY_LEN {
            return Err(StoreError::InvalidInput("allowlist too large"));
        }
        sqlx::query(
            "INSERT INTO allowlists (scope, entries_json, updated_at, updated_by) \
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT (scope) DO UPDATE SET \
             entries_json = excluded.entries_json, updated_at = excluded.updated_at, \
             updated_by = excluded.updated_by",
        )
        .bind(scope)
        .bind(text)
        .bind(now)
        .bind(updated_by)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_allowlists(&self) -> Result<Vec<(String, Vec<String>)>> {
        sqlx::query("SELECT scope, entries_json FROM allowlists ORDER BY scope")
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(|r| {
                let text: String = r.try_get("entries_json")?;
                let entries = serde_json::from_str(&text)
                    .map_err(|_| StoreError::Corrupt("allowlist entries"))?;
                Ok((r.try_get("scope")?, entries))
            })
            .collect()
    }
}

// ------------------------------------------------------------------- Peers

const MAX_PEER_JSON_LEN: usize = 16 * 1024;
const MAX_PEER_CA_LEN: usize = 16 * 1024;
const MAX_INBOX_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

fn peer_from_row(row: &SqliteRow) -> Result<PeerRecord> {
    let key_id_vec: Vec<u8> = row.try_get("key_id")?;
    let key_id: [u8; KEY_ID_LEN] = key_id_vec
        .try_into()
        .map_err(|_| StoreError::Corrupt("peer key_id length"))?;
    let fp: Option<Vec<u8>> = row.try_get("cert_fingerprint")?;
    let cert_fingerprint = fp
        .map(|v| {
            <[u8; 32]>::try_from(v).map_err(|_| StoreError::Corrupt("peer cert fingerprint length"))
        })
        .transpose()?;
    let role: String = row.try_get("role")?;
    let trust: String = row.try_get("trust_level")?;
    let mode: String = row.try_get("receive_mode")?;
    Ok(PeerRecord {
        peer_id: row.try_get("peer_id")?,
        endpoint: row.try_get("endpoint")?,
        tls_server_name: row.try_get("tls_server_name")?,
        ca_cert_der: row.try_get("ca_cert_der")?,
        cert_fingerprint,
        public_key: row.try_get("public_key")?,
        key_id,
        operator_id: row.try_get("operator_id")?,
        canary: row.try_get("canary")?,
        role: role.parse().map_err(|_| StoreError::Corrupt("peer role"))?,
        trust_level: trust
            .parse::<TrustLevel>()
            .map_err(|_| StoreError::Corrupt("peer trust level"))?,
        trust_score: row.try_get("trust_score")?,
        send_enabled: row.try_get("send_enabled")?,
        receive_mode: mode
            .parse::<ReceiveMode>()
            .map_err(|_| StoreError::Corrupt("peer receive mode"))?,
        accept_policy_json: row.try_get("accept_policy_json")?,
        forward_policy_json: row.try_get("forward_policy_json")?,
        rate_limits_json: row.try_get("rate_limits_json")?,
        enabled: row.try_get("enabled")?,
        created_at: row.try_get("created_at")?,
        account_id: row.try_get("account_id")?,
    })
}

fn validate_peer_fields(p: &PeerRecord) -> Result<()> {
    check_text(&p.endpoint, MAX_TEXT_LEN, "peer endpoint")?;
    check_text(&p.tls_server_name, MAX_TEXT_LEN, "peer tls server name")?;
    if let Some(o) = &p.operator_id {
        check_text(o, MAX_TEXT_LEN, "peer operator id")?;
    }
    if !p.trust_score.is_finite() {
        return Err(StoreError::InvalidInput("trust score must be finite"));
    }
    for json in [
        &p.accept_policy_json,
        &p.forward_policy_json,
        &p.rate_limits_json,
    ] {
        if json.len() > MAX_PEER_JSON_LEN {
            return Err(StoreError::InvalidInput("peer policy too large"));
        }
        if !serde_json::from_str::<serde_json::Value>(json).is_ok_and(|v| v.is_object()) {
            return Err(StoreError::InvalidInput(
                "peer policy must be a JSON object",
            ));
        }
    }
    Ok(())
}

#[async_trait]
impl PeerStore for SqliteStore {
    async fn add_peer(&self, p: &PeerRecord) -> Result<()> {
        validate_id(&p.peer_id)?;
        validate_peer_fields(p)?;
        if p.ca_cert_der.is_empty() || p.ca_cert_der.len() > MAX_PEER_CA_LEN {
            return Err(StoreError::InvalidInput("peer ca certificate"));
        }
        let key = HybridPublicKey::from_bytes(&p.public_key)
            .map_err(|_| StoreError::InvalidInput("hybrid public key"))?;
        if key.key_id().as_bytes() != &p.key_id {
            return Err(StoreError::InvalidInput("peer key id does not match key"));
        }
        let mut tx = self.pool.begin().await?;
        let res = sqlx::query(
            "INSERT INTO peers (peer_id, endpoint, tls_server_name, ca_cert_der, cert_fingerprint, \
             public_key, key_id, operator_id, role, trust_level, trust_score, send_enabled, \
             receive_mode, accept_policy_json, forward_policy_json, rate_limits_json, enabled, \
             created_at, canary, account_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, \
             ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
        )
        .bind(&p.peer_id)
        .bind(&p.endpoint)
        .bind(&p.tls_server_name)
        .bind(&p.ca_cert_der)
        .bind(p.cert_fingerprint.as_ref().map(<[u8; 32]>::as_slice))
        .bind(&p.public_key)
        .bind(p.key_id.as_slice())
        .bind(&p.operator_id)
        .bind(p.role.as_str())
        .bind(p.trust_level.as_str())
        .bind(p.trust_score)
        .bind(p.send_enabled)
        .bind(p.receive_mode.as_str())
        .bind(&p.accept_policy_json)
        .bind(&p.forward_policy_json)
        .bind(&p.rate_limits_json)
        .bind(p.enabled)
        .bind(p.created_at)
        .bind(p.canary)
        .bind(&p.account_id)
        .execute(&mut *tx)
        .await;
        match res {
            Ok(_) => {}
            Err(e) if is_unique_violation(&e) => return Err(StoreError::AlreadyExists),
            Err(e) => return Err(e.into()),
        }
        sqlx::query("INSERT INTO peer_seq (peer_id) VALUES (?1)")
            .bind(&p.peer_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn get_peer(&self, peer_id: &str) -> Result<Option<PeerRecord>> {
        validate_id(peer_id)?;
        sqlx::query("SELECT * FROM peers WHERE peer_id = ?1")
            .bind(peer_id)
            .fetch_optional(&self.pool)
            .await?
            .map(|r| peer_from_row(&r))
            .transpose()
    }

    async fn list_peers(&self) -> Result<Vec<PeerRecord>> {
        sqlx::query("SELECT * FROM peers ORDER BY peer_id")
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(peer_from_row)
            .collect()
    }

    async fn update_peer(&self, p: &PeerRecord) -> Result<()> {
        validate_id(&p.peer_id)?;
        validate_peer_fields(p)?;
        let res = sqlx::query(
            "UPDATE peers SET endpoint = ?2, tls_server_name = ?3, operator_id = ?4, role = ?5, \
             trust_level = ?6, trust_score = ?7, send_enabled = ?8, receive_mode = ?9, \
             accept_policy_json = ?10, forward_policy_json = ?11, rate_limits_json = ?12, \
             enabled = ?13, canary = ?14 WHERE peer_id = ?1",
        )
        .bind(&p.peer_id)
        .bind(&p.endpoint)
        .bind(&p.tls_server_name)
        .bind(&p.operator_id)
        .bind(p.role.as_str())
        .bind(p.trust_level.as_str())
        .bind(p.trust_score)
        .bind(p.send_enabled)
        .bind(p.receive_mode.as_str())
        .bind(&p.accept_policy_json)
        .bind(&p.forward_policy_json)
        .bind(&p.rate_limits_json)
        .bind(p.enabled)
        .bind(p.canary)
        .execute(&self.pool)
        .await?;
        expect_one(res.rows_affected())
    }

    async fn remove_peer(&self, peer_id: &str) -> Result<()> {
        validate_id(peer_id)?;
        let mut tx = self.pool.begin().await?;
        let res = sqlx::query("DELETE FROM peers WHERE peer_id = ?1")
            .bind(peer_id)
            .execute(&mut *tx)
            .await?;
        // The rollback counter of the key directory belongs to the pinned
        // key and ends with the peer.
        sqlx::query("DELETE FROM key_directories WHERE issuer_master_id = ?1")
            .bind(peer_id)
            .execute(&mut *tx)
            .await?;
        expect_one(res.rows_affected())?;
        tx.commit().await?;
        Ok(())
    }

    async fn next_out_seq(&self, peer_id: &str) -> Result<u64> {
        validate_id(peer_id)?;
        let row = sqlx::query(
            "UPDATE peer_seq SET out_seq = out_seq + 1 WHERE peer_id = ?1 RETURNING out_seq",
        )
        .bind(peer_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        to_u64(row.try_get("out_seq")?)
    }

    async fn get_peer_seq(&self, peer_id: &str) -> Result<PeerSeq> {
        validate_id(peer_id)?;
        let row = sqlx::query("SELECT out_seq, in_seq FROM peer_seq WHERE peer_id = ?1")
            .bind(peer_id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::NotFound)?;
        Ok(PeerSeq {
            out_seq: to_u64(row.try_get("out_seq")?)?,
            in_seq: to_u64(row.try_get("in_seq")?)?,
        })
    }

    async fn advance_in_seq(&self, peer_id: &str, seq: u64) -> Result<bool> {
        validate_id(peer_id)?;
        let seq = to_i64(seq)?;
        let res = sqlx::query("UPDATE peer_seq SET in_seq = ?2 WHERE peer_id = ?1 AND in_seq < ?2")
            .bind(peer_id)
            .bind(seq)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn add_peer_inbox(&self, e: &NewInboxEntry) -> Result<i64> {
        validate_id(&e.peer_id)?;
        let payload = e.payload.as_deref().unwrap_or(&[]);
        if payload.len() > MAX_INBOX_PAYLOAD_LEN || e.origin_claimed.len() > MAX_TEXT_LEN {
            return Err(StoreError::InvalidInput("inbox entry too large"));
        }
        let row = sqlx::query(
            "INSERT INTO peer_inbox (peer_id, received_at, sequence, kind, origin_claimed, hops, \
             receive_mode, payload, payload_size, payload_hash) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10) RETURNING id",
        )
        .bind(&e.peer_id)
        .bind(e.received_at)
        .bind(to_i64(e.sequence)?)
        .bind(e.kind.as_str())
        .bind(&e.origin_claimed)
        .bind(i64::from(e.hops))
        .bind(e.receive_mode.as_str())
        .bind(payload)
        .bind(to_i64(e.payload_size)?)
        .bind(e.payload_hash.as_slice())
        .fetch_one(&self.pool)
        .await?;
        Ok(row.try_get("id")?)
    }

    async fn list_peer_inbox(&self, peer_id: Option<&str>, limit: u32) -> Result<Vec<InboxEntry>> {
        let rows = match peer_id {
            Some(id) => {
                validate_id(id)?;
                sqlx::query("SELECT * FROM peer_inbox WHERE peer_id = ?1 ORDER BY id LIMIT ?2")
                    .bind(id)
                    .bind(i64::from(limit))
                    .fetch_all(&self.pool)
                    .await?
            }
            None => {
                sqlx::query("SELECT * FROM peer_inbox ORDER BY id LIMIT ?1")
                    .bind(i64::from(limit))
                    .fetch_all(&self.pool)
                    .await?
            }
        };
        rows.iter()
            .map(|r| {
                Ok(InboxEntry {
                    id: r.try_get("id")?,
                    peer_id: r.try_get("peer_id")?,
                    received_at: r.try_get("received_at")?,
                    sequence: to_u64(r.try_get("sequence")?)?,
                    kind: r.try_get("kind")?,
                    origin_claimed: r.try_get("origin_claimed")?,
                    hops: u32::try_from(r.try_get::<i64, _>("hops")?)
                        .map_err(|_| StoreError::Corrupt("inbox hops"))?,
                    receive_mode: r.try_get("receive_mode")?,
                    payload: r.try_get("payload")?,
                    payload_size: to_u64(r.try_get("payload_size")?)?,
                    payload_hash: r.try_get("payload_hash")?,
                })
            })
            .collect()
    }

    async fn count_peer_inbox(&self, peer_id: &str) -> Result<u64> {
        validate_id(peer_id)?;
        let row = sqlx::query("SELECT COUNT(*) AS n FROM peer_inbox WHERE peer_id = ?1")
            .bind(peer_id)
            .fetch_one(&self.pool)
            .await?;
        to_u64(row.try_get("n")?)
    }

    async fn prune_peer_inbox(&self, before: Millis) -> Result<u64> {
        let res = sqlx::query("DELETE FROM peer_inbox WHERE received_at < ?1")
            .bind(before)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    async fn trim_peer_inbox(&self, peer_id: &str, keep: u64) -> Result<u64> {
        validate_id(peer_id)?;
        let res = sqlx::query(
            "DELETE FROM peer_inbox WHERE peer_id = ?1 AND id <= \
             (SELECT id FROM peer_inbox WHERE peer_id = ?1 ORDER BY id DESC LIMIT 1 OFFSET ?2)",
        )
        .bind(peer_id)
        .bind(to_i64(keep)?)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    async fn adjust_peer_trust(
        &self,
        peer_id: &str,
        delta: f64,
        min: f64,
        max: f64,
    ) -> Result<Option<f64>> {
        validate_id(peer_id)?;
        if !(delta.is_finite() && min.is_finite() && max.is_finite() && min <= max) {
            return Err(StoreError::InvalidInput("trust adjustment out of range"));
        }
        let mut tx = self.pool.begin().await?;
        let Some(row) = sqlx::query("SELECT trust_score FROM peers WHERE peer_id = ?1")
            .bind(peer_id)
            .fetch_optional(&mut *tx)
            .await?
        else {
            return Ok(None);
        };
        let old: f64 = row.try_get("trust_score")?;
        let new = if delta >= 0.0 {
            // Increase never beyond the cap, never a reduction.
            if old >= max {
                old
            } else {
                (old + delta).min(max)
            }
        } else if old <= min {
            old
        } else {
            (old + delta).max(min)
        };
        if new.to_bits() != old.to_bits() {
            sqlx::query("UPDATE peers SET trust_score = ?2 WHERE peer_id = ?1")
                .bind(peer_id)
                .bind(new)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(Some(new))
    }

    async fn add_peer_revocation(&self, r: &NewPeerRevocation) -> Result<bool> {
        check_text(&r.origin_master_id, MAX_TEXT_LEN, "origin_master_id")?;
        if r.remote_decision_id.len() != DECISION_ID_LEN
            || r.signed.len() > MAX_INBOX_PAYLOAD_LEN
            || r.body.len() > MAX_BODY_LEN
            || r.exclude.len() > 1024
        {
            return Err(StoreError::InvalidInput("peer revocation invalid"));
        }
        let exclude = serde_json::to_string(&r.exclude)
            .map_err(|_| StoreError::InvalidInput("peer revocation exclude"))?;
        let res = sqlx::query(
            "INSERT INTO peer_revocations (origin_master_id, remote_decision_id, version, \
             received_from, revoked_at, expires_at, signed, body, exclude_json) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT (origin_master_id, remote_decision_id, version) DO NOTHING",
        )
        .bind(&r.origin_master_id)
        .bind(&r.remote_decision_id)
        .bind(to_i64(r.version)?)
        .bind(&r.received_from)
        .bind(r.revoked_at)
        .bind(r.expires_at)
        .bind(&r.signed)
        .bind(&r.body)
        .bind(exclude)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn active_peer_revocations(&self, now: Millis) -> Result<Vec<PeerRevocationRecord>> {
        let rows = sqlx::query("SELECT * FROM peer_revocations WHERE expires_at > ?1 ORDER BY id")
            .bind(now)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(revocation_from_row).collect()
    }

    async fn prune_peer_revocations(&self, before: Millis) -> Result<u64> {
        let res = sqlx::query("DELETE FROM peer_revocations WHERE expires_at < ?1")
            .bind(before)
            .execute(&self.pool)
            .await?;
        let tomb = sqlx::query("DELETE FROM revocation_tombstones WHERE expires_at < ?1")
            .bind(before)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() + tomb.rows_affected())
    }

    async fn add_revocation_tombstone(
        &self,
        t: &NewRevocationTombstone,
        max_per_source: u64,
    ) -> Result<()> {
        check_text(&t.origin_master_id, MAX_TEXT_LEN, "origin_master_id")?;
        check_text(&t.source_peer_id, MAX_TEXT_LEN, "source_peer_id")?;
        if t.remote_decision_id.len() != DECISION_ID_LEN || max_per_source == 0 {
            return Err(StoreError::InvalidInput("revocation tombstone invalid"));
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO revocation_tombstones (origin_master_id, remote_decision_id, version, \
             source_peer_id, revoked_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
             ON CONFLICT (origin_master_id, remote_decision_id, version) DO UPDATE SET \
             expires_at = max(expires_at, excluded.expires_at)",
        )
        .bind(&t.origin_master_id)
        .bind(&t.remote_decision_id)
        .bind(to_i64(t.version)?)
        .bind(&t.source_peer_id)
        .bind(t.revoked_at)
        .bind(t.expires_at)
        .execute(&mut *tx)
        .await?;
        // Displace the oldest tombstones of this sender.
        sqlx::query(
            "DELETE FROM revocation_tombstones WHERE source_peer_id = ?1 AND id NOT IN \
             (SELECT id FROM revocation_tombstones WHERE source_peer_id = ?1 \
              ORDER BY id DESC LIMIT ?2)",
        )
        .bind(&t.source_peer_id)
        .bind(to_i64(max_per_source)?)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn has_revocation_tombstone(
        &self,
        origin_master_id: &str,
        remote_decision_id: &[u8],
        version: u64,
        now: Millis,
    ) -> Result<bool> {
        let row = sqlx::query(
            "SELECT 1 FROM revocation_tombstones WHERE origin_master_id = ?1 \
             AND remote_decision_id = ?2 AND version = ?3 AND expires_at > ?4",
        )
        .bind(origin_master_id)
        .bind(remote_decision_id)
        .bind(to_i64(version)?)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.is_some())
    }

    async fn get_key_directory(&self, issuer: &str) -> Result<Option<StoredKeyDirectory>> {
        let Some(row) = sqlx::query("SELECT * FROM key_directories WHERE issuer_master_id = ?1")
            .bind(issuer)
            .fetch_optional(&self.pool)
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(StoredKeyDirectory {
            issuer_master_id: row.try_get("issuer_master_id")?,
            issuer_key_id: row.try_get("issuer_key_id")?,
            version: to_u64(row.try_get("version")?)?,
            valid_until: row.try_get("valid_until")?,
            signed: row.try_get("signed")?,
        }))
    }

    async fn put_key_directory(&self, d: &StoredKeyDirectory, now: Millis) -> Result<bool> {
        check_text(&d.issuer_master_id, MAX_TEXT_LEN, "issuer_master_id")?;
        if d.signed.len() > MAX_INBOX_PAYLOAD_LEN {
            return Err(StoreError::InvalidInput("key directory too large"));
        }
        let res = sqlx::query(
            "INSERT INTO key_directories (issuer_master_id, issuer_key_id, version, valid_until, \
             updated_at, signed) VALUES (?1, ?6, ?2, ?3, ?4, ?5) \
             ON CONFLICT (issuer_master_id) DO UPDATE SET version = excluded.version, \
             issuer_key_id = excluded.issuer_key_id, \
             valid_until = excluded.valid_until, updated_at = excluded.updated_at, \
             signed = excluded.signed WHERE excluded.version > key_directories.version \
             OR excluded.issuer_key_id <> key_directories.issuer_key_id",
        )
        .bind(&d.issuer_master_id)
        .bind(to_i64(d.version)?)
        .bind(d.valid_until)
        .bind(now)
        .bind(&d.signed)
        .bind(&d.issuer_key_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn delete_key_directory(&self, issuer: &str) -> Result<()> {
        sqlx::query("DELETE FROM key_directories WHERE issuer_master_id = ?1")
            .bind(issuer)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

// ---------------------------------------------------------- Peer-Decisions

fn peer_decision_from_row(r: &SqliteRow) -> Result<PeerDecisionRecord> {
    let contributors: String = r.try_get("contributors_json")?;
    Ok(PeerDecisionRecord {
        id: r.try_get("id")?,
        zone_id: r.try_get("zone_id")?,
        origin_master_id: r.try_get("origin_master_id")?,
        remote_decision_id: r.try_get("remote_decision_id")?,
        peer_id: r.try_get("peer_id")?,
        contributors: serde_json::from_str(&contributors)
            .map_err(|_| StoreError::Corrupt("peer decision contributors"))?,
        local_decision_id: r.try_get("local_decision_id")?,
        enforced: r.try_get::<i64, _>("enforced")? != 0,
        target: r.try_get("target")?,
        covered: to_u64(r.try_get("covered")?)?,
        created_at: r.try_get("created_at")?,
        expires_at: r.try_get("expires_at")?,
        removed_at: opt_millis(r, "removed_at")?,
        removed_reason: r.try_get("removed_reason")?,
        confirmed_at: opt_millis(r, "confirmed_at")?,
        foreign_decision: r.try_get("foreign_decision")?,
        body: r.try_get("body")?,
    })
}

fn revocation_from_row(r: &sqlx::sqlite::SqliteRow) -> Result<PeerRevocationRecord> {
    let exclude: String = r.try_get("exclude_json")?;
    Ok(PeerRevocationRecord {
        id: r.try_get("id")?,
        origin_master_id: r.try_get("origin_master_id")?,
        remote_decision_id: r.try_get("remote_decision_id")?,
        version: u64::try_from(r.try_get::<i64, _>("version")?).unwrap_or(0),
        received_from: r.try_get("received_from")?,
        revoked_at: r.try_get("revoked_at")?,
        expires_at: r.try_get("expires_at")?,
        signed: r.try_get("signed")?,
        body: r.try_get("body")?,
        exclude: serde_json::from_str(&exclude).unwrap_or_default(),
    })
}

#[async_trait]
impl PeerDecisionStore for SqliteStore {
    async fn add_peer_decision(&self, d: &NewPeerDecision) -> Result<bool> {
        validate_id(&d.zone_id)?;
        validate_id(&d.peer_id)?;
        check_text(&d.origin_master_id, MAX_TEXT_LEN, "origin_master_id")?;
        check_text(&d.target, MAX_TEXT_LEN, "target")?;
        if d.remote_decision_id.len() != DECISION_ID_LEN
            || d.body.len() > MAX_BODY_LEN
            || d.foreign_decision.len() > MAX_INBOX_PAYLOAD_LEN
        {
            return Err(StoreError::InvalidInput("peer decision invalid"));
        }
        let contributors = serde_json::to_string(&d.contributors)
            .map_err(|_| StoreError::InvalidInput("peer decision contributors"))?;
        let res = sqlx::query(
            "INSERT INTO peer_decisions (zone_id, origin_master_id, remote_decision_id, peer_id, \
             contributors_json, local_decision_id, enforced, target, covered, created_at, \
             expires_at, foreign_decision, body) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
             ON CONFLICT (zone_id, origin_master_id, remote_decision_id) DO NOTHING",
        )
        .bind(&d.zone_id)
        .bind(&d.origin_master_id)
        .bind(&d.remote_decision_id)
        .bind(&d.peer_id)
        .bind(contributors)
        .bind(&d.local_decision_id)
        .bind(d.enforced)
        .bind(&d.target)
        .bind(to_i64(d.covered)?)
        .bind(d.created_at)
        .bind(d.expires_at)
        .bind(&d.foreign_decision)
        .bind(&d.body)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn get_peer_decision_by_remote(
        &self,
        zone_id: &str,
        origin_master_id: &str,
        remote_decision_id: &[u8],
    ) -> Result<Option<PeerDecisionRecord>> {
        sqlx::query(
            "SELECT * FROM peer_decisions WHERE zone_id = ?1 AND origin_master_id = ?2 \
             AND remote_decision_id = ?3",
        )
        .bind(zone_id)
        .bind(origin_master_id)
        .bind(remote_decision_id)
        .fetch_optional(&self.pool)
        .await?
        .as_ref()
        .map(peer_decision_from_row)
        .transpose()
    }

    async fn get_peer_decision_by_local(
        &self,
        zone_id: &str,
        local_decision_id: &[u8],
    ) -> Result<Option<PeerDecisionRecord>> {
        sqlx::query(
            "SELECT * FROM peer_decisions WHERE zone_id = ?1 AND local_decision_id = ?2 \
             AND removed_at IS NULL",
        )
        .bind(zone_id)
        .bind(local_decision_id)
        .fetch_optional(&self.pool)
        .await?
        .as_ref()
        .map(peer_decision_from_row)
        .transpose()
    }

    async fn active_peer_decisions(
        &self,
        now: Millis,
        zone_id: Option<&str>,
    ) -> Result<Vec<PeerDecisionRecord>> {
        let rows =
            match zone_id {
                Some(z) => sqlx::query(
                    "SELECT * FROM peer_decisions WHERE removed_at IS NULL AND expires_at > ?1 \
                     AND zone_id = ?2 ORDER BY id",
                )
                .bind(now)
                .bind(z)
                .fetch_all(&self.pool)
                .await?,
                None => sqlx::query(
                    "SELECT * FROM peer_decisions WHERE removed_at IS NULL AND expires_at > ?1 \
                     ORDER BY id",
                )
                .bind(now)
                .fetch_all(&self.pool)
                .await?,
            };
        rows.iter().map(peer_decision_from_row).collect()
    }

    async fn active_peer_decisions_by_remote(
        &self,
        origin_master_id: &str,
        remote_decision_id: &[u8],
        now: Millis,
    ) -> Result<Vec<PeerDecisionRecord>> {
        let rows = sqlx::query(
            "SELECT * FROM peer_decisions WHERE origin_master_id = ?1 AND remote_decision_id = ?2 \
             AND removed_at IS NULL AND expires_at > ?3 ORDER BY id",
        )
        .bind(origin_master_id)
        .bind(remote_decision_id)
        .bind(now)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(peer_decision_from_row).collect()
    }

    async fn count_peer_decisions_since(&self, peer_id: &str, since: Millis) -> Result<u64> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS n FROM peer_decisions WHERE peer_id = ?1 AND created_at >= ?2",
        )
        .bind(peer_id)
        .bind(since)
        .fetch_one(&self.pool)
        .await?;
        to_u64(row.try_get("n")?)
    }

    async fn mark_peer_decision_removed(&self, id: i64, now: Millis, reason: &str) -> Result<bool> {
        check_text(reason, MAX_TEXT_LEN, "reason")?;
        let res = sqlx::query(
            "UPDATE peer_decisions SET removed_at = ?2, removed_reason = ?3 \
             WHERE id = ?1 AND removed_at IS NULL",
        )
        .bind(id)
        .bind(now)
        .bind(reason)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn mark_peer_decision_confirmed(&self, id: i64, now: Millis) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE peer_decisions SET confirmed_at = ?2 WHERE id = ?1 AND confirmed_at IS NULL",
        )
        .bind(id)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn peer_source_usage(
        &self,
        peer_id: &str,
        since: Millis,
        now: Millis,
    ) -> Result<PeerSourceUsage> {
        validate_id(peer_id)?;
        let row = sqlx::query(
            "SELECT COUNT(CASE WHEN created_at >= ?2 THEN 1 END) AS new_since, \
             COALESCE(SUM(CASE WHEN removed_at IS NULL AND expires_at > ?3 THEN covered END), 0) \
             AS active_units FROM peer_decisions WHERE peer_id = ?1",
        )
        .bind(peer_id)
        .bind(since)
        .bind(now)
        .fetch_one(&self.pool)
        .await?;
        Ok(PeerSourceUsage {
            new_since: to_u64(row.try_get("new_since")?)?,
            active_units: to_u64(row.try_get("active_units")?)?,
        })
    }

    async fn has_active_peer_decisions_involving(
        &self,
        peer_id: &str,
        now: Millis,
    ) -> Result<bool> {
        validate_id(peer_id)?;
        let quoted =
            serde_json::to_string(peer_id).map_err(|_| StoreError::InvalidInput("peer id"))?;
        let row = sqlx::query(
            "SELECT EXISTS(SELECT 1 FROM peer_decisions WHERE removed_at IS NULL \
             AND expires_at > ?2 AND (peer_id = ?1 OR origin_master_id = ?1 \
             OR instr(contributors_json, ?3) > 0)) AS present",
        )
        .bind(peer_id)
        .bind(now)
        .bind(quoted)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.try_get::<i64, _>("present")? != 0)
    }

    async fn prune_peer_decisions(&self, before: Millis) -> Result<u64> {
        let res = sqlx::query(
            "DELETE FROM peer_decisions WHERE expires_at < ?1 \
             OR (removed_at IS NOT NULL AND removed_at < ?1)",
        )
        .bind(before)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }
}

// ------------------------------------------------------------- Community

const MAX_COMMUNITY_BLOB: usize = 64 * 1024;

fn community_from_row(row: &SqliteRow) -> Result<CommunityDecisionRecord> {
    let state: String = row.try_get("state")?;
    let json = |col: &str| -> Result<Vec<String>> {
        let text: String = row.try_get(col)?;
        serde_json::from_str(&text).map_err(|_| StoreError::Corrupt("community json"))
    };
    Ok(CommunityDecisionRecord {
        id: row.try_get("id")?,
        observe_id: row.try_get("observe_id")?,
        block_id: row.try_get("block_id")?,
        target: row.try_get("target")?,
        state: state.parse()?,
        created_at: row.try_get("created_at")?,
        canary_until: row.try_get("canary_until")?,
        promoted_at: row.try_get("promoted_at")?,
        expires_at: row.try_get("expires_at")?,
        // REAL is read as f64; score/confidence are f32 values.
        score: row.try_get::<f64, _>("score")? as f32,
        confidence: row.try_get::<f64, _>("confidence")? as f32,
        scenarios: json("scenarios_json")?,
        contributors: json("contributors_json")?,
        votes: {
            let text: String = row.try_get("votes_json")?;
            serde_json::from_str(&text).map_err(|_| StoreError::Corrupt("community votes"))?
        },
        covered: to_u64(row.try_get("covered")?)?,
        disputed_at: row.try_get("disputed_at")?,
        paused_until: row.try_get("paused_until")?,
        confirmed_at: row.try_get("confirmed_at")?,
        withdrawn_at: row.try_get("withdrawn_at")?,
        withdrawn_reason: row.try_get("withdrawn_reason")?,
        signed_observe: row.try_get("signed_observe")?,
        signed_block: row.try_get("signed_block")?,
        review_needed: row.try_get("review_needed")?,
    })
}

#[async_trait]
impl CommunityStore for SqliteStore {
    async fn add_community_decision(&self, d: &NewCommunityDecision) -> Result<i64> {
        check_text(&d.target, MAX_TEXT_LEN, "community target")?;
        if d.observe_id.len() != DECISION_ID_LEN
            || d.block_id.len() != DECISION_ID_LEN
            || d.signed_observe.len() > MAX_COMMUNITY_BLOB
            || !d.score.is_finite()
            || !d.confidence.is_finite()
        {
            return Err(StoreError::InvalidInput("community decision invalid"));
        }
        let scenarios = serde_json::to_string(&d.scenarios)
            .map_err(|_| StoreError::InvalidInput("community scenarios"))?;
        let contributors = serde_json::to_string(&d.contributors)
            .map_err(|_| StoreError::InvalidInput("community contributors"))?;
        let votes = serde_json::to_string(&d.votes)
            .map_err(|_| StoreError::InvalidInput("community votes"))?;
        let covered =
            i64::try_from(d.covered).map_err(|_| StoreError::InvalidInput("community covered"))?;
        let row = sqlx::query(
            "INSERT INTO community_decisions (observe_id, block_id, target, state, created_at, \
             canary_until, expires_at, score, confidence, scenarios_json, contributors_json, \
             signed_observe, votes_json, covered) \
             VALUES (?1, ?2, ?3, 'canary', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13) \
             RETURNING id",
        )
        .bind(&d.observe_id)
        .bind(&d.block_id)
        .bind(&d.target)
        .bind(d.created_at)
        .bind(d.canary_until)
        .bind(d.expires_at)
        .bind(f64::from(d.score))
        .bind(f64::from(d.confidence))
        .bind(scenarios)
        .bind(contributors)
        .bind(&d.signed_observe)
        .bind(votes)
        .bind(covered)
        .fetch_one(&self.pool)
        .await?;
        Ok(row.try_get("id")?)
    }

    async fn active_community_decisions(
        &self,
        now: Millis,
    ) -> Result<Vec<CommunityDecisionRecord>> {
        sqlx::query(
            "SELECT * FROM community_decisions WHERE state <> 'withdrawn' AND expires_at > ?1 \
             ORDER BY id",
        )
        .bind(now)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(community_from_row)
        .collect()
    }

    async fn list_community_decisions(&self, limit: u32) -> Result<Vec<CommunityDecisionRecord>> {
        sqlx::query("SELECT * FROM community_decisions ORDER BY id DESC LIMIT ?1")
            .bind(i64::from(limit))
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(community_from_row)
            .collect()
    }

    async fn get_community_decision_by_wire_id(
        &self,
        wire_id: &[u8],
        now: Millis,
    ) -> Result<Option<CommunityDecisionRecord>> {
        sqlx::query(
            "SELECT * FROM community_decisions WHERE (observe_id = ?1 OR block_id = ?1) \
             AND expires_at > ?2",
        )
        .bind(wire_id)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?
        .map(|r| community_from_row(&r))
        .transpose()
    }

    async fn promote_community_decision(
        &self,
        id: i64,
        now: Millis,
        signed_block: &[u8],
    ) -> Result<bool> {
        if signed_block.len() > MAX_COMMUNITY_BLOB {
            return Err(StoreError::InvalidInput("community decision invalid"));
        }
        let res = sqlx::query(
            "UPDATE community_decisions SET state = 'distributed', promoted_at = ?2, \
             signed_block = ?3 WHERE id = ?1 AND state = 'canary'",
        )
        .bind(id)
        .bind(now)
        .bind(signed_block)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn pause_community_decision(
        &self,
        id: i64,
        now: Millis,
        paused_until: Millis,
        max_total: Millis,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE community_decisions SET disputed_at = COALESCE(disputed_at, ?2), \
             paused_until = MAX(paused_until, MIN(?3, COALESCE(disputed_at, ?2) + ?4)) \
             WHERE id = ?1",
        )
        .bind(id)
        .bind(now)
        .bind(paused_until)
        .bind(max_total)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn withdraw_community_decision(
        &self,
        id: i64,
        now: Millis,
        reason: &str,
    ) -> Result<bool> {
        check_text(reason, MAX_TEXT_LEN, "withdraw reason")?;
        let res = sqlx::query(
            "UPDATE community_decisions SET state = 'withdrawn', withdrawn_at = ?2, \
             withdrawn_reason = ?3, review_needed = 0 WHERE id = ?1 AND state <> 'withdrawn'",
        )
        .bind(id)
        .bind(now)
        .bind(reason)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn confirm_community_decision(&self, id: i64, now: Millis) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE community_decisions SET confirmed_at = ?2 \
             WHERE id = ?1 AND confirmed_at IS NULL",
        )
        .bind(id)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn add_community_event(&self, e: &NewCommunityEvent) -> Result<bool> {
        check_text(&e.operator_id, MAX_TEXT_LEN, "operator id")?;
        check_text(&e.peer_id, MAX_TEXT_LEN, "peer id")?;
        if e.reason.len() > MAX_TEXT_LEN || e.reason.chars().any(char::is_control) {
            return Err(StoreError::InvalidInput("event reason"));
        }
        if !e.weight.is_finite() {
            return Err(StoreError::InvalidInput("event weight"));
        }
        let res = sqlx::query(
            "INSERT INTO community_events (decision_id, kind, operator_id, peer_id, at, reason, \
             weight, automatic) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             ON CONFLICT (decision_id, kind, operator_id, automatic) DO NOTHING",
        )
        .bind(e.decision_id)
        .bind(e.kind.as_str())
        .bind(&e.operator_id)
        .bind(&e.peer_id)
        .bind(e.at)
        .bind(&e.reason)
        .bind(e.weight)
        .bind(e.automatic)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn mark_community_review_needed(&self, id: i64) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE community_decisions SET review_needed = 1 \
             WHERE id = ?1 AND review_needed = 0 AND state <> 'withdrawn'",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn community_events(&self, decision_id: i64) -> Result<Vec<CommunityEventRecord>> {
        sqlx::query("SELECT * FROM community_events WHERE decision_id = ?1 ORDER BY id")
            .bind(decision_id)
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(|r| {
                Ok(CommunityEventRecord {
                    id: r.try_get("id")?,
                    decision_id: r.try_get("decision_id")?,
                    kind: r.try_get("kind")?,
                    operator_id: r.try_get("operator_id")?,
                    peer_id: r.try_get("peer_id")?,
                    at: r.try_get("at")?,
                    reason: r.try_get("reason")?,
                    weight: r.try_get("weight")?,
                    penalized: r.try_get("penalized")?,
                    automatic: r.try_get("automatic")?,
                })
            })
            .collect()
    }

    async fn mark_community_event_penalized(&self, id: i64) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE community_events SET penalized = 1 WHERE id = ?1 AND penalized = 0",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn prune_community(&self, before: Millis) -> Result<u64> {
        let res = sqlx::query(
            "DELETE FROM community_decisions WHERE expires_at < ?1 \
             OR (withdrawn_at IS NOT NULL AND withdrawn_at < ?1)",
        )
        .bind(before)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    async fn community_usage(&self, since: Millis, now: Millis) -> Result<CommunityUsage> {
        let row = sqlx::query(
            "SELECT COUNT(CASE WHEN created_at >= ?1 THEN 1 END) AS new_since, \
             COALESCE(SUM(CASE WHEN state <> 'withdrawn' AND expires_at > ?2 THEN covered END), 0) \
             AS active_units FROM community_decisions",
        )
        .bind(since)
        .bind(now)
        .fetch_one(&self.pool)
        .await?;
        Ok(CommunityUsage {
            new_since: to_u64(row.try_get("new_since")?)?,
            active_units: to_u64(row.try_get("active_units")?)?,
        })
    }

    async fn community_operator_new_since(&self, operator: &str, since: Millis) -> Result<u64> {
        check_text(operator, MAX_TEXT_LEN, "operator id")?;
        let quoted =
            serde_json::to_string(operator).map_err(|_| StoreError::InvalidInput("operator id"))?;
        let row = sqlx::query(
            "SELECT COUNT(*) AS n FROM community_decisions WHERE created_at >= ?1 \
             AND instr(contributors_json, ?2) > 0",
        )
        .bind(since)
        .bind(quoted)
        .fetch_one(&self.pool)
        .await?;
        to_u64(row.try_get("n")?)
    }

    async fn withdrawn_community_targets(
        &self,
        since: Millis,
        reason: &str,
    ) -> Result<Vec<String>> {
        sqlx::query(
            "SELECT target FROM community_decisions WHERE state = 'withdrawn' \
             AND withdrawn_at >= ?1 AND withdrawn_reason = ?2",
        )
        .bind(since)
        .bind(reason)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|r| Ok(r.try_get("target")?))
        .collect()
    }

    async fn record_community_delivery(
        &self,
        decision_id: i64,
        peer_id: &str,
        kind: &str,
        at: Millis,
    ) -> Result<bool> {
        validate_id(peer_id)?;
        if kind != "observe" && kind != "block" {
            return Err(StoreError::InvalidInput("delivery kind"));
        }
        let res = sqlx::query(
            "INSERT INTO community_deliveries (decision_id, peer_id, kind, at) \
             SELECT ?1, ?2, ?3, ?4 WHERE EXISTS (SELECT 1 FROM community_decisions WHERE id = ?1) \
             ON CONFLICT (decision_id, peer_id, kind) DO NOTHING",
        )
        .bind(decision_id)
        .bind(peer_id)
        .bind(kind)
        .bind(at)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn community_deliveries(&self, decision_id: i64) -> Result<Vec<CommunityDelivery>> {
        sqlx::query(
            "SELECT peer_id, kind, at FROM community_deliveries WHERE decision_id = ?1 \
             ORDER BY at",
        )
        .bind(decision_id)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|r| {
            Ok(CommunityDelivery {
                peer_id: r.try_get("peer_id")?,
                kind: r.try_get("kind")?,
                at: r.try_get("at")?,
            })
        })
        .collect()
    }
}

// ----------------------------------------------------------- Access master

fn fixed32(v: Vec<u8>, what: &'static str) -> Result<[u8; 32]> {
    <[u8; 32]>::try_from(v).map_err(|_| StoreError::Corrupt(what))
}

fn account_from_row(row: &SqliteRow) -> Result<AccessAccount> {
    let hash: Option<Vec<u8>> = row.try_get("login_identity_hash")?;
    let status: String = row.try_get("status")?;
    Ok(AccessAccount {
        account_id: row.try_get("account_id")?,
        identity_hash: hash
            .map(|h| fixed32(h, "access identity hash"))
            .transpose()?,
        identity_masked: row.try_get("login_identity_masked")?,
        trust: row.try_get("trust")?,
        status: status
            .parse()
            .map_err(|_| StoreError::Corrupt("access account status"))?,
        created_at: row.try_get("created_at")?,
        removed_at: row.try_get("removed_at")?,
        identity_hash_legacy: row.try_get::<i64, _>("identity_hash_legacy")? != 0,
        oidc_identity_hash: row
            .try_get::<Option<Vec<u8>>, _>("oidc_identity_hash")?
            .map(|h| fixed32(h, "access oidc identity hash"))
            .transpose()?,
    })
}

fn access_key_from_row(row: &SqliteRow) -> Result<AccessKey> {
    Ok(AccessKey {
        key_id: fixed32(row.try_get("key_id")?, "access key id")?,
        account_id: row.try_get("account_id")?,
        public_key: row.try_get("public_key")?,
        peer_id: row.try_get("peer_id")?,
        cert_serial: row.try_get("cert_serial")?,
        prev_cert_serial: row.try_get("prev_cert_serial")?,
        cert_renewed_at: row.try_get("cert_renewed_at")?,
        registered_at: row.try_get("registered_at")?,
        grace_until: row.try_get("grace_until")?,
        revoked_at: row.try_get("revoked_at")?,
    })
}

#[async_trait]
impl AccessStore for SqliteStore {
    async fn create_access_account(&self, a: &NewAccessAccount) -> Result<()> {
        validate_id(&a.account_id)?;
        if !a.trust.is_finite() {
            return Err(StoreError::InvalidInput("trust must be finite"));
        }
        if let Some(m) = &a.identity_masked {
            check_text(m, MAX_TEXT_LEN, "masked identity")?;
        }
        // Block list and insert in one transaction: a removal with block entry
        // between check and creation can no longer be bypassed.
        let mut tx = self.pool.begin().await?;
        if !a.approve_banned {
            // Block via the e-mail identity OR the OIDC account (each with its own hash).
            let banned_email = match &a.identity_hash {
                Some(h) => sqlx::query(
                    "SELECT 1 FROM access_bans WHERE identity_hash = ?1 \
                     AND (expires_at IS NULL OR expires_at > ?2)",
                )
                .bind(h.as_slice())
                .bind(a.created_at)
                .fetch_optional(&mut *tx)
                .await?
                .is_some(),
                None => false,
            };
            let banned_oidc = match &a.oidc_identity_hash {
                Some(h) => sqlx::query(
                    "SELECT 1 FROM access_ban_oidc o JOIN access_bans b \
                     ON b.identity_hash = o.ban_key WHERE o.oidc_identity_hash = ?1 \
                     AND (b.expires_at IS NULL OR b.expires_at > ?2)",
                )
                .bind(h.as_slice())
                .bind(a.created_at)
                .fetch_optional(&mut *tx)
                .await?
                .is_some(),
                None => false,
            };
            if banned_email || banned_oidc {
                return Err(StoreError::Banned);
            }
        }
        let res = sqlx::query(
            "INSERT INTO access_accounts (account_id, login_identity_hash, \
             login_identity_masked, trust, status, created_at, oidc_identity_hash) \
             VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?6)",
        )
        .bind(&a.account_id)
        .bind(a.identity_hash.as_ref().map(<[u8; 32]>::as_slice))
        .bind(&a.identity_masked)
        .bind(a.trust)
        .bind(a.created_at)
        .bind(a.oidc_identity_hash.as_ref().map(<[u8; 32]>::as_slice))
        .execute(&mut *tx)
        .await;
        match res {
            Ok(_) => {}
            Err(e) if is_unique_violation(&e) => return Err(StoreError::AlreadyExists),
            Err(e) => return Err(e.into()),
        }
        tx.commit().await?;
        Ok(())
    }

    async fn get_access_account(&self, account_id: &str) -> Result<Option<AccessAccount>> {
        validate_id(account_id)?;
        sqlx::query("SELECT * FROM access_accounts WHERE account_id = ?1")
            .bind(account_id)
            .fetch_optional(&self.pool)
            .await?
            .map(|r| account_from_row(&r))
            .transpose()
    }

    async fn find_access_account_by_identity(
        &self,
        identity_hash: &[u8; 32],
    ) -> Result<Option<AccessAccount>> {
        sqlx::query(
            "SELECT * FROM access_accounts WHERE login_identity_hash = ?1 AND status <> 'removed'",
        )
        .bind(identity_hash.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .map(|r| account_from_row(&r))
        .transpose()
    }

    async fn find_access_account_by_oidc(
        &self,
        oidc_identity_hash: &[u8; 32],
    ) -> Result<Option<AccessAccount>> {
        sqlx::query(
            "SELECT * FROM access_accounts WHERE oidc_identity_hash = ?1 AND status <> 'removed'",
        )
        .bind(oidc_identity_hash.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .map(|r| account_from_row(&r))
        .transpose()
    }

    async fn set_access_oidc_identity(
        &self,
        account_id: &str,
        oidc_identity_hash: &[u8; 32],
    ) -> Result<()> {
        validate_id(account_id)?;
        let res = sqlx::query(
            "UPDATE access_accounts SET oidc_identity_hash = ?2 WHERE account_id = ?1 \
             AND status <> 'removed' AND oidc_identity_hash IS NULL",
        )
        .bind(account_id)
        .bind(oidc_identity_hash.as_slice())
        .execute(&self.pool)
        .await;
        match res {
            Ok(r) if r.rows_affected() == 1 => Ok(()),
            Ok(_) => Err(StoreError::NotFound),
            Err(e) if is_unique_violation(&e) => Err(StoreError::AlreadyExists),
            Err(e) => Err(e.into()),
        }
    }

    async fn set_access_contact(&self, account_id: &str, sealed: Option<&[u8]>) -> Result<()> {
        validate_id(account_id)?;
        let res =
            sqlx::query("UPDATE access_accounts SET contact_sealed = ?2 WHERE account_id = ?1")
                .bind(account_id)
                .bind(sealed)
                .execute(&self.pool)
                .await?;
        expect_one(res.rows_affected())
    }

    async fn get_access_contact(&self, account_id: &str) -> Result<Option<Vec<u8>>> {
        validate_id(account_id)?;
        Ok(
            sqlx::query("SELECT contact_sealed FROM access_accounts WHERE account_id = ?1")
                .bind(account_id)
                .fetch_optional(&self.pool)
                .await?
                .map(|r| r.try_get::<Option<Vec<u8>>, _>("contact_sealed"))
                .transpose()?
                .flatten(),
        )
    }

    async fn put_portal_link(
        &self,
        link: &PortalLink,
        max_total: u32,
        max_per_address: u32,
    ) -> Result<u64> {
        if link.email_sealed.is_empty() || link.email_sealed.len() > 1024 {
            return Err(StoreError::InvalidInput("sealed address"));
        }
        if max_per_address == 0 || max_total == 0 {
            return Err(StoreError::InvalidInput("portal link limits"));
        }
        let now = link.created_at;
        let mut tx = self.pool.begin().await?;
        // Per address the newest `max_per_address - 1` remain (room for the new link);
        // older ones give way. Expired links of the address go first.
        sqlx::query("DELETE FROM access_portal_links WHERE email_hash = ?1 AND expires_at <= ?2")
            .bind(link.email_hash.as_slice())
            .bind(now)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM access_portal_links WHERE token_hash IN (\
             SELECT token_hash FROM access_portal_links WHERE email_hash = ?1 \
             ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?2)",
        )
        .bind(link.email_hash.as_slice())
        .bind(i64::from(max_per_address) - 1)
        .execute(&mut *tx)
        .await?;
        let mut evicted = 0u64;
        let count = |row: sqlx::sqlite::SqliteRow| -> Result<i64> { Ok(row.try_get("n")?) };
        let mut n = count(
            sqlx::query("SELECT COUNT(*) AS n FROM access_portal_links")
                .fetch_one(&mut *tx)
                .await?,
        )?;
        if n >= i64::from(max_total) {
            // First expired links, then the oldest valid ones.
            sqlx::query("DELETE FROM access_portal_links WHERE expires_at <= ?1")
                .bind(now)
                .execute(&mut *tx)
                .await?;
            n = count(
                sqlx::query("SELECT COUNT(*) AS n FROM access_portal_links")
                    .fetch_one(&mut *tx)
                    .await?,
            )?;
            let excess = n - i64::from(max_total) + 1;
            if excess > 0 {
                evicted = sqlx::query(
                    "DELETE FROM access_portal_links WHERE token_hash IN (\
                     SELECT token_hash FROM access_portal_links \
                     ORDER BY created_at ASC, rowid ASC LIMIT ?1)",
                )
                .bind(excess)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            }
        }
        sqlx::query(
            "INSERT INTO access_portal_links (token_hash, email_hash, email_sealed, created_at, \
             expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(link.token_hash.as_slice())
        .bind(link.email_hash.as_slice())
        .bind(&link.email_sealed)
        .bind(link.created_at)
        .bind(link.expires_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(evicted)
    }

    async fn take_portal_link(
        &self,
        token_hash: &[u8; 32],
        now: Millis,
    ) -> Result<Option<PortalLink>> {
        let row = sqlx::query(
            "DELETE FROM access_portal_links WHERE token_hash = ?1 \
             RETURNING token_hash, email_hash, email_sealed, created_at, expires_at",
        )
        .bind(token_hash.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        let Some(r) = row else { return Ok(None) };
        let link = PortalLink {
            token_hash: fixed32(r.try_get("token_hash")?, "portal link token")?,
            email_hash: fixed32(r.try_get("email_hash")?, "portal link address")?,
            email_sealed: r.try_get("email_sealed")?,
            created_at: r.try_get("created_at")?,
            expires_at: r.try_get("expires_at")?,
        };
        Ok((link.expires_at > now).then_some(link))
    }

    async fn delete_portal_links(&self, email_hash: &[u8; 32]) -> Result<u64> {
        Ok(
            sqlx::query("DELETE FROM access_portal_links WHERE email_hash = ?1")
                .bind(email_hash.as_slice())
                .execute(&self.pool)
                .await?
                .rows_affected(),
        )
    }

    async fn set_access_identity(
        &self,
        account_id: &str,
        identity_hash: &[u8; 32],
        masked: &str,
    ) -> Result<()> {
        validate_id(account_id)?;
        check_text(masked, MAX_TEXT_LEN, "masked identity")?;
        let res = sqlx::query(
            "UPDATE access_accounts SET login_identity_hash = ?2, login_identity_masked = ?3, \
             identity_hash_legacy = 0 WHERE account_id = ?1 AND status <> 'removed' \
             AND login_identity_hash IS NULL",
        )
        .bind(account_id)
        .bind(identity_hash.as_slice())
        .bind(masked)
        .execute(&self.pool)
        .await;
        match res {
            Ok(r) => expect_one(r.rows_affected()),
            Err(e) if is_unique_violation(&e) => Err(StoreError::AlreadyExists),
            Err(e) => Err(e.into()),
        }
    }

    async fn put_access_cooldown(
        &self,
        identity_hash: &[u8; 32],
        now: Millis,
        until: Millis,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO access_reregister_cooldowns (identity_hash, created_at, until_at) \
             VALUES (?1, ?2, ?3) ON CONFLICT (identity_hash) DO UPDATE SET \
             created_at = excluded.created_at, until_at = excluded.until_at",
        )
        .bind(identity_hash.as_slice())
        .bind(now)
        .bind(until)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn access_cooldown_until(
        &self,
        identity_hash: &[u8; 32],
        now: Millis,
    ) -> Result<Option<Millis>> {
        sqlx::query(
            "SELECT until_at FROM access_reregister_cooldowns WHERE identity_hash = ?1 \
             AND until_at > ?2",
        )
        .bind(identity_hash.as_slice())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?
        .map(|r| r.try_get::<i64, _>("until_at"))
        .transpose()
        .map_err(Into::into)
    }

    async fn prune_access_cooldowns(&self, now: Millis) -> Result<u64> {
        Ok(
            sqlx::query("DELETE FROM access_reregister_cooldowns WHERE until_at <= ?1")
                .bind(now)
                .execute(&self.pool)
                .await?
                .rows_affected(),
        )
    }

    async fn prune_portal_links(&self, now: Millis) -> Result<u64> {
        Ok(
            sqlx::query("DELETE FROM access_portal_links WHERE expires_at <= ?1")
                .bind(now)
                .execute(&self.pool)
                .await?
                .rows_affected(),
        )
    }

    async fn add_portal_event(
        &self,
        account_id: &str,
        at: Millis,
        kind: &str,
        actor_kind: &str,
        keep: u32,
    ) -> Result<()> {
        validate_id(account_id)?;
        check_text(kind, 40, "event kind")?;
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO access_portal_events (account_id, at, kind, actor_kind) \
             VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(account_id)
        .bind(at)
        .bind(kind)
        .bind(actor_kind)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM access_portal_events WHERE account_id = ?1 AND id NOT IN \
             (SELECT id FROM access_portal_events WHERE account_id = ?1 ORDER BY id DESC LIMIT ?2)",
        )
        .bind(account_id)
        .bind(i64::from(keep))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn list_portal_events(&self, account_id: &str, limit: u32) -> Result<Vec<PortalEvent>> {
        validate_id(account_id)?;
        sqlx::query(
            "SELECT at, kind, actor_kind FROM access_portal_events WHERE account_id = ?1 \
             ORDER BY id DESC LIMIT ?2",
        )
        .bind(account_id)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|r| {
            Ok(PortalEvent {
                at: r.try_get("at")?,
                kind: r.try_get("kind")?,
                actor_kind: r.try_get("actor_kind")?,
            })
        })
        .collect()
    }

    async fn purge_access_account_data(&self, account_id: &str) -> Result<()> {
        validate_id(account_id)?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM access_portal_events WHERE account_id = ?1")
            .bind(account_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE access_accounts SET contact_sealed = NULL WHERE account_id = ?1")
            .bind(account_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn list_access_accounts(&self) -> Result<Vec<AccessAccount>> {
        sqlx::query("SELECT * FROM access_accounts ORDER BY created_at, account_id")
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(account_from_row)
            .collect()
    }

    async fn count_active_access_accounts(&self) -> Result<u32> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM access_accounts WHERE status = 'active'")
            .fetch_one(&self.pool)
            .await?;
        let n: i64 = row.try_get("n")?;
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    async fn set_access_account_status(
        &self,
        account_id: &str,
        status: AccessStatus,
        now: Millis,
    ) -> Result<bool> {
        validate_id(account_id)?;
        let res = if status == AccessStatus::Removed {
            // Data minimization: on removal only the tombstone remains.
            sqlx::query(
                "UPDATE access_accounts SET status = 'removed', removed_at = ?2, \
                 login_identity_hash = NULL, login_identity_masked = NULL, \
                 oidc_identity_hash = NULL, contact_sealed = NULL WHERE account_id = ?1",
            )
            .bind(account_id)
            .bind(now)
            .execute(&self.pool)
            .await?
        } else {
            sqlx::query(
                "UPDATE access_accounts SET status = ?2 WHERE account_id = ?1 \
                 AND status <> 'removed'",
            )
            .bind(account_id)
            .bind(status.as_str())
            .execute(&self.pool)
            .await?
        };
        Ok(res.rows_affected() == 1)
    }

    async fn set_access_account_trust(&self, account_id: &str, trust: f64) -> Result<()> {
        validate_id(account_id)?;
        if !trust.is_finite() {
            return Err(StoreError::InvalidInput("trust must be finite"));
        }
        let res = sqlx::query("UPDATE access_accounts SET trust = ?2 WHERE account_id = ?1")
            .bind(account_id)
            .bind(trust)
            .execute(&self.pool)
            .await?;
        expect_one(res.rows_affected())
    }

    async fn create_access_token(
        &self,
        token_hash: &[u8; 32],
        account_id: &str,
        expires_at: Millis,
        created_by: &str,
        max_open: u32,
        now: Millis,
    ) -> Result<()> {
        validate_id(account_id)?;
        check_text(created_by, MAX_TEXT_LEN, "created_by")?;
        let mut tx = self.pool.begin().await?;
        let status: Option<String> =
            sqlx::query("SELECT status FROM access_accounts WHERE account_id = ?1")
                .bind(account_id)
                .fetch_optional(&mut *tx)
                .await?
                .map(|r| r.try_get("status"))
                .transpose()?;
        match status.as_deref() {
            None => return Err(StoreError::NotFound),
            Some("active") => {}
            Some(_) => return Err(StoreError::InvalidInput("account is not active")),
        }
        let open: i64 = sqlx::query(
            "SELECT COUNT(*) AS n FROM access_enroll_tokens WHERE account_id = ?1 \
             AND redeemed_at IS NULL AND invalidated_at IS NULL AND expires_at > ?2",
        )
        .bind(account_id)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?
        .try_get("n")?;
        if open >= i64::from(max_open) {
            return Err(StoreError::LimitReached(
                "too many open tokens for the account",
            ));
        }
        let res = sqlx::query(
            "INSERT INTO access_enroll_tokens (token_hash, account_id, created_at, expires_at, \
             created_by) VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(token_hash.as_slice())
        .bind(account_id)
        .bind(now)
        .bind(expires_at)
        .bind(created_by)
        .execute(&mut *tx)
        .await;
        match res {
            Ok(_) => {}
            Err(e) if is_unique_violation(&e) => return Err(StoreError::AlreadyExists),
            Err(e) => return Err(e.into()),
        }
        tx.commit().await?;
        Ok(())
    }

    async fn peek_access_token(
        &self,
        token_hash: &[u8; 32],
        now: Millis,
    ) -> Result<Option<String>> {
        sqlx::query(
            "SELECT t.account_id AS account_id FROM access_enroll_tokens t \
             JOIN access_accounts a ON a.account_id = t.account_id \
             WHERE t.token_hash = ?1 AND t.redeemed_at IS NULL AND t.invalidated_at IS NULL \
             AND t.expires_at > ?2 AND a.status = 'active'",
        )
        .bind(token_hash.as_slice())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?
        .map(|r| r.try_get("account_id"))
        .transpose()
        .map_err(Into::into)
    }

    async fn redeem_access_token(
        &self,
        token_hash: &[u8; 32],
        now: Millis,
        key: &AccessKey,
        max_keys: u32,
    ) -> Result<AccessRedeem> {
        let mut tx = self.pool.begin().await?;
        let account: String = sqlx::query(
            "SELECT t.account_id AS account_id FROM access_enroll_tokens t \
             JOIN access_accounts a ON a.account_id = t.account_id \
             WHERE t.token_hash = ?1 AND t.redeemed_at IS NULL AND t.invalidated_at IS NULL \
             AND t.expires_at > ?2 AND a.status = 'active'",
        )
        .bind(token_hash.as_slice())
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(StoreError::TokenInvalid)?
        .try_get("account_id")?;
        if account != key.account_id {
            return Err(StoreError::TokenInvalid);
        }
        let existing = sqlx::query("SELECT * FROM access_keys WHERE key_id = ?1")
            .bind(key.key_id.as_slice())
            .fetch_optional(&mut *tx)
            .await?
            .map(|r| access_key_from_row(&r))
            .transpose()?;
        match &existing {
            // Re-join of the same, not revoked key: the limit applies
            // unchanged (the key already counts).
            Some(e) if e.account_id == account && e.revoked_at.is_none() => {}
            Some(_) => return Err(StoreError::AlreadyExists),
            None => {
                let keys: i64 = sqlx::query(
                    "SELECT COUNT(*) AS n FROM access_keys WHERE account_id = ?1 \
                     AND revoked_at IS NULL",
                )
                .bind(&account)
                .fetch_one(&mut *tx)
                .await?
                .try_get("n")?;
                if keys >= i64::from(max_keys) {
                    return Err(StoreError::LimitReached("key limit of the account reached"));
                }
            }
        }
        let res = sqlx::query(
            "UPDATE access_enroll_tokens SET redeemed_at = ?2 WHERE token_hash = ?1 \
             AND redeemed_at IS NULL AND invalidated_at IS NULL AND expires_at > ?2",
        )
        .bind(token_hash.as_slice())
        .bind(now)
        .execute(&mut *tx)
        .await?;
        // Exactly this row must have been changed: otherwise another call has
        // consumed the token and no key is created.
        if res.rows_affected() != 1 {
            return Err(StoreError::TokenInvalid);
        }
        let (stored, rejoined) = if let Some(mut e) = existing {
            // New certificate; the previous serial numbers no longer apply.
            let res = sqlx::query(
                "UPDATE access_keys SET cert_serial = ?2, prev_cert_serial = NULL, \
                 cert_renewed_at = NULL WHERE key_id = ?1 AND revoked_at IS NULL",
            )
            .bind(key.key_id.as_slice())
            .bind(&key.cert_serial)
            .execute(&mut *tx)
            .await?;
            if res.rows_affected() != 1 {
                return Err(StoreError::AlreadyExists);
            }
            e.cert_serial.clone_from(&key.cert_serial);
            e.prev_cert_serial = None;
            e.cert_renewed_at = None;
            (e, true)
        } else {
            let res = sqlx::query(
                "INSERT INTO access_keys (key_id, account_id, public_key, peer_id, cert_serial, \
                 registered_at, grace_until) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .bind(key.key_id.as_slice())
            .bind(&key.account_id)
            .bind(&key.public_key)
            .bind(&key.peer_id)
            .bind(&key.cert_serial)
            .bind(key.registered_at)
            .bind(key.grace_until)
            .execute(&mut *tx)
            .await;
            match res {
                Ok(_) => {}
                Err(e) if is_unique_violation(&e) => return Err(StoreError::AlreadyExists),
                Err(e) => return Err(e.into()),
            }
            (key.clone(), false)
        };
        tx.commit().await?;
        Ok(AccessRedeem {
            account_id: account,
            key: stored,
            rejoined,
        })
    }

    async fn delete_access_key(&self, key_id: &[u8; 32], cert_serial: &[u8]) -> Result<bool> {
        let res = sqlx::query("DELETE FROM access_keys WHERE key_id = ?1 AND cert_serial = ?2")
            .bind(key_id.as_slice())
            .bind(cert_serial)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn invalidate_access_tokens(&self, account_id: &str, now: Millis) -> Result<u64> {
        validate_id(account_id)?;
        let res = sqlx::query(
            "UPDATE access_enroll_tokens SET invalidated_at = ?2 WHERE account_id = ?1 \
             AND redeemed_at IS NULL AND invalidated_at IS NULL",
        )
        .bind(account_id)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    async fn count_open_access_tokens(&self, account_id: &str, now: Millis) -> Result<u64> {
        validate_id(account_id)?;
        let n: i64 = sqlx::query(
            "SELECT COUNT(*) AS n FROM access_enroll_tokens WHERE account_id = ?1 \
             AND redeemed_at IS NULL AND invalidated_at IS NULL AND expires_at > ?2",
        )
        .bind(account_id)
        .bind(now)
        .fetch_one(&self.pool)
        .await?
        .try_get("n")?;
        to_u64(n)
    }

    async fn get_access_key(&self, key_id: &[u8; 32]) -> Result<Option<AccessKey>> {
        sqlx::query("SELECT * FROM access_keys WHERE key_id = ?1")
            .bind(key_id.as_slice())
            .fetch_optional(&self.pool)
            .await?
            .map(|r| access_key_from_row(&r))
            .transpose()
    }

    async fn find_access_key_by_serial(&self, serial: &[u8]) -> Result<Option<AccessKey>> {
        sqlx::query("SELECT * FROM access_keys WHERE cert_serial = ?1 OR prev_cert_serial = ?1")
            .bind(serial)
            .fetch_optional(&self.pool)
            .await?
            .map(|r| access_key_from_row(&r))
            .transpose()
    }

    async fn list_access_keys(&self, account_id: &str) -> Result<Vec<AccessKey>> {
        validate_id(account_id)?;
        sqlx::query("SELECT * FROM access_keys WHERE account_id = ?1 ORDER BY registered_at")
            .bind(account_id)
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(access_key_from_row)
            .collect()
    }

    async fn revoke_access_key(&self, key_id: &[u8; 32], now: Millis) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE access_keys SET revoked_at = ?2 WHERE key_id = ?1 AND revoked_at IS NULL",
        )
        .bind(key_id.as_slice())
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn renew_access_key_cert(
        &self,
        key_id: &[u8; 32],
        current_serial: &[u8],
        new_serial: &[u8],
        now: Millis,
        min_interval: Millis,
    ) -> Result<CertRenewal> {
        for s in [current_serial, new_serial] {
            if s.is_empty() || s.len() > MAX_REVOCATION_VALUE_LEN {
                return Err(StoreError::InvalidInput("cert serial"));
            }
        }
        let res = sqlx::query(
            "UPDATE access_keys SET prev_cert_serial = cert_serial, cert_serial = ?3, \
             cert_renewed_at = ?4 WHERE key_id = ?1 AND cert_serial = ?2 AND revoked_at IS NULL \
             AND (cert_renewed_at IS NULL OR cert_renewed_at <= ?5)",
        )
        .bind(key_id.as_slice())
        .bind(current_serial)
        .bind(new_serial)
        .bind(now)
        .bind(now.saturating_sub(min_interval))
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 1 {
            return Ok(CertRenewal::Renewed);
        }
        let rec = self
            .get_access_key(key_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        let rate_limited = rec.revoked_at.is_none()
            && rec.cert_serial.as_deref() == Some(current_serial)
            && rec.cert_renewed_at.is_some();
        Ok(if rate_limited {
            CertRenewal::RateLimited
        } else {
            CertRenewal::Conflict
        })
    }

    async fn clear_prev_access_cert_serial(&self, key_id: &[u8; 32], current: &[u8]) -> Result<()> {
        sqlx::query(
            "UPDATE access_keys SET prev_cert_serial = NULL WHERE key_id = ?1 \
             AND cert_serial = ?2 AND prev_cert_serial IS NOT NULL",
        )
        .bind(key_id.as_slice())
        .bind(current)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn add_access_ban(
        &self,
        identity_hash: &[u8; 32],
        oidc_identity_hash: Option<&[u8; 32]>,
        now: Millis,
        expires_at: Option<Millis>,
        reason: &str,
    ) -> Result<()> {
        if reason.len() > MAX_REASON_LEN {
            return Err(StoreError::InvalidInput("ban reason"));
        }
        let mut tx = self.pool.begin().await?;
        // A renewed block never shortens: NULL (unlimited) wins, otherwise the later end.
        // Expired old entries lie in the past and lose against the new deadline.
        sqlx::query(
            "INSERT INTO access_bans (identity_hash, created_at, expires_at, reason) \
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT (identity_hash) DO UPDATE SET \
             created_at = excluded.created_at, \
             expires_at = CASE WHEN access_bans.expires_at IS NULL OR excluded.expires_at IS NULL \
                 THEN NULL ELSE MAX(access_bans.expires_at, excluded.expires_at) END, \
             reason = excluded.reason",
        )
        .bind(identity_hash.as_slice())
        .bind(now)
        .bind(expires_at)
        .bind(reason)
        .execute(&mut *tx)
        .await?;
        if let Some(oidc) = oidc_identity_hash {
            // Several OIDC hashes per block; one hash does not release the others.
            sqlx::query(
                "INSERT INTO access_ban_oidc (ban_key, oidc_identity_hash) VALUES (?1, ?2) \
                 ON CONFLICT (ban_key, oidc_identity_hash) DO NOTHING",
            )
            .bind(identity_hash.as_slice())
            .bind(oidc.as_slice())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn remove_access_ban(&self, identity_hash: &[u8; 32]) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM access_ban_oidc WHERE ban_key = ?1")
            .bind(identity_hash.as_slice())
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM access_bans WHERE identity_hash = ?1")
            .bind(identity_hash.as_slice())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn access_ban_exists(&self, identity_hash: &[u8; 32]) -> Result<bool> {
        Ok(
            sqlx::query("SELECT 1 FROM access_bans WHERE identity_hash = ?1")
                .bind(identity_hash.as_slice())
                .fetch_optional(&self.pool)
                .await?
                .is_some(),
        )
    }

    async fn prune_access_bans(&self, now: Millis) -> Result<u64> {
        let res = sqlx::query(
            "DELETE FROM access_bans WHERE expires_at IS NOT NULL AND expires_at <= ?1",
        )
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    async fn is_access_oidc_banned(
        &self,
        oidc_identity_hash: &[u8; 32],
        now: Millis,
    ) -> Result<bool> {
        Ok(sqlx::query(
            "SELECT 1 FROM access_ban_oidc o JOIN access_bans b \
             ON b.identity_hash = o.ban_key WHERE o.oidc_identity_hash = ?1 \
             AND (b.expires_at IS NULL OR b.expires_at > ?2)",
        )
        .bind(oidc_identity_hash.as_slice())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?
        .is_some())
    }

    async fn is_access_banned(&self, identity_hash: &[u8; 32], now: Millis) -> Result<bool> {
        Ok(sqlx::query(
            "SELECT 1 FROM access_bans WHERE identity_hash = ?1 \
             AND (expires_at IS NULL OR expires_at > ?2)",
        )
        .bind(identity_hash.as_slice())
        .bind(now)
        .fetch_optional(&self.pool)
        .await?
        .is_some())
    }

    async fn put_access_decision_votes(&self, v: &AccessDecisionVotes) -> Result<()> {
        validate_id(&v.zone_id)?;
        if v.decision_id.len() != DECISION_ID_LEN {
            return Err(StoreError::InvalidInput("decision_id must be 16 bytes"));
        }
        let json = serde_json::to_string(&v.votes)
            .map_err(|_| StoreError::InvalidInput("votes are not serializable"))?;
        sqlx::query(
            "INSERT INTO access_decision_votes (decision_id, zone_id, expires_at, single_source, \
             votes_json) VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT (zone_id, decision_id) DO UPDATE SET expires_at = excluded.expires_at, \
             single_source = excluded.single_source, votes_json = excluded.votes_json",
        )
        .bind(&v.decision_id)
        .bind(&v.zone_id)
        .bind(v.expires_at)
        .bind(v.single_source)
        .bind(json)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_access_decision_votes(&self, now: Millis) -> Result<Vec<AccessDecisionVotes>> {
        sqlx::query(
            "SELECT v.* FROM access_decision_votes v JOIN decisions d \
             ON d.zone_id = v.zone_id AND d.decision_id = v.decision_id \
             WHERE d.removed_at IS NULL AND d.expires_at > ?1 ORDER BY d.version",
        )
        .bind(now)
        .fetch_all(&self.pool)
        .await?
        .iter()
        .map(|r| {
            let json: String = r.try_get("votes_json")?;
            Ok(AccessDecisionVotes {
                decision_id: r.try_get("decision_id")?,
                zone_id: r.try_get("zone_id")?,
                expires_at: r.try_get("expires_at")?,
                single_source: r.try_get("single_source")?,
                votes: serde_json::from_str::<Vec<AccessVote>>(&json)
                    .map_err(|_| StoreError::Corrupt("access decision votes"))?,
            })
        })
        .collect()
    }

    async fn delete_access_decision_votes(&self, decision_id: &[u8]) -> Result<()> {
        sqlx::query("DELETE FROM access_decision_votes WHERE decision_id = ?1")
            .bind(decision_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn prune_access_decision_votes(&self, now: Millis) -> Result<u64> {
        let res = sqlx::query(
            "DELETE FROM access_decision_votes WHERE NOT EXISTS (SELECT 1 FROM decisions d \
             WHERE d.zone_id = access_decision_votes.zone_id \
             AND d.decision_id = access_decision_votes.decision_id \
             AND d.removed_at IS NULL AND d.expires_at > ?1)",
        )
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    async fn put_access_link(&self, l: &AccessLink) -> Result<()> {
        validate_id(&l.peer_id)?;
        validate_id(&l.account_id)?;
        validate_id(&l.community_master_id)?;
        let res = sqlx::query(
            "INSERT INTO access_links (peer_id, account_id, cert_der, tls_key_sealed, \
             community_master_id, community_public_key, grace_until, joined_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(&l.peer_id)
        .bind(&l.account_id)
        .bind(&l.cert_der)
        .bind(&l.tls_key_sealed)
        .bind(&l.community_master_id)
        .bind(&l.community_public_key)
        .bind(l.grace_until)
        .bind(l.joined_at)
        .execute(&self.pool)
        .await;
        match res {
            Ok(_) => Ok(()),
            Err(e) if is_unique_violation(&e) => Err(StoreError::AlreadyExists),
            Err(e) => Err(e.into()),
        }
    }

    async fn list_access_links(&self) -> Result<Vec<AccessLink>> {
        sqlx::query("SELECT * FROM access_links ORDER BY peer_id")
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(|r| {
                Ok(AccessLink {
                    peer_id: r.try_get("peer_id")?,
                    account_id: r.try_get("account_id")?,
                    cert_der: r.try_get("cert_der")?,
                    tls_key_sealed: r.try_get("tls_key_sealed")?,
                    community_master_id: r.try_get("community_master_id")?,
                    community_public_key: r.try_get("community_public_key")?,
                    grace_until: r.try_get("grace_until")?,
                    joined_at: r.try_get("joined_at")?,
                })
            })
            .collect()
    }

    async fn update_access_link_cert(
        &self,
        peer_id: &str,
        cert_der: &[u8],
        tls_key_sealed: &[u8],
    ) -> Result<()> {
        validate_id(peer_id)?;
        let res = sqlx::query(
            "UPDATE access_links SET cert_der = ?2, tls_key_sealed = ?3 WHERE peer_id = ?1",
        )
        .bind(peer_id)
        .bind(cert_der)
        .bind(tls_key_sealed)
        .execute(&self.pool)
        .await?;
        expect_one(res.rows_affected())
    }

    async fn remove_access_link(&self, peer_id: &str) -> Result<()> {
        validate_id(peer_id)?;
        sqlx::query("DELETE FROM access_links WHERE peer_id = ?1")
            .bind(peer_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[tokio::test]
    async fn reban_without_oidc_keeps_oidc_ban() {
        let s = SqliteStore::open_in_memory(SqliteOptions::default())
            .await
            .unwrap();
        let identity = [1u8; 32];
        let oidc = [2u8; 32];
        s.add_access_ban(&identity, Some(&oidc), 1_000, None, "first")
            .await
            .unwrap();
        s.add_access_ban(&identity, None, 2_000, None, "second")
            .await
            .unwrap();
        assert!(s.is_access_oidc_banned(&oidc, 3_000).await.unwrap());
    }

    #[tokio::test]
    async fn reban_with_earlier_expiry_keeps_the_later_one() {
        let s = SqliteStore::open_in_memory(SqliteOptions::default())
            .await
            .unwrap();
        let identity = [1u8; 32];
        s.add_access_ban(&identity, None, 1_000, Some(5_000), "long")
            .await
            .unwrap();
        s.add_access_ban(&identity, None, 2_000, Some(3_000), "short")
            .await
            .unwrap();
        assert!(s.is_access_banned(&identity, 4_000).await.unwrap());
        assert!(!s.is_access_banned(&identity, 5_000).await.unwrap());
    }

    #[tokio::test]
    async fn permanent_ban_stays_permanent_after_reban_with_expiry() {
        let s = SqliteStore::open_in_memory(SqliteOptions::default())
            .await
            .unwrap();
        let identity = [1u8; 32];
        let oidc = [2u8; 32];
        s.add_access_ban(&identity, Some(&oidc), 1_000, None, "forever")
            .await
            .unwrap();
        s.add_access_ban(&identity, None, 2_000, Some(3_000), "short")
            .await
            .unwrap();
        assert!(s.is_access_banned(&identity, i64::MAX).await.unwrap());
        assert!(s.is_access_oidc_banned(&oidc, i64::MAX).await.unwrap());
    }

    #[tokio::test]
    async fn reban_with_another_oidc_hash_keeps_both_banned() {
        let s = SqliteStore::open_in_memory(SqliteOptions::default())
            .await
            .unwrap();
        let identity = [1u8; 32];
        let a = [2u8; 32];
        let b = [3u8; 32];
        s.add_access_ban(&identity, Some(&a), 1_000, None, "first")
            .await
            .unwrap();
        s.add_access_ban(&identity, Some(&b), 2_000, None, "second")
            .await
            .unwrap();
        assert!(s.is_access_oidc_banned(&a, 3_000).await.unwrap());
        assert!(s.is_access_oidc_banned(&b, 3_000).await.unwrap());
    }

    #[tokio::test]
    async fn bump_version_advances_zone_without_a_log_entry() {
        let s = SqliteStore::open_in_memory(SqliteOptions::default())
            .await
            .unwrap();
        s.create_zone("z", "{}", 1_000).await.unwrap();
        assert_eq!(s.bump_version("z").await.unwrap(), 1);
        assert_eq!(s.snapshot("z", 1_000).await.unwrap().version, 1);
        // Without a log entry the delta is empty; the caller then sends a snapshot.
        match s.changes_since("z", 0).await.unwrap() {
            ChangesResult::Changes(c) => {
                assert!(c.entries.is_empty());
                assert_eq!(c.to_version, 1);
            }
            ChangesResult::NeedSnapshot => panic!("a bump alone must not force NeedSnapshot"),
        }
        assert_eq!(s.bump_version("z").await.unwrap(), 2);
        assert!(s.bump_version("missing").await.is_err());
    }

    #[tokio::test]
    async fn expired_oidc_ban_does_not_block() {
        let s = SqliteStore::open_in_memory(SqliteOptions::default())
            .await
            .unwrap();
        let identity = [1u8; 32];
        let oidc = [2u8; 32];
        s.add_access_ban(&identity, Some(&oidc), 1_000, Some(2_000), "short")
            .await
            .unwrap();
        assert!(!s.is_access_oidc_banned(&oidc, 2_000).await.unwrap());
    }

    #[tokio::test]
    async fn unban_clears_email_and_oidc_bans() {
        let s = SqliteStore::open_in_memory(SqliteOptions::default())
            .await
            .unwrap();
        let identity = [1u8; 32];
        let a = [2u8; 32];
        let b = [3u8; 32];
        s.add_access_ban(&identity, Some(&a), 1_000, None, "first")
            .await
            .unwrap();
        s.add_access_ban(&identity, Some(&b), 2_000, None, "second")
            .await
            .unwrap();
        s.remove_access_ban(&identity).await.unwrap();
        assert!(!s.is_access_banned(&identity, 3_000).await.unwrap());
        assert!(!s.is_access_oidc_banned(&a, 3_000).await.unwrap());
        assert!(!s.is_access_oidc_banned(&b, 3_000).await.unwrap());
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM access_ban_oidc")
            .fetch_one(&s.pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
    }

    #[tokio::test]
    async fn ban_exists_reports_the_entry_until_it_is_removed() {
        let s = SqliteStore::open_in_memory(SqliteOptions::default())
            .await
            .unwrap();
        let identity = [1u8; 32];
        assert!(!s.access_ban_exists(&identity).await.unwrap());
        s.add_access_ban(&identity, None, 1_000, Some(2_000), "short")
            .await
            .unwrap();
        // An expired, not yet cleaned-up entry counts as present.
        assert!(s.access_ban_exists(&identity).await.unwrap());
        s.remove_access_ban(&identity).await.unwrap();
        assert!(!s.access_ban_exists(&identity).await.unwrap());
    }
}
