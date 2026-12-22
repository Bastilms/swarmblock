//! Local state in SQLite: offsets/cursors, outbox, pinned values,
//! local immediate blocks. The database file has permissions 0600.

use std::future::Future;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use ipnet::IpNet;
use prost::Message;
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};
use sqlx::Row;
use swarmblock_proto::v1::Signal;

use crate::error::{ClientError, Result};

/// Largest possible pinned value (CA DER, key).
const MAX_PINNED_LEN: usize = 64 * 1024;

/// Read position of a source: file (`inode` + `offset`) or journald (`cursor`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OffsetRecord {
    /// Inode of the file (0 for journald).
    pub inode: u64,
    /// Offset after the last fully processed line.
    pub offset: u64,
    /// journald-Cursor.
    pub cursor: Option<String>,
}

/// Persistence of the read positions.
pub trait OffsetStore: Send + Sync + 'static {
    /// Loads the state for `key`.
    fn load_offset(&self, key: &str) -> impl Future<Output = Result<Option<OffsetRecord>>> + Send;
    /// Stores the state for `key`.
    fn save_offset(&self, key: &str, rec: &OffsetRecord)
        -> impl Future<Output = Result<()>> + Send;
    /// All keys with the prefix `prefix`, including `updated_at` (Unix seconds).
    fn list_offsets(&self, prefix: &str)
        -> impl Future<Output = Result<Vec<(String, i64)>>> + Send;
    /// Deletes the state for `key`.
    fn delete_offset(&self, key: &str) -> impl Future<Output = Result<()>> + Send;
}

/// Pinned values of the table `pinned`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinnedItem {
    /// Hybrid master public key.
    MasterKey,
    /// CA certificate (DER).
    CaDer,
    /// Zone.
    Zone,
    /// `client_id`.
    ClientId,
    /// Cursor of the blocklist.
    BlocklistCursor,
    /// Most recently accepted version of the scenario package (rollback protection).
    ScenarioVersion,
}

impl PinnedItem {
    fn name(self) -> &'static str {
        match self {
            Self::MasterKey => "master_key",
            Self::CaDer => "ca_der",
            Self::Zone => "zone",
            Self::ClientId => "client_id",
            Self::BlocklistCursor => "blocklist_cursor",
            Self::ScenarioVersion => "scenario_version",
        }
    }
}

/// Entry of the outbox.
#[derive(Debug, Clone)]
pub struct OutboxEntry {
    /// Sequence number (order, acknowledgement).
    pub seq: i64,
    /// The signal to be sent.
    pub signal: Signal,
    /// Creation time (Unix ms).
    pub created_at_ms: i64,
    /// Bisherige Sendeversuche.
    pub attempts: u32,
}

/// An outbox section with a stable batch ID.
#[derive(Debug, Clone)]
pub struct OutboxBatch {
    /// Batch ID (16 bytes), unchanged on retry.
    pub batch_id: Vec<u8>,
    /// Entries of the section (ascending by `seq`).
    pub entries: Vec<OutboxEntry>,
}

fn decode_outbox_row(row: &sqlx::sqlite::SqliteRow) -> Result<OutboxEntry> {
    let blob: Vec<u8> = row.try_get("signal")?;
    let signal = Signal::decode(blob.as_slice())
        .map_err(|e| ClientError::Malformed(format!("outbox entry: {e}")))?;
    let attempts: i64 = row.try_get("attempts")?;
    Ok(OutboxEntry {
        seq: row.try_get("seq")?,
        signal,
        created_at_ms: row.try_get("created_at")?,
        attempts: u32::try_from(attempts).unwrap_or(u32::MAX),
    })
}

/// SQLite-Zustandsspeicher.
#[derive(Debug, Clone)]
pub struct Store {
    pool: SqlitePool,
}

fn to_db(v: u64) -> i64 {
    i64::from_ne_bytes(v.to_ne_bytes())
}

fn from_db(v: i64) -> u64 {
    u64::from_ne_bytes(v.to_ne_bytes())
}

#[cfg(unix)]
fn ensure_private_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(not(unix))]
fn ensure_private_file(_path: &Path) -> Result<()> {
    Ok(())
}

impl Store {
    /// Opens (creates with 0600) the database and runs migrations.
    pub async fn open(path: &Path) -> Result<Self> {
        ensure_private_file(path)?;
        let connect = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(connect)
            .await?;
        Self::finish(pool).await
    }

    /// In-memory database (one connection); for tests.
    pub async fn open_in_memory() -> Result<Self> {
        let connect = SqliteConnectOptions::from_str("sqlite::memory:")?;
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(connect)
            .await?;
        Self::finish(pool).await
    }

    async fn finish(pool: SqlitePool) -> Result<Self> {
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(Self { pool })
    }

    /// Closes the pool.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    // ------------------------------------------------------------ Outbox

    /// Puts a signal into the outbox (duplicates by `signal_id` are
    /// ignored). Beyond `max_entries`, the oldest are evicted; returns their number.
    pub async fn enqueue_signal(
        &self,
        signal: &Signal,
        created_at_ms: i64,
        max_entries: usize,
    ) -> Result<u64> {
        if max_entries == 0 {
            return Err(ClientError::Invalid("outbox max_entries must be > 0"));
        }
        if signal.signal_id.len() != 16 {
            return Err(ClientError::Invalid("signal_id must be 16 bytes"));
        }
        let keep = i64::try_from(max_entries).map_err(|_| ClientError::Invalid("max_entries"))?;
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT OR IGNORE INTO outbox (signal_id, signal, created_at) VALUES (?, ?, ?)",
        )
        .bind(signal.signal_id.as_slice())
        .bind(signal.encode_to_vec())
        .bind(created_at_ms)
        .execute(&mut *tx)
        .await?;
        let evicted = sqlx::query(
            "DELETE FROM outbox WHERE seq <= \
             (SELECT seq FROM outbox ORDER BY seq DESC LIMIT 1 OFFSET ?)",
        )
        .bind(keep)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(evicted)
    }

    /// Number of entries in the outbox.
    pub async fn outbox_len(&self) -> Result<u64> {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbox")
            .fetch_one(&self.pool)
            .await?;
        Ok(from_db(n))
    }

    /// The oldest `limit` entries (ascending by `seq`).
    pub async fn outbox_peek(&self, limit: u32) -> Result<Vec<OutboxEntry>> {
        let rows = sqlx::query(
            "SELECT seq, signal, created_at, attempts FROM outbox ORDER BY seq ASC LIMIT ?",
        )
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(decode_outbox_row).collect()
    }

    /// The next outbox section to be sent, with a stable `batch_id`.
    ///
    /// If the oldest entry already carries a `batch_id` (an earlier attempt that was
    /// not acknowledged), exactly the rows with this ID are delivered again.
    /// Otherwise the oldest `limit` entries are marked with `new_id`.
    /// This way a retry sends the same section under the
    /// same ID, and the master detects a replay.
    pub async fn outbox_next_batch(
        &self,
        limit: u32,
        new_id: [u8; 16],
    ) -> Result<Option<OutboxBatch>> {
        let mut tx = self.pool.begin().await?;
        let existing: Option<Option<Vec<u8>>> =
            sqlx::query_scalar("SELECT batch_id FROM outbox ORDER BY seq ASC LIMIT 1")
                .fetch_optional(&mut *tx)
                .await?;
        let Some(first) = existing else {
            return Ok(None);
        };
        let (batch_id, rows) = if let Some(id) = first {
            let rows = sqlx::query(
                "SELECT seq, signal, created_at, attempts FROM outbox \
                 WHERE batch_id = ? ORDER BY seq ASC",
            )
            .bind(id.as_slice())
            .fetch_all(&mut *tx)
            .await?;
            (id, rows)
        } else {
            let rows = sqlx::query(
                "SELECT seq, signal, created_at, attempts FROM outbox \
                 WHERE batch_id IS NULL ORDER BY seq ASC LIMIT ?",
            )
            .bind(i64::from(limit))
            .fetch_all(&mut *tx)
            .await?;
            for row in &rows {
                sqlx::query("UPDATE outbox SET batch_id = ? WHERE seq = ?")
                    .bind(new_id.as_slice())
                    .bind(row.try_get::<i64, _>("seq")?)
                    .execute(&mut *tx)
                    .await?;
            }
            (new_id.to_vec(), rows)
        };
        let entries = rows
            .iter()
            .map(decode_outbox_row)
            .collect::<Result<Vec<_>>>()?;
        tx.commit().await?;
        Ok(Some(OutboxBatch { batch_id, entries }))
    }

    /// Removes acknowledged entries.
    pub async fn outbox_ack(&self, seqs: &[i64]) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        for seq in seqs {
            sqlx::query("DELETE FROM outbox WHERE seq = ?")
                .bind(seq)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Increases the attempt counter of the entries.
    pub async fn outbox_mark_attempt(&self, seqs: &[i64]) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        for seq in seqs {
            sqlx::query("UPDATE outbox SET attempts = attempts + 1 WHERE seq = ?")
                .bind(seq)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    // ------------------------------------------------------------ pinned

    /// Sets a pinned value (max. 64 KiB).
    pub async fn set_pinned(&self, item: PinnedItem, value: &[u8]) -> Result<()> {
        if value.len() > MAX_PINNED_LEN {
            return Err(ClientError::Invalid("pinned value too large"));
        }
        sqlx::query(
            "INSERT INTO pinned (name, value) VALUES (?, ?) \
             ON CONFLICT(name) DO UPDATE SET value = excluded.value",
        )
        .bind(item.name())
        .bind(value)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Reads a pinned value.
    pub async fn get_pinned(&self, item: PinnedItem) -> Result<Option<Vec<u8>>> {
        let row = sqlx::query("SELECT value FROM pinned WHERE name = ?")
            .bind(item.name())
            .fetch_optional(&self.pool)
            .await?;
        row.map(|r| r.try_get("value"))
            .transpose()
            .map_err(Into::into)
    }

    // ------------------------------------------------------ local_blocks

    /// Logs a local immediate block (for the rate limit).
    pub async fn record_local_block(
        &self,
        aggregate: &IpNet,
        scenario: &str,
        at_ms: i64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO local_blocks (aggregate, scenario, created_at_ms) VALUES (?, ?, ?)",
        )
        .bind(aggregate.to_string())
        .bind(scenario)
        .bind(at_ms)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// All local immediate blocks since `since_ms` as `(aggregate, time_ms)`.
    pub async fn local_blocks_since(&self, since_ms: i64) -> Result<Vec<(IpNet, i64)>> {
        let rows = sqlx::query(
            "SELECT aggregate, created_at_ms FROM local_blocks WHERE created_at_ms >= ? \
             ORDER BY created_at_ms ASC",
        )
        .bind(since_ms)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let text: String = row.try_get("aggregate")?;
            let net = text
                .parse::<IpNet>()
                .map_err(|_| ClientError::Malformed("local_blocks.aggregate".into()))?;
            out.push((net, row.try_get("created_at_ms")?));
        }
        Ok(out)
    }

    /// Number of local immediate blocks for `aggregate` since `since_ms`.
    pub async fn count_local_blocks(&self, aggregate: &IpNet, since_ms: i64) -> Result<u64> {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM local_blocks WHERE aggregate = ? AND created_at_ms >= ?",
        )
        .bind(aggregate.to_string())
        .bind(since_ms)
        .fetch_one(&self.pool)
        .await?;
        Ok(from_db(n))
    }

    /// Deletes log entries before `before_ms`.
    pub async fn prune_local_blocks(&self, before_ms: i64) -> Result<()> {
        sqlx::query("DELETE FROM local_blocks WHERE created_at_ms < ?")
            .bind(before_ms)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

impl OffsetStore for Store {
    async fn load_offset(&self, key: &str) -> Result<Option<OffsetRecord>> {
        let row = sqlx::query("SELECT inode, offset, cursor FROM offsets WHERE source_key = ?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|r| -> Result<OffsetRecord> {
            Ok(OffsetRecord {
                inode: from_db(r.try_get("inode")?),
                offset: from_db(r.try_get("offset")?),
                cursor: r.try_get("cursor")?,
            })
        })
        .transpose()
    }

    async fn save_offset(&self, key: &str, rec: &OffsetRecord) -> Result<()> {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        sqlx::query(
            "INSERT INTO offsets (source_key, inode, offset, cursor, updated_at) \
             VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT(source_key) DO UPDATE SET inode = excluded.inode, \
             offset = excluded.offset, cursor = excluded.cursor, updated_at = excluded.updated_at",
        )
        .bind(key)
        .bind(to_db(rec.inode))
        .bind(to_db(rec.offset))
        .bind(rec.cursor.as_deref())
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_offsets(&self, prefix: &str) -> Result<Vec<(String, i64)>> {
        let rows = sqlx::query(
            "SELECT source_key, updated_at FROM offsets \
             WHERE substr(source_key, 1, length(?1)) = ?1",
        )
        .bind(prefix)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| Ok((r.try_get("source_key")?, r.try_get("updated_at")?)))
            .collect()
    }

    async fn delete_offset(&self, key: &str) -> Result<()> {
        sqlx::query("DELETE FROM offsets WHERE source_key = ?")
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use swarmblock_proto::v1::Evidence;

    fn signal(n: u8) -> Signal {
        let mut id = [0u8; 16];
        id[15] = n;
        Signal {
            signal_id: id.to_vec(),
            source_ip: vec![45, 33, 32, 156],
            scenario: "ssh-bruteforce".into(),
            severity: 5,
            evidence: Some(Evidence::default()),
            observed_at_ms: i64::from(n),
        }
    }

    #[tokio::test]
    async fn outbox_cap_evicts_oldest() {
        let store = Store::open_in_memory().await.unwrap();
        for n in 1..=5 {
            store
                .enqueue_signal(&signal(n), i64::from(n), 3)
                .await
                .unwrap();
        }
        assert_eq!(store.outbox_len().await.unwrap(), 3);
        let entries = store.outbox_peek(10).await.unwrap();
        let ts: Vec<i64> = entries.iter().map(|e| e.signal.observed_at_ms).collect();
        assert_eq!(ts, vec![3, 4, 5]);
        // Duplicate is ignored.
        store.enqueue_signal(&signal(5), 9, 3).await.unwrap();
        assert_eq!(store.outbox_len().await.unwrap(), 3);
        store.outbox_mark_attempt(&[entries[0].seq]).await.unwrap();
        assert_eq!(store.outbox_peek(1).await.unwrap()[0].attempts, 1);
        store.outbox_ack(&[entries[0].seq]).await.unwrap();
        assert_eq!(store.outbox_len().await.unwrap(), 2);
    }

    #[tokio::test]
    async fn outbox_reports_number_of_evicted_signals() {
        let store = Store::open_in_memory().await.unwrap();
        let mut evicted = Vec::new();
        for n in 1..=5 {
            evicted.push(
                store
                    .enqueue_signal(&signal(n), i64::from(n), 3)
                    .await
                    .unwrap(),
            );
        }
        assert_eq!(evicted, vec![0, 0, 0, 1, 1]);
        // A duplicate evicts nothing.
        assert_eq!(store.enqueue_signal(&signal(5), 9, 3).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn outbox_batch_id_is_stable_until_acked() {
        let store = Store::open_in_memory().await.unwrap();
        for n in 1..=3 {
            store
                .enqueue_signal(&signal(n), i64::from(n), 100)
                .await
                .unwrap();
        }
        assert!(Store::open_in_memory()
            .await
            .unwrap()
            .outbox_next_batch(2, [9; 16])
            .await
            .unwrap()
            .is_none());
        let first = store.outbox_next_batch(2, [1; 16]).await.unwrap().unwrap();
        assert_eq!(first.batch_id, vec![1; 16]);
        assert_eq!(first.entries.len(), 2);
        // New signals and a different limit do not change the section.
        store.enqueue_signal(&signal(4), 4, 100).await.unwrap();
        let again = store.outbox_next_batch(10, [2; 16]).await.unwrap().unwrap();
        assert_eq!(again.batch_id, vec![1; 16]);
        let seqs = |b: &OutboxBatch| b.entries.iter().map(|e| e.seq).collect::<Vec<_>>();
        assert_eq!(seqs(&again), seqs(&first));
        // After acknowledgement a new section begins with a new ID.
        store.outbox_ack(&seqs(&first)).await.unwrap();
        let next = store.outbox_next_batch(10, [2; 16]).await.unwrap().unwrap();
        assert_eq!(next.batch_id, vec![2; 16]);
        assert_eq!(next.entries.len(), 2);
    }

    #[tokio::test]
    async fn outbox_rejects_bad_input() {
        let store = Store::open_in_memory().await.unwrap();
        let mut s = signal(1);
        s.signal_id = vec![1; 4];
        assert!(store.enqueue_signal(&s, 0, 10).await.is_err());
        assert!(store.enqueue_signal(&signal(1), 0, 0).await.is_err());
    }

    #[tokio::test]
    async fn offsets_pinned_and_local_blocks() {
        let store = Store::open_in_memory().await.unwrap();
        assert!(store.load_offset("file:/x").await.unwrap().is_none());
        let rec = OffsetRecord {
            inode: u64::MAX - 1,
            offset: 42,
            cursor: Some("s=abc".into()),
        };
        store.save_offset("file:/x", &rec).await.unwrap();
        assert_eq!(store.load_offset("file:/x").await.unwrap(), Some(rec));

        assert!(store.get_pinned(PinnedItem::Zone).await.unwrap().is_none());
        store.set_pinned(PinnedItem::Zone, b"eu").await.unwrap();
        store.set_pinned(PinnedItem::Zone, b"us").await.unwrap();
        assert_eq!(
            store.get_pinned(PinnedItem::Zone).await.unwrap().unwrap(),
            b"us"
        );
        assert!(store
            .set_pinned(PinnedItem::CaDer, &vec![0; MAX_PINNED_LEN + 1])
            .await
            .is_err());

        let net: IpNet = "45.33.32.156/32".parse().unwrap();
        store
            .record_local_block(&net, "ssh-bruteforce", 1000)
            .await
            .unwrap();
        store
            .record_local_block(&net, "ssh-bruteforce", 2000)
            .await
            .unwrap();
        assert_eq!(store.count_local_blocks(&net, 1500).await.unwrap(), 1);
        assert_eq!(store.local_blocks_since(0).await.unwrap().len(), 2);
        store.prune_local_blocks(1500).await.unwrap();
        assert_eq!(store.local_blocks_since(0).await.unwrap().len(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn database_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let path = dir.path().join("state.db");
        let store = Store::open(&path).await.unwrap();
        store.close().await;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
