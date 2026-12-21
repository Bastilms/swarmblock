-- Read positions: files (inode + offset) and the journald cursor.
CREATE TABLE offsets (
    source_key TEXT PRIMARY KEY NOT NULL,
    inode      INTEGER NOT NULL DEFAULT 0,
    offset     INTEGER NOT NULL DEFAULT 0,
    cursor     TEXT,
    updated_at INTEGER NOT NULL
) STRICT;

-- Signals to send (outbox pattern); signal_id = UUIDv7 (16 bytes).
CREATE TABLE outbox (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    signal_id  BLOB NOT NULL UNIQUE CHECK (length(signal_id) = 16),
    signal     BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0
) STRICT;

-- Pinned values (master key, CA DER, zone, client_id, block list cursor).
CREATE TABLE pinned (
    name  TEXT PRIMARY KEY NOT NULL,
    value BLOB NOT NULL
) STRICT;

-- Local immediate blocks (only for the rate limit per IP/period).
CREATE TABLE local_blocks (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    aggregate     TEXT NOT NULL,
    scenario      TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX local_blocks_by_time ON local_blocks (created_at_ms);
