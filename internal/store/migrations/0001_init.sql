-- Schema of the master, version 1. Times are Unix milliseconds. Zero means "not set" for times,
-- empty for text and blobs; removed_at_ms = 0 marks an active decision.

CREATE TABLE zones (
    zone              TEXT PRIMARY KEY CHECK (length(zone) BETWEEN 1 AND 64),
    policy            TEXT NOT NULL CHECK (json_valid(policy)),
    dry_run           INTEGER NOT NULL DEFAULT 0 CHECK (dry_run IN (0, 1)),
    dry_run_until_ms  INTEGER NOT NULL DEFAULT 0,
    created_at_ms     INTEGER NOT NULL,
    -- Last assigned version of the zone (monotonic, no gaps: a rolled-back write takes none).
    version           INTEGER NOT NULL DEFAULT 0,
    -- Log entries with version <= compacted_through are gone; older cursors need a snapshot.
    compacted_through INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE clients (
    zone               TEXT NOT NULL REFERENCES zones (zone),
    id                 TEXT NOT NULL CHECK (length(id) BETWEEN 1 AND 64),
    kind               TEXT NOT NULL CHECK (kind IN ('client', 'bouncer')),
    public_key         BLOB NOT NULL,
    key_id             BLOB NOT NULL UNIQUE CHECK (length(key_id) = 32),
    cert_serial        BLOB NOT NULL DEFAULT x'',
    prev_cert_serial   BLOB NOT NULL DEFAULT x'',
    cert_renewed_at_ms INTEGER NOT NULL DEFAULT 0,
    status             TEXT NOT NULL CHECK (status IN ('pending', 'active', 'suspended')),
    trust              REAL NOT NULL DEFAULT 0 CHECK (trust >= 0),
    dry_run            INTEGER NOT NULL DEFAULT 0 CHECK (dry_run IN (0, 1)),
    dry_run_until_ms   INTEGER NOT NULL DEFAULT 0,
    enrolled_at_ms     INTEGER NOT NULL,
    last_seen_ms       INTEGER NOT NULL DEFAULT 0,
    last_addr          TEXT NOT NULL DEFAULT '',
    -- Address the administrator confirmed (protect-address); empty if none.
    confirmed_addr     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (zone, id)
) STRICT;

CREATE TABLE enrollment_tokens (
    token_hash    BLOB PRIMARY KEY CHECK (length(token_hash) = 32),
    zone          TEXT NOT NULL REFERENCES zones (zone),
    kind          TEXT NOT NULL CHECK (kind IN ('client', 'bouncer')),
    expires_at_ms INTEGER NOT NULL,
    used_at_ms    INTEGER NOT NULL DEFAULT 0,
    created_by    TEXT NOT NULL CHECK (length(created_by) BETWEEN 1 AND 64)
) STRICT;

CREATE TABLE revocations (
    kind          TEXT NOT NULL CHECK (kind IN ('cert_serial', 'key_id', 'token_hash')),
    value         BLOB NOT NULL CHECK (length(value) BETWEEN 1 AND 64),
    reason        TEXT NOT NULL CHECK (length(reason) <= 256),
    revoked_at_ms INTEGER NOT NULL,
    PRIMARY KEY (kind, value)
) STRICT;

CREATE TABLE decisions (
    zone          TEXT NOT NULL REFERENCES zones (zone),
    id            BLOB NOT NULL CHECK (length(id) = 16),
    -- Version of the last change: the upsert, or the removal.
    version       INTEGER NOT NULL,
    action        TEXT NOT NULL CHECK (action IN ('block', 'allow', 'observe')),
    source        TEXT NOT NULL CHECK (source IN ('local', 'peer', 'community', 'manual')),
    family        INTEGER NOT NULL CHECK (family IN (4, 6)),
    target        TEXT NOT NULL,
    -- First and last address of the prefix, 16 bytes each (IPv4 as ::ffff:a.b.c.d). BLOBs compare
    -- like the addresses, so ranges are index ranges.
    net_start     BLOB NOT NULL CHECK (length(net_start) = 16),
    net_end       BLOB NOT NULL CHECK (length(net_end) = 16),
    expires_at_ms INTEGER NOT NULL,
    removed_at_ms INTEGER NOT NULL DEFAULT 0,
    body          TEXT NOT NULL CHECK (json_valid(body)),
    PRIMARY KEY (zone, id)
) STRICT;

-- Overlap queries: ranges and supernet starts.
CREATE INDEX decisions_net ON decisions (zone, net_start);
-- Snapshot order.
CREATE INDEX decisions_active ON decisions (zone, version) WHERE removed_at_ms = 0;
-- Allow decisions are always returned by overlap queries.
CREATE INDEX decisions_allow ON decisions (zone, action) WHERE removed_at_ms = 0;
-- Expiry.
CREATE INDEX decisions_expiry ON decisions (expires_at_ms) WHERE removed_at_ms = 0;

CREATE TABLE decision_log (
    zone    TEXT NOT NULL REFERENCES zones (zone),
    version INTEGER NOT NULL,
    op      TEXT NOT NULL CHECK (op IN ('upsert', 'remove')),
    id      BLOB NOT NULL,
    PRIMARY KEY (zone, version)
) STRICT;

-- Last change per decision (changes since a cursor).
CREATE INDEX decision_log_id ON decision_log (zone, id, version);

CREATE TABLE strikes (
    target             TEXT PRIMARY KEY,
    strike             INTEGER NOT NULL CHECK (strike BETWEEN 0 AND 255),
    last_expires_at_ms INTEGER NOT NULL
) STRICT;

CREATE INDEX strikes_expiry ON strikes (last_expires_at_ms);

CREATE TABLE seen_batches (
    client     TEXT NOT NULL,
    batch      BLOB NOT NULL CHECK (length(batch) BETWEEN 1 AND 64),
    seen_at_ms INTEGER NOT NULL,
    PRIMARY KEY (client, batch)
) STRICT;

CREATE INDEX seen_batches_seen ON seen_batches (seen_at_ms);

CREATE TABLE audit_events (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    at_ms   INTEGER NOT NULL,
    actor   TEXT NOT NULL,
    action  TEXT NOT NULL,
    target  TEXT NOT NULL DEFAULT '',
    details TEXT NOT NULL CHECK (json_valid(details))
) STRICT;

CREATE INDEX audit_events_at ON audit_events (at_ms);
CREATE INDEX audit_events_action ON audit_events (action, id);
CREATE INDEX audit_events_actor ON audit_events (actor, id);
CREATE INDEX audit_events_target ON audit_events (target, id);

-- Append only: updates are refused. Deletion happens only in the retention prune.
CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TABLE master_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE api_tokens (
    id              TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    -- SHA-256 of the token secret.
    hash            BLOB NOT NULL CHECK (length(hash) = 32),
    name            TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    role            TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    scope           TEXT NOT NULL CHECK (length(scope) BETWEEN 6 AND 70),
    expires_at_ms   INTEGER NOT NULL,
    created_at_ms   INTEGER NOT NULL,
    last_used_at_ms INTEGER NOT NULL DEFAULT 0,
    revoked_at_ms   INTEGER NOT NULL DEFAULT 0
) STRICT;

-- Names are audit actors: unique among the tokens that are not revoked.
CREATE UNIQUE INDEX api_tokens_active_name ON api_tokens (name) WHERE revoked_at_ms = 0;

CREATE TABLE users (
    name           TEXT PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 64),
    -- Argon2id, encoded by the caller.
    password_hash  TEXT NOT NULL,
    role           TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    scope          TEXT NOT NULL CHECK (length(scope) BETWEEN 6 AND 70),
    totp_secret    BLOB NOT NULL,
    totp_last_step INTEGER NOT NULL DEFAULT 0,
    disabled       INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    created_at_ms  INTEGER NOT NULL,
    last_login_ms  INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE sessions (
    -- SHA-256 of the session ID; the ID itself is never stored.
    session_hash  BLOB PRIMARY KEY CHECK (length(session_hash) = 32),
    user_name     TEXT NOT NULL REFERENCES users (name) ON DELETE CASCADE,
    csrf_token    TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    last_seen_ms  INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    ip            TEXT NOT NULL,
    user_agent    TEXT NOT NULL
) STRICT;

CREATE INDEX sessions_user ON sessions (user_name);
CREATE INDEX sessions_last_seen ON sessions (last_seen_ms);
CREATE INDEX sessions_expiry ON sessions (expires_at_ms);

CREATE TABLE allowlists (
    scope         TEXT PRIMARY KEY CHECK (length(scope) BETWEEN 6 AND 70),
    entries       TEXT NOT NULL CHECK (json_valid(entries)),
    updated_at_ms INTEGER NOT NULL,
    updated_by    TEXT NOT NULL
) STRICT;
