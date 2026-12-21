-- Zeitstempel: Unix-Millisekunden (INTEGER). IDs: [a-z0-9-]{1,64}.

CREATE TABLE zones (
    zone_id           TEXT PRIMARY KEY CHECK (length(zone_id) BETWEEN 1 AND 64),
    policy_json       TEXT NOT NULL,
    dry_run           INTEGER NOT NULL DEFAULT 0 CHECK (dry_run IN (0, 1)),
    dry_run_until     INTEGER,
    created_at        INTEGER NOT NULL,
    -- Letzte vergebene Decision-Version dieser Zone (monoton).
    version           INTEGER NOT NULL DEFAULT 0,
    -- Log-Eintraege mit version <= compacted_through wurden entfernt.
    compacted_through INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE clients (
    zone_id           TEXT NOT NULL REFERENCES zones (zone_id),
    client_id         TEXT NOT NULL CHECK (length(client_id) BETWEEN 1 AND 64),
    kind              TEXT NOT NULL CHECK (kind IN ('client', 'bouncer')),
    hybrid_public_key BLOB NOT NULL,
    key_id            BLOB NOT NULL UNIQUE CHECK (length(key_id) = 32),
    cert_serial       BLOB,
    status            TEXT NOT NULL CHECK (status IN ('pending', 'active', 'suspended')),
    trust             REAL NOT NULL DEFAULT 0,
    dry_run           INTEGER NOT NULL DEFAULT 0 CHECK (dry_run IN (0, 1)),
    dry_run_until     INTEGER,
    enrolled_at       INTEGER NOT NULL,
    last_seen         INTEGER,
    PRIMARY KEY (zone_id, client_id)
) STRICT;

CREATE TABLE enrollment_tokens (
    token_hash BLOB PRIMARY KEY CHECK (length(token_hash) = 32),
    zone_id    TEXT NOT NULL REFERENCES zones (zone_id),
    kind       TEXT NOT NULL CHECK (kind IN ('client', 'bouncer')),
    expires_at INTEGER NOT NULL,
    used_at    INTEGER,
    created_by TEXT NOT NULL
) STRICT;

CREATE TABLE revocations (
    kind       TEXT NOT NULL CHECK (kind IN ('cert_serial', 'key_id', 'token_hash')),
    value      BLOB NOT NULL,
    reason     TEXT NOT NULL,
    revoked_at INTEGER NOT NULL,
    PRIMARY KEY (kind, value)
) STRICT;

CREATE TABLE decisions (
    zone_id     TEXT NOT NULL REFERENCES zones (zone_id),
    decision_id BLOB NOT NULL CHECK (length(decision_id) = 16),
    version     INTEGER NOT NULL,
    body        BLOB NOT NULL,
    target      TEXT NOT NULL,
    action      TEXT NOT NULL,
    expires_at  INTEGER NOT NULL,
    removed_at  INTEGER,
    PRIMARY KEY (zone_id, decision_id)
) STRICT;

CREATE INDEX decisions_active ON decisions (zone_id, removed_at, expires_at);
CREATE INDEX decisions_expiry ON decisions (removed_at, expires_at);
CREATE INDEX decisions_target ON decisions (zone_id, target);

CREATE TABLE decision_log (
    zone_id     TEXT NOT NULL REFERENCES zones (zone_id),
    version     INTEGER NOT NULL,
    op          TEXT NOT NULL CHECK (op IN ('upsert', 'remove')),
    decision_id BLOB NOT NULL,
    PRIMARY KEY (zone_id, version)
) STRICT;

CREATE TABLE strikes (
    target          TEXT PRIMARY KEY,
    strike          INTEGER NOT NULL CHECK (strike BETWEEN 0 AND 255),
    last_expires_at INTEGER NOT NULL
) STRICT;

CREATE TABLE seen_batches (
    client_id TEXT NOT NULL,
    batch_id  BLOB NOT NULL,
    seen_at   INTEGER NOT NULL,
    PRIMARY KEY (client_id, batch_id)
) STRICT;

CREATE INDEX seen_batches_seen_at ON seen_batches (seen_at);

CREATE TABLE audit_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    at           INTEGER NOT NULL,
    actor        TEXT NOT NULL,
    action       TEXT NOT NULL,
    target       TEXT,
    details_json TEXT NOT NULL
) STRICT;

-- Append-only: Aenderungen sind verboten; Loeschen nur durch die
-- Aufbewahrungs-Bereinigung (DELETE).
CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TABLE master_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;
