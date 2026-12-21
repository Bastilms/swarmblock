-- Admin-REST-API: API-Tokens, laufzeitveraenderbare Allowlists, letzte Client-Adresse.

CREATE TABLE api_tokens (
    token_id     TEXT PRIMARY KEY CHECK (length(token_id) BETWEEN 8 AND 64),
    -- BLAKE3 derive_key ueber das Token-Geheimnis (32 Byte).
    hash         BLOB NOT NULL CHECK (length(hash) = 32),
    name         TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    role         TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    -- 'master' oder 'zone:<id>'
    scope        TEXT NOT NULL CHECK (length(scope) BETWEEN 6 AND 70),
    expires_at   INTEGER NOT NULL,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER,
    revoked_at   INTEGER
) STRICT;

-- Namen sind Audit-Akteure: unter nicht widerrufenen Tokens eindeutig.
CREATE UNIQUE INDEX api_tokens_active_name ON api_tokens (name) WHERE revoked_at IS NULL;

-- Per API gepflegte Allowlists; ein vorhandener Eintrag ersetzt die Konfiguration
-- fuer den Geltungsbereich ('global' oder 'zone:<id>').
CREATE TABLE allowlists (
    scope        TEXT PRIMARY KEY CHECK (length(scope) BETWEEN 6 AND 70),
    entries_json TEXT NOT NULL,
    updated_at   INTEGER NOT NULL,
    updated_by   TEXT NOT NULL
) STRICT;

ALTER TABLE clients ADD COLUMN last_addr TEXT;
