-- Web panel: local users (password + TOTP) and browser sessions.

CREATE TABLE users (
    name           TEXT PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 64),
    -- Argon2id (own PHC-like format, see users.rs).
    password_hash  TEXT NOT NULL,
    role           TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    -- 'master' or 'zone:<id>'
    scope          TEXT NOT NULL CHECK (length(scope) BETWEEN 6 AND 70),
    -- TOTP secret, AES-256-GCM with the key store key `usersecret`.
    totp_secret    BLOB NOT NULL,
    -- Last accepted TOTP time step (replay protection).
    totp_last_step INTEGER NOT NULL DEFAULT 0,
    disabled       INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    created_at     INTEGER NOT NULL,
    last_login     INTEGER
) STRICT;

CREATE TABLE sessions (
    -- BLAKE3 derive_key over the session ID (32 bytes of randomness); the ID itself
    -- is never stored.
    session_hash BLOB PRIMARY KEY CHECK (length(session_hash) = 32),
    user_name    TEXT NOT NULL REFERENCES users (name) ON DELETE CASCADE,
    csrf_token   TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    -- Absolute expiry date.
    expires_at   INTEGER NOT NULL,
    ip           TEXT NOT NULL,
    user_agent   TEXT NOT NULL
) STRICT;

CREATE INDEX sessions_user ON sessions (user_name);
