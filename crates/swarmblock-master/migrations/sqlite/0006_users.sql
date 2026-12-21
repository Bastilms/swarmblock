-- Webpanel: lokale Benutzer (Passwort + TOTP) und Browser-Sessions.

CREATE TABLE users (
    name           TEXT PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 64),
    -- Argon2id (eigenes PHC-aehnliches Format, siehe users.rs).
    password_hash  TEXT NOT NULL,
    role           TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    -- 'master' oder 'zone:<id>'
    scope          TEXT NOT NULL CHECK (length(scope) BETWEEN 6 AND 70),
    -- TOTP-Geheimnis, AES-256-GCM mit dem Keystore-Schluessel `usersecret`.
    totp_secret    BLOB NOT NULL,
    -- Zuletzt akzeptierter TOTP-Zeitschritt (Replay-Schutz).
    totp_last_step INTEGER NOT NULL DEFAULT 0,
    disabled       INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    created_at     INTEGER NOT NULL,
    last_login     INTEGER
) STRICT;

CREATE TABLE sessions (
    -- BLAKE3 derive_key ueber die Session-ID (32 Byte Zufall); die ID selbst
    -- wird nie gespeichert.
    session_hash BLOB PRIMARY KEY CHECK (length(session_hash) = 32),
    user_name    TEXT NOT NULL REFERENCES users (name) ON DELETE CASCADE,
    csrf_token   TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    -- Absolutes Ablaufdatum.
    expires_at   INTEGER NOT NULL,
    ip           TEXT NOT NULL,
    user_agent   TEXT NOT NULL
) STRICT;

CREATE INDEX sessions_user ON sessions (user_name);
