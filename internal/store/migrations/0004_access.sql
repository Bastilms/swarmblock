-- Access master (ADR-0014): accounts of small setups, their keys and enrollment tokens, bans and waiting
-- times, sign-in links of the portal, owner events, the votes behind decisions and the downstream queue.
-- Identities are stored only as HMAC-SHA256 under a key of the key store, plus a masked text; the
-- delivery address is sealed with AES-256-GCM. Times are Unix milliseconds.

CREATE TABLE access_accounts (
    account_id      TEXT PRIMARY KEY CHECK (length(account_id) BETWEEN 3 AND 64),
    -- NULL for accounts without a login identity and for removed accounts (their data is purged).
    identity_hash   BLOB UNIQUE CHECK (identity_hash IS NULL OR length(identity_hash) = 32),
    oidc_hash       BLOB UNIQUE CHECK (oidc_hash IS NULL OR length(oidc_hash) = 32),
    identity_masked TEXT NOT NULL DEFAULT '',
    contact_sealed  BLOB,
    status          TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'removed')),
    trust           REAL NOT NULL DEFAULT 0 CHECK (trust >= 0),
    created_at_ms   INTEGER NOT NULL,
    updated_at_ms   INTEGER NOT NULL
) STRICT;

CREATE TABLE access_keys (
    key_id           BLOB PRIMARY KEY CHECK (length(key_id) = 32),
    account_id       TEXT NOT NULL REFERENCES access_accounts (account_id),
    public_key       BLOB NOT NULL,
    cert_serial      BLOB NOT NULL,
    registered_at_ms INTEGER NOT NULL,
    grace_until_ms   INTEGER NOT NULL,
    revoked_at_ms    INTEGER NOT NULL DEFAULT 0,
    -- Serial before the last renewal; it renews once more within the grace after the renewal.
    prev_cert_serial BLOB,
    cert_renewed_ms  INTEGER NOT NULL DEFAULT 0,
    -- Retries with prev_cert_serial since the last renewal; bounded, see access.prevRetryLimit.
    prev_retries     INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE INDEX access_keys_account ON access_keys (account_id);
CREATE INDEX access_keys_prev_serial ON access_keys (prev_cert_serial);

CREATE TABLE access_tokens (
    token_hash    BLOB PRIMARY KEY CHECK (length(token_hash) = 32),
    account_id    TEXT NOT NULL REFERENCES access_accounts (account_id),
    expires_at_ms INTEGER NOT NULL,
    used          INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1)),
    created_at_ms INTEGER NOT NULL
) STRICT;

CREATE INDEX access_tokens_account ON access_tokens (account_id);

-- Bans of removed identities. expires_at_ms 0 means without limit.
CREATE TABLE access_bans (
    identity_hash BLOB PRIMARY KEY CHECK (length(identity_hash) = 32),
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL DEFAULT 0
) STRICT;

-- OIDC subjects blocked under a ban; one address may have several accounts of different subjects.
CREATE TABLE access_ban_subjects (
    identity_hash BLOB NOT NULL CHECK (length(identity_hash) = 32),
    oidc_hash     BLOB NOT NULL CHECK (length(oidc_hash) = 32),
    PRIMARY KEY (identity_hash, oidc_hash)
) STRICT;

CREATE INDEX access_ban_subjects_oidc ON access_ban_subjects (oidc_hash);

-- Waiting time after a self-deletion: only the hash and two times.
CREATE TABLE access_cooldowns (
    identity_hash BLOB PRIMARY KEY CHECK (length(identity_hash) = 32),
    created_at_ms INTEGER NOT NULL,
    until_ms      INTEGER NOT NULL
) STRICT;

CREATE INDEX access_cooldowns_until ON access_cooldowns (until_ms);

-- Sign-in links: only the hash of the link token; the delivery address is sealed.
CREATE TABLE access_links (
    token_hash    BLOB PRIMARY KEY CHECK (length(token_hash) = 32),
    email_hash    BLOB NOT NULL CHECK (length(email_hash) = 32),
    email_sealed  BLOB NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL
) STRICT;

CREATE INDEX access_links_email ON access_links (email_hash);
CREATE INDEX access_links_expires ON access_links (expires_at_ms);

-- Owner events: kind and actor category only.
CREATE TABLE access_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL REFERENCES access_accounts (account_id),
    at_ms      INTEGER NOT NULL,
    kind       TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 40),
    actor_kind TEXT NOT NULL CHECK (actor_kind IN ('owner', 'admin', 'system'))
) STRICT;

CREATE INDEX access_events_account ON access_events (account_id, id);

-- Votes behind an issued access decision, kept while it lives (withdrawal after a block or removal).
CREATE TABLE access_votes (
    decision_id   BLOB PRIMARY KEY CHECK (length(decision_id) = 16),
    target        TEXT NOT NULL CHECK (length(target) BETWEEN 1 AND 64),
    expires_at_ms INTEGER NOT NULL,
    votes         TEXT NOT NULL CHECK (json_valid(votes))
) STRICT;

CREATE INDEX access_votes_expires ON access_votes (expires_at_ms);
CREATE INDEX access_votes_target ON access_votes (target, expires_at_ms);

-- Community messages for the small masters, read by cursor (see access.Pull).
CREATE TABLE access_downstream (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    body          TEXT NOT NULL CHECK (json_valid(body)),
    created_at_ms INTEGER NOT NULL
) STRICT;

-- Per-account statistics of the admin API: accepted messages, last acceptance and decisions. Rejections are
-- counted per reason.
CREATE TABLE access_stats (
    account_id       TEXT PRIMARY KEY REFERENCES access_accounts (account_id),
    accepted         INTEGER NOT NULL DEFAULT 0 CHECK (accepted >= 0),
    decisions        INTEGER NOT NULL DEFAULT 0 CHECK (decisions >= 0),
    last_accepted_ms INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE access_stat_rejects (
    account_id TEXT NOT NULL REFERENCES access_accounts (account_id),
    reason     TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 40),
    count      INTEGER NOT NULL CHECK (count >= 0),
    PRIMARY KEY (account_id, reason)
) STRICT;
