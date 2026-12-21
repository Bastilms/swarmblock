-- Access-Master (TECH_STACK 2.12, 6.4, 6.7), Meilenstein 7c3a.
--
-- 1. `peers`: neue Rollen `access` (aus Sicht des kleinen Masters) und `small_setup`
--    (aus Sicht des Access-Masters) sowie `account_id`. SQLite kann eine CHECK-
--    Bedingung nicht aendern; die Tabelle wird neu aufgebaut. Das Loeschen der
--    alten Tabelle loest das ON DELETE CASCADE auf `peer_seq` aus, deshalb werden
--    die Sequenznummern vorher gesichert und danach wiederhergestellt.

CREATE TABLE peer_seq_backup AS SELECT peer_id, out_seq, in_seq FROM peer_seq;

CREATE TABLE peers_new (
    peer_id            TEXT PRIMARY KEY CHECK (length(peer_id) BETWEEN 1 AND 64),
    endpoint           TEXT NOT NULL,
    tls_server_name    TEXT NOT NULL,
    ca_cert_der        BLOB NOT NULL,
    cert_fingerprint   BLOB CHECK (cert_fingerprint IS NULL OR length(cert_fingerprint) = 32),
    public_key         BLOB NOT NULL,
    key_id             BLOB NOT NULL UNIQUE CHECK (length(key_id) = 32),
    operator_id        TEXT,
    role               TEXT NOT NULL CHECK (role IN
        ('peer', 'upstream_community', 'downstream_submaster', 'access', 'small_setup')),
    trust_level        TEXT NOT NULL CHECK (trust_level IN ('untrusted', 'observer', 'trusted', 'core')),
    trust_score        REAL NOT NULL DEFAULT 0,
    send_enabled       INTEGER NOT NULL DEFAULT 0 CHECK (send_enabled IN (0, 1)),
    receive_mode       TEXT NOT NULL CHECK (receive_mode IN ('apply', 'observe', 'none')),
    accept_policy_json  TEXT NOT NULL DEFAULT '{}',
    forward_policy_json TEXT NOT NULL DEFAULT '{}',
    rate_limits_json    TEXT NOT NULL DEFAULT '{}',
    enabled            INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at         INTEGER NOT NULL,
    canary             INTEGER NOT NULL DEFAULT 0 CHECK (canary IN (0, 1)),
    -- Nur bei role = small_setup: Access-Account (6.7).
    account_id         TEXT,
    CHECK ((role = 'small_setup') = (account_id IS NOT NULL))
) STRICT;

INSERT INTO peers_new (peer_id, endpoint, tls_server_name, ca_cert_der, cert_fingerprint,
    public_key, key_id, operator_id, role, trust_level, trust_score, send_enabled,
    receive_mode, accept_policy_json, forward_policy_json, rate_limits_json, enabled,
    created_at, canary)
SELECT peer_id, endpoint, tls_server_name, ca_cert_der, cert_fingerprint,
    public_key, key_id, operator_id, role, trust_level, trust_score, send_enabled,
    receive_mode, accept_policy_json, forward_policy_json, rate_limits_json, enabled,
    created_at, canary
FROM peers;

DROP TABLE peers;
ALTER TABLE peers_new RENAME TO peers;

INSERT INTO peer_seq (peer_id, out_seq, in_seq)
SELECT peer_id, out_seq, in_seq FROM peer_seq_backup
WHERE peer_id IN (SELECT peer_id FROM peers)
ON CONFLICT (peer_id) DO UPDATE SET out_seq = excluded.out_seq, in_seq = excluded.in_seq;
DROP TABLE peer_seq_backup;

CREATE INDEX peers_account ON peers (account_id);

-- 2. Access-Accounts (6.7). `login_identity` wird nie im Klartext gespeichert:
--    nur der Hash der kanonisierten Identitaet und eine maskierte Anzeige. Beide
--    Spalten sind in 7c3a Platzhalter (Portal/OIDC folgen in 7c3b).
CREATE TABLE access_accounts (
    account_id            TEXT PRIMARY KEY CHECK (length(account_id) BETWEEN 1 AND 64),
    login_identity_hash   BLOB CHECK (login_identity_hash IS NULL OR length(login_identity_hash) = 32),
    login_identity_masked TEXT,
    trust                 REAL NOT NULL,
    status                TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'removed')),
    created_at            INTEGER NOT NULL,
    removed_at            INTEGER
) STRICT;

CREATE INDEX access_accounts_identity ON access_accounts (login_identity_hash);

-- Registrierte hybride Master-Schluessel der kleinen Master eines Accounts.
CREATE TABLE access_keys (
    key_id           BLOB PRIMARY KEY CHECK (length(key_id) = 32),
    account_id       TEXT NOT NULL REFERENCES access_accounts (account_id),
    public_key       BLOB NOT NULL,
    peer_id          TEXT NOT NULL,
    cert_serial      BLOB,
    prev_cert_serial BLOB,
    cert_renewed_at  INTEGER,
    registered_at    INTEGER NOT NULL,
    -- Bis hierhin zaehlt der Schluessel nur mit Minimalgewicht.
    grace_until      INTEGER NOT NULL,
    revoked_at       INTEGER
) STRICT;

CREATE INDEX access_keys_account ON access_keys (account_id);

-- Enrollment-Tokens fuer Accounts: nur der Hash, einmalig, kurzlebig.
CREATE TABLE access_enroll_tokens (
    token_hash     BLOB PRIMARY KEY CHECK (length(token_hash) = 32),
    account_id     TEXT NOT NULL REFERENCES access_accounts (account_id),
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    created_by     TEXT NOT NULL,
    redeemed_at    INTEGER,
    invalidated_at INTEGER
) STRICT;

CREATE INDEX access_enroll_tokens_account ON access_enroll_tokens (account_id);

-- Sperreintraege (Entfernung wegen Missbrauch): nur der Hash der kanonisierten Identitaet.
CREATE TABLE access_bans (
    identity_hash BLOB PRIMARY KEY CHECK (length(identity_hash) = 32),
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER,
    reason        TEXT NOT NULL DEFAULT ''
) STRICT;

-- 3. Kleiner Master: die Verbindung zum Access-Master (Zugangsdaten, gepinnter
--    Community-Schluessel als Verzeichnis-Pin). Der TLS-Schluessel liegt nur
--    verschluesselt (AES-256-GCM, Schluessel aus dem Keystore) in der Datenbank.
CREATE TABLE access_links (
    peer_id              TEXT PRIMARY KEY,
    account_id           TEXT NOT NULL,
    cert_der             BLOB NOT NULL,
    tls_key_sealed       BLOB NOT NULL,
    community_master_id  TEXT NOT NULL,
    community_public_key BLOB NOT NULL,
    grace_until          INTEGER NOT NULL,
    joined_at            INTEGER NOT NULL
) STRICT;
