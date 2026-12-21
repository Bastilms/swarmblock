-- Peering (master <-> master, TECH_STACK 6.4): peer table, sequence numbers,
-- incoming queue. Identity and role of a peer come exclusively from
-- this table (pinned CA + pinned hybrid key).

CREATE TABLE peers (
    -- Corresponds to the master_id of the peer (identity in the certificate).
    peer_id            TEXT PRIMARY KEY CHECK (length(peer_id) BETWEEN 1 AND 64),
    -- host:port of the peer listener and expected TLS server name.
    endpoint           TEXT NOT NULL,
    tls_server_name    TEXT NOT NULL,
    -- Pinned CA of the peer (DER). No shared root CA.
    ca_cert_der        BLOB NOT NULL,
    -- Optional: fingerprint of the leaf certificate (informational only).
    cert_fingerprint   BLOB CHECK (cert_fingerprint IS NULL OR length(cert_fingerprint) = 32),
    -- Pinned hybrid public key (Ed25519 + ML-DSA-65).
    public_key         BLOB NOT NULL,
    key_id             BLOB NOT NULL UNIQUE CHECK (length(key_id) = 32),
    operator_id        TEXT,
    role               TEXT NOT NULL CHECK (role IN ('peer', 'upstream_community', 'downstream_submaster')),
    trust_level        TEXT NOT NULL CHECK (trust_level IN ('untrusted', 'observer', 'trusted', 'core')),
    trust_score        REAL NOT NULL DEFAULT 0,
    send_enabled       INTEGER NOT NULL DEFAULT 0 CHECK (send_enabled IN (0, 1)),
    receive_mode       TEXT NOT NULL CHECK (receive_mode IN ('apply', 'observe', 'none')),
    accept_policy_json  TEXT NOT NULL DEFAULT '{}',
    forward_policy_json TEXT NOT NULL DEFAULT '{}',
    rate_limits_json    TEXT NOT NULL DEFAULT '{}',
    enabled            INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at         INTEGER NOT NULL
) STRICT;

-- Persistent sequence numbers per peer: out_seq = last assigned own
-- outgoing number, in_seq = highest seen (signature-checked) incoming one.
CREATE TABLE peer_seq (
    peer_id TEXT PRIMARY KEY REFERENCES peers (peer_id) ON DELETE CASCADE,
    out_seq INTEGER NOT NULL DEFAULT 0,
    in_seq  INTEGER NOT NULL DEFAULT 0
) STRICT;

-- Incoming decisions/aggregates (milestone 7a: storage only, no evaluation).
-- peer_id is the sender determined from the peer table; origin_claimed is
-- the UNCHECKED origin claim from the payload.
CREATE TABLE peer_inbox (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    peer_id        TEXT NOT NULL,
    received_at    INTEGER NOT NULL,
    sequence       INTEGER NOT NULL,
    kind           TEXT NOT NULL CHECK (kind IN ('decision', 'aggregates')),
    origin_claimed TEXT NOT NULL,
    hops           INTEGER NOT NULL,
    receive_mode   TEXT NOT NULL,
    payload        BLOB NOT NULL
) STRICT;

CREATE INDEX peer_inbox_peer ON peer_inbox (peer_id, id);
CREATE INDEX peer_inbox_received ON peer_inbox (received_at);
