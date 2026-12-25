-- Schema of the master for PostgreSQL, complete in its current state (fresh start, no earlier PostgreSQL schema).
-- Same tables, checks, indexes and append-only trigger as the SQLite migrations. Times are Unix milliseconds, zero
-- means "not set". Text uses byte order (COLLATE "C"), as SQLite compares text.

-- SQLite functions that the shared store code uses, with the same names and results for the forms it uses.

-- json_extract(doc, '$.key'): a string as text, other values as their JSON text, NULL for null or a missing key.
CREATE FUNCTION json_extract(doc text, path text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN jsonb_typeof(v) = 'string' THEN v #>> '{}'
                WHEN jsonb_typeof(v) = 'null' THEN NULL
                ELSE v::text END
    FROM (SELECT doc::jsonb -> substr(path, 3) AS v) AS s
$$;

-- json_type(doc, '$.key'): the SQLite type names; the store compares only with 'true'.
CREATE FUNCTION json_type(doc text, path text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE jsonb_typeof(v)
               WHEN 'boolean' THEN CASE WHEN v = 'true'::jsonb THEN 'true' ELSE 'false' END
               WHEN 'string' THEN 'text'
               WHEN 'number' THEN 'real'
               ELSE jsonb_typeof(v) END
    FROM (SELECT doc::jsonb -> substr(path, 3) AS v) AS s
$$;

-- json_valid(doc): whether the text is JSON; SQLite returns 1 or 0, the store uses it only as a condition.
CREATE FUNCTION json_valid(doc text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$ SELECT doc IS JSON $$;

-- json_each(doc [, path]): key and value of the elements of an array or the members of an object, as text.
CREATE FUNCTION json_each(doc text, path text DEFAULT '$') RETURNS TABLE (key text, value text) LANGUAGE sql IMMUTABLE AS $$
    WITH n AS (SELECT CASE WHEN path = '$' THEN doc::jsonb ELSE doc::jsonb -> substr(path, 3) END AS v)
    SELECT NULL::text, CASE WHEN jsonb_typeof(e) = 'string' THEN e #>> '{}' ELSE e::text END
    FROM n, jsonb_array_elements(CASE WHEN jsonb_typeof(n.v) = 'array' THEN n.v ELSE '[]'::jsonb END) AS e
    UNION ALL
    SELECT kv.key, CASE WHEN jsonb_typeof(kv.value) = 'string' THEN kv.value #>> '{}' ELSE kv.value::text END
    FROM n, jsonb_each(CASE WHEN jsonb_typeof(n.v) = 'object' THEN n.v ELSE '{}'::jsonb END) AS kv
$$;

-- hex(blob): upper or lower case in SQLite; the store always applies lower().
CREATE FUNCTION hex(bytea) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT encode($1, 'hex') $$;

-- Two-argument min and max (SQLite scalar functions); the one-argument forms stay aggregates.
CREATE FUNCTION max(bigint, bigint) RETURNS bigint LANGUAGE sql IMMUTABLE AS $$ SELECT GREATEST($1, $2) $$;
CREATE FUNCTION min(bigint, bigint) RETURNS bigint LANGUAGE sql IMMUTABLE AS $$ SELECT LEAST($1, $2) $$;

CREATE TABLE zones (
    zone              TEXT COLLATE "C" PRIMARY KEY CHECK (length(zone) BETWEEN 1 AND 64),
    policy            TEXT COLLATE "C" NOT NULL CHECK (policy IS JSON),
    dry_run           BIGINT NOT NULL DEFAULT 0 CHECK (dry_run IN (0, 1)),
    dry_run_until_ms  BIGINT NOT NULL DEFAULT 0,
    created_at_ms     BIGINT NOT NULL,
    -- Last assigned version of the zone (monotonic, no gaps: a rolled-back write takes none).
    version           BIGINT NOT NULL DEFAULT 0,
    -- Log entries with version <= compacted_through are gone; older cursors need a snapshot.
    compacted_through BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE clients (
    zone               TEXT COLLATE "C" NOT NULL REFERENCES zones (zone),
    id                 TEXT COLLATE "C" NOT NULL CHECK (length(id) BETWEEN 1 AND 64),
    kind               TEXT COLLATE "C" NOT NULL CHECK (kind IN ('client', 'bouncer')),
    public_key         BYTEA NOT NULL,
    key_id             BYTEA NOT NULL UNIQUE CHECK (length(key_id) = 32),
    cert_serial        BYTEA NOT NULL DEFAULT ''::bytea,
    prev_cert_serial   BYTEA NOT NULL DEFAULT ''::bytea,
    cert_renewed_at_ms BIGINT NOT NULL DEFAULT 0,
    status             TEXT COLLATE "C" NOT NULL CHECK (status IN ('pending', 'active', 'suspended')),
    trust              DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (trust >= 0),
    dry_run            BIGINT NOT NULL DEFAULT 0 CHECK (dry_run IN (0, 1)),
    dry_run_until_ms   BIGINT NOT NULL DEFAULT 0,
    enrolled_at_ms     BIGINT NOT NULL,
    last_seen_ms       BIGINT NOT NULL DEFAULT 0,
    last_addr          TEXT COLLATE "C" NOT NULL DEFAULT '',
    -- Address the administrator confirmed (protect-address); empty if none.
    confirmed_addr     TEXT COLLATE "C" NOT NULL DEFAULT '',
    -- Program version the client last reported in its heartbeat; empty if none.
    version            TEXT COLLATE "C" NOT NULL DEFAULT '',
    PRIMARY KEY (zone, id)
);

CREATE TABLE enrollment_tokens (
    token_hash    BYTEA PRIMARY KEY CHECK (length(token_hash) = 32),
    zone          TEXT COLLATE "C" NOT NULL REFERENCES zones (zone),
    kind          TEXT COLLATE "C" NOT NULL CHECK (kind IN ('client', 'bouncer')),
    expires_at_ms BIGINT NOT NULL,
    used_at_ms    BIGINT NOT NULL DEFAULT 0,
    created_by    TEXT COLLATE "C" NOT NULL CHECK (length(created_by) BETWEEN 1 AND 64)
);

CREATE TABLE revocations (
    kind          TEXT COLLATE "C" NOT NULL CHECK (kind IN ('cert_serial', 'key_id', 'token_hash')),
    value         BYTEA NOT NULL CHECK (length(value) BETWEEN 1 AND 64),
    reason        TEXT COLLATE "C" NOT NULL CHECK (length(reason) <= 256),
    revoked_at_ms BIGINT NOT NULL,
    PRIMARY KEY (kind, value)
);

CREATE TABLE decisions (
    zone          TEXT COLLATE "C" NOT NULL REFERENCES zones (zone),
    id            BYTEA NOT NULL CHECK (length(id) = 16),
    -- Version of the last change: the upsert, or the removal.
    version       BIGINT NOT NULL,
    action        TEXT COLLATE "C" NOT NULL CHECK (action IN ('block', 'allow', 'observe')),
    source        TEXT COLLATE "C" NOT NULL CHECK (source IN ('local', 'peer', 'community', 'manual')),
    family        BIGINT NOT NULL CHECK (family IN (4, 6)),
    target        TEXT COLLATE "C" NOT NULL,
    -- First and last address of the prefix, 16 bytes each (IPv4 as ::ffff:a.b.c.d). Byte strings compare like
    -- the addresses, so ranges are index ranges.
    net_start     BYTEA NOT NULL CHECK (length(net_start) = 16),
    net_end       BYTEA NOT NULL CHECK (length(net_end) = 16),
    expires_at_ms BIGINT NOT NULL,
    removed_at_ms BIGINT NOT NULL DEFAULT 0,
    body          TEXT COLLATE "C" NOT NULL CHECK (body IS JSON),
    PRIMARY KEY (zone, id)
);

CREATE INDEX decisions_net ON decisions (zone, net_start);
CREATE INDEX decisions_active ON decisions (zone, version) WHERE removed_at_ms = 0;
CREATE INDEX decisions_allow ON decisions (zone, action) WHERE removed_at_ms = 0;
CREATE INDEX decisions_expiry ON decisions (expires_at_ms) WHERE removed_at_ms = 0;

CREATE TABLE decision_log (
    zone    TEXT COLLATE "C" NOT NULL REFERENCES zones (zone),
    version BIGINT NOT NULL,
    op      TEXT COLLATE "C" NOT NULL CHECK (op IN ('upsert', 'remove')),
    id      BYTEA NOT NULL,
    PRIMARY KEY (zone, version)
);

CREATE INDEX decision_log_id ON decision_log (zone, id, version);

CREATE TABLE strikes (
    target             TEXT COLLATE "C" PRIMARY KEY,
    strike             BIGINT NOT NULL CHECK (strike BETWEEN 0 AND 255),
    last_expires_at_ms BIGINT NOT NULL
);

CREATE INDEX strikes_expiry ON strikes (last_expires_at_ms);

CREATE TABLE seen_batches (
    client     TEXT COLLATE "C" NOT NULL,
    batch      BYTEA NOT NULL CHECK (length(batch) BETWEEN 1 AND 64),
    seen_at_ms BIGINT NOT NULL,
    PRIMARY KEY (client, batch)
);

CREATE INDEX seen_batches_seen ON seen_batches (seen_at_ms);

CREATE TABLE audit_events (
    id      BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    at_ms   BIGINT NOT NULL,
    actor   TEXT COLLATE "C" NOT NULL,
    action  TEXT COLLATE "C" NOT NULL,
    target  TEXT COLLATE "C" NOT NULL DEFAULT '',
    details TEXT COLLATE "C" NOT NULL CHECK (details IS JSON)
);

CREATE INDEX audit_events_at ON audit_events (at_ms);
CREATE INDEX audit_events_action ON audit_events (action, id);
CREATE INDEX audit_events_actor ON audit_events (actor, id);
CREATE INDEX audit_events_target ON audit_events (target, id);

-- Append only: updates are refused. Deletion happens only in the retention prune.
CREATE FUNCTION audit_events_refuse_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END
$$;

CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_refuse_update();

CREATE TABLE master_state (
    key   TEXT COLLATE "C" PRIMARY KEY,
    value TEXT COLLATE "C" NOT NULL
);

-- Key store entries that are not files (ADR-0031): sealed with the passphrase in the file format, so every
-- instance that starts with the same passphrase can open them.
CREATE TABLE key_entries (
    name   TEXT COLLATE "C" PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 64),
    sealed BYTEA NOT NULL CHECK (length(sealed) > 0)
);

CREATE TABLE api_tokens (
    id              TEXT COLLATE "C" PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 64),
    -- SHA-256 of the token secret.
    hash            BYTEA NOT NULL CHECK (length(hash) = 32),
    name            TEXT COLLATE "C" NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    role            TEXT COLLATE "C" NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    scope           TEXT COLLATE "C" NOT NULL CHECK (length(scope) BETWEEN 6 AND 70),
    expires_at_ms   BIGINT NOT NULL,
    created_at_ms   BIGINT NOT NULL,
    last_used_at_ms BIGINT NOT NULL DEFAULT 0,
    revoked_at_ms   BIGINT NOT NULL DEFAULT 0
);

-- Names are audit actors: unique among the tokens that are not revoked.
CREATE UNIQUE INDEX api_tokens_active_name ON api_tokens (name) WHERE revoked_at_ms = 0;

CREATE TABLE users (
    name           TEXT COLLATE "C" PRIMARY KEY CHECK (length(name) BETWEEN 1 AND 64),
    -- Argon2id, encoded by the caller.
    password_hash  TEXT COLLATE "C" NOT NULL,
    role           TEXT COLLATE "C" NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    scope          TEXT COLLATE "C" NOT NULL CHECK (length(scope) BETWEEN 6 AND 70),
    totp_secret    BYTEA NOT NULL,
    totp_last_step BIGINT NOT NULL DEFAULT 0,
    disabled       BIGINT NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    created_at_ms  BIGINT NOT NULL,
    last_login_ms  BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE sessions (
    -- SHA-256 of the session ID; the ID itself is never stored.
    session_hash  BYTEA PRIMARY KEY CHECK (length(session_hash) = 32),
    user_name     TEXT COLLATE "C" NOT NULL REFERENCES users (name) ON DELETE CASCADE,
    csrf_token    TEXT COLLATE "C" NOT NULL,
    created_at_ms BIGINT NOT NULL,
    last_seen_ms  BIGINT NOT NULL,
    expires_at_ms BIGINT NOT NULL,
    ip            TEXT COLLATE "C" NOT NULL,
    user_agent    TEXT COLLATE "C" NOT NULL
);

CREATE INDEX sessions_user ON sessions (user_name);
CREATE INDEX sessions_last_seen ON sessions (last_seen_ms);
CREATE INDEX sessions_expiry ON sessions (expires_at_ms);

CREATE TABLE allowlists (
    scope         TEXT COLLATE "C" PRIMARY KEY CHECK (length(scope) BETWEEN 6 AND 70),
    entries       TEXT COLLATE "C" NOT NULL CHECK (entries IS JSON),
    updated_at_ms BIGINT NOT NULL,
    updated_by    TEXT COLLATE "C" NOT NULL
);

-- The last outbox ID. A sequence is not transactional, so the ID is taken from this row inside the transaction of
-- the entry: an ID is visible only with its entry, and a rolled-back write gives its ID back.
CREATE TABLE outbox_head (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    seq       BIGINT NOT NULL CHECK (seq >= 0)
);
INSERT INTO outbox_head (seq) VALUES (0);

-- Any ID given in the INSERT is replaced, so no entry can skip the counter.
CREATE FUNCTION outbox_assign_id() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE outbox_head SET seq = seq + 1 RETURNING seq INTO NEW.id;
    RETURN NEW;
END;
$$;

CREATE TABLE outbox (
    id            BIGINT PRIMARY KEY,
    kind          TEXT COLLATE "C" NOT NULL CHECK (kind IN ('upsert', 'remove', 'dispute', 'community')),
    zone          TEXT COLLATE "C" REFERENCES zones (zone),
    decision_id   TEXT COLLATE "C" NOT NULL CHECK (length(decision_id) = 32),
    body          TEXT COLLATE "C" NOT NULL CHECK (body IS JSON),
    created_at_ms BIGINT NOT NULL,
    peer_id       TEXT COLLATE "C" NOT NULL DEFAULT '' CHECK (length(peer_id) <= 64),
    -- No foreign key: a decision is pruned after its entries are no longer needed, and no entry may leave a gap.
    community_id  BIGINT NOT NULL DEFAULT 0,
    void          BIGINT NOT NULL DEFAULT 0 CHECK (void IN (0, 1))
);

CREATE TRIGGER outbox_assign_id BEFORE INSERT ON outbox FOR EACH ROW EXECUTE FUNCTION outbox_assign_id();

CREATE INDEX outbox_created ON outbox (created_at_ms);
CREATE INDEX outbox_community ON outbox (id) WHERE kind = 'community' AND void = 0;
CREATE INDEX outbox_community_id ON outbox (community_id) WHERE kind = 'community';

CREATE TABLE peers (
    master_id      TEXT COLLATE "C" PRIMARY KEY CHECK (length(master_id) BETWEEN 1 AND 64),
    operator_id    TEXT COLLATE "C" NOT NULL DEFAULT '' CHECK (length(operator_id) <= 64),
    -- Pinned CA certificate (DER) and hybrid signing key of the peer; the key ID is its SHA-256, hex.
    ca_der         BYTEA NOT NULL,
    public_key     BYTEA NOT NULL CHECK (length(public_key) = 1984),
    key_id         TEXT COLLATE "C" NOT NULL UNIQUE CHECK (length(key_id) = 64),
    -- Where this master dials the peer; empty if the peer is not reachable (it dials us).
    endpoint       TEXT COLLATE "C" NOT NULL DEFAULT '' CHECK (length(endpoint) <= 255),
    server_name    TEXT COLLATE "C" NOT NULL DEFAULT '' CHECK (length(server_name) <= 255),
    enabled        BIGINT NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    send_enabled   BIGINT NOT NULL DEFAULT 0 CHECK (send_enabled IN (0, 1)),
    receive_mode   TEXT COLLATE "C" NOT NULL DEFAULT 'none' CHECK (receive_mode IN ('apply', 'observe', 'none')),
    trust          DOUBLE PRECISION NOT NULL DEFAULT 1 CHECK (trust >= 0),
    trust_level    TEXT COLLATE "C" NOT NULL DEFAULT 'observer' CHECK (trust_level IN ('untrusted', 'observer', 'trusted', 'core')),
    role           TEXT COLLATE "C" NOT NULL DEFAULT 'peer' CHECK (role IN ('peer', 'upstream_community', 'downstream_submaster')),
    canary         BIGINT NOT NULL DEFAULT 0 CHECK (canary IN (0, 1)),
    rate_limits    TEXT COLLATE "C" NOT NULL DEFAULT '{}' CHECK (rate_limits IS JSON),
    accept_policy  TEXT COLLATE "C" NOT NULL DEFAULT '{}' CHECK (accept_policy IS JSON),
    forward_policy TEXT COLLATE "C" NOT NULL DEFAULT '{}' CHECK (forward_policy IS JSON),
    -- in_cursor: last outbox ID of the peer that was processed; out_cursor: last outbox ID of ours sent to it.
    in_cursor      BIGINT NOT NULL DEFAULT 0,
    out_cursor     BIGINT NOT NULL DEFAULT 0,
    -- Full resync (see master federation_resync.go): out_due and in_due ask for a run from the start;
    -- out_resync and in_resync hold the state of a run in progress (JSON of wire.Resync, empty if none).
    out_due        BIGINT NOT NULL DEFAULT 1 CHECK (out_due IN (0, 1)),
    in_due         BIGINT NOT NULL DEFAULT 1 CHECK (in_due IN (0, 1)),
    out_resync     TEXT COLLATE "C" NOT NULL DEFAULT '' CHECK (out_resync = '' OR out_resync IS JSON),
    in_resync      TEXT COLLATE "C" NOT NULL DEFAULT '' CHECK (in_resync = '' OR in_resync IS JSON),
    -- rx_run: the resync run whose staged decision IDs are kept for this peer (receiver side).
    rx_run         TEXT COLLATE "C" NOT NULL DEFAULT '' CHECK (length(rx_run) <= 64),
    -- JSON list of the addresses of the endpoint's host name that an administrator confirmed (empty until then).
    confirmed_addrs TEXT COLLATE "C" NOT NULL DEFAULT '' CHECK (confirmed_addrs = '' OR confirmed_addrs IS JSON),
    -- When the endpoint was set (or set again): the first confirmed resolution of a host name counts only shortly after.
    endpoint_set_ms BIGINT NOT NULL,
    added_at_ms    BIGINT NOT NULL,
    community_ack  BIGINT NOT NULL DEFAULT 0
);

-- Origin and hop signatures of decisions adopted from peers, needed to forward them with their chain. A block cut
-- by an adjustment has parts with new IDs; each part keeps the chain of the original, whose ID is origin_id.
CREATE TABLE peer_chains (
    zone        TEXT COLLATE "C" NOT NULL REFERENCES zones (zone),
    decision_id BYTEA NOT NULL CHECK (length(decision_id) = 16),
    origin_id   BYTEA NOT NULL CHECK (length(origin_id) = 16),
    from_peer   TEXT COLLATE "C" NOT NULL,
    relay       TEXT COLLATE "C" NOT NULL CHECK (relay IS JSON),
    PRIMARY KEY (zone, decision_id)
);

CREATE INDEX peer_chains_from ON peer_chains (from_peer);
CREATE INDEX peer_chains_origin ON peer_chains (origin_id);

-- Votes for foreign decisions (reference quorum.rs): one vote per voter (operator, or origin master without one) and
-- target. A vote stands for one decision, which is adopted with its chain when the quorum is reached; it counts
-- until its decision expires and within the zone window. origin_key and sender_key are the identities of the origin
-- and of the delivering master: votes that share one of them count as one.
CREATE TABLE peer_reports (
    zone        TEXT COLLATE "C" NOT NULL REFERENCES zones (zone),
    target      TEXT COLLATE "C" NOT NULL,
    voter       TEXT COLLATE "C" NOT NULL,
    decision_id BYTEA NOT NULL CHECK (length(decision_id) = 16),
    origin      TEXT COLLATE "C" NOT NULL,
    sender      TEXT COLLATE "C" NOT NULL,
    origin_key  TEXT COLLATE "C" NOT NULL,
    sender_key  TEXT COLLATE "C" NOT NULL,
    weight      DOUBLE PRECISION NOT NULL,
    single      BIGINT NOT NULL CHECK (single IN (0, 1)),
    expires_ms  BIGINT NOT NULL,
    seen_at_ms  BIGINT NOT NULL,
    -- JSON of wire.RelayedDecision as received; the adopted decision keeps its signed chain.
    relay       TEXT COLLATE "C" NOT NULL CHECK (relay IS JSON),
    PRIMARY KEY (zone, target, voter)
);

CREATE INDEX peer_reports_sender ON peer_reports (zone, sender);
CREATE INDEX peer_reports_decision ON peer_reports (decision_id, origin);
CREATE INDEX peer_reports_expiry ON peer_reports (expires_ms);

-- Revoked decision IDs of an origin: a late copy of the decision is refused until until_ms, the longest allowed TTL.
-- pending marks a revocation for a decision that was not known: those are capped per origin and per sender.
CREATE TABLE peer_tombstones (
    decision_id BYTEA NOT NULL CHECK (length(decision_id) = 16),
    origin      TEXT COLLATE "C" NOT NULL,
    sender      TEXT COLLATE "C" NOT NULL,
    pending     BIGINT NOT NULL CHECK (pending IN (0, 1)),
    until_ms    BIGINT NOT NULL,
    -- The origin-signed revocation (JSON of wire.Signed), forwarded with the removal.
    revocation  TEXT COLLATE "C" NOT NULL CHECK (revocation IS JSON),
    PRIMARY KEY (decision_id, origin)
);

CREATE INDEX peer_tombstones_until ON peer_tombstones (until_ms);
CREATE INDEX peer_tombstones_origin ON peer_tombstones (origin, pending);
CREATE INDEX peer_tombstones_sender ON peer_tombstones (sender, pending);

-- Decision IDs that a peer listed in the current resync run; withdrawals at the end of the run skip them.
CREATE TABLE peer_resync (
    from_peer   TEXT COLLATE "C" NOT NULL,
    decision_id BYTEA NOT NULL CHECK (length(decision_id) = 16),
    PRIMARY KEY (from_peer, decision_id)
);

-- Local decisions that confirmed a peer decision (ADR-0012). A confirmation raises the trust of its peers once.
CREATE TABLE peer_confirmations (
    zone            TEXT COLLATE "C" NOT NULL REFERENCES zones (zone),
    decision_id     BYTEA NOT NULL CHECK (length(decision_id) = 16),
    confirmed_at_ms BIGINT NOT NULL,
    PRIMARY KEY (zone, decision_id)
);

-- Access master (ADR-0014): accounts of small setups, their keys and enrollment tokens, bans and waiting
-- times, sign-in links of the portal, owner events, the votes behind decisions and the downstream queue.
-- Identities are stored only as HMAC-SHA256 under a key of the key store, plus a masked text; the
-- delivery address is sealed with AES-256-GCM. Times are Unix milliseconds.

CREATE TABLE access_accounts (
    -- Byte order: the account paging compares the IDs as bytes.
    account_id      TEXT COLLATE "C" PRIMARY KEY CHECK (length(account_id) BETWEEN 3 AND 64),
    -- NULL for accounts without a login identity and for removed accounts (their data is purged).
    identity_hash   BYTEA UNIQUE CHECK (identity_hash IS NULL OR length(identity_hash) = 32),
    oidc_hash       BYTEA UNIQUE CHECK (oidc_hash IS NULL OR length(oidc_hash) = 32),
    identity_masked TEXT COLLATE "C" NOT NULL DEFAULT '',
    contact_sealed  BYTEA,
    status          TEXT COLLATE "C" NOT NULL CHECK (status IN ('active', 'suspended', 'removed')),
    trust           DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (trust >= 0),
    created_at_ms   BIGINT NOT NULL,
    updated_at_ms   BIGINT NOT NULL
);

CREATE TABLE access_keys (
    key_id           BYTEA PRIMARY KEY CHECK (length(key_id) = 32),
    account_id       TEXT COLLATE "C" NOT NULL REFERENCES access_accounts (account_id),
    public_key       BYTEA NOT NULL,
    cert_serial      BYTEA NOT NULL,
    registered_at_ms BIGINT NOT NULL,
    grace_until_ms   BIGINT NOT NULL,
    revoked_at_ms    BIGINT NOT NULL DEFAULT 0,
    -- Serial before the last renewal; it renews once more within the grace after the renewal.
    prev_cert_serial BYTEA,
    cert_renewed_ms  BIGINT NOT NULL DEFAULT 0,
    -- Retries with prev_cert_serial since the last renewal; bounded, see access.prevRetryLimit.
    prev_retries     BIGINT NOT NULL DEFAULT 0
);

CREATE INDEX access_keys_account ON access_keys (account_id);
CREATE INDEX access_keys_prev_serial ON access_keys (prev_cert_serial);

CREATE TABLE access_tokens (
    token_hash    BYTEA PRIMARY KEY CHECK (length(token_hash) = 32),
    account_id    TEXT COLLATE "C" NOT NULL REFERENCES access_accounts (account_id),
    expires_at_ms BIGINT NOT NULL,
    used          BIGINT NOT NULL DEFAULT 0 CHECK (used IN (0, 1)),
    created_at_ms BIGINT NOT NULL
);

CREATE INDEX access_tokens_account ON access_tokens (account_id);

-- Bans of removed identities. expires_at_ms 0 means without limit.
CREATE TABLE access_bans (
    identity_hash BYTEA PRIMARY KEY CHECK (length(identity_hash) = 32),
    created_at_ms BIGINT NOT NULL,
    expires_at_ms BIGINT NOT NULL DEFAULT 0
);

-- OIDC subjects blocked under a ban; one address may have several accounts of different subjects.
CREATE TABLE access_ban_subjects (
    identity_hash BYTEA NOT NULL CHECK (length(identity_hash) = 32),
    oidc_hash     BYTEA NOT NULL CHECK (length(oidc_hash) = 32),
    PRIMARY KEY (identity_hash, oidc_hash)
);

CREATE INDEX access_ban_subjects_oidc ON access_ban_subjects (oidc_hash);

-- Waiting time after a self-deletion: only the hash and two times.
CREATE TABLE access_cooldowns (
    identity_hash BYTEA PRIMARY KEY CHECK (length(identity_hash) = 32),
    created_at_ms BIGINT NOT NULL,
    until_ms      BIGINT NOT NULL
);

CREATE INDEX access_cooldowns_until ON access_cooldowns (until_ms);

-- Sign-in links: only the hash of the link token; the delivery address is sealed.
CREATE TABLE access_links (
    token_hash    BYTEA PRIMARY KEY CHECK (length(token_hash) = 32),
    email_hash    BYTEA NOT NULL CHECK (length(email_hash) = 32),
    email_sealed  BYTEA NOT NULL,
    created_at_ms BIGINT NOT NULL,
    expires_at_ms BIGINT NOT NULL
);

CREATE INDEX access_links_email ON access_links (email_hash);
CREATE INDEX access_links_expires ON access_links (expires_at_ms);

-- Owner events: kind and actor category only.
CREATE TABLE access_events (
    id         BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    account_id TEXT COLLATE "C" NOT NULL REFERENCES access_accounts (account_id),
    at_ms      BIGINT NOT NULL,
    kind       TEXT COLLATE "C" NOT NULL CHECK (length(kind) BETWEEN 1 AND 40),
    actor_kind TEXT COLLATE "C" NOT NULL CHECK (actor_kind IN ('owner', 'admin', 'system'))
);

CREATE INDEX access_events_account ON access_events (account_id, id);

-- Votes behind an issued access decision, kept while it lives (withdrawal after a block or removal).
CREATE TABLE access_votes (
    decision_id   BYTEA PRIMARY KEY CHECK (length(decision_id) = 16),
    target        TEXT COLLATE "C" NOT NULL CHECK (length(target) BETWEEN 1 AND 64),
    expires_at_ms BIGINT NOT NULL,
    votes         TEXT COLLATE "C" NOT NULL CHECK (votes IS JSON)
);

CREATE INDEX access_votes_expires ON access_votes (expires_at_ms);
CREATE INDEX access_votes_target ON access_votes (target, expires_at_ms);

-- Community messages for the small masters, read by cursor (see access.Pull).
CREATE TABLE access_downstream (
    id            BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    body          TEXT COLLATE "C" NOT NULL CHECK (body IS JSON),
    created_at_ms BIGINT NOT NULL
);

-- Per-account statistics of the admin API: accepted messages, last acceptance and decisions. Rejections are
-- counted per reason.
CREATE TABLE access_stats (
    account_id       TEXT COLLATE "C" PRIMARY KEY REFERENCES access_accounts (account_id),
    accepted         BIGINT NOT NULL DEFAULT 0 CHECK (accepted >= 0),
    decisions        BIGINT NOT NULL DEFAULT 0 CHECK (decisions >= 0),
    last_accepted_ms BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE access_stat_rejects (
    account_id TEXT COLLATE "C" NOT NULL REFERENCES access_accounts (account_id),
    reason     TEXT COLLATE "C" NOT NULL CHECK (length(reason) BETWEEN 1 AND 40),
    count      BIGINT NOT NULL CHECK (count >= 0),
    PRIMARY KEY (account_id, reason)
);

CREATE TABLE community_decisions (
    id               BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    -- Wire IDs of the canary version (observe) and of the promoted version (block); never equal.
    observe_id       BYTEA NOT NULL UNIQUE CHECK (length(observe_id) = 16),
    block_id         BYTEA NOT NULL UNIQUE CHECK (length(block_id) = 16),
    target           TEXT COLLATE "C" NOT NULL,
    -- Start address of target as 16 bytes (IPv4 mapped), for the range lookup of overlapping targets.
    net_start        BYTEA NOT NULL CHECK (length(net_start) = 16),
    state            TEXT COLLATE "C" NOT NULL CHECK (state IN ('canary', 'distributed', 'withdrawn')),
    created_at_ms    BIGINT NOT NULL,
    canary_until_ms  BIGINT NOT NULL,
    promoted_at_ms   BIGINT NOT NULL DEFAULT 0,
    expires_at_ms    BIGINT NOT NULL,
    score            DOUBLE PRECISION NOT NULL,
    confidence       DOUBLE PRECISION NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    scenarios        TEXT COLLATE "C" NOT NULL CHECK (scenarios IS JSON),
    -- operator_ids of the counting votes, and the votes themselves (JSON of CommunityVote, with identity keys).
    voters           TEXT COLLATE "C" NOT NULL CHECK (voters IS JSON),
    votes            TEXT COLLATE "C" NOT NULL CHECK (votes IS JSON),
    covered          BIGINT NOT NULL CHECK (covered >= 0),
    -- First manual dispute; promotion and sending are paused until paused_until_ms.
    disputed_at_ms   BIGINT NOT NULL DEFAULT 0,
    paused_until_ms  BIGINT NOT NULL DEFAULT 0,
    -- The due version was queued again after the current pause ended (see ResumeCommunityPauses).
    resume_queued    BIGINT NOT NULL DEFAULT 0 CHECK (resume_queued IN (0, 1)),
    confirmed_at_ms  BIGINT NOT NULL DEFAULT 0,
    review_needed    BIGINT NOT NULL DEFAULT 0 CHECK (review_needed IN (0, 1)),
    withdrawn_at_ms  BIGINT NOT NULL DEFAULT 0,
    withdrawn_reason TEXT COLLATE "C" NOT NULL DEFAULT '',
    -- The signed versions are read only by CommunitySignedVersion; lists never load them.
    signed_observe   TEXT COLLATE "C" NOT NULL CHECK (signed_observe IS JSON),
    -- Empty until promotion.
    signed_block     TEXT COLLATE "C" NOT NULL DEFAULT '' CHECK (signed_block = '' OR signed_block IS JSON),
    -- Signed revocations of the withdrawn versions (JSON array), stored with the withdrawal until they expire.
    signed_revocations TEXT COLLATE "C" NOT NULL DEFAULT '[]' CHECK (signed_revocations IS JSON)
);

CREATE INDEX community_decisions_state ON community_decisions (state, expires_at_ms);
CREATE INDEX community_decisions_created ON community_decisions (created_at_ms);
CREATE INDEX community_decisions_net ON community_decisions (net_start);

CREATE TABLE community_events (
    id          BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    decision_id BIGINT NOT NULL REFERENCES community_decisions (id) ON DELETE CASCADE,
    kind        TEXT COLLATE "C" NOT NULL CHECK (kind IN ('dispute', 'confirm')),
    operator_id TEXT COLLATE "C" NOT NULL,
    peer_id     TEXT COLLATE "C" NOT NULL,
    at_ms       BIGINT NOT NULL,
    reason      TEXT COLLATE "C" NOT NULL DEFAULT '',
    weight      DOUBLE PRECISION NOT NULL CHECK (weight >= 0),
    penalized   BIGINT NOT NULL DEFAULT 0 CHECK (penalized IN (0, 1)),
    -- Automatic disputes are hints: they neither pause nor count toward the quorum nor cost trust.
    automatic   BIGINT NOT NULL DEFAULT 0 CHECK (automatic IN (0, 1)),
    -- Identity keys of the event (origin and sender); events that share a key count as one.
    keys        TEXT COLLATE "C" NOT NULL DEFAULT '[]' CHECK (keys IS JSON),
    UNIQUE (decision_id, kind, operator_id, automatic)
);

-- The version of a decision that a sub-master has demonstrably received: recorded when the sub-master acknowledges
-- its outbox (RecordCommunityAck). Revocations are not recorded: they go to every sub-master until they expire.
CREATE TABLE community_deliveries (
    decision_id BIGINT NOT NULL REFERENCES community_decisions (id) ON DELETE CASCADE,
    peer_id     TEXT COLLATE "C" NOT NULL,
    kind        TEXT COLLATE "C" NOT NULL CHECK (kind IN ('observe', 'block')),
    at_ms       BIGINT NOT NULL,
    PRIMARY KEY (decision_id, peer_id, kind)
);

-- The community link of a small master (ADR-0014), at most one row. See the SQLite migration 0007.
CREATE TABLE community_link (
    id               BIGINT PRIMARY KEY CHECK (id = 1),
    peer_id          TEXT COLLATE "C" NOT NULL UNIQUE REFERENCES peers (master_id) ON DELETE CASCADE,
    access_master_id TEXT COLLATE "C" NOT NULL CHECK (length(access_master_id) BETWEEN 1 AND 64),
    account_id       TEXT COLLATE "C" NOT NULL CHECK (length(account_id) BETWEEN 1 AND 64),
    cert             BYTEA NOT NULL CHECK (length(cert) BETWEEN 1 AND 65536),
    grace_until_ms   BIGINT NOT NULL,
    joined_at_ms     BIGINT NOT NULL
);

-- min over blobs (SQLite's min aggregate accepts them); NULLs are skipped as in SQLite.
CREATE FUNCTION bytea_min_state(state bytea, value bytea) RETURNS bytea LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN state IS NULL OR value < state THEN value ELSE state END
$$;
CREATE AGGREGATE min(bytea) (SFUNC = bytea_min_state, STYPE = bytea);

-- Statistics history: counters and gauges per UTC hour, kept for 30 days (internal/master/stats_collect.go).
-- scope is 'zone' (client and zone rows) or 'peer' (zone is empty, label is the peer ID). See migration 0008.
CREATE TABLE stats (
    scope   TEXT COLLATE "C" NOT NULL CHECK (scope IN ('zone', 'peer')),
    zone    TEXT COLLATE "C" NOT NULL,
    hour    BIGINT NOT NULL,
    client  TEXT COLLATE "C" NOT NULL,
    metric  TEXT COLLATE "C" NOT NULL,
    label   TEXT COLLATE "C" NOT NULL,
    value   DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (scope, zone, metric, hour, client, label)
);

-- Pruning by hour. The key starts with the metric, so a query reads only the metrics it names.
CREATE INDEX stats_hour ON stats (hour);

-- The leader epoch: a take-over of the leader lock raises it, and every write of the leader checks it after the
-- write lock, so a cut-off leader cannot write any more. One row.
CREATE TABLE leader (
    id       SMALLINT PRIMARY KEY CHECK (id = 1),
    epoch    BIGINT NOT NULL,
    instance TEXT NOT NULL,
    since_ms BIGINT NOT NULL
);
INSERT INTO leader (id, epoch, instance, since_ms) VALUES (1, 0, '', 0);
