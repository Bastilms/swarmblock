-- Federation state (ADR-0027): the other masters, the origin chains of adopted decisions, quorum reports and
-- tombstones of revoked decisions. Times are Unix milliseconds.

CREATE TABLE peers (
    master_id      TEXT PRIMARY KEY CHECK (length(master_id) BETWEEN 1 AND 64),
    operator_id    TEXT NOT NULL DEFAULT '' CHECK (length(operator_id) <= 64),
    -- Pinned CA certificate (DER) and hybrid signing key of the peer; the key ID is its SHA-256, hex.
    ca_der         BLOB NOT NULL,
    public_key     BLOB NOT NULL CHECK (length(public_key) = 1984),
    key_id         TEXT NOT NULL UNIQUE CHECK (length(key_id) = 64),
    -- Where this master dials the peer; empty if the peer is not reachable (it dials us).
    endpoint       TEXT NOT NULL DEFAULT '' CHECK (length(endpoint) <= 255),
    server_name    TEXT NOT NULL DEFAULT '' CHECK (length(server_name) <= 255),
    enabled        INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    send_enabled   INTEGER NOT NULL DEFAULT 0 CHECK (send_enabled IN (0, 1)),
    receive_mode   TEXT NOT NULL DEFAULT 'none' CHECK (receive_mode IN ('apply', 'observe', 'none')),
    trust          REAL NOT NULL DEFAULT 1 CHECK (trust >= 0),
    trust_level    TEXT NOT NULL DEFAULT 'observer' CHECK (trust_level IN ('untrusted', 'observer', 'trusted', 'core')),
    role           TEXT NOT NULL DEFAULT 'peer' CHECK (role IN ('peer', 'upstream_community', 'downstream_submaster')),
    canary         INTEGER NOT NULL DEFAULT 0 CHECK (canary IN (0, 1)),
    rate_limits    TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(rate_limits)),
    accept_policy  TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(accept_policy)),
    forward_policy TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(forward_policy)),
    -- in_cursor: last outbox ID of the peer that was processed; out_cursor: last outbox ID of ours sent to it.
    in_cursor      INTEGER NOT NULL DEFAULT 0,
    out_cursor     INTEGER NOT NULL DEFAULT 0,
    -- Full resync (see master federation_resync.go): out_due and in_due ask for a run from the start;
    -- out_resync and in_resync hold the state of a run in progress (JSON of wire.Resync, empty if none).
    out_due        INTEGER NOT NULL DEFAULT 1 CHECK (out_due IN (0, 1)),
    in_due         INTEGER NOT NULL DEFAULT 1 CHECK (in_due IN (0, 1)),
    out_resync     TEXT NOT NULL DEFAULT '' CHECK (out_resync = '' OR json_valid(out_resync)),
    in_resync      TEXT NOT NULL DEFAULT '' CHECK (in_resync = '' OR json_valid(in_resync)),
    -- rx_run: the resync run whose staged decision IDs are kept for this peer (receiver side).
    rx_run         TEXT NOT NULL DEFAULT '' CHECK (length(rx_run) <= 64),
    -- JSON list of the addresses of the endpoint's host name that an administrator confirmed (empty until then).
    confirmed_addrs TEXT NOT NULL DEFAULT '' CHECK (confirmed_addrs = '' OR json_valid(confirmed_addrs)),
    -- When the endpoint was set (or set again): the first confirmed resolution of a host name counts only shortly after.
    endpoint_set_ms INTEGER NOT NULL,
    added_at_ms    INTEGER NOT NULL
) STRICT;

-- Origin and hop signatures of decisions adopted from peers, needed to forward them with their chain. A block cut
-- by an adjustment has parts with new IDs; each part keeps the chain of the original, whose ID is origin_id.
CREATE TABLE peer_chains (
    zone        TEXT NOT NULL REFERENCES zones (zone),
    decision_id BLOB NOT NULL CHECK (length(decision_id) = 16),
    origin_id   BLOB NOT NULL CHECK (length(origin_id) = 16),
    from_peer   TEXT NOT NULL,
    relay       TEXT NOT NULL CHECK (json_valid(relay)),
    PRIMARY KEY (zone, decision_id)
) STRICT;

CREATE INDEX peer_chains_from ON peer_chains (from_peer);
CREATE INDEX peer_chains_origin ON peer_chains (origin_id);

-- Votes for foreign decisions (reference quorum.rs): one vote per voter (operator, or origin master without one) and
-- target. A vote stands for one decision, which is adopted with its chain when the quorum is reached; it counts
-- until its decision expires and within the zone window. origin_key and sender_key are the identities of the origin
-- and of the delivering master: votes that share one of them count as one.
CREATE TABLE peer_reports (
    zone        TEXT NOT NULL REFERENCES zones (zone),
    target      TEXT NOT NULL,
    voter       TEXT NOT NULL,
    decision_id BLOB NOT NULL CHECK (length(decision_id) = 16),
    origin      TEXT NOT NULL,
    sender      TEXT NOT NULL,
    origin_key  TEXT NOT NULL,
    sender_key  TEXT NOT NULL,
    weight      REAL NOT NULL,
    single      INTEGER NOT NULL CHECK (single IN (0, 1)),
    expires_ms  INTEGER NOT NULL,
    seen_at_ms  INTEGER NOT NULL,
    -- JSON of wire.RelayedDecision as received; the adopted decision keeps its signed chain.
    relay       TEXT NOT NULL CHECK (json_valid(relay)),
    PRIMARY KEY (zone, target, voter)
) STRICT;

CREATE INDEX peer_reports_sender ON peer_reports (zone, sender);
CREATE INDEX peer_reports_decision ON peer_reports (decision_id, origin);
CREATE INDEX peer_reports_expiry ON peer_reports (expires_ms);

-- Revoked decision IDs of an origin: a late copy of the decision is refused until until_ms, the longest allowed TTL.
-- pending marks a revocation for a decision that was not known: those are capped per origin and per sender.
CREATE TABLE peer_tombstones (
    decision_id BLOB NOT NULL CHECK (length(decision_id) = 16),
    origin      TEXT NOT NULL,
    sender      TEXT NOT NULL,
    pending     INTEGER NOT NULL CHECK (pending IN (0, 1)),
    until_ms    INTEGER NOT NULL,
    -- The origin-signed revocation (JSON of wire.Signed), forwarded with the removal.
    revocation  TEXT NOT NULL CHECK (json_valid(revocation)),
    PRIMARY KEY (decision_id, origin)
) STRICT;

CREATE INDEX peer_tombstones_until ON peer_tombstones (until_ms);
CREATE INDEX peer_tombstones_origin ON peer_tombstones (origin, pending);
CREATE INDEX peer_tombstones_sender ON peer_tombstones (sender, pending);

-- Decision IDs that a peer listed in the current resync run; withdrawals at the end of the run skip them.
CREATE TABLE peer_resync (
    from_peer   TEXT NOT NULL,
    decision_id BLOB NOT NULL CHECK (length(decision_id) = 16),
    PRIMARY KEY (from_peer, decision_id)
) STRICT;

-- Local decisions that confirmed a peer decision (ADR-0012). A confirmation raises the trust of its peers once.
CREATE TABLE peer_confirmations (
    zone            TEXT NOT NULL REFERENCES zones (zone),
    decision_id     BLOB NOT NULL CHECK (length(decision_id) = 16),
    confirmed_at_ms INTEGER NOT NULL,
    PRIMARY KEY (zone, decision_id)
) STRICT;
