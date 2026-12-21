-- Peering (Master <-> Master, TECH_STACK 6.4): Peer-Tabelle, Sequenznummern,
-- Eingangsablage. Identitaet und Rolle eines Peers stammen ausschliesslich aus
-- dieser Tabelle (gepinnte CA + gepinnter hybrider Schluessel).

CREATE TABLE peers (
    -- Entspricht der master_id des Peers (Identitaet im Zertifikat).
    peer_id            TEXT PRIMARY KEY CHECK (length(peer_id) BETWEEN 1 AND 64),
    -- host:port des Peer-Listeners und erwarteter TLS-Servername.
    endpoint           TEXT NOT NULL,
    tls_server_name    TEXT NOT NULL,
    -- Gepinnte CA des Peers (DER). Keine gemeinsame Root-CA.
    ca_cert_der        BLOB NOT NULL,
    -- Optional: Fingerprint des Leaf-Zertifikats (nur informativ).
    cert_fingerprint   BLOB CHECK (cert_fingerprint IS NULL OR length(cert_fingerprint) = 32),
    -- Gepinnter hybrider Public Key (Ed25519 + ML-DSA-65).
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

-- Persistente Sequenznummern je Peer: out_seq = zuletzt vergebene eigene
-- ausgehende Nummer, in_seq = hoechste gesehene (signaturgeprueft) eingehende.
CREATE TABLE peer_seq (
    peer_id TEXT PRIMARY KEY REFERENCES peers (peer_id) ON DELETE CASCADE,
    out_seq INTEGER NOT NULL DEFAULT 0,
    in_seq  INTEGER NOT NULL DEFAULT 0
) STRICT;

-- Eingehende Decisions/Aggregate (Milestone 7a: nur Ablage, keine Bewertung).
-- peer_id ist der aus der Peer-Tabelle bestimmte Absender; origin_claimed ist
-- die UNGEPRUEFTE Ursprungsbehauptung aus der Payload.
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
