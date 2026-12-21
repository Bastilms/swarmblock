-- Meilenstein 7c1: Ruecknahmen von Decisions an Peers und Schluesselverzeichnis.
--
-- Revocations: Origin-signierte Ruecknahmen (`Signed`, Kontext
-- CTX_DECISION_REVOCATION), eigene (origin = diese Master-ID, `received_from`
-- NULL) und zur Weitergabe empfangene. Sie werden bis `expires_at` (Ablauf der
-- zurueckgenommenen Decision) vorgehalten und je Session erneut gesendet.
CREATE TABLE peer_revocations (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    origin_master_id   TEXT NOT NULL,
    remote_decision_id BLOB NOT NULL CHECK (length(remote_decision_id) = 16),
    version            INTEGER NOT NULL,
    -- Absender, von dem die Revocation kam (NULL: eigene Revocation).
    received_from      TEXT,
    revoked_at         INTEGER NOT NULL,
    expires_at         INTEGER NOT NULL,
    -- Kodierte `Signed` (unveraendert weiterzureichen).
    signed             BLOB NOT NULL,
    -- Kodierte DecisionBody (nur lokal; Filter der Weiterleitungs-Policy).
    body               BLOB NOT NULL,
    -- JSON-Liste von Peer-IDs, die die Revocation nie erhalten (Kette der
    -- weitergeleiteten Decision).
    exclude_json       TEXT NOT NULL DEFAULT '[]',
    UNIQUE (origin_master_id, remote_decision_id, version)
) STRICT;

CREATE INDEX peer_revocations_expiry ON peer_revocations (expires_at);

-- Zuletzt akzeptiertes Schluesselverzeichnis je Aussteller (Rollback-Schutz und
-- Neustart). Fuer den eigenen Community-Master: das zuletzt ausgestellte.
CREATE TABLE key_directories (
    issuer_master_id TEXT PRIMARY KEY,
    version          INTEGER NOT NULL,
    valid_until      INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    -- Kodierte `Signed` (payload = KeyDirectory).
    signed           BLOB NOT NULL
) STRICT;
