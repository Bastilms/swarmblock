-- Sicherheits-Haertung (Review-Befunde F2, F3, F8).
--
-- F2: Tombstones verifizierter Revocations. Trifft eine Revocation vor der
-- zugehoerigen Decision ein, bleibt `(origin, decision_id, version)` bis
-- `expires_at` gemerkt und verhindert die spaetere Uebernahme. `source_peer_id`
-- ist der direkte Absender (Obergrenze je Absender).
CREATE TABLE revocation_tombstones (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    origin_master_id   TEXT NOT NULL,
    remote_decision_id BLOB NOT NULL CHECK (length(remote_decision_id) = 16),
    version            INTEGER NOT NULL,
    source_peer_id     TEXT NOT NULL,
    revoked_at         INTEGER NOT NULL,
    expires_at         INTEGER NOT NULL,
    UNIQUE (origin_master_id, remote_decision_id, version)
) STRICT;

CREATE INDEX revocation_tombstones_source ON revocation_tombstones (source_peer_id, id);
CREATE INDEX revocation_tombstones_expiry ON revocation_tombstones (expires_at);

-- F3: Der Rollback-Zaehler gilt nur fuer denselben Aussteller-Schluessel. Bestehende
-- Zeilen werden an den aktuell gepinnten Schluessel des Peers gebunden (eigene,
-- selbst ausgestellte Verzeichnisse behalten den leeren Wert).
ALTER TABLE key_directories ADD COLUMN issuer_key_id BLOB NOT NULL DEFAULT x'';
UPDATE key_directories
   SET issuer_key_id = COALESCE(
       (SELECT key_id FROM peers WHERE peers.peer_id = key_directories.issuer_master_id), x'');

-- F8: Revocation-Verarbeitung sucht Peer-Decisions nach (origin, decision_id).
CREATE INDEX peer_decisions_remote ON peer_decisions (origin_master_id, remote_decision_id);
