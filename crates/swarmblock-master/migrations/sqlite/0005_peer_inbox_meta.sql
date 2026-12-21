-- Eingangsablage nur noch als Metadaten (Groesse, BLAKE3-Hash der Payload); die volle
-- Payload bleibt allein fuer uebernommene bzw. beobachtete Decisions erhalten.
-- Bestehende Zeilen behalten ihre Payload; Groesse wird nachgetragen.
ALTER TABLE peer_inbox ADD COLUMN payload_size INTEGER NOT NULL DEFAULT 0;
ALTER TABLE peer_inbox ADD COLUMN payload_hash BLOB;
UPDATE peer_inbox SET payload_size = length(payload);
