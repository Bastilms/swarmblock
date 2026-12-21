-- Zertifikatserneuerung (Meilenstein 12a): Die vorherige Seriennummer bleibt bis
-- zum Ablauf des alten Zertifikats gueltig (Uebergang), `cert_renewed_at` ist der
-- Zeitpunkt der letzten Erneuerung (Rate-Limit pro Client).
ALTER TABLE clients ADD COLUMN prev_cert_serial BLOB;
ALTER TABLE clients ADD COLUMN cert_renewed_at INTEGER;
