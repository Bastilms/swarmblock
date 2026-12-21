-- Stabile Batch-ID pro Outbox-Abschnitt: wird beim ersten Sendeversuch an den
-- Zeilen gespeichert und bei Wiederholung unveraendert verwendet, damit der
-- Master einen Replay erkennt (kein Duplikat bei verlorener Antwort).
ALTER TABLE outbox ADD COLUMN batch_id BLOB CHECK (batch_id IS NULL OR length(batch_id) = 16);
