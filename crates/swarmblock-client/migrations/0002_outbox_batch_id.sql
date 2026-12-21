-- Stable batch ID per outbox section: it is assigned at the first send attempt, stored on the
-- rows, and reused unchanged on retry, so that the
-- master can detect a replay (no duplicate if the response is lost).
ALTER TABLE outbox ADD COLUMN batch_id BLOB CHECK (batch_id IS NULL OR length(batch_id) = 16);
