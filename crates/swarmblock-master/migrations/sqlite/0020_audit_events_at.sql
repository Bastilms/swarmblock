-- Index for the retention prune of the audit log (`DELETE ... WHERE at < ?`), which
-- otherwise scans the whole table and blocks the writers while it runs.
CREATE INDEX IF NOT EXISTS audit_events_at ON audit_events (at);
