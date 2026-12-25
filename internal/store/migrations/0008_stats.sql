-- Statistics history: counters and gauges per UTC hour, kept for 30 days (internal/master/stats_collect.go).
-- scope is 'zone' (client and zone rows) or 'peer' (zone is empty, label is the peer ID).
CREATE TABLE stats (
    scope   TEXT    NOT NULL CHECK (scope IN ('zone', 'peer')),
    zone    TEXT    NOT NULL,
    hour    INTEGER NOT NULL,
    client  TEXT    NOT NULL,
    metric  TEXT    NOT NULL,
    label   TEXT    NOT NULL,
    value   REAL    NOT NULL,
    PRIMARY KEY (scope, zone, metric, hour, client, label)
) STRICT, WITHOUT ROWID;

-- Pruning by hour. The key starts with the metric, so a query reads only the metrics it names.
CREATE INDEX stats_hour ON stats (hour);

-- Program version the client last reported in its heartbeat; empty if none.
ALTER TABLE clients ADD COLUMN version TEXT NOT NULL DEFAULT '';
