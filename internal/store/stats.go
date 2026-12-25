package store

import (
	"context"
	"database/sql"
	"strings"
)

// StatSample is one value of the statistics history for one UTC hour. A counter adds Value to the hour; a gauge
// replaces it, so the last sample of an hour wins. Hour is the start of the hour in Unix milliseconds.
type StatSample struct {
	Scope, Zone, Client, Metric, Label string
	Hour                               int64
	Value                              float64
	Gauge                              bool
}

// StatFilter selects rows: scope and zone, optionally one client, metrics and the hours [FromMs, ToMs).
type StatFilter struct {
	Scope, Zone, Client string
	Metrics             []string
	FromMs, ToMs        int64
}

// StatSum is a counter summed over the hours of one bucket. Bucket is the index counted from FromMs.
type StatSum struct {
	Client, Metric, Label string
	Bucket                int
	Value                 float64
}

// StatHour is one row of the history for one hour.
type StatHour struct {
	Client, Metric, Label string
	Hour                  int64
	Value                 float64
}

// AddStats applies the samples in one transaction: all of them or none.
func (s *sqlStore) AddStats(ctx context.Context, samples []StatSample) error {
	if len(samples) == 0 {
		return nil
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		// One statement per sample, in the same transaction: a second sample of a key sees the first one.
		for _, x := range samples {
			conflict := "value = stats.value + excluded.value"
			if x.Gauge {
				conflict = "value = excluded.value"
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO stats (scope, zone, hour, client, metric, label, value)
				VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (scope, zone, hour, client, metric, label) DO UPDATE SET `+conflict,
				x.Scope, x.Zone, x.Hour, x.Client, x.Metric, x.Label, x.Value); err != nil {
				return err
			}
		}
		return nil
	})
}

// statWhere builds the WHERE clause and its arguments of a filter.
func statWhere(f StatFilter) (string, []any) {
	var b strings.Builder
	args := []any{f.Scope, f.Zone, f.FromMs, f.ToMs}
	b.WriteString(`scope = ? AND zone = ? AND hour >= ? AND hour < ?`)
	if f.Client != "" {
		b.WriteString(` AND client = ?`)
		args = append(args, f.Client)
	}
	if len(f.Metrics) > 0 {
		b.WriteString(` AND metric IN (` + strings.TrimSuffix(strings.Repeat("?, ", len(f.Metrics)), ", ") + `)`)
		for _, m := range f.Metrics {
			args = append(args, m)
		}
	}
	return b.String(), args
}

// StatSums returns the counters of the filter summed per client, metric, label and bucket of bucketMs hours.
func (s *sqlStore) StatSums(ctx context.Context, f StatFilter, bucketMs int64) ([]StatSum, error) {
	where, args := statWhere(f)
	args = append([]any{f.FromMs, bucketMs}, args...)
	rows, err := s.r.QueryContext(ctx, `SELECT client, metric, label, (hour - ?) / ? AS bucket, SUM(value)
		FROM stats WHERE `+where+` GROUP BY client, metric, label, bucket`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StatSum
	for rows.Next() {
		var x StatSum
		if err := rows.Scan(&x.Client, &x.Metric, &x.Label, &x.Bucket, &x.Value); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// StatHours returns the rows of the filter for every hour, for gauges.
func (s *sqlStore) StatHours(ctx context.Context, f StatFilter) ([]StatHour, error) {
	where, args := statWhere(f)
	rows, err := s.r.QueryContext(ctx, `SELECT client, metric, label, hour, value FROM stats
		WHERE `+where+` ORDER BY hour`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StatHour
	for rows.Next() {
		var x StatHour
		if err := rows.Scan(&x.Client, &x.Metric, &x.Label, &x.Hour, &x.Value); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// PruneStats deletes the history of the hours before beforeMs.
func (s *sqlStore) PruneStats(ctx context.Context, beforeMs int64) (int64, error) {
	return execCount(ctx, s.wq(), `DELETE FROM stats WHERE hour < ?`, beforeMs)
}

// DropClientSeries deletes the trust and enforcer history of a removed client. Its signal and block counts stay:
// the zone totals include them.
func (s *sqlStore) DropClientSeries(ctx context.Context, zone, client string) error {
	_, err := s.exec(ctx, `DELETE FROM stats WHERE scope = 'zone' AND zone = ? AND client = ?
		AND metric IN ('trust', 'enforcer')`, zone, client)
	return err
}

// SetClientVersion stores the program version a client reported. The write only happens when it differs.
func (s *sqlStore) SetClientVersion(ctx context.Context, zone, id, version string) error {
	_, err := s.exec(ctx, `UPDATE clients SET version = ? WHERE zone = ? AND id = ? AND version <> ?`,
		version, zone, id, version)
	return err
}
