package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

const testHour = int64(1_800_000_000_000) // a full hour in Unix milliseconds
const hourMs = int64(3_600_000)

// newStatsStore opens an empty store with the zone z1 and the clients a and b.
func newStatsStore(t *testing.T) *sqliteStore {
	t.Helper()
	ctx := context.Background()
	st, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s := st.(*sqliteStore)
	if err := st.CreateZone(ctx, "z1", []byte(`{}`), 1); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b"} {
		if _, err := s.w.ExecContext(ctx, `INSERT INTO clients (zone, id, kind, public_key, key_id, status, enrolled_at_ms)
			VALUES ('z1', ?, 'client', x'01', randomblob(32), 'active', 1)`, id); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func zoneSample(client, metric, label string, hour int64, v float64, gauge bool) StatSample {
	return StatSample{Scope: "zone", Zone: "z1", Client: client, Metric: metric, Label: label, Hour: hour,
		Value: v, Gauge: gauge}
}

// Counters add up within an hour, gauges keep the last sample.
func TestAddStatsCounterAddsGaugeReplaces(t *testing.T) {
	ctx := context.Background()
	s := newStatsStore(t)
	if err := s.AddStats(ctx, []StatSample{zoneSample("a", "signals_accepted", "ssh", testHour, 2, false)}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddStats(ctx, []StatSample{zoneSample("a", "signals_accepted", "ssh", testHour, 3, false),
		zoneSample("", "blocks_active", "", testHour, 4, true)}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddStats(ctx, []StatSample{zoneSample("", "blocks_active", "", testHour, 7, true)}); err != nil {
		t.Fatal(err)
	}
	f := StatFilter{Scope: "zone", Zone: "z1", FromMs: testHour, ToMs: testHour + hourMs}
	sums, err := s.StatSums(ctx, StatFilter{Scope: "zone", Zone: "z1", Metrics: []string{"signals_accepted"},
		FromMs: testHour, ToMs: testHour + hourMs}, hourMs)
	if err != nil {
		t.Fatal(err)
	}
	if len(sums) != 1 || sums[0].Value != 5 {
		t.Fatalf("counter sums %+v, want 5", sums)
	}
	rows, err := s.StatHours(ctx, StatFilter{Scope: "zone", Zone: "z1", Metrics: []string{"blocks_active"},
		FromMs: f.FromMs, ToMs: f.ToMs})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Value != 7 {
		t.Fatalf("gauge rows %+v, want 7", rows)
	}
}

// Sums are per bucket and per client; the bucket index counts from the start of the filter.
func TestStatSumsPerBucketAndClient(t *testing.T) {
	ctx := context.Background()
	s := newStatsStore(t)
	err := s.AddStats(ctx, []StatSample{
		zoneSample("a", "signals_accepted", "ssh", testHour, 1, false),
		zoneSample("a", "signals_accepted", "ssh", testHour+hourMs, 2, false),
		zoneSample("a", "signals_accepted", "ssh", testHour+2*hourMs, 4, false),
		zoneSample("b", "signals_accepted", "ssh", testHour+2*hourMs, 8, false),
		zoneSample("b", "signals_accepted", "ssh", testHour+5*hourMs, 16, false), // outside the filter
	})
	if err != nil {
		t.Fatal(err)
	}
	sums, err := s.StatSums(ctx, StatFilter{Scope: "zone", Zone: "z1", Metrics: []string{"signals_accepted"},
		FromMs: testHour, ToMs: testHour + 4*hourMs}, 2*hourMs)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]float64{}
	for _, x := range sums {
		got[x.Client+"/"+string(rune('0'+x.Bucket))] = x.Value
	}
	want := map[string]float64{"a/0": 3, "a/1": 4, "b/1": 8}
	if len(got) != len(want) {
		t.Fatalf("sums %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s = %v, want %v (all %v)", k, got[k], v, got)
		}
	}
}

// A failed batch writes nothing: the transaction is all or none.
func TestAddStatsIsAtomic(t *testing.T) {
	ctx := context.Background()
	s := newStatsStore(t)
	bad := zoneSample("a", "signals_accepted", "ssh", testHour, 1, false)
	bad.Scope = "nowhere" // violates the CHECK on scope
	if err := s.AddStats(ctx, []StatSample{zoneSample("a", "signals_accepted", "ssh", testHour, 1, false), bad}); err == nil {
		t.Fatal("bad scope accepted")
	}
	sums, err := s.StatSums(ctx, StatFilter{Scope: "zone", Zone: "z1", FromMs: testHour, ToMs: testHour + hourMs}, hourMs)
	if err != nil {
		t.Fatal(err)
	}
	if len(sums) != 0 {
		t.Fatalf("partial batch written: %+v", sums)
	}
}

func TestPruneStatsDeletesOnlyOldHours(t *testing.T) {
	ctx := context.Background()
	s := newStatsStore(t)
	if err := s.AddStats(ctx, []StatSample{zoneSample("a", "signals_accepted", "ssh", testHour, 1, false),
		zoneSample("a", "signals_accepted", "ssh", testHour+hourMs, 1, false)}); err != nil {
		t.Fatal(err)
	}
	n, err := s.PruneStats(ctx, testHour+hourMs)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("pruned %d rows, want 1", n)
	}
}

// Removing a client drops its trust and enforcer history and keeps its counts, which the zone totals include.
func TestDropClientSeriesKeepsCounts(t *testing.T) {
	ctx := context.Background()
	s := newStatsStore(t)
	if err := s.AddStats(ctx, []StatSample{
		zoneSample("a", "signals_accepted", "ssh", testHour, 3, false),
		zoneSample("a", "trust", "", testHour, 0.5, true),
		zoneSample("a", "enforcer", "sync_errors", testHour, 2, false),
		zoneSample("b", "enforcer", "sync_errors", testHour, 1, false),
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.DropClientSeries(ctx, "z1", "a"); err != nil {
		t.Fatal(err)
	}
	rows, err := s.StatHours(ctx, StatFilter{Scope: "zone", Zone: "z1", FromMs: testHour, ToMs: testHour + hourMs})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, r := range rows {
		seen[r.Client+"/"+r.Metric]++
	}
	if seen["a/signals_accepted"] != 1 || seen["a/trust"] != 0 || seen["a/enforcer"] != 0 || seen["b/enforcer"] != 1 {
		t.Fatalf("rows after drop: %v", seen)
	}
}

func TestSetClientVersionStores(t *testing.T) {
	ctx := context.Background()
	s := newStatsStore(t)
	if err := s.SetClientVersion(ctx, "z1", "a", "0.4.0"); err != nil {
		t.Fatal(err)
	}
	c, err := s.Client(ctx, "z1", "a")
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != "0.4.0" {
		t.Fatalf("version %q", c.Version)
	}
	if b, err := s.Client(ctx, "z1", "b"); err != nil || b.Version != "" {
		t.Fatalf("other client version %q, %v", b.Version, err)
	}
}

// A database of version 0.3.0 (migrations 0001 to 0007) gets the statistics table and empty versions.
func TestMigration0008OnV030Database(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, name := range []string{"0001_init.sql", "0002_outbox.sql", "0003_peers.sql", "0004_access.sql",
		"0005_community.sql", "0006_outbox_community.sql", "0007_access_link.sql"} {
		if _, err := db.ExecContext(ctx, readMigration(t, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO zones (zone, policy, created_at_ms) VALUES ('z', '{}', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO clients (zone, id, kind, public_key, key_id, status, enrolled_at_ms)
		VALUES ('z', 'old', 'client', x'01', randomblob(32), 'active', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, readMigration(t, "0008_stats.sql")); err != nil {
		t.Fatalf("0008: %v", err)
	}
	var v string
	if err := db.QueryRowContext(ctx, `SELECT version FROM clients WHERE id = 'old'`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v != "" {
		t.Fatalf("version of an old client %q, want empty", v)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO stats (scope, zone, hour, client, metric, label, value)
		VALUES ('zone', 'z', 1, '', 'blocks_active', '', 1)`); err != nil {
		t.Fatal(err)
	}
}
