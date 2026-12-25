package store

import (
	"context"
	"database/sql"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestOutboxRebuildKeepsIDs applies the migrations up to 0005 to a database that holds outbox entries, then the
// outbox rebuild of 0006. The IDs must go on from the old sequence: peers keep the last ID they got.
func TestOutboxRebuildKeepsIDs(t *testing.T) {
	skipOnPostgres(t, "replays the SQLite migrations")
	ctx := context.Background()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, name := range []string{"0001_init.sql", "0002_outbox.sql", "0003_peers.sql", "0004_access.sql",
		"0005_community.sql"} {
		script := readMigration(t, name)
		if _, err := db.ExecContext(ctx, script); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO zones (zone, policy, created_at_ms) VALUES ('z', '{}', 1)`); err != nil {
		t.Fatal(err)
	}
	const id = "00000000000000000000000000000001"
	for i := 0; i < 5; i++ {
		if _, err := db.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms)
			VALUES ('upsert', 'z', ?, '{}', 1)`, id); err != nil {
			t.Fatal(err)
		}
	}
	// Entries pruned: the sequence stays at 5 while the table is empty.
	if _, err := db.ExecContext(ctx, `DELETE FROM outbox`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, readMigration(t, "0006_outbox_community.sql")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms)
		VALUES ('dispute', 'z', ?, '{}', 2)`, id); err != nil {
		t.Fatal(err)
	}
	var got int64
	if err := db.QueryRowContext(ctx, `SELECT max(id) FROM outbox`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != 6 {
		t.Fatalf("first ID after the rebuild = %d, want 6: the sequence was reset", got)
	}
}

func readMigration(t *testing.T, name string) string {
	t.Helper()
	b, err := fs.ReadFile(migrations, "migrations/"+name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}
