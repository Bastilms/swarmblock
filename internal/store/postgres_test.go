package store

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// The store tests run on PostgreSQL when pgTestDSNEnv holds a DSN (URL form) of a server that offers
// X25519MLKEM768 over TLS 1.3. pgTestCAEnv holds the PEM file of the root certificate of that server.
// pgTestClassicalDSNEnv names a second server that offers only X25519; it is needed for the refusal test.
// pgTestPlainDSNEnv names a server without TLS on loopback, for the plain connection test.
const (
	pgTestDSNEnv          = "SWB_TEST_POSTGRES"
	pgTestCAEnv           = "SWB_TEST_POSTGRES_CA"
	pgTestClassicalDSNEnv = "SWB_TEST_POSTGRES_X25519"
	pgTestPlainDSNEnv     = "SWB_TEST_POSTGRES_PLAIN"
)

// pgTestDSN returns the DSN of the test server, or "" when the tests run on SQLite.
func pgTestDSN() string { return os.Getenv(pgTestDSNEnv) }

// skipOnPostgres skips a test of SQLite itself: file modes, query plans and the SQLite migrations.
func skipOnPostgres(t *testing.T, why string) {
	t.Helper()
	if pgTestDSN() != "" {
		t.Skip("SQLite only: " + why)
	}
}

// requirePostgres skips a test that needs the PostgreSQL test server.
func requirePostgres(t *testing.T) string {
	t.Helper()
	dsn := pgTestDSN()
	if dsn == "" {
		t.Skip("needs PostgreSQL: set " + pgTestDSNEnv)
	}
	return dsn
}

// pgTestTLS returns the TLS configuration of the test server.
func pgTestTLS(t *testing.T) *tls.Config {
	t.Helper()
	path := os.Getenv(pgTestCAEnv)
	if path == "" {
		t.Fatalf("%s is needed with %s", pgTestCAEnv, pgTestDSNEnv)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		t.Fatalf("no certificate in %s", path)
	}
	return &tls.Config{RootCAs: pool}
}

// testSchemaDSN creates a new schema in the test database and returns the DSN that selects it. The schema is
// dropped when the test ends, so tests do not see each other's rows.
func testSchemaDSN(t *testing.T, dsn string) string {
	t.Helper()
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	schema := "swbt_" + hex.EncodeToString(b[:])
	admin, err := connectPostgres(dsn, pgTestTLS(t))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if _, err := admin.ExecContext(context.Background(), `CREATE SCHEMA `+schema); err != nil {
		_ = admin.Close()
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), `DROP SCHEMA `+schema+` CASCADE`); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		_ = admin.Close()
	})
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + "search_path=" + schema
}

// openPostgresAt opens a store on the schema of dsn (from testSchemaDSN) and closes it when the test ends.
func openPostgresAt(t *testing.T, dsn string) Store {
	t.Helper()
	s, err := OpenPostgres(context.Background(), dsn, pgTestTLS(t))
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// openTestPostgres opens a store in a new schema of the test database.
func openTestPostgres(t *testing.T, dsn string) Store {
	t.Helper()
	return openPostgresAt(t, testSchemaDSN(t, dsn))
}

// Two master instances on one database: writes of one zone stay ordered, and a reader sees no gap.

func TestPostgresTwoInstancesWriteOneZoneInOrder(t *testing.T) {
	dsn := testSchemaDSN(t, requirePostgres(t))
	s1 := openPostgresAt(t, dsn)
	s2 := openPostgresAt(t, dsn)
	ctx := context.Background()
	newZone(t, s1, "z1")
	const n = 30
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 1; i <= n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st := s1
			if i%2 == 0 {
				st = s2
			}
			_, err := st.PutDecision(ctx, "z1", dec(i, fmt.Sprintf("10.9.%d.0/24", i), wire.Block, now+1000), nil, nil)
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("PutDecision on one instance: %v", err)
		}
	}
	delta, err := s2.ChangesSince(ctx, "z1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if delta.Version != n || len(delta.Changes) != n {
		t.Fatalf("version %d, %d changes; want %d each", delta.Version, len(delta.Changes), n)
	}
	for i, c := range delta.Changes {
		if c.Version != uint64(i+1) {
			t.Fatalf("change %d has version %d: versions must be unique and gap free", i, c.Version)
		}
	}
}

// Outbox IDs commit in order across instances, so a reader that follows its cursor never skips an entry.
func TestPostgresOutboxReaderNeverSkipsAnEntry(t *testing.T) {
	dsn := testSchemaDSN(t, requirePostgres(t))
	s1 := openPostgresAt(t, dsn)
	s2 := openPostgresAt(t, dsn)
	ctx := context.Background()
	newZone(t, s1, "z1")
	const perWriter = 40
	var wg sync.WaitGroup
	for w, st := range []Store{s1, s2} {
		wg.Add(1)
		go func(w int, st Store) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				n := w*perWriter + i + 1
				if err := st.AddOutboxDispute(ctx, "z1", did(n), "m2", json.RawMessage(`{}`), now); err != nil {
					t.Errorf("AddOutboxDispute: %v", err)
					return
				}
			}
		}(w, st)
	}
	// The reader follows its cursor while the writers run, as the federation poller does.
	var seen []int64
	deadline := time.Now().Add(60 * time.Second)
	var after int64
	for len(seen) < 2*perWriter && time.Now().Before(deadline) {
		entries, err := s1.Outbox(ctx, after, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			seen = append(seen, e.ID)
			after = e.ID
		}
		if len(entries) == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	wg.Wait()
	rest, err := s1.Outbox(ctx, after, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range rest {
		seen = append(seen, e.ID)
	}
	if len(seen) != 2*perWriter {
		t.Fatalf("reader saw %d entries, want %d", len(seen), 2*perWriter)
	}
	for i, id := range seen {
		if id != int64(i+1) {
			t.Fatalf("entry %d has ID %d: the reader skipped or reordered entries", i, id)
		}
	}
}

// Two administrators removed at the same time: the last one stays.
func TestConcurrentLastAdminRemovalsLeaveOneAdmin(t *testing.T) {
	checkConcurrentLastAdminRemovals(t, openStore(t), nil)
}

// checkConcurrentLastAdminRemovals removes the last two admins at once; one removal must be refused. If hold is
// given, it takes the write lock first: both removals then wait for it, and their snapshots, if any, are taken
// before either commits.
func checkConcurrentLastAdminRemovals(t *testing.T, s Store, hold func() func()) {
	ctx := context.Background()
	for _, name := range []string{"ops-a", "ops-b"} {
		if err := s.CreateUser(ctx, User{Name: name, PasswordHash: "h", Role: RoleAdmin, Scope: "master",
			TOTPSecret: []byte("s"), CreatedMs: now}); err != nil {
			t.Fatal(err)
		}
	}
	var release func()
	if hold != nil {
		release = hold()
	}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, name := range []string{"ops-a", "ops-b"} {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			errs[i] = s.DeleteUser(ctx, name, true)
		}(i, name)
	}
	if release != nil {
		time.Sleep(300 * time.Millisecond)
		release()
	}
	wg.Wait()
	ok, refused := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrLastAdmin):
			refused++
		default:
			t.Fatalf("DeleteUser: %v", err)
		}
	}
	users, err := s.Users(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ok != 1 || refused != 1 || len(users) != 1 {
		t.Fatalf("removals: %d ok, %d refused, %d users left; want 1, 1, 1", ok, refused, len(users))
	}
}

// Two instances start on an empty database at once: one migrates, the other waits and finds it done.
func TestPostgresTwoInstancesMigrateAnEmptyDatabase(t *testing.T) {
	dsn := testSchemaDSN(t, requirePostgres(t))
	var wg sync.WaitGroup
	stores := make([]Store, 2)
	errs := make([]error, 2)
	for i := range stores {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			stores[i], errs[i] = OpenPostgres(context.Background(), dsn, pgTestTLS(t))
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("instance %d: %v", i, err)
		}
		t.Cleanup(func() { _ = stores[i].Close() })
	}
	var applied int
	if err := stores[0].(*sqlStore).r.QueryRowContext(context.Background(),
		`SELECT count(*) FROM schema_migrations`).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	files, err := loadMigrations(migrationsPG, "migrations_pg")
	if err != nil {
		t.Fatal(err)
	}
	if applied != len(files) {
		t.Fatalf("%d migrations recorded, want %d", applied, len(files))
	}
}

// Access accounts are paged in byte order, the order their cursors are kept in.
func TestPostgresAccountPagingIsByteOrder(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	ids := []string{"acc_a", "Zed01", "acc1", "abc-d", "accA", "acc-b"}
	sqlSt := s.(*sqlStore)
	for _, id := range ids {
		if _, err := sqlSt.exec(ctx, `INSERT INTO access_accounts (account_id, status, created_at_ms, updated_at_ms)
			VALUES (?, 'active', ?, ?)`, id, now, now); err != nil {
			t.Fatal(err)
		}
	}
	want := append([]string(nil), ids...)
	sort.Strings(want)
	var got []string
	after := ""
	for {
		page, err := s.AccessAccountsPage(ctx, after, 2)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		for _, a := range page {
			got = append(got, a.ID)
		}
		after = page[len(page)-1].ID
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("paged order %v, want byte order %v", got, want)
	}
}

// A server without TLS is refused on any host but a loopback address or a Unix socket. This needs no server.
func TestPostgresRefusesPlainConnectionToRemoteHost(t *testing.T) {
	_, err := OpenPostgres(context.Background(), "postgres://u:p@swb-pg-db:5432/db", nil)
	if err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("err = %v, want a refusal for a plain remote connection", err)
	}
}

// Errors name no password of the DSN, neither for a bad string nor for a failed connection.
func TestPostgresErrorsDoNotShowTheDSN(t *testing.T) {
	const secret = "S3cr3t-test-pw"
	for _, dsn := range []string{
		"postgres://u:" + secret + "@127.0.0.1:1/db",
		"postgres://u:" + secret + "@127.0.0.1:notaport/db",
	} {
		_, err := OpenPostgres(context.Background(), dsn, nil)
		if err == nil {
			t.Fatalf("OpenPostgres(%q) succeeded", dsn)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error shows the password: %v", err)
		}
	}
}

// A server that offers only X25519 is refused: the connection needs X25519MLKEM768.
func TestPostgresRefusesClassicalOnlyServer(t *testing.T) {
	dsn := os.Getenv(pgTestClassicalDSNEnv)
	if dsn == "" {
		t.Skip("needs a server with ssl_groups = X25519: set " + pgTestClassicalDSNEnv)
	}
	s, err := OpenPostgres(context.Background(), dsn, pgTestTLS(t))
	if err == nil {
		_ = s.Close()
		t.Fatal("OpenPostgres accepted a server without X25519MLKEM768")
	}
}

func TestRebindNumbersPlaceholders(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"SELECT ?, ?", "SELECT $1, $2"},
		{"WHERE a = ?1 AND b = ?2 AND c = ?", "WHERE a = $1 AND b = $2 AND c = $3"},
		{"SELECT '?', ?", "SELECT '?', $1"},
		{"x = 'it''s ?' AND y = ?", "x = 'it''s ?' AND y = $1"},
		{`SELECT "a?", ?`, `SELECT "a?", $1`},
		{"SELECT 1", "SELECT 1"},
	} {
		if got := rebind(tc.in); got != tc.want {
			t.Errorf("rebind(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestLocalHostsAreUnixSocketsAndLoopback(t *testing.T) {
	for host, want := range map[string]bool{
		"":                    true,
		"/var/run/postgresql": true,
		"localhost":           true,
		"127.0.0.1":           true,
		"::1":                 true,
		"swb-pg-db":           false,
		"10.0.0.1":            false,
		"2001:db8::1":         false,
	} {
		if got := isLocalHost(host); got != want {
			t.Errorf("isLocalHost(%q) = %v, want %v", host, got, want)
		}
	}
}

// outboxHeadOf returns the outbox head of st, failing the test on error.
func outboxHeadOf(t *testing.T, st Store) int64 {
	t.Helper()
	head, err := st.OutboxHead(context.Background())
	if err != nil {
		t.Fatalf("OutboxHead: %v", err)
	}
	return head
}

// An outbox entry of an open transaction is not in the head until it commits: a reader that takes the head and
// then reads the shared decisions must not get an ID whose entry is still missing.
func TestPostgresOutboxHeadIgnoresUncommittedEntry(t *testing.T) {
	st := openTestPostgres(t, requirePostgres(t))
	ctx := context.Background()
	newZone(t, st, "z1")
	if err := st.AddOutboxDispute(ctx, "z1", did(1), "m2", json.RawMessage(`{}`), now); err != nil {
		t.Fatal(err)
	}
	before := outboxHeadOf(t, st)
	tx, err := st.(*sqlStore).w.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms, peer_id)
		VALUES (?, ?, ?, ?, ?, ?)`, OutboxDispute, "z1", did(2), "{}", now, "m2"); err != nil {
		t.Fatal(err)
	}
	if got := outboxHeadOf(t, st); got != before {
		t.Fatalf("head while the entry is uncommitted = %d, want %d", got, before)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := outboxHeadOf(t, st); got != before+1 {
		t.Fatalf("head after commit = %d, want %d", got, before+1)
	}
}

// A rolled-back write takes no outbox ID: the next entry follows the last one, and a peer sees no gap.
func TestPostgresOutboxRollbackLeavesNoGap(t *testing.T) {
	st := openTestPostgres(t, requirePostgres(t))
	ctx := context.Background()
	newZone(t, st, "z1")
	if err := st.AddOutboxDispute(ctx, "z1", did(1), "m2", json.RawMessage(`{}`), now); err != nil {
		t.Fatal(err)
	}
	errRollback := errors.New("roll back")
	err := st.(*sqlStore).write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms, peer_id)
			VALUES (?, ?, ?, ?, ?, ?)`, OutboxDispute, "z1", did(2), "{}", now, "m2"); err != nil {
			return err
		}
		return errRollback
	})
	if !errors.Is(err, errRollback) {
		t.Fatalf("write err = %v, want the rollback", err)
	}
	if err := st.AddOutboxDispute(ctx, "z1", did(3), "m2", json.RawMessage(`{}`), now); err != nil {
		t.Fatal(err)
	}
	entries, err := st.Outbox(ctx, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].ID != 1 || entries[1].ID != 2 {
		t.Fatalf("entries = %+v, want IDs 1 and 2", entries)
	}
	gap, err := st.OutboxGap(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if gap {
		t.Fatal("OutboxGap(1) = true after a rolled-back write, want false")
	}
}

// Pruning removes entries but keeps the head: a cursor older than the retained outbox sees the gap.
func TestPostgresOutboxHeadSurvivesPruning(t *testing.T) {
	st := openTestPostgres(t, requirePostgres(t))
	ctx := context.Background()
	newZone(t, st, "z1")
	for n := 1; n <= 3; n++ {
		if err := st.AddOutboxDispute(ctx, "z1", did(n), "m2", json.RawMessage(`{}`), now); err != nil {
			t.Fatal(err)
		}
	}
	pruned, err := st.PruneOutbox(ctx, now+1)
	if err != nil {
		t.Fatal(err)
	}
	if pruned != 3 {
		t.Fatalf("pruned %d entries, want 3", pruned)
	}
	if got := outboxHeadOf(t, st); got != 3 {
		t.Fatalf("head after pruning = %d, want 3", got)
	}
	gap, err := st.OutboxGap(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !gap {
		t.Fatal("OutboxGap(1) = false after pruning, want true")
	}
	if err := st.AddOutboxDispute(ctx, "z1", did(4), "m2", json.RawMessage(`{}`), now); err != nil {
		t.Fatal(err)
	}
	if got := outboxHeadOf(t, st); got != 4 {
		t.Fatalf("head after a new entry = %d, want 4: IDs never go back", got)
	}
}

// Rows inserted by one statement get their IDs in the order of its ORDER BY, and RETURNING reports them.
func TestPostgresOutboxIDsFollowInsertOrder(t *testing.T) {
	st := openTestPostgres(t, requirePostgres(t))
	ctx := context.Background()
	newZone(t, st, "z1")
	rows, err := st.(*sqlStore).w.QueryContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms, peer_id)
		SELECT ?, ?, decision_id, '{}', ?, ? FROM (VALUES (?), (?), (?)) AS v(decision_id) ORDER BY decision_id DESC
		RETURNING id, decision_id`, OutboxDispute, "z1", now, "m2", did(1), did(2), did(3))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	var ids []int64
	for rows.Next() {
		var id int64
		var d string
		if err := rows.Scan(&id, &d); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		got = append(got, d)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(ids) != "[1 2 3]" || got[0] != did(3) || got[2] != did(1) {
		t.Fatalf("IDs %v for decisions %v, want [1 2 3] for the descending order", ids, got)
	}
}

// connectPostgres decides on TLS from the parsed configuration: without a TLS configuration a loopback host or a
// Unix socket is plain, and a DSN that asks for TLS is refused instead of silently going plain.
func TestPostgresTLSWithoutConfig(t *testing.T) {
	const secret = "S3cr3t-test-pw"
	for _, tc := range []struct {
		name    string
		dsn     string
		wantErr bool
	}{
		{"no sslmode on loopback", "postgres://u:" + secret + "@127.0.0.1:5432/db", false},
		{"sslmode prefer on loopback", "postgres://u:" + secret + "@127.0.0.1:5432/db?sslmode=prefer", false},
		{"sslmode allow on loopback", "postgres://u:" + secret + "@127.0.0.1:5432/db?sslmode=allow", false},
		{"sslmode disable on loopback", "postgres://u:" + secret + "@127.0.0.1:5432/db?sslmode=disable", false},
		{"no sslmode on socket", "host=/var/run/postgresql user=u password=" + secret + " dbname=db", false},
		{"sslmode require on loopback", "postgres://u:" + secret + "@127.0.0.1:5432/db?sslmode=require", true},
		{"sslmode verify-ca on loopback", "postgres://u:" + secret + "@127.0.0.1:5432/db?sslmode=verify-ca", true},
		{"sslmode verify-full on loopback", "postgres://u:" + secret + "@localhost:5432/db?sslmode=verify-full", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parsePostgresConfig(tc.dsn, nil)
			if tc.wantErr {
				if err == nil {
					t.Fatal("no error, want a refusal of TLS without a TLS configuration")
				}
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("error shows the password: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("parsePostgresConfig: %v", err)
			}
			if cfg.TLSConfig != nil {
				t.Fatal("TLSConfig set: the connection would use TLS without a configuration")
			}
			if len(cfg.Fallbacks) != 0 {
				t.Fatalf("%d fallbacks left, want none", len(cfg.Fallbacks))
			}
		})
	}
}

// A plain connection over 127.0.0.1 without sslmode works. Needs a server without TLS: SWB_TEST_POSTGRES_PLAIN.
func TestPostgresPlainLoopbackConnection(t *testing.T) {
	dsn := os.Getenv(pgTestPlainDSNEnv)
	if dsn == "" {
		t.Skip("needs a server without TLS on loopback: set " + pgTestPlainDSNEnv)
	}
	st, err := OpenPostgres(context.Background(), dsn, nil)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var ssl bool
	if err := st.(*sqlStore).r.QueryRowContext(context.Background(),
		`SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()`).Scan(&ssl); err != nil {
		t.Fatal(err)
	}
	if ssl {
		t.Fatal("connection uses TLS, want plain")
	}
}
