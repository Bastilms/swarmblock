package master

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func writeConfig(t *testing.T, extra string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "master.toml")
	body := "master_id = \"m1\"\ndata_dir = \"" + dir + "\"\n" + extra
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPostgresSectionIsParsed(t *testing.T) {
	path := writeConfig(t, "[postgres]\ndsn_file = \"/etc/swb/dsn\"\nca_file = \"/etc/swb/ca.pem\"\n")
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Postgres.Enabled() || cfg.Postgres.CAFile != "/etc/swb/ca.pem" {
		t.Fatalf("postgres section not read: %+v", cfg.Postgres)
	}
}

func TestNoPostgresSectionMeansSQLite(t *testing.T) {
	cfg, err := LoadConfig(writeConfig(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Postgres.Enabled() {
		t.Fatal("PostgreSQL enabled without a postgres section")
	}
}

func TestPostgresSectionRefusesUnknownKeyAndCAWithoutDSN(t *testing.T) {
	for name, extra := range map[string]string{
		"unknown key":    "[postgres]\ndsn_file = \"/x\"\nbogus = 1\n",
		"ca without dsn": "[postgres]\nca_file = \"/x\"\n",
	} {
		if _, err := LoadConfig(writeConfig(t, extra)); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

// The DSN file holds the password, so group or other access is refused like for the passphrase.
func TestPostgresDSNFileModeIsChecked(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "dsn")
	if err := os.WriteFile(dsn, []byte("postgres://u:p@h/d\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dsn, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Postgres.DSNFile = dsn
	if _, _, err := postgresParams(cfg); err == nil {
		t.Fatal("DSN file readable by others was accepted")
	}
}

// pgMasterDSN returns a DSN on a new schema of the test server, or skips without SWB_TEST_POSTGRES. The schema is
// dropped at the end; the master tests share no rows with each other.
func pgMasterDSN(t *testing.T) string {
	t.Helper()
	base := os.Getenv("SWB_TEST_POSTGRES")
	if base == "" {
		t.Skip("needs PostgreSQL: set SWB_TEST_POSTGRES")
	}
	schema := "swbm_" + strings.ReplaceAll(strings.ToLower(t.Name()), "_", "")
	if len(schema) > 60 {
		schema = schema[:60]
	}
	admin, err := sql.Open("pgx", base+"?sslmode=require")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
		_ = admin.Close()
	})
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + "search_path=" + schema
}

// pgMasterConfig writes the DSN and CA files of the test server into a new data directory.
func pgMasterConfig(t *testing.T, dsn string) Config {
	t.Helper()
	dir := t.TempDir()
	dsnFile := filepath.Join(dir, "dsn")
	if err := os.WriteFile(dsnFile, []byte(dsn+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(dir, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.MasterID = "m1"
	cfg.DataDir = data
	cfg.Postgres = PostgresConfig{DSNFile: dsnFile, CAFile: os.Getenv("SWB_TEST_POSTGRES_CA")}
	return cfg
}

// A second Init on the same database is refused, even in a new data directory with new keys.
func TestPostgresInitTwiceRefused(t *testing.T) {
	dsn := pgMasterDSN(t)
	pass := []byte("test passphrase, long enough")
	ctx := context.Background()
	if err := Init(ctx, pgMasterConfig(t, dsn), pass); err != nil {
		t.Fatalf("first init: %v", err)
	}
	if err := Init(ctx, pgMasterConfig(t, dsn), pass); err == nil {
		t.Fatal("second init on the same database accepted")
	}
}

// Init on a bound database is refused before the database is migrated. The last schema_migrations row is removed so
// that a migration is pending; a newer program must not apply it to the database of a running master.
func TestPostgresInitRefusesBoundDatabaseBeforeMigrating(t *testing.T) {
	dsn := pgMasterDSN(t)
	pass := []byte("test passphrase, long enough")
	ctx := context.Background()
	if err := Init(ctx, pgMasterConfig(t, dsn), pass); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("pgx", dsn+"&sslmode=require")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `DELETE FROM schema_migrations
		WHERE version = (SELECT max(version) FROM schema_migrations)`); err != nil {
		t.Fatal(err)
	}
	var before int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	err = Init(ctx, pgMasterConfig(t, dsn), pass)
	if err == nil || !strings.Contains(err.Error(), "key binding") {
		t.Fatalf("init on a bound database: %v, want refusal for the key binding", err)
	}
	var after int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("refused init changed schema_migrations: %d rows, was %d", after, before)
	}
}

// Two Inits can both pass the check on an empty database; the binding is an insert, so only the first one binds it.
func TestPostgresSecondBindingRefused(t *testing.T) {
	dsn := pgMasterDSN(t)
	ctx := context.Background()
	a, err := store.OpenPostgres(ctx, dsn, pgTLS(t))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := store.OpenPostgres(ctx, dsn, pgTLS(t))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := a.(store.StateInserter).InsertState(ctx, keyIDState, "first"); err != nil {
		t.Fatalf("first binding: %v", err)
	}
	if err := b.(store.StateInserter).InsertState(ctx, keyIDState, "second"); !errors.Is(err, store.ErrExists) {
		t.Fatalf("second binding: %v, want ErrExists", err)
	}
	if got, err := a.State(ctx, keyIDState); err != nil || got != "first" {
		t.Fatalf("binding after the refused insert: %q, %v", got, err)
	}
}

// The database is bound to the signing key of its master: another key is refused.
func TestPostgresBoundToSigningKey(t *testing.T) {
	dsn := pgMasterDSN(t)
	ctx := context.Background()
	cfg := pgMasterConfig(t, dsn)
	if err := Init(ctx, cfg, []byte("test passphrase, long enough")); err != nil {
		t.Fatal(err)
	}
	st, err := OpenOffline(ctx, cfg, []byte("test passphrase, long enough"))
	if err != nil {
		t.Fatalf("offline open of the own database: %v", err)
	}
	defer st.Close()
	other, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkKeyBinding(ctx, st, other); err == nil {
		t.Fatal("database of another master accepted")
	}
}

// An Init whose database step fails leaves no key file behind, so the retry with the same data directory works.
func TestPostgresInitFailureLeavesNoKeyFiles(t *testing.T) {
	good := pgMasterDSN(t)
	pass := []byte("test passphrase, long enough")
	ctx := context.Background()
	cfg := pgMasterConfig(t, "postgres://swarmblock:unused@127.0.0.1:1/swarmblock")
	if err := Init(ctx, cfg, pass); err == nil {
		t.Fatal("init with an unreachable database accepted")
	}
	for _, name := range []string{"ca.key", "signing.key"} {
		if _, err := os.Stat(filepath.Join(keysDir(cfg), name)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s written although the database was unreachable (stat: %v)", name, err)
		}
	}
	if err := os.WriteFile(cfg.Postgres.DSNFile, []byte(good+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Init(ctx, cfg, pass); err != nil {
		t.Fatalf("retry after a failed database step: %v", err)
	}
}

// A leader that finds no key binding stops before it migrates: a refused start creates no table (R3).
func TestPostgresLeaderCreatesNothingOnUninitialisedDatabase(t *testing.T) {
	dsn := pgMasterDSN(t)
	ctx := context.Background()
	cfg := pgMasterConfig(t, dsn)
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	st, lead, err := runStore(ctx, cfg, kp, nil)
	if err == nil {
		_ = st.Close()
		_ = lead.Close()
		t.Fatal("leader started on an uninitialised database")
	}
	if !strings.Contains(err.Error(), "run init first") {
		t.Fatalf("error %q does not say to run init first", err)
	}
	db, err := sql.Open("pgx", dsn+"&sslmode=require")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var tables int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.tables
		WHERE table_schema = current_schema()`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if tables != 0 {
		t.Fatalf("%d tables created by a refused start", tables)
	}
}

// Keys made after Init (here admin-totp) are in the database, sealed, so a standby with only the CA and the signing
// key file finds them and cannot make its own (R1).
func TestPostgresKeysMadeLaterReachTheStandby(t *testing.T) {
	dsn := pgMasterDSN(t)
	pass := []byte("test passphrase, long enough")
	ctx := context.Background()
	cfgA := pgMasterConfig(t, dsn)
	if err := Init(ctx, cfgA, pass); err != nil {
		t.Fatal(err)
	}
	stA, err := store.OpenPostgres(ctx, dsn, pgTLS(t))
	if err != nil {
		t.Fatal(err)
	}
	defer stA.Close()
	ksA, err := KeyStore(cfgA, pass, stA)
	if err != nil {
		t.Fatal(err)
	}
	totp := bytes.Repeat([]byte{7}, 32)
	if err := ksA.Store(ctx, "admin-totp", totp); err != nil {
		t.Fatal(err)
	}

	// The standby gets the two files that Init wrote, and nothing else.
	cfgB := pgMasterConfig(t, dsn)
	if err := fsutil.EnsurePrivateDir(keysDir(cfgB)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ca.key", "signing.key"} {
		b, err := os.ReadFile(filepath.Join(keysDir(cfgA), name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(keysDir(cfgB), name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stB, err := store.OpenPostgres(ctx, dsn, pgTLS(t))
	if err != nil {
		t.Fatal(err)
	}
	defer stB.Close()
	ksB, err := KeyStore(cfgB, pass, stB)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ksB.Load(ctx, "admin-totp")
	if err != nil || !bytes.Equal(got, totp) {
		t.Fatalf("standby does not see the TOTP key: %v", err)
	}
	// Storing over an entry replaces it, as the file key store does; the new value is read back.
	replaced := bytes.Repeat([]byte{9}, 32)
	if err := ksB.Store(ctx, "admin-totp", replaced); err != nil {
		t.Fatalf("store over an existing entry: %v", err)
	}
	if got, err := ksA.Load(ctx, "admin-totp"); err != nil || !bytes.Equal(got, replaced) {
		t.Fatalf("replaced entry does not read back: %v", err)
	}
	if _, err := ksB.Load(ctx, "missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing entry: %v, want fs.ErrNotExist", err)
	}
	if err := ksA.Store(ctx, "admin-totp", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ksB.Load(ctx, "admin-totp"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("erased entry still loads: %v", err)
	}
}

// A link key left by a join that died before its rows (or by a failed erase) must not block the next join: the
// next Store replaces it.
func TestPostgresLeftOverLinkKeyDoesNotBlockStore(t *testing.T) {
	dsn := pgMasterDSN(t)
	pass := []byte("test passphrase, long enough")
	ctx := context.Background()
	cfg := pgMasterConfig(t, dsn)
	if err := Init(ctx, cfg, pass); err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenPostgres(ctx, dsn, pgTLS(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ks, err := KeyStore(cfg, pass, st)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Store(ctx, linkKeyName, bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	next := bytes.Repeat([]byte{2}, 32)
	if err := ks.Store(ctx, linkKeyName, next); err != nil {
		t.Fatalf("left-over link key blocks a new store: %v", err)
	}
	if got, err := ks.Load(ctx, linkKeyName); err != nil || !bytes.Equal(got, next) {
		t.Fatalf("new link key does not read back: %v", err)
	}
}

// pgTLS returns the TLS configuration of the test server, with the CA of SWB_TEST_POSTGRES_CA.
func pgTLS(t *testing.T) *tls.Config {
	t.Helper()
	pem, err := os.ReadFile(os.Getenv("SWB_TEST_POSTGRES_CA"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("SWB_TEST_POSTGRES_CA holds no certificate")
	}
	return &tls.Config{RootCAs: pool}
}
