package store

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// withParam appends one DSN parameter to the test DSN.
func withParam(dsn, kv string) string {
	if strings.Contains(dsn, "?") {
		return dsn + "&" + kv
	}
	return dsn + "?" + kv
}

// holdWriteLock takes the write lock of the database on a connection of the test until the returned function is
// called or the test ends.
func holdWriteLock(t *testing.T, dsn string) func() {
	t.Helper()
	ctx := context.Background()
	db, err := connectPostgres(dsn, pgTestTLS(t))
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(?)`, int64(pgWriteLockKey)); err != nil {
		_ = tx.Rollback()
		_ = db.Close()
		t.Fatal(err)
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			_ = tx.Rollback()
			_ = db.Close()
		})
	}
	t.Cleanup(release)
	return release
}

// Writers queued on the write lock must not take the connections of the readers.
func TestReadsDoNotWaitForWritersQueuedOnTheLock(t *testing.T) {
	dsn := requirePostgres(t)
	ctx := context.Background()
	schema := testSchemaDSN(t, dsn)
	st := openPostgresAt(t, schema)
	release := holdWriteLock(t, schema)
	ev := AuditEvent{AtMs: now, Actor: "t", Action: "a", Details: json.RawMessage("{}")}
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := st.AppendAudit(ctx, ev)
			errs <- err
		}()
	}
	time.Sleep(300 * time.Millisecond)
	read := make(chan error, 1)
	go func() {
		_, err := st.IsRevoked(ctx, RevokeKeyID, []byte("k"))
		read <- err
	}()
	select {
	case err := <-read:
		if err != nil {
			t.Fatalf("IsRevoked: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("read waited for writers queued on the write lock")
	}
	release()
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("AppendAudit: %v", err)
		}
	}
}

// Multi-row statements take the write lock, so they cannot run beside a write transaction.
func TestMultiRowWritesWaitForTheWriteLock(t *testing.T) {
	dsn := requirePostgres(t)
	schema := testSchemaDSN(t, dsn)
	st := openPostgresAt(t, schema)
	release := holdWriteLock(t, schema)
	done := make(chan error, 1)
	go func() {
		_, err := st.PruneAudit(context.Background(), 1)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("PruneAudit finished while the write lock was held: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	release()
	if err := <-done; err != nil {
		t.Fatalf("PruneAudit: %v", err)
	}
}

// The database default of the isolation level must not decide the snapshot of a write.
func TestLastAdminRemovalsIgnoreServerIsolationDefault(t *testing.T) {
	dsn := withParam(requirePostgres(t), "default_transaction_isolation=serializable")
	schema := testSchemaDSN(t, dsn)
	checkConcurrentLastAdminRemovals(t, openPostgresAt(t, schema), func() func() {
		return holdWriteLock(t, schema)
	})
}

// Commits are durable whatever the DSN says, and idle transactions end so that they do not keep the lock.
func TestSessionSettingsOfTheWriterPool(t *testing.T) {
	dsn := requirePostgres(t)
	st := openTestPostgres(t, withParam(dsn, "synchronous_commit=off"))
	for name, want := range map[string]string{
		"synchronous_commit":                  "on",
		"idle_in_transaction_session_timeout": "30s",
	} {
		var got string
		if err := st.(*sqlStore).r.QueryRowContext(context.Background(),
			`SELECT current_setting(?)`, name).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
}

// Certificate checks cannot be switched off for a PostgreSQL connection.
func TestPostgresRefusesTLSWithoutVerification(t *testing.T) {
	const secret = "S3cr3t-test-pw"
	dsn := "postgres://u:" + secret + "@db.example.test:5432/db"
	_, err := parsePostgresConfig(dsn, &tls.Config{InsecureSkipVerify: true})
	if err == nil {
		t.Fatal("InsecureSkipVerify accepted")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error shows the password: %v", err)
	}
}

// A plain connection is only dialed to loopback: the startup message carries the password.
func TestPlainDialStaysOnLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ctx := context.Background()
	conn, err := dialLoopback(ctx, "tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatalf("loopback dial: %v", err)
	}
	_ = conn.Close()
	ip := nonLoopbackIPv4(t)
	if conn, err := dialLoopback(ctx, "tcp", net.JoinHostPort(ip, port)); err == nil {
		_ = conn.Close()
		t.Fatalf("plain connection to %s accepted", ip)
	}
}

// nonLoopbackIPv4 returns an address of this machine that is not loopback, or skips the test.
func nonLoopbackIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() {
			return ipn.IP.String()
		}
	}
	t.Skip("no non-loopback IPv4 address")
	return ""
}
