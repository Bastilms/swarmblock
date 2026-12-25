package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func testLink(peerID string) CommunityLink {
	return CommunityLink{PeerID: peerID, AccessMasterID: "access1", AccountID: "acct1", Cert: []byte("cert"),
		GraceUntilMs: 5, JoinedAtMs: 1}
}

var linkAudit = AuditEvent{AtMs: 1, Actor: "t", Action: "community.joined", Details: []byte("{}")}

// TestCommunityLinkIsOneRowAndGoesWithItsPeer checks the link: one row, stored with its peer row, refused when a peer
// with the key exists (nothing written), and removed with the peer row by the cascade.
func TestCommunityLinkIsOneRowAndGoesWithItsPeer(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	if _, err := st.CommunityLink(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no link yet: %v", err)
	}
	if err := st.PutCommunityLink(ctx, testPeer("community1"), testLink("community1"), linkAudit); err != nil {
		t.Fatal(err)
	}
	got, err := st.CommunityLink(ctx)
	if err != nil || got.PeerID != "community1" || got.AccountID != "acct1" || string(got.Cert) != "cert" {
		t.Fatalf("link: %+v, %v", got, err)
	}
	// A second link is refused, and so is a second peer with the same key: neither row is written.
	if err := st.PutCommunityLink(ctx, testPeer("community2"), testLink("community2"), linkAudit); !errors.Is(err, ErrExists) {
		t.Fatalf("second link: %v, want ErrExists", err)
	}
	if _, err := st.Peer(ctx, "community2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("peer of refused link written: %v", err)
	}
	if err := st.SetCommunityLinkCert(ctx, []byte("renewed")); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.CommunityLink(ctx); string(got.Cert) != "renewed" {
		t.Fatalf("cert not renewed: %q", got.Cert)
	}
	if err := st.DeletePeer(ctx, "community1", AuditEvent{AtMs: 2, Actor: "t", Action: "peer.remove", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CommunityLink(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("link survived its peer: %v", err)
	}
}

// TestMigration0007OnDatabaseWithEarlierMigrations applies 0001 to 0006 to a database with a community peer row, then
// 0007 through Open. The link table exists and is empty; the existing rows are untouched.
func TestMigration0007OnDatabaseWithEarlierMigrations(t *testing.T) {
	skipOnPostgres(t, "replays the SQLite migrations")
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "m.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	// Applied as the runner does: each file in its own statement, recorded with its digest.
	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_migrations (
		version INTEGER PRIMARY KEY, name TEXT NOT NULL, sha256 TEXT NOT NULL) STRICT`); err != nil {
		t.Fatal(err)
	}
	for v, name := range []string{"0001_init.sql", "0002_outbox.sql", "0003_peers.sql", "0004_access.sql",
		"0005_community.sql", "0006_outbox_community.sql"} {
		if _, err := db.ExecContext(ctx, readMigration(t, name)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		raw, err := fs.ReadFile(migrations, "migrations/"+name)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if _, err := db.ExecContext(ctx, `INSERT INTO schema_migrations (version, name, sha256) VALUES (?, ?, ?)`,
			v+1, name, hex.EncodeToString(sum[:])); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO peers (master_id, operator_id, ca_der, public_key, key_id, enabled,
		send_enabled, receive_mode, trust, trust_level, role, rate_limits, accept_policy, forward_policy, endpoint_set_ms, added_at_ms)
		VALUES ('old1', '', x'01', zeroblob(1984), ?, 1, 0, 'none', 0, 'observer', 'peer', '{}', '{}', '{}', 1, 1)`,
		fakeKeyID("old1")); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("open with 0007: %v", err)
	}
	defer st.Close()
	if _, err := st.CommunityLink(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("link table after 0007: %v", err)
	}
	if _, err := st.Peer(ctx, "old1"); err != nil {
		t.Fatalf("existing peer lost: %v", err)
	}
}
