package store

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

const now int64 = 1_800_000_000_000

// tempDB returns a database path in a fresh directory with mode 0700, as the master requires.
func tempDB(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "db")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "master.db")
}

func openStore(t *testing.T) Store {
	t.Helper()
	if dsn := pgTestDSN(); dsn != "" {
		return openTestPostgres(t, dsn)
	}
	s, err := Open(context.Background(), tempDB(t))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func newZone(t *testing.T, s Store, id string) {
	t.Helper()
	if err := s.CreateZone(context.Background(), id, []byte(`{"quorum":2}`), now); err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
}

// did is the hex ID of decision n (16 bytes).
func did(n int) string { return fmt.Sprintf("%032x", n) }

func dec(n int, prefix string, action wire.Action, expiresMs int64) wire.Decision {
	return wire.Decision{
		ID: did(n), Target: netip.MustParsePrefix(prefix), Action: action, Source: wire.Local,
		CreatedAtMs: now, ExpiresAtMs: expiresMs, Origin: "m1",
	}
}

func put(t *testing.T, s Store, zone string, d wire.Decision) wire.Decision {
	t.Helper()
	out, err := s.PutDecision(context.Background(), zone, d, nil, nil)
	if err != nil {
		t.Fatalf("PutDecision %s: %v", d.ID, err)
	}
	return out
}

func TestOpenCreatesPrivateFile(t *testing.T) {
	skipOnPostgres(t, "checks the SQLite file mode")
	path := tempDB(t)
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("mode = %o, want 600", got)
	}
}

func TestOpenRefusesWideDatabaseMode(t *testing.T) {
	skipOnPostgres(t, "checks the SQLite file mode")
	path := tempDB(t)
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(context.Background(), path); err == nil {
		t.Fatal("Open accepted a database with mode 644")
	}
}

func TestChangedMigrationIsRefused(t *testing.T) {
	skipOnPostgres(t, "tampers with the SQLite migration table and reopens the file")
	path := tempDB(t)
	ctx := context.Background()
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.(*sqlStore).w.ExecContext(ctx,
		`UPDATE schema_migrations SET sha256 = 'changed' WHERE version = 1`); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if _, err := Open(ctx, path); !errors.Is(err, ErrMigrationChanged) {
		t.Fatalf("Open after tampering: err = %v, want ErrMigrationChanged", err)
	}
}

func TestVersionsAreGapFreeAndChangesFollow(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	newZone(t, s, "z1")
	put(t, s, "z1", dec(1, "10.0.0.0/24", wire.Block, now+1000))
	put(t, s, "z1", dec(2, "10.0.1.0/24", wire.Block, now+1000))
	put(t, s, "z1", dec(3, "10.0.2.0/24", wire.Block, now+1000))
	if _, err := s.RemoveDecision(ctx, "z1", did(2), now, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BumpVersionWithState(ctx, "z1", "k", "v"); err != nil {
		t.Fatal(err)
	}
	// A failed replace is rolled back and takes no version.
	if _, err := s.ReplaceDecision(ctx, "z1", did(2), nil, now, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replace of removed decision: err = %v, want ErrNotFound", err)
	}
	put(t, s, "z1", dec(4, "10.0.3.0/24", wire.Block, now+1000))

	snap, err := s.Snapshot(ctx, "z1", now)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Version != 6 || len(snap.Decisions) != 3 {
		t.Fatalf("snapshot version %d with %d decisions, want 6 and 3", snap.Version, len(snap.Decisions))
	}

	delta, err := s.ChangesSince(ctx, "z1", 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range delta.Changes {
		got = append(got, fmt.Sprintf("%d:%s:%v", c.Version, c.ID, c.Decision != nil))
	}
	want := []string{
		fmt.Sprintf("1:%s:true", did(1)),
		fmt.Sprintf("3:%s:true", did(3)),
		fmt.Sprintf("4:%s:false", did(2)),
		fmt.Sprintf("6:%s:true", did(4)),
	}
	if !slices.Equal(got, want) || delta.Version != 6 {
		t.Fatalf("changes = %v (version %d), want %v (version 6)", got, delta.Version, want)
	}
	if d, err := s.ChangesSince(ctx, "z1", 6); err != nil || len(d.Changes) != 0 {
		t.Fatalf("ChangesSince(current): %v, %d changes", err, len(d.Changes))
	}
	if _, err := s.ChangesSince(ctx, "z1", 7); !errors.Is(err, ErrNeedSnapshot) {
		t.Fatalf("cursor ahead of zone: err = %v, want ErrNeedSnapshot", err)
	}
}

func TestReplaceDecisionStoresParts(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	newZone(t, s, "z1")
	put(t, s, "z1", dec(1, "10.0.0.0/24", wire.Block, now+1000))

	r, err := s.ReplaceDecision(ctx, "z1", did(1), []wire.Decision{
		dec(2, "10.0.0.0/25", wire.Block, now+1000),
		dec(3, "10.0.0.128/25", wire.Block, now+1000),
	}, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.RemovedVersion != 2 || len(r.Stored) != 2 || r.Stored[0].Version != 3 || r.Stored[1].Version != 4 {
		t.Fatalf("replacement = %+v", r)
	}
	if r.Stored[0].Zone != "z1" {
		t.Errorf("stored zone = %q, want z1", r.Stored[0].Zone)
	}
	snap, _ := s.Snapshot(ctx, "z1", now)
	if len(snap.Decisions) != 2 {
		t.Fatalf("active after replace = %d, want 2", len(snap.Decisions))
	}

	// An expired decision does not come back as parts.
	put(t, s, "z1", dec(9, "10.9.0.0/24", wire.Block, now+10))
	if _, err := s.ReplaceDecision(ctx, "z1", did(9), []wire.Decision{dec(10, "10.9.0.0/25", wire.Block, now+1000)},
		now+10, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replace of expired decision: err = %v, want ErrNotFound", err)
	}
	// Decision 9 is still active at now (expires at now+10), so only the two parts count at now+10.
	if d, _ := s.Snapshot(ctx, "z1", now+10); len(d.Decisions) != 2 {
		t.Fatalf("expired replacement changed the zone: %d active", len(d.Decisions))
	}
}

func TestExpiryAtLimit(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	newZone(t, s, "z1")
	put(t, s, "z1", dec(1, "10.0.0.0/24", wire.Block, now))   // expires at now: not active
	put(t, s, "z1", dec(2, "10.0.1.0/24", wire.Block, now+1)) // one ms left: active

	snap, _ := s.Snapshot(ctx, "z1", now)
	if len(snap.Decisions) != 1 || snap.Decisions[0].ID != did(2) {
		t.Fatalf("active at expiry limit: %+v", snap.Decisions)
	}
	expired, err := s.Expire(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(expired) != 1 || expired[0].ID != did(1) || expired[0].Version != 3 {
		t.Fatalf("Expire = %+v, want decision 1 at version 3", expired)
	}
	if again, _ := s.Expire(ctx, now); len(again) != 0 {
		t.Fatalf("second Expire returned %d", len(again))
	}
}

func TestOverlappingDecisions(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	newZone(t, s, "z1")
	names := map[string]string{}
	add := func(n int, name, prefix string, action wire.Action) {
		names[did(n)] = name
		put(t, s, "z1", dec(n, prefix, action, now+1000))
	}
	add(1, "A", "10.0.0.0/8", wire.Block)
	add(2, "B", "10.1.0.0/16", wire.Block)
	add(3, "C", "10.1.2.0/24", wire.Block)
	add(4, "D", "10.2.0.0/16", wire.Block)
	add(5, "E", "192.0.2.0/24", wire.Allow)
	add(6, "F", "2001:db8::/32", wire.Block)
	add(7, "G", "2001:db8:1::/48", wire.Block)
	add(8, "H", "10.1.2.128/25", wire.Block)

	tests := []struct {
		name   string
		prefix string
		want   []string
	}{
		{"host inside nested supernets", "10.1.2.5/32", []string{"A", "B", "C", "E"}},
		{"equal to a stored prefix", "10.1.0.0/16", []string{"A", "B", "C", "E", "H"}},
		{"subnets inside the query", "10.1.2.0/24", []string{"A", "B", "C", "E", "H"}},
		{"only supernet", "10.3.0.0/16", []string{"A", "E"}},
		{"whole IPv4 space", "0.0.0.0/0", []string{"A", "B", "C", "D", "E", "H"}},
		{"IPv6 inside a stored prefix", "2001:db8:1:2::/64", []string{"E", "F", "G"}},
		{"IPv6 supernet of stored subnet", "2001:db8::/32", []string{"E", "F", "G"}},
		{"IPv6 disjoint", "2001:db9::/32", []string{"E"}},
		{"IPv4 never matches IPv6", "::ffff:0:0/96", []string{"E"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.OverlappingDecisions(ctx, "z1", netip.MustParsePrefix(tc.prefix), now)
			if err != nil {
				t.Fatal(err)
			}
			var names2 []string
			for _, d := range got {
				names2 = append(names2, names[d.ID])
			}
			if !slices.Equal(names2, tc.want) {
				t.Errorf("overlap of %s = %v, want %v", tc.prefix, names2, tc.want)
			}
		})
	}

	// Removed decisions do not overlap.
	if _, err := s.RemoveDecision(ctx, "z1", did(3), now, nil); err != nil {
		t.Fatal(err)
	}
	got, _ := s.OverlappingDecisions(ctx, "z1", netip.MustParsePrefix("10.1.2.5/32"), now)
	if len(got) != 3 {
		t.Errorf("after removing C: %d overlapping, want 3 (A, B, E)", len(got))
	}
}

func TestConcurrentWritersGetUniqueVersions(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	newZone(t, s, "z1")
	const n = 25
	var wg sync.WaitGroup
	errs := make(chan error, 2*n)
	for i := 1; i <= n; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			_, err := s.PutDecision(ctx, "z1", dec(i, fmt.Sprintf("10.0.%d.0/24", i), wire.Block, now+1000), nil, nil)
			errs <- err
		}(i)
		go func() {
			defer wg.Done()
			_, err := s.Snapshot(ctx, "z1", now)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent call: %v", err)
		}
	}
	delta, err := s.ChangesSince(ctx, "z1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if delta.Version != n || len(delta.Changes) != n {
		t.Fatalf("version %d, %d changes; want %d each", delta.Version, len(delta.Changes), n)
	}
	for i, c := range delta.Changes {
		if c.Version != uint64(i+1) {
			t.Fatalf("change %d has version %d: gap or duplicate", i, c.Version)
		}
	}
}

func TestCombinedWriteRollsBackAsAWhole(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	newZone(t, s, "z1")
	strike := Strike{Target: netip.MustParsePrefix("10.0.0.0/24"), Level: 2, LastExpiresMs: now + 1000}

	// The audit event is invalid (no action): decision and strike must not be stored.
	_, err := s.PutDecision(ctx, "z1", dec(1, "10.0.0.0/24", wire.Block, now+1000), &strike,
		&AuditEvent{AtMs: now, Actor: "system"})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
	if snap, _ := s.Snapshot(ctx, "z1", now); len(snap.Decisions) != 0 || snap.Version != 0 {
		t.Fatalf("failed write left decisions %d, version %d", len(snap.Decisions), snap.Version)
	}
	if _, err := s.GetStrike(ctx, strike.Target); !errors.Is(err, ErrNotFound) {
		t.Fatalf("strike of failed write: err = %v, want ErrNotFound", err)
	}

	ok := AuditEvent{AtMs: now, Actor: "system", Action: "decision.create", Target: "z1/10.0.0.0/24"}
	if _, err := s.PutDecision(ctx, "z1", dec(1, "10.0.0.0/24", wire.Block, now+1000), &strike, &ok); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetStrike(ctx, strike.Target); err != nil || got.Level != 2 {
		t.Fatalf("strike after write = %+v, %v", got, err)
	}
	events, err := s.AuditEvents(ctx, AuditFilter{Action: "decision.create"}, 10, 0)
	if err != nil || len(events) != 1 {
		t.Fatalf("audit after write: %d events, %v", len(events), err)
	}
}

func TestCompactionForcesSnapshotForOldCursors(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	newZone(t, s, "z1")
	for i := 1; i <= 5; i++ {
		put(t, s, "z1", dec(i, fmt.Sprintf("10.0.%d.0/24", i), wire.Block, now+1000))
	}
	deleted, err := s.CompactLog(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if deleted != 3 {
		t.Fatalf("deleted %d log entries, want 3", deleted)
	}
	if _, err := s.ChangesSince(ctx, "z1", 2); !errors.Is(err, ErrNeedSnapshot) {
		t.Fatalf("cursor 2 after compaction: err = %v, want ErrNeedSnapshot", err)
	}
	d, err := s.ChangesSince(ctx, "z1", 3)
	if err != nil || len(d.Changes) != 2 {
		t.Fatalf("cursor 3: %d changes, %v; want 2", len(d.Changes), err)
	}
}

func TestEnrollmentTokenIsSingleUseAndRollsBack(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	newZone(t, s, "z1")
	var tok, tok2 [32]byte
	tok[0], tok2[0] = 1, 2
	if err := s.CreateEnrollmentToken(ctx, tok, "z1", KindBouncer, now+1000, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateEnrollmentToken(ctx, tok2, "z1", KindClient, now+1000, "admin"); err != nil {
		t.Fatal(err)
	}
	build := func(id string) func(RedeemedToken) (NewClient, AuditEvent, error) {
		return func(r RedeemedToken) (NewClient, AuditEvent, error) {
			return NewClient{ID: id, PublicKey: []byte("pk-" + id), CertSerial: []byte("serial-" + id)},
				AuditEvent{AtMs: now, Actor: "enrollment", Action: "client.enroll", Target: r.Zone + "/" + id}, nil
		}
	}

	// A failing builder rolls back the redemption: the token is still usable.
	failing := func(RedeemedToken) (NewClient, AuditEvent, error) {
		return NewClient{}, AuditEvent{}, errors.New("boom")
	}
	if _, err := s.EnrollWithToken(ctx, tok, now, failing); err == nil {
		t.Fatal("failing builder: no error")
	}
	c, err := s.EnrollWithToken(ctx, tok, now, build("c1"))
	if err != nil {
		t.Fatalf("enroll after rolled-back attempt: %v", err)
	}
	if c.Kind != KindBouncer || c.Status != StatusPending || c.Zone != "z1" || c.KeyID == "" {
		t.Fatalf("client = %+v", c)
	}
	if _, err := s.EnrollWithToken(ctx, tok, now, build("c2")); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("second use: err = %v, want ErrTokenInvalid", err)
	}
	// A duplicate ID is refused and does not burn the token.
	if _, err := s.EnrollWithToken(ctx, tok2, now, build("c1")); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate client: err = %v, want ErrExists", err)
	}
	if _, err := s.EnrollWithToken(ctx, tok2, now, build("c3")); err != nil {
		t.Fatalf("token after duplicate: %v", err)
	}
	// Expired at the limit.
	var tok3 [32]byte
	tok3[0] = 3
	_ = s.CreateEnrollmentToken(ctx, tok3, "z1", KindClient, now, "admin")
	if _, err := s.EnrollWithToken(ctx, tok3, now, build("c4")); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("token at its expiry: err = %v, want ErrTokenInvalid", err)
	}
	byKey, err := s.ClientByKeyID(ctx, c.KeyID)
	if err != nil || byKey.ID != "c1" {
		t.Fatalf("ClientByKeyID = %+v, %v", byKey, err)
	}
}

func TestRemoveClientRevokesAndAudits(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	newZone(t, s, "z1")
	var tok [32]byte
	tok[0] = 1
	_ = s.CreateEnrollmentToken(ctx, tok, "z1", KindClient, now+1000, "admin")
	c, err := s.EnrollWithToken(ctx, tok, now, func(RedeemedToken) (NewClient, AuditEvent, error) {
		return NewClient{ID: "c1", PublicKey: []byte("pk"), CertSerial: []byte("serial-1")}, AuditEvent{}, nil
	})
	if err == nil {
		t.Fatal("builder without audit action was accepted")
	}
	// Retry with a valid audit event.
	c, err = s.EnrollWithToken(ctx, tok, now, func(RedeemedToken) (NewClient, AuditEvent, error) {
		return NewClient{ID: "c1", PublicKey: []byte("pk"), CertSerial: []byte("serial-1")},
			AuditEvent{AtMs: now, Actor: "enrollment", Action: "client.enroll"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Renewal: only an active client with the expected serial, once per interval.
	if r, _ := s.RenewClientCert(ctx, "z1", "c1", []byte("serial-1"), []byte("serial-2"), now, 1000); r != Conflict {
		t.Fatalf("renew of pending client = %v, want Conflict", r)
	}
	active := StatusActive
	if err := s.UpdateClient(ctx, "z1", "c1", ClientChange{Status: &active}, AuditEvent{AtMs: now, Actor: "t", Action: "client.approve"}); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.RenewClientCert(ctx, "z1", "c1", []byte("serial-1"), []byte("serial-2"), now, 1000); r != Renewed {
		t.Fatalf("renew = %v, want Renewed", r)
	}
	if r, _ := s.RenewClientCert(ctx, "z1", "c1", []byte("serial-2"), []byte("serial-3"), now+999, 1000); r != RateLimited {
		t.Fatalf("renew within interval = %v, want RateLimited", r)
	}
	c, _ = s.Client(ctx, "z1", "c1")
	if string(c.PrevCertSerial) != "serial-1" || string(c.CertSerial) != "serial-2" {
		t.Fatalf("serials after renew: %q %q", c.PrevCertSerial, c.CertSerial)
	}

	revoke := []Revocation{
		{Kind: RevokeCertSerial, Value: c.CertSerial, Reason: "client removed", RevokedAtMs: now},
		{Kind: RevokeKeyID, Value: []byte(c.KeyID), Reason: "client removed", RevokedAtMs: now},
	}
	if err := s.RemoveClient(ctx, "z1", "c1", revoke, AuditEvent{AtMs: now, Actor: "admin", Action: "client.remove"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Client(ctx, "z1", "c1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removed client: err = %v", err)
	}
	if ok, _ := s.IsRevoked(ctx, RevokeCertSerial, []byte("serial-2")); !ok {
		t.Error("cert serial not revoked")
	}
	if events, _ := s.AuditEvents(ctx, AuditFilter{Action: "client.remove"}, 10, 0); len(events) != 1 {
		t.Errorf("client.remove events = %d", len(events))
	}
	// The audit log is append only.
	if _, err := s.(*sqlStore).w.ExecContext(ctx, `UPDATE audit_events SET actor = 'x'`); err == nil {
		t.Error("audit update was accepted")
	}
}

func TestAuditFilterAndPaging(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	for i, target := range []string{"z1", "z1/10.0.0.1", "z10", "z1/10.0.0.2"} {
		if _, err := s.AppendAudit(ctx, AuditEvent{AtMs: now + int64(i), Actor: "admin", Action: "a", Target: target}); err != nil {
			t.Fatal(err)
		}
	}
	zoneEvents, err := s.AuditEvents(ctx, AuditFilter{Zone: "z1"}, 10, 0)
	if err != nil || len(zoneEvents) != 3 {
		t.Fatalf("zone z1 events = %d, %v; want 3 (z10 excluded)", len(zoneEvents), err)
	}
	page, _ := s.AuditEvents(ctx, AuditFilter{Zone: "z1"}, 2, zoneEvents[1].ID)
	if len(page) != 1 || page[0].ID != zoneEvents[2].ID {
		t.Fatalf("page after id %d = %+v", zoneEvents[1].ID, page)
	}
	if n, _ := s.PruneAudit(ctx, now+2); n != 2 {
		t.Errorf("PruneAudit removed %d, want 2", n)
	}
	if _, err := s.AuditEvents(ctx, AuditFilter{}, 0, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("limit 0: err = %v, want ErrInvalid", err)
	}
}

func TestLastAdminAndSessions(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	admin := User{Name: "root", PasswordHash: "h", Role: RoleAdmin, Scope: "master", TOTPSecret: []byte("s"), CreatedMs: now}
	if err := s.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, "root", true); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("delete last admin: err = %v, want ErrLastAdmin", err)
	}
	if err := s.CreateUser(ctx, User{Name: "ops", PasswordHash: "h", Role: RoleAdmin, Scope: "master", TOTPSecret: []byte("s"), CreatedMs: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, "root", true); err != nil {
		t.Fatalf("delete with another admin: %v", err)
	}

	var hash [32]byte
	hash[0] = 9
	if err := s.CreateSession(ctx, Session{Hash: hash, UserName: "ops", CSRFToken: "c", CreatedMs: now, LastSeenMs: now, ExpiresMs: now + 1000}); err != nil {
		t.Fatal(err)
	}
	if _, u, err := s.SessionUser(ctx, hash); err != nil || u.Name != "ops" {
		t.Fatalf("SessionUser = %+v, %v", u, err)
	}
	if err := s.SetUserDisabled(ctx, "ops", true, true); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("disable last admin: err = %v", err)
	}
	if err := s.SetUserDisabled(ctx, "ops", true, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SessionUser(ctx, hash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session of disabled user: err = %v, want ErrNotFound", err)
	}
}

func TestStrikesAndReplayProtection(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	p := netip.MustParsePrefix("10.0.0.0/24")
	if err := s.SetStrike(ctx, Strike{Target: p, Level: 255, LastExpiresMs: now}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetStrike(ctx, p); err != nil || got.Level != 255 {
		t.Fatalf("GetStrike = %+v, %v", got, err)
	}
	if n, _ := s.PruneStrikes(ctx, now+1); n != 1 {
		t.Errorf("PruneStrikes = %d, want 1", n)
	}

	batch := []byte{1, 2, 3}
	if ok, _ := s.RecordBatch(ctx, "c1", batch, now); !ok {
		t.Fatal("first record not new")
	}
	if ok, _ := s.RecordBatch(ctx, "c1", batch, now); ok {
		t.Fatal("replay recorded as new")
	}
	if seen, _ := s.HasSeenBatch(ctx, "c1", batch); !seen {
		t.Fatal("batch not seen")
	}
	if ok, _ := s.ForgetBatch(ctx, "c1", batch); !ok {
		t.Fatal("forget removed nothing")
	}
	if seen, _ := s.HasSeenBatch(ctx, "c1", batch); seen {
		t.Fatal("forgotten batch still seen")
	}
}

func TestListDecisionsPagesWithFilters(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	newZone(t, s, "z1")
	put(t, s, "z1", dec(1, "10.0.0.0/24", wire.Block, now+1000))
	d2 := dec(2, "10.0.1.0/24", wire.Allow, now+1000)
	d2.Source = wire.Manual
	put(t, s, "z1", d2)
	d3 := dec(3, "10.0.0.0/25", wire.Block, now+1000)
	d3.Source = wire.Peer
	put(t, s, "z1", d3)
	put(t, s, "z1", dec(4, "2001:db8::/32", wire.Block, now+1000))
	put(t, s, "z1", dec(5, "10.0.0.128/25", wire.Block, now+1000))
	put(t, s, "z1", dec(6, "10.0.0.0/24", wire.Block, now)) // expired at now

	ids := func(ds []wire.Decision) []string {
		var out []string
		for _, d := range ds {
			out = append(out, d.ID)
		}
		return out
	}
	list := func(f DecisionFilter, after uint64, limit int) []wire.Decision {
		t.Helper()
		got, err := s.ListDecisions(ctx, "z1", f, now, after, limit)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	page1 := list(DecisionFilter{}, 0, 2)
	if !slices.Equal(ids(page1), []string{did(1), did(2)}) {
		t.Fatalf("page 1 = %v", ids(page1))
	}
	page2 := list(DecisionFilter{}, page1[1].Version, 2)
	if !slices.Equal(ids(page2), []string{did(3), did(4)}) {
		t.Fatalf("page 2 = %v", ids(page2))
	}
	if got := list(DecisionFilter{}, page2[1].Version, 2); !slices.Equal(ids(got), []string{did(5)}) {
		t.Fatalf("page 3 = %v", ids(got))
	}
	if got := list(DecisionFilter{Action: wire.Block}, 0, 10); !slices.Equal(ids(got), []string{did(1), did(3), did(4), did(5)}) {
		t.Errorf("action filter = %v", ids(got))
	}
	if got := list(DecisionFilter{Source: wire.Peer}, 0, 10); !slices.Equal(ids(got), []string{did(3)}) {
		t.Errorf("source filter = %v", ids(got))
	}
	if got := list(DecisionFilter{Target: netip.MustParsePrefix("10.0.0.0/24")}, 0, 10); !slices.Equal(ids(got), []string{did(1), did(3), did(5)}) {
		t.Errorf("target filter = %v", ids(got))
	}
	if _, err := s.ListDecisions(ctx, "z1", DecisionFilter{}, now, 0, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("limit 0: err = %v, want ErrInvalid", err)
	}
}

func TestConfirmedAddressIsStoredOnTheClient(t *testing.T) {
	ctx := context.Background()
	s := openStore(t)
	newZone(t, s, "z1")
	var tok [32]byte
	tok[0] = 1
	_ = s.CreateEnrollmentToken(ctx, tok, "z1", KindClient, now+1000, "admin")
	if _, err := s.EnrollWithToken(ctx, tok, now, func(RedeemedToken) (NewClient, AuditEvent, error) {
		return NewClient{ID: "c1", PublicKey: []byte("pk"), CertSerial: []byte("s")},
			AuditEvent{AtMs: now, Actor: "enrollment", Action: "client.enroll"}, nil
	}); err != nil {
		t.Fatal(err)
	}
	addr := "192.0.2.7"
	if err := s.UpdateClient(ctx, "z1", "c1", ClientChange{ConfirmedAddr: &addr}, AuditEvent{AtMs: now, Actor: "t", Action: "client.address_confirmed"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetClientLastAddr(ctx, "z1", "c1", "192.0.2.8"); err != nil {
		t.Fatal(err)
	}
	c, err := s.Client(ctx, "z1", "c1")
	if err != nil || c.ConfirmedAddr != "192.0.2.7" || c.LastAddr != "192.0.2.8" {
		t.Fatalf("client addresses = %q / %q, %v", c.ConfirmedAddr, c.LastAddr, err)
	}
}

func TestUpdateClientWritesAuditWithTheChange(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	newZone(t, s, "z1")
	var tok [32]byte
	tok[0] = 2
	_ = s.CreateEnrollmentToken(ctx, tok, "z1", KindClient, 1<<40, "admin")
	now := int64(1000)
	if _, err := s.EnrollWithToken(ctx, tok, now, func(RedeemedToken) (NewClient, AuditEvent, error) {
		return NewClient{ID: "c1", PublicKey: []byte("pk"), CertSerial: []byte("s"), LastAddr: "192.0.2.5"},
			AuditEvent{AtMs: now, Actor: "enrollment", Action: "client.enroll"}, nil
	}); err != nil {
		t.Fatal(err)
	}
	c, _ := s.Client(ctx, "z1", "c1")
	if c.LastAddr != "192.0.2.5" {
		t.Fatalf("enrollment stored last addr %q, want the source address", c.LastAddr)
	}
	// A missing client changes nothing and writes no audit event.
	before, _ := s.AuditEvents(ctx, AuditFilter{}, 1000, 0)
	active := StatusActive
	if err := s.UpdateClient(ctx, "z1", "nope", ClientChange{Status: &active}, AuditEvent{AtMs: now, Actor: "t", Action: "client.approve"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update of missing client = %v, want ErrNotFound", err)
	}
	after, _ := s.AuditEvents(ctx, AuditFilter{}, 1000, 0)
	if len(after) != len(before) {
		t.Fatalf("audit events %d -> %d for a refused change", len(before), len(after))
	}
	// Unsuspend-style change: pending again, addresses forgotten, trust kept.
	trust := 2.5
	if err := s.UpdateClient(ctx, "z1", "c1", ClientChange{Trust: &trust}, AuditEvent{AtMs: now, Actor: "t", Action: "x"}); err != nil {
		t.Fatal(err)
	}
	pending := StatusPending
	if err := s.UpdateClient(ctx, "z1", "c1", ClientChange{Status: &pending, ForgetAddrs: true}, AuditEvent{AtMs: now, Actor: "t", Action: "x"}); err != nil {
		t.Fatal(err)
	}
	c, _ = s.Client(ctx, "z1", "c1")
	if c.Status != StatusPending || c.LastAddr != "" || c.ConfirmedAddr != "" || c.Trust != 2.5 {
		t.Fatalf("after forget: status %q last %q confirmed %q trust %v", c.Status, c.LastAddr, c.ConfirmedAddr, c.Trust)
	}
}

func TestSetAllowlistBumpsZonesInTheSameTransaction(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	newZone(t, s, "z1")
	before, _ := s.Zone(ctx, "z1")
	if err := s.SetAllowlist(ctx, "zone:z1", []string{"192.0.2.0/24"}, 5, "op", []string{"z1"},
		AuditEvent{AtMs: 5, Actor: "op", Action: "allowlist.set"}); err != nil {
		t.Fatal(err)
	}
	after, _ := s.Zone(ctx, "z1")
	if after.Version != before.Version+1 {
		t.Fatalf("zone version %d -> %d, want one bump", before.Version, after.Version)
	}
	// An unknown zone in the list fails the whole write: the allowlist keeps its old value.
	if err := s.SetAllowlist(ctx, "zone:z1", []string{"198.51.100.0/24"}, 6, "op", []string{"nope"},
		AuditEvent{AtMs: 6, Actor: "op", Action: "allowlist.set"}); err == nil {
		t.Fatal("bump of unknown zone accepted")
	}
	got, _ := s.Allowlist(ctx, "zone:z1")
	if len(got) != 1 || got[0] != "192.0.2.0/24" {
		t.Fatalf("allowlist after failed write = %v", got)
	}
}

func TestOutboxHoldsSharedChangesOnly(t *testing.T) {
	s := openStore(t)
	ctx := context.Background()
	newZone(t, s, "z1")
	local := dec(1, "192.0.2.1/32", wire.Block, 1<<40)
	shared := dec(2, "192.0.2.2/32", wire.Block, 1<<40)
	shared.Shareable = true
	put(t, s, "z1", local)
	put(t, s, "z1", shared)
	if _, err := s.RemoveDecision(ctx, "z1", local.ID, 10, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RemoveDecision(ctx, "z1", shared.ID, 10, nil); err != nil {
		t.Fatal(err)
	}
	// Expiry does not share.
	third := dec(3, "192.0.2.3/32", wire.Block, 20)
	third.Shareable = true
	put(t, s, "z1", third)
	if _, err := s.Expire(ctx, 30); err != nil {
		t.Fatal(err)
	}
	got, err := s.Outbox(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Kind != OutboxUpsert || got[1].Kind != OutboxRemove || got[2].Kind != OutboxUpsert {
		t.Fatalf("outbox = %+v, want upsert of shared, remove of shared, upsert of third", got)
	}
	if got[1].DecisionID != shared.ID || got[1].Zone != "z1" {
		t.Fatalf("removal entry = %+v", got[1])
	}
	rest, _ := s.Outbox(ctx, got[1].ID, 100)
	if len(rest) != 1 {
		t.Fatalf("entries after cursor = %d, want 1", len(rest))
	}
	if n, err := s.PruneOutbox(ctx, 1); err != nil || n != 0 {
		t.Fatalf("prune before 1 = %d, %v", n, err)
	}
	if n, _ := s.PruneOutbox(ctx, 1<<50); n != 3 {
		t.Fatalf("prune all = %d, want 3", n)
	}
}
