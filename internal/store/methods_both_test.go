package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Every Store method that no other test of the store calls with PostgreSQL runs once here, on SQLite and on
// PostgreSQL. A SQL error that only one database reports (such as an ambiguous column in an upsert) fails it.
func TestStoreMethodsOnBothDatabases(t *testing.T) {
	backends := map[string]func(t *testing.T) Store{
		"sqlite": func(t *testing.T) Store {
			s, err := Open(context.Background(), tempDB(t))
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		},
		"postgres": func(t *testing.T) Store {
			return openTestPostgres(t, requirePostgres(t))
		},
	}
	for name, open := range backends {
		t.Run(name, func(t *testing.T) { exerciseEveryMethod(t, open(t)) })
	}
}

// exerciseEveryMethod calls each method once, in an order where the rows it needs already exist.
func exerciseEveryMethod(t *testing.T, s Store) {
	ctx := context.Background()
	must := func(err error, what string) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	aud := func(action string) AuditEvent {
		return AuditEvent{AtMs: now, Actor: "test", Action: action, Target: "t", Details: json.RawMessage("{}")}
	}

	// Zones, clients and decisions.
	newZone(t, s, "z1")
	zones, err := s.Zones(ctx)
	must(err, "Zones")
	if len(zones) != 1 {
		t.Fatalf("Zones: %d zones, want 1", len(zones))
	}
	must(s.SetZonePolicy(ctx, "z1", json.RawMessage(`{"quorum":3}`)), "SetZonePolicy")
	must(s.SetZoneDryRun(ctx, "z1", wire.DryRun{Enabled: true}, aud("zone.dry_run")), "SetZoneDryRun")

	var tokC [32]byte
	tokC[0] = 9
	must(s.CreateEnrollmentToken(ctx, tokC, "z1", KindClient, now+1_000_000, "admin1"), "CreateEnrollmentToken")
	build := func(r RedeemedToken) (NewClient, AuditEvent, error) {
		return NewClient{ID: "c1", PublicKey: h32("pk-c1"), CertSerial: h32("serial-c1")}, aud("client.enroll"), nil
	}
	_, err = s.EnrollWithToken(ctx, tokC, now, build)
	must(err, "EnrollWithToken")
	clients, err := s.Clients(ctx, "z1")
	must(err, "Clients")
	if len(clients) != 1 || clients[0].ID != "c1" {
		t.Fatalf("Clients = %+v, want c1", clients)
	}
	must(s.SetClientDryRun(ctx, "z1", "c1", wire.DryRun{Enabled: false}, aud("client.dry_run")), "SetClientDryRun")
	must(s.SetClientTrust(ctx, "z1", "c1", 0.5), "SetClientTrust")
	must(s.TouchClient(ctx, "z1", "c1", now), "TouchClient")
	if cleared, err := s.ClearPrevCertSerial(ctx, "z1", "c1", h32("serial-c1")); err != nil || cleared {
		t.Fatalf("ClearPrevCertSerial = %v, %v; want false, nil (no previous serial)", cleared, err)
	}

	must(s.Revoke(ctx, Revocation{Kind: RevokeKeyID, Value: h32("kid-x"), Reason: "test", RevokedAtMs: now}), "Revoke")
	revs, err := s.Revocations(ctx)
	must(err, "Revocations")
	if len(revs) != 1 {
		t.Fatalf("Revocations: %d, want 1", len(revs))
	}

	ds, err := s.PutDecisions(ctx, "z1", []wire.Decision{dec(1, "192.0.2.7/32", wire.Block, now+1_000_000)}, nil)
	must(err, "PutDecisions")
	if len(ds) != 1 || ds[0].Version == 0 {
		t.Fatalf("PutDecisions = %+v", ds)
	}

	// Access accounts, tokens and keys.
	// The identity and the OIDC subject of an account are each set once, by SetAccessIdentity and SetAccessOIDC.
	acc := AccessAccount{ID: "acc1", Masked: "u***", Status: AccessActive, Trust: 1, CreatedAtMs: now, UpdatedAtMs: now}
	must(s.CreateAccessAccount(ctx, acc, false, aud("access.create")), "CreateAccessAccount")
	if got, err := s.AccessAccount(ctx, "acc1"); err != nil || got.ID != "acc1" {
		t.Fatalf("AccessAccount = %+v, %v", got, err)
	}
	must(s.SetAccessIdentity(ctx, "acc1", h32("id-1"), "u***", h32("sealed-id"), now, aud("access.identity")), "SetAccessIdentity")
	if got, err := s.AccessAccountByIdentity(ctx, h32("id-1")); err != nil || got.ID != "acc1" {
		t.Fatalf("AccessAccountByIdentity = %+v, %v", got, err)
	}
	must(s.SetAccessOIDC(ctx, "acc1", h32("oidc-1"), now, aud("access.oidc")), "SetAccessOIDC")
	if got, err := s.AccessAccountByOIDC(ctx, h32("oidc-1")); err != nil || got.ID != "acc1" {
		t.Fatalf("AccessAccountByOIDC = %+v, %v", got, err)
	}
	must(s.SetAccessTrust(ctx, "acc1", 0.7), "SetAccessTrust")
	must(s.SetAccessContact(ctx, "acc1", h32("sealed-contact")), "SetAccessContact")
	if got, err := s.AccessContact(ctx, "acc1"); err != nil || !bytes.Equal(got, h32("sealed-contact")) {
		t.Fatalf("AccessContact = %q, %v", got, err)
	}

	tok1, tok2 := h32("token-1"), h32("token-2")
	must(s.CreateAccessToken(ctx, tok1, "acc1", now+1_000_000, 3, now, aud("access.token")), "CreateAccessToken")
	if got, err := s.AccessTokenAccount(ctx, tok1, now); err != nil || got != "acc1" {
		t.Fatalf("AccessTokenAccount = %q, %v", got, err)
	}
	kid, s1, s2, s3 := h32("key-1"), h32("cert-1"), h32("cert-2"), h32("cert-3")
	key := AccessKey{KeyID: kid, AccountID: "acc1", PublicKey: h32("pk-1"), CertSerial: s1,
		RegisteredMs: now, GraceUntilMs: now + 1_000_000}
	must(s.RedeemAccessToken(ctx, tok1, key, now, 5, aud("access.redeem")), "RedeemAccessToken")
	if got, err := s.AccessKey(ctx, kid); err != nil || got.AccountID != "acc1" {
		t.Fatalf("AccessKey = %+v, %v", got, err)
	}
	if got, err := s.AccessKeyByCertSerial(ctx, s1); err != nil || !bytes.Equal(got.KeyID, kid) {
		t.Fatalf("AccessKeyByCertSerial = %+v, %v", got, err)
	}
	must(s.RenewAccessKeyCert(ctx, kid, s1, s2, now+1, 0, aud("access.renew")), "RenewAccessKeyCert")
	if got, err := s.AccessKeyByPrevCertSerial(ctx, s1, now); err != nil || !bytes.Equal(got.KeyID, kid) {
		t.Fatalf("AccessKeyByPrevCertSerial = %+v, %v", got, err)
	}
	must(s.RetryAccessKeyCert(ctx, kid, s1, s3, now, 3, aud("access.retry")), "RetryAccessKeyCert")
	if got, err := s.AccessKeyByCertSerial(ctx, s3); err != nil || !bytes.Equal(got.KeyID, kid) {
		t.Fatalf("AccessKeyByCertSerial after retry = %+v, %v", got, err)
	}
	keys, err := s.AccessKeys(ctx, "acc1")
	must(err, "AccessKeys")
	if len(keys) != 1 {
		t.Fatalf("AccessKeys: %d, want 1", len(keys))
	}
	must(s.RevokeAccessKey(ctx, kid, now, aud("access.key_revoke")), "RevokeAccessKey")

	tok3 := h32("token-3")
	must(s.CreateAccessToken(ctx, tok2, "acc1", now+1_000_000, 3, now, aud("access.token")), "CreateAccessToken 2")
	if n, err := s.InvalidateAccessTokens(ctx, "acc1", now, aud("access.invalidate")); err != nil || n != 1 {
		t.Fatalf("InvalidateAccessTokens = %d, %v; want 1", n, err)
	}
	must(s.CreateAccessToken(ctx, tok3, "acc1", now+1_000_000, 3, now, aud("access.token")), "CreateAccessToken 3")

	must(s.AddAccessEvent(ctx, "acc1", "login", "system", now), "AddAccessEvent")
	if evs, err := s.AccessEvents(ctx, "acc1", 10); err != nil || len(evs) == 0 {
		t.Fatalf("AccessEvents = %+v, %v", evs, err)
	}
	must(s.RecordAccessOutcomes(ctx, "acc1", map[string]int{"applied": 2, "rejected": 1}, now), "RecordAccessOutcomes")
	must(s.AddAccessDecision(ctx, "acc1", now), "AddAccessDecision")
	if st, err := s.AccessStatsOf(ctx, "acc1"); err != nil || st.Accepted != 2 || st.Decisions != 1 || st.Rejected["rejected"] != 1 {
		t.Fatalf("AccessStatsOf = %+v, %v", st, err)
	}

	// Bans and cooldowns.
	banID := h32("id-ban")
	acc2 := AccessAccount{ID: "acc2", IdentityHash: h32("id-a2"), Masked: "x***", Status: AccessActive, Trust: 1,
		CreatedAtMs: now, UpdatedAtMs: now}
	must(s.CreateAccessAccount(ctx, acc2, false, aud("access.create")), "CreateAccessAccount a2")
	must(s.RemoveAccessAccount(ctx, "acc2", &AccessBan{IdentityHash: banID, ExpiresMs: now + 1_000_000}, now, aud("access.remove")),
		"RemoveAccessAccount")
	if banned, err := s.AccessBanned(ctx, banID, nil, now); err != nil || !banned {
		t.Fatalf("AccessBanned = %v, %v; want true", banned, err)
	}
	must(s.RemoveAccessBan(ctx, banID, aud("access.unban")), "RemoveAccessBan")
	if banned, err := s.AccessBanned(ctx, banID, nil, now); err != nil || banned {
		t.Fatalf("AccessBanned after lift = %v, %v; want false", banned, err)
	}
	cool := h32("cool-1")
	must(s.PutAccessCooldown(ctx, cool, now, now+1_000), "PutAccessCooldown")
	if active, err := s.AccessCooldownActive(ctx, cool, now); err != nil || !active {
		t.Fatalf("AccessCooldownActive = %v, %v; want true", active, err)
	}

	acc3 := AccessAccount{ID: "acc3", Masked: "y***", Status: AccessActive, Trust: 1, CreatedAtMs: now, UpdatedAtMs: now}
	must(s.CreateAccessAccount(ctx, acc3, false, aud("access.create")), "CreateAccessAccount acc3")
	must(s.SetAccessStatus(ctx, "acc3", AccessSuspended, now, aud("access.suspend")), "SetAccessStatus")
	if got, err := s.AccessAccount(ctx, "acc3"); err != nil || got.Status != AccessSuspended {
		t.Fatalf("AccessAccount after suspend = %+v, %v", got, err)
	}

	// Access votes.
	vote := AccessVoteRecord{DecisionID: h32("vote-1")[:16], Target: "10.0.0.0/8", ExpiresMs: now + 1_000_000,
		Votes: json.RawMessage(`[]`)}
	must(s.PutAccessVotes(ctx, vote), "PutAccessVotes")
	if vs, err := s.AccessVoteRecords(ctx, now); err != nil || len(vs) != 1 {
		t.Fatalf("AccessVoteRecords = %d, %v; want 1", len(vs), err)
	}
	if vs, err := s.AccessVoteRecordsFor(ctx, "10.0.0.0/8", now); err != nil || len(vs) != 1 {
		t.Fatalf("AccessVoteRecordsFor = %d, %v; want 1", len(vs), err)
	}
	must(s.DeleteAccessVotes(ctx, h32("vote-1")[:16]), "DeleteAccessVotes")
	if _, err := s.PruneAccess(ctx, now+2_000_000); err != nil {
		t.Fatalf("PruneAccess: %v", err)
	}

	// Users, sessions and API tokens.
	must(s.CreateUser(ctx, User{Name: "admin1", PasswordHash: "h", Role: RoleAdmin, Scope: "master",
		TOTPSecret: h32("s"), CreatedMs: now}), "CreateUser")
	if u, err := s.User(ctx, "admin1"); err != nil || u.Role != RoleAdmin {
		t.Fatalf("User = %+v, %v", u, err)
	}
	if us, err := s.Users(ctx); err != nil || len(us) != 1 {
		t.Fatalf("Users = %d, %v; want 1", len(us), err)
	}
	must(s.ReplaceUserTOTP(ctx, "admin1", h32("sealed-totp")), "ReplaceUserTOTP")
	if ok, err := s.ConsumeTOTPStep(ctx, "admin1", 5); err != nil || !ok {
		t.Fatalf("ConsumeTOTPStep = %v, %v; want true", ok, err)
	}
	if ok, err := s.ConsumeTOTPStep(ctx, "admin1", 5); err != nil || ok {
		t.Fatalf("ConsumeTOTPStep repeated = %v, %v; want false", ok, err)
	}
	must(s.RecordLogin(ctx, "admin1", now), "RecordLogin")
	var sh [32]byte
	sh[0] = 7
	must(s.CreateSession(ctx, Session{Hash: sh, UserName: "admin1", CSRFToken: "csrf", IP: "127.0.0.1",
		UserAgent: "ua", CreatedMs: now, LastSeenMs: now, ExpiresMs: now + 1_000_000}), "CreateSession")
	must(s.TouchSession(ctx, sh, now+1), "TouchSession")
	if ok, err := s.DeleteSession(ctx, sh); err != nil || !ok {
		t.Fatalf("DeleteSession = %v, %v; want true", ok, err)
	}
	if n, err := s.PruneSessions(ctx, now, now); err != nil || n != 0 {
		t.Fatalf("PruneSessions = %d, %v; want 0", n, err)
	}
	var th [32]byte
	th[0] = 3
	must(s.CreateAPIToken(ctx, APIToken{ID: "api-token-1", Name: "ci", Scope: "read-only", Hash: th, Role: RoleViewer,
		ExpiresMs: now + 1_000_000, CreatedMs: now}), "CreateAPIToken")
	if at, err := s.APIToken(ctx, "api-token-1"); err != nil || at.Name != "ci" {
		t.Fatalf("APIToken = %+v, %v", at, err)
	}
	if ats, err := s.APITokens(ctx); err != nil || len(ats) != 1 {
		t.Fatalf("APITokens = %d, %v; want 1", len(ats), err)
	}
	must(s.TouchAPIToken(ctx, "api-token-1", now), "TouchAPIToken")
	if ok, err := s.RevokeAPIToken(ctx, "api-token-1", now); err != nil || !ok {
		t.Fatalf("RevokeAPIToken = %v, %v; want true", ok, err)
	}

	// State, allowlists and the zone version.
	must(s.SetState(ctx, "tmp", "v"), "SetState")
	must(s.DeleteState(ctx, "tmp"), "DeleteState")
	if _, err := s.State(ctx, "tmp"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("State after delete: %v, want ErrNotFound", err)
	}
	must(s.SetAllowlist(ctx, "scope1", []string{"192.0.2.0/24"}, now, "admin1", []string{"z1"}, aud("allow.set")),
		"SetAllowlist")
	if al, err := s.Allowlists(ctx); err != nil || len(al["scope1"]) != 1 {
		t.Fatalf("Allowlists = %v, %v", al, err)
	}
	must(s.SetStatesAndBump(ctx, map[string]string{"k2": "v2"}, []string{"z1"}, nil), "SetStatesAndBump")

	// Peers and federation state.
	p2 := testPeer("m2")
	must(s.PutPeer(ctx, p2, aud("peer.add")), "PutPeer")
	if ps, err := s.Peers(ctx); err != nil || len(ps) != 1 {
		t.Fatalf("Peers = %d, %v; want 1", len(ps), err)
	}
	must(s.SetPeerOutResync(ctx, "m2", []byte("{}"), true), "SetPeerOutResync")
	must(s.SetPeerInResync(ctx, "m2", []byte("{}"), false), "SetPeerInResync")
	must(s.SetPeerConfirmedAddrs(ctx, "m2", []byte(`["192.0.2.1:7443"]`)), "SetPeerConfirmedAddrs")
	if adopted, observed, err := s.PeerDecisionCounts(ctx, "m2"); err != nil || adopted != 0 || observed != 0 {
		t.Fatalf("PeerDecisionCounts = %d, %d, %v; want 0, 0", adopted, observed, err)
	}
	must(s.DropPeerVotes(ctx, "m2", false), "DropPeerVotes")
	if n, err := s.CommunityOperatorCreatedSince(ctx, "op-m2", 0); err != nil || n < 0 {
		t.Fatalf("CommunityOperatorCreatedSince = %d, %v", n, err)
	}
	if _, err := s.CommunityUsage(ctx, 0, now); err != nil {
		t.Fatalf("CommunityUsage: %v", err)
	}

	// Downstream entries.
	id, err := s.AppendDownstream(ctx, json.RawMessage(`{"x":1}`), now)
	must(err, "AppendDownstream")
	if down, err := s.Downstream(ctx, 0, 10); err != nil || len(down) != 1 || down[0].ID != id {
		t.Fatalf("Downstream = %+v, %v; want one entry %d", down, err, id)
	}
	if _, err := s.PruneSeenBatches(ctx, now); err != nil {
		t.Fatalf("PruneSeenBatches: %v", err)
	}
}

// Two upserts that add to a counter of an existing row: PostgreSQL refuses an unqualified column on the right
// of SET when the name is in both rows, so the second call of each must work on both databases.
func TestAccessCountersAccumulateOnBothDatabases(t *testing.T) {
	backends := map[string]func(t *testing.T) Store{
		"sqlite": func(t *testing.T) Store {
			s, err := Open(context.Background(), tempDB(t))
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		},
		"postgres": func(t *testing.T) Store {
			return openTestPostgres(t, requirePostgres(t))
		},
	}
	for name, open := range backends {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s := open(t)
			acc := AccessAccount{ID: "acc1", IdentityHash: h32("id-1"), Masked: "u***", Status: AccessActive,
				Trust: 1, CreatedAtMs: now, UpdatedAtMs: now}
			if err := s.CreateAccessAccount(ctx, acc, false, AuditEvent{AtMs: now, Actor: "t", Action: "a",
				Target: "acc1", Details: json.RawMessage("{}")}); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				if err := s.RecordAccessOutcomes(ctx, "acc1", map[string]int{"applied": 1, "rejected": 2}, now+int64(i)); err != nil {
					t.Fatalf("RecordAccessOutcomes %d: %v", i, err)
				}
				if err := s.AddAccessDecision(ctx, "acc1", now); err != nil {
					t.Fatalf("AddAccessDecision %d: %v", i, err)
				}
			}
			st, err := s.AccessStatsOf(ctx, "acc1")
			if err != nil {
				t.Fatal(err)
			}
			if st.Accepted != 2 || st.Decisions != 2 || st.Rejected["rejected"] != 4 || st.LastAcceptedMs != now+1 {
				t.Fatalf("AccessStatsOf = %+v; want accepted 2, decisions 2, rejected 4, last accepted now+1", st)
			}
		})
	}
}

// h32 returns a 32-byte value for a test: access hashes must have that length.
func h32(name string) []byte {
	b := make([]byte, 32)
	copy(b, name)
	return b
}
