package access

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

func TestOneIdentityHasOneNonRemovedAccount(t *testing.T) {
	f := newFixture(t, nil)
	first, err := f.svc.CreateAccount(f.ctx, admin, "dup+x@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.CreateAccount(f.ctx, admin, "dup@example.com", false); !errors.Is(err, store.ErrExists) {
		t.Fatalf("same canonical identity: %v, want ErrExists", err)
	}
	// A suspended account still holds its identity.
	if err := f.svc.Suspend(f.ctx, admin, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.CreateAccount(f.ctx, admin, "dup@example.com", false); !errors.Is(err, store.ErrExists) {
		t.Fatalf("suspended holder: %v, want ErrExists", err)
	}
	// Parallel creation: exactly one wins.
	var mu sync.Mutex
	won := 0
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := f.svc.CreateAccount(f.ctx, admin, "race@example.com", false); err == nil {
				mu.Lock()
				won++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if won != 1 {
		t.Fatalf("parallel creations won: %d, want 1", won)
	}
	// Removed without a ban: the identity is free again.
	if err := f.svc.Remove(f.ctx, admin, first.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.CreateAccount(f.ctx, admin, "dup@example.com", false); err != nil {
		t.Fatalf("identity after removal: %v", err)
	}
}

func TestBanCheckAndCreationAreAtomic(t *testing.T) {
	f := newFixture(t, nil)
	evil, err := f.svc.CreateAccount(f.ctx, admin, "evil@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Remove(f.ctx, admin, evil.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.CreateAccount(f.ctx, admin, "evil@example.com", false); !errors.Is(err, store.ErrBanned) {
		t.Fatalf("banned identity without override: %v, want ErrBanned", err)
	}
	if _, err := f.svc.CreateAccount(f.ctx, admin, "evil@example.com", true); err != nil {
		t.Fatalf("banned identity with override: %v", err)
	}
}

func TestUnbanFreesTheAddressAndEverySubjectAndIsAudited(t *testing.T) {
	f := newFixture(t, nil)
	subj1 := []byte(strings.Repeat("\x01", 32))
	subj2 := []byte(strings.Repeat("\x02", 32))
	first, err := f.svc.CreateAccount(f.ctx, admin, "mallory@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.BindOIDC(f.ctx, admin, first.ID, subj1); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Remove(f.ctx, admin, first.ID, true); err != nil {
		t.Fatal(err)
	}
	// A second OIDC account of the same address, with another subject, is banned under the same entry.
	second, err := f.svc.CreateAccount(f.ctx, admin, "mallory@example.com", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.BindOIDC(f.ctx, admin, second.ID, subj2); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Remove(f.ctx, admin, second.ID, true); err != nil {
		t.Fatal(err)
	}
	identity := f.svc.IdentityHash("mallory@example.com")
	now := f.now.UnixMilli()
	for _, s := range [][]byte{subj1, subj2} {
		if banned, _ := f.st.AccessBanned(f.ctx, nil, s, now); !banned {
			t.Fatal("subject of a removed account is not banned")
		}
	}

	if err := f.svc.Unban(f.ctx, admin, "Mallory+spam@Example.com"); err != nil {
		t.Fatal(err)
	}
	if banned, _ := f.st.AccessBanned(f.ctx, identity, nil, now); banned {
		t.Fatal("address still banned")
	}
	for _, s := range [][]byte{subj1, subj2} {
		if banned, _ := f.st.AccessBanned(f.ctx, nil, s, now); banned {
			t.Fatal("subject still banned after the unban")
		}
	}
	if _, err := f.svc.CreateAccount(f.ctx, admin, "mallory@example.com", false); err != nil {
		t.Fatalf("address after the unban: %v", err)
	}
	if err := f.svc.Unban(f.ctx, admin, "mallory@example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second unban: %v, want ErrNotFound", err)
	}
	events, err := f.st.AuditEvents(f.ctx, store.AuditFilter{Action: "access.ban_removed"}, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("ban_removed events: %d, want 1", len(events))
	}
	if s := string(events[0].Details) + events[0].Target; strings.Contains(s, "mallory") || strings.Contains(s, "example.com") {
		t.Fatalf("audit carries the address: %s", s)
	}
}

func TestIdentityHashDiffersPerKeystore(t *testing.T) {
	ctx := context.Background()
	a, err := LoadKeys(ctx, memKeys{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadKeys(ctx, memKeys{})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.IdentityHash("alice@example.com"), b.IdentityHash("alice@example.com")) {
		t.Fatal("two keystores give the same identity hash for one address")
	}
	if !bytes.Equal(a.IdentityHash("alice@example.com"), a.IdentityHash("alice@example.com")) {
		t.Fatal("identity hash is not stable within a keystore")
	}
}

func TestAdminKeyRevocationEndsTheSessions(t *testing.T) {
	f := newFixture(t, nil)
	var ended []string
	f.svc.SetHooks(Hooks{EndSessions: func(id string) { ended = append(ended, id) }})
	acc, a := f.enroll("alice@example.com")
	f.addKey(t, a) // another key stays live, so only the administrator's revocation ends the sessions
	if err := f.svc.RevokeKey(f.ctx, admin, acc.ID, keyIDOf(t, a)); err != nil {
		t.Fatal(err)
	}
	if len(ended) != 1 || ended[0] != acc.ID {
		t.Fatalf("admin revocation sessions ended: %v, want [%s]", ended, acc.ID)
	}
}

func TestOwnerKeyRevocationKeepsTheSessions(t *testing.T) {
	f := newFixture(t, nil)
	var ended []string
	f.svc.SetHooks(Hooks{EndSessions: func(id string) { ended = append(ended, id) }})
	acc, a := f.enroll("alice@example.com")
	f.addKey(t, a)
	if err := f.svc.RevokeKey(f.ctx, Actor{Name: "owner:" + acc.ID, Kind: "owner"}, acc.ID, keyIDOf(t, a)); err != nil {
		t.Fatal(err)
	}
	if len(ended) != 0 {
		t.Fatalf("owner revocation ended sessions: %v", ended)
	}
}
