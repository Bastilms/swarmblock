package access

import (
	"encoding/json"
	"errors"
	"net/netip"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

func TestAccountPagesFollowIDOrderAndCarryNoHashes(t *testing.T) {
	f := newFixture(t, nil)
	for _, login := range []string{"a@example.com", "b@example.org", "c@example.net"} {
		if _, err := f.svc.CreateAccount(f.ctx, admin, login, false); err != nil {
			t.Fatal(err)
		}
	}
	first, err := f.svc.AccountPage(f.ctx, "", 2)
	if err != nil || len(first) != 2 {
		t.Fatalf("first page: %v %d", err, len(first))
	}
	rest, err := f.svc.AccountPage(f.ctx, first[1].ID, 2)
	if err != nil || len(rest) != 1 || rest[0].ID <= first[1].ID {
		t.Fatalf("second page: %v %+v", err, rest)
	}
	if first[0].Masked == "" || first[0].Status != store.AccessActive {
		t.Fatalf("view incomplete: %+v", first[0])
	}
	if _, err := f.svc.AccountPage(f.ctx, "", 0); !errors.Is(err, ErrInput) {
		t.Fatalf("zero page size: %v", err)
	}
	if _, err := f.svc.AccountPage(f.ctx, "", maxPage+1); !errors.Is(err, ErrInput) {
		t.Fatalf("oversized page: %v", err)
	}
}

func TestAccountStatsCountAcceptedRejectedAndDecisions(t *testing.T) {
	f := newFixture(t, nil)
	alice, a := f.enroll("alice@example.com")
	if _, err := f.svc.AccountStats(f.ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stats of a missing account: %v", err)
	}
	m, _ := f.svc.Authorize(f.ctx, alice.ID, keyIDOf(t, a))
	out, err := f.svc.Receive(f.ctx, m, netip.MustParseAddr("192.0.2.10"), wire.PeerBatch{Messages: []wire.PeerMessage{
		report(t, a, newID32(61), "203.0.113.70/32", f.now),
		{Revocation: &wire.Signed{KeyID: "x"}}, // not accepted from a small master
	}})
	if err != nil {
		t.Fatal(err)
	}
	if out[OutcomeApplied] != 1 || out["not_accepted"] != 1 {
		t.Fatalf("outcomes %v", out)
	}
	st, err := f.svc.AccountStats(f.ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st.Accepted != 1 || st.Decisions != 1 || st.LastAcceptedMs != f.now.UnixMilli() || st.Rejected["not_accepted"] != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestRemovalWithBanTakesTheIdentityGivenWhenNoneIsStored(t *testing.T) {
	f := newFixture(t, nil)
	// An account without a stored identity hash (its login was never stored).
	id := "acc-nohash"
	if err := f.st.CreateAccessAccount(f.ctx, store.AccessAccount{ID: id, Status: store.AccessActive,
		CreatedAtMs: f.now.UnixMilli()}, false, store.AuditEvent{AtMs: f.now.UnixMilli(), Actor: "test", Action: "x", Target: id, Details: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Remove(f.ctx, admin, id, true); !errors.Is(err, ErrInput) {
		t.Fatalf("ban without identity: %v, want input error", err)
	}
	if err := f.svc.RemoveWithIdentity(f.ctx, admin, id, "not-an-address", true); !errors.Is(err, ErrInput) {
		t.Fatalf("malformed identity: %v", err)
	}
	if err := f.svc.RemoveWithIdentity(f.ctx, admin, id, "Carol@Example.com", true); err != nil {
		t.Fatalf("removal with identity: %v", err)
	}
	p, _ := ParseEmail("carol@example.com", f.svc.Rules())
	if banned, _ := f.st.AccessBanned(f.ctx, f.svc.IdentityHash(p.Canonical), nil, f.now.UnixMilli()); !banned {
		t.Fatal("given identity not banned")
	}
}

func TestAuditEventsCarryTheActorsFields(t *testing.T) {
	f := newFixture(t, nil)
	ev := f.svc.auditBy(Actor{Name: "admin:ops", Kind: "admin", Role: store.Role("admin"), Auth: "api_token",
		Scope: "zone-a", Source: "192.0.2.9"}, "access.account_suspended", "acc", map[string]any{"x": 1})
	var d map[string]any
	if err := json.Unmarshal(ev.Details, &d); err != nil {
		t.Fatal(err)
	}
	if ev.Actor != "admin:ops" || d["actor_role"] != "admin" || d["auth"] != "api_token" || d["scope"] != "zone-a" ||
		d["source"] != "192.0.2.9" || d["x"] != float64(1) {
		t.Fatalf("event %+v details %v", ev, d)
	}
}
