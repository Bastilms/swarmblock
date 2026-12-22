package master

import (
	"errors"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A refused small change clears the pending list of its service: a list shown earlier can no longer be confirmed.
func TestRefusedSmallChangeMakesPendingListUnconfirmable(t *testing.T) {
	e, fake := knownEnv(t, globalSvc())
	// The confirmed list is at the signed limit: one more entry is a small change that cannot be adopted.
	fake.bodies[urlGlobal] = listOf(0, wire.MaxAllowlist)
	mustRefresh(t, e)
	if err := e.m.ConfirmKnownServices(e.ctx, admin(), "cdn", e.m.KnownServices()[0].Pending.Hash); err != nil {
		t.Fatal(err)
	}
	// A large change waits for the operator as a pending list.
	fake.bodies[urlGlobal] = listOf(wire.MaxAllowlist, wire.MaxAllowlist)
	mustRefresh(t, e)
	old := e.m.KnownServices()[0].Pending
	if old == nil {
		t.Fatal("large change not pending")
	}
	// One entry more against the confirmed list: refused, because the signed allowlist would exceed its limit.
	fake.bodies[urlGlobal] = listOf(0, wire.MaxAllowlist+1)
	mustRefresh(t, e)
	ks := e.m.KnownServices()[0]
	if ks.Pending != nil || ks.LastError == "" || ks.Entries != wire.MaxAllowlist {
		t.Fatalf("after the refused change: %+v", ks)
	}
	if err := e.m.ConfirmKnownServices(e.ctx, admin(), "cdn", old.Hash); !errors.Is(err, ErrConflict) {
		t.Fatalf("confirming the older pending list: %v, want conflict", err)
	}
}
