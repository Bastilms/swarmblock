package master

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// A removed client keeps no trust, lockout or penalty record in the ledger: an enrollment with the same key starts
// with the initial trust, and its confirmations are not locked by the old penalty.
func TestRemovedClientStartsAgainWithInitialTrust(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	z, err := e.m.zone(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	now := e.m.Now() / 1000
	z.mu.Lock()
	z.ledger.SetTrust(c.id, z.policy.MaxTrust, now)
	z.ledger.Penalize(c.id, scoring.FalsePositive, now)
	z.mu.Unlock()
	if err := e.m.RemoveClient(e.ctx, admin(), "z1", c.id); err != nil {
		t.Fatal(err)
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	initial := z.policy.Trust.InitialTrust
	if got := z.ledger.Trust(c.id); got != initial {
		t.Fatalf("trust after removal = %v, want initial %v", got, initial)
	}
	if _, _, ok := z.ledger.LastPenalty(c.id); ok {
		t.Fatal("penalty record of the removed client survived")
	}
	other := scoring.ClientInfo{ID: "other", Subnet: netip.MustParsePrefix("198.51.100.0/24"), Operator: "op"}
	self := scoring.ClientInfo{ID: c.id, Subnet: netip.MustParsePrefix("203.0.113.0/24"), Operator: "op"}
	if _, o := z.ledger.Confirm(self, other, now); o != scoring.Gained {
		t.Fatalf("confirmation of the removed client = %v, want Gained (no lockout)", o)
	}
}

// failTrustOnce refuses the first trust write-back, as a store that is briefly down would.
type failTrustOnce struct {
	store.Store
	fails int
}

func (f *failTrustOnce) SetClientTrust(ctx context.Context, zone, id string, trust float64) error {
	if f.fails > 0 {
		f.fails--
		return errors.New("store down")
	}
	return f.Store.SetClientTrust(ctx, zone, id, trust)
}

// A trust change whose write-back failed stays dirty and is written by the next flush.
func TestTrustIsWrittenAgainAfterStoreError(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	z, err := e.m.zone(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	z.mu.Lock()
	z.ledger.SetTrust(c.id, 0.5, e.m.Now()/1000)
	z.dirty[c.id] = true
	z.mu.Unlock()
	e.m.st = &failTrustOnce{Store: e.m.st, fails: 1}
	if err := e.m.flushTrust(e.ctx); err == nil {
		t.Fatal("flush with a failing store returned no error")
	}
	z.mu.Lock()
	dirty := z.dirty[c.id]
	z.mu.Unlock()
	if !dirty {
		t.Fatal("failed write-back cleared the dirty mark")
	}
	if err := e.m.flushTrust(e.ctx); err != nil {
		t.Fatal(err)
	}
	got, err := e.m.Client(e.ctx, "z1", c.id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Trust != 0.5 {
		t.Fatalf("stored trust = %v, want 0.5", got.Trust)
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.dirty[c.id] {
		t.Fatal("trust still dirty after the write")
	}
}
