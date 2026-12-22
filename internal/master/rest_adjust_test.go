package master

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A failed adjustment is retried once its backoff has passed, and the retry succeeds when the store works again.
func TestFailedAdjustmentIsRetriedAndSucceeds(t *testing.T) {
	e := newEnv(t)
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", netip.MustParsePrefix("93.184.100.0/24"), "r", time.Hour,
		false); err != nil {
		t.Fatal(err)
	}
	c := e.enrollPending("z1", store.KindClient)
	addr := netip.MustParseAddr("93.184.100.10")
	if err := e.m.st.SetClientLastAddr(e.ctx, "z1", c.id, addr.String()); err != nil {
		t.Fatal(err)
	}
	good := e.m.st
	e.m.st = failReplace{good}
	if _, err := e.m.ApproveClient(e.ctx, operator(), "z1", c.id, &addr, nil); !errors.Is(err, ErrAdjustFailed) {
		t.Fatalf("approval with a failing store: %v, want ErrAdjustFailed", err)
	}
	// Still within the backoff: nothing is tried.
	if err := e.m.retryDue(e.ctx); err != nil {
		t.Fatalf("early retry: %v", err)
	}
	e.m.st = good
	e.clock.Add(10 * time.Minute)
	if err := e.m.retryDue(e.ctx); err != nil {
		t.Fatalf("retry after the backoff: %v", err)
	}
	blocks, err := e.m.activeBlocks(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) == 0 {
		t.Fatal("the block vanished instead of being cut")
	}
	for _, d := range blocks {
		if d.Target.Contains(addr) {
			t.Fatalf("block %v still covers the confirmed address after the retry", d.Target)
		}
	}
	e.m.mu.Lock()
	_, pending := e.m.retry["z1"]
	e.m.mu.Unlock()
	if pending {
		t.Fatal("retry still scheduled after success")
	}
}

// At start an existing block is adjusted only against confirmed addresses: a last-seen address that is not confirmed
// protects nothing.
func TestStartupAdjustsOnlyAgainstConfirmedAddresses(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	confirmed := netip.MustParseAddr("93.184.100.10")
	unconfirmed := "93.184.200.20"
	for _, p := range []string{"93.184.100.0/24", "93.184.200.0/24"} {
		if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", netip.MustParsePrefix(p), "r", time.Hour, false); err != nil {
			t.Fatal(err)
		}
	}
	// The state after a restart: the confirmed address is the one in the store, the last seen one is not confirmed.
	audit := e.m.audit("test", "client.address_confirmed", "z1/"+c.id, nil)
	conf := confirmed.String()
	if err := e.m.st.UpdateClient(e.ctx, "z1", c.id, store.ClientChange{ConfirmedAddr: &conf}, *audit); err != nil {
		t.Fatal(err)
	}
	if err := e.m.st.SetClientLastAddr(e.ctx, "z1", c.id, unconfirmed); err != nil {
		t.Fatal(err)
	}
	if err := e.m.loadState(e.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.runAdjust(e.ctx, "z1", "startup"); err != nil {
		t.Fatal(err)
	}
	blocks, err := e.m.activeBlocks(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	var kept bool
	for _, d := range blocks {
		if d.Target.Contains(confirmed) {
			t.Fatalf("block %v covers the confirmed address", d.Target)
		}
		kept = kept || d.Target == netip.MustParsePrefix("93.184.200.0/24")
	}
	if !kept {
		t.Fatalf("block over the unconfirmed address changed at start: %v", targetsOf(blocks))
	}
}

// targetsOf lists the targets of block decisions, for messages.
func targetsOf(ds []wire.Decision) []netip.Prefix {
	var out []netip.Prefix
	for _, d := range ds {
		out = append(out, d.Target)
	}
	return out
}

// The start reads the own addresses before its first adjustment, so a block over an own address is cut at once.
// Open runs the same two steps in this order; a public address is injected because private interface addresses
// are protected by the built-in set anyway.
func TestStartupProtectsOwnAddressesFromItsFirstAdjustment(t *testing.T) {
	e := newEnv(t)
	own := netip.MustParseAddr("93.184.216.50")
	e.m.readOwn = func() (ownRaw, error, error) {
		return ownRaw{interfaces: []netip.Addr{own}}, nil, nil
	}
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", netip.MustParsePrefix("93.184.216.0/24"), "r", time.Hour,
		false); err != nil {
		t.Fatal(err)
	}
	e.m.readOwnAddrs()
	if _, err := e.m.runAdjust(e.ctx, "", "startup"); err != nil {
		t.Fatal(err)
	}
	blocks, err := e.m.activeBlocks(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) == 0 {
		t.Fatal("block withdrawn instead of cut around the own address")
	}
	for _, d := range blocks {
		if d.Target.Contains(own) {
			t.Fatalf("block %v still covers own address %s", d.Target, own)
		}
	}
}
