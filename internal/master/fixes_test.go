package master

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Unsuspend returns the client to pending: it needs a new approval, its addresses are forgotten, its trust stays.
func TestUnsuspendReturnsClientToPending(t *testing.T) {
	e := newEnv(t)
	c := e.enrollPending("z1", store.KindClient)
	trust := 0.5
	if _, err := e.m.ApproveClient(e.ctx, operator(), "z1", c.id, nil, &trust); err != nil {
		t.Fatal(err)
	}
	if err := e.m.SuspendClient(e.ctx, operator(), "z1", c.id); err != nil {
		t.Fatal(err)
	}
	if err := e.m.UnsuspendClient(e.ctx, operator(), "z1", c.id); err != nil {
		t.Fatal(err)
	}
	got, err := e.m.Client(e.ctx, "z1", c.id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != store.StatusPending || got.LastAddr != "" || got.ConfirmedAddr != "" || got.Trust != 0.5 {
		t.Fatalf("after unsuspend: status %s last %q confirmed %q trust %v", got.Status, got.LastAddr, got.ConfirmedAddr, got.Trust)
	}
	if len(got.PublicKey) == 0 {
		t.Fatal("key lost")
	}
}

// Approval confirms the address the master saw; an expected address that differs is refused and changes nothing.
func TestApproveConfirmsSeenAddressAndChecksExpected(t *testing.T) {
	e := newEnv(t)
	c := e.enrollPending("z1", store.KindClient)
	seen := netip.MustParseAddr("127.0.0.1")
	other := netip.MustParseAddr("127.0.0.9")
	if _, err := e.m.ApproveClient(e.ctx, operator(), "z1", c.id, &other, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("approve with unseen address: %v, want conflict", err)
	}
	if got, _ := e.m.Client(e.ctx, "z1", c.id); got.Status != store.StatusPending || got.ConfirmedAddr != "" {
		t.Fatalf("refused approval changed the client: %+v", got)
	}
	if _, err := e.m.ApproveClient(e.ctx, operator(), "z1", c.id, &seen, nil); err != nil {
		t.Fatal(err)
	}
	got, _ := e.m.Client(e.ctx, "z1", c.id)
	if got.Status != store.StatusActive || got.ConfirmedAddr != "127.0.0.1" {
		t.Fatalf("approved client: status %s confirmed %q", got.Status, got.ConfirmedAddr)
	}
}

// Without an expected address the approval confirms the seen address; without a seen one nothing is confirmed.
func TestApproveWithoutExpectedConfirmsWhatWasSeen(t *testing.T) {
	e := newEnv(t)
	c := e.enrollPending("z1", store.KindClient)
	if err := e.m.st.SetClientLastAddr(e.ctx, "z1", c.id, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.ApproveClient(e.ctx, operator(), "z1", c.id, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.m.Client(e.ctx, "z1", c.id); got.ConfirmedAddr != "" || got.Status != store.StatusActive {
		t.Fatalf("no seen address: confirmed %q status %s", got.ConfirmedAddr, got.Status)
	}
}

// A failed block adjustment is reported with the counts; the approval itself stays.
func TestApproveReportsFailedAdjustment(t *testing.T) {
	e := newEnv(t)
	block := netip.MustParsePrefix("93.184.100.0/24")
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", block, "r", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	c := e.enrollPending("z1", store.KindClient)
	addr := netip.MustParseAddr("93.184.100.10")
	if err := e.m.st.SetClientLastAddr(e.ctx, "z1", c.id, addr.String()); err != nil {
		t.Fatal(err)
	}
	e.m.st = failReplace{e.m.st}
	res, err := e.m.ApproveClient(e.ctx, operator(), "z1", c.id, &addr, nil)
	if !errors.Is(err, ErrAdjustFailed) || res.Failed != 1 {
		t.Fatalf("result %+v, err %v; want one failed zone and ErrAdjustFailed", res, err)
	}
	if got, _ := e.m.Client(e.ctx, "z1", c.id); got.Status != store.StatusActive {
		t.Fatalf("approval not kept: %s", got.Status)
	}
}

// failReplace refuses to cut blocks, as a failing store would.
type failReplace struct{ store.Store }

func (failReplace) ReplaceDecision(context.Context, string, string, []wire.Decision, int64,
	*store.AuditEvent) (store.Replacement, error) {
	return store.Replacement{}, errors.New("disk full")
}

// The allowlist change bumps the zone version, so streams send the new list at once.
func TestAllowlistChangeBumpsZoneVersion(t *testing.T) {
	e := newEnv(t)
	before, _ := e.m.st.Zone(e.ctx, "z1")
	if _, err := e.m.SetAllowlist(e.ctx, operator(), "z1", []string{"93.184.100.0/24"}, ""); err != nil {
		t.Fatal(err)
	}
	after, _ := e.m.st.Zone(e.ctx, "z1")
	if after.Version <= before.Version {
		t.Fatalf("zone version %d -> %d: no bump", before.Version, after.Version)
	}
	got, err := e.m.wireAllowlist(e.ctx, "z1")
	if err != nil || len(got) != 1 {
		t.Fatalf("wire allowlist = %v, %v", got, err)
	}
}

// A list above the wire limit may be replaced by a smaller one; growing it further is refused.
func TestAllowlistAboveLimitMayShrinkNotGrow(t *testing.T) {
	e := newEnv(t)
	big := func(n int) []string {
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, entry(i))
		}
		return out
	}
	e.m.allowMu.Lock()
	e.m.allow["zone:z1"] = prefixesOf(t, listOf(0, wire.MaxAllowlist+5))
	e.m.allowMu.Unlock()
	if _, err := e.m.SetAllowlist(e.ctx, operator(), "z1", big(wire.MaxAllowlist+1), ""); err != nil {
		t.Fatalf("shrinking above the limit refused: %v", err)
	}
	if _, err := e.m.SetAllowlist(e.ctx, operator(), "z1", big(wire.MaxAllowlist+50), ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("growing above the limit: %v, want invalid", err)
	}
}

// The signed list of a zone includes the global known-service entries; the limit counts them too.
func TestSignedListIncludesKnownServices(t *testing.T) {
	e, fake := knownEnv(t, globalSvc())
	fake.bodies[urlGlobal] = listOf(0, 2)
	mustRefresh(t, e)
	if err := e.m.ConfirmKnownServices(e.ctx, admin(), "cdn", e.m.KnownServices()[0].Pending.Hash); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.SetAllowlist(e.ctx, admin(), globalScope, []string{"93.200.0.0/24"}, ""); err != nil {
		t.Fatal(err)
	}
	got, err := e.m.wireAllowlist(e.ctx, "z1")
	// Global 93.200.0.0/24 and the two known networks; none of them are siblings, so none merge.
	if err != nil || len(got) != 3 {
		t.Fatalf("wire allowlist = %v, %v; want 3 entries", got, err)
	}
}

// Issuing decisions must stay fast with many active blocks: 500 proposals against 30,000 blocks.
func TestIssueDecisionsWithManyBlocksIsBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("bulk setup")
	}
	e := newEnv(t)
	const blocks = 30000
	batch := make([]wire.Decision, 0, 1000)
	now := e.m.Now()
	for i := 0; i < blocks; i++ {
		batch = append(batch, testBlock(i, "93.0", now))
		if len(batch) == 1000 {
			if _, err := e.m.st.PutDecisions(e.ctx, "z1", batch, nil); err != nil {
				t.Fatal(err)
			}
			batch = batch[:0]
		}
	}
	var props []scoring.Proposal
	for i := 0; i < 500; i++ {
		target := netip.AddrFrom4([4]byte{94, byte(i >> 8), byte(i), 7})
		props = append(props, scoring.Proposal{Targets: []netip.Prefix{netip.PrefixFrom(target, 32)}, Score: 5, TTLSecs: 600})
	}
	start := time.Now()
	if err := e.m.issueDecisions(e.ctx, "z1", props, now); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("500 proposals against %d blocks took %v", blocks, d)
	}
}

// testBlock is an active block of one /32 in 93.0.0.0/8 (or the prefix given by base).
func testBlock(i int, base string, now int64) wire.Decision {
	a := netip.AddrFrom4([4]byte{93, byte(i >> 16), byte(i >> 8), byte(i)})
	_ = base
	id := fmt.Sprintf("%032x", i+1)
	return wire.Decision{ID: id, Zone: "z1", Target: netip.PrefixFrom(a, 32), Action: wire.Block,
		Source: wire.Local, CreatedAtMs: now, ExpiresAtMs: now + 3_600_000, Origin: "m1"}
}
