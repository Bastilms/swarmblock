package enforce

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// nets returns the prefixes set in the fake backend, sorted.
func (f *fixture) nets() []string {
	var out []string
	for p := range f.be.entries {
		out = append(out, p.String())
	}
	slices.Sort(out)
	return out
}

// scored is a peer block with the given score.
func (f *fixture) scored(net string, score float64) wire.Decision {
	d := f.block(net, time.Hour)
	d.Score = score
	return d
}

// adminWide is a manual block of a wide prefix, as admin_wide decisions require.
func (f *fixture) adminWide(net string, score float64) wire.Decision {
	d := f.scored(net, score)
	d.AdminWide = true
	d.Source = wire.Manual
	d.AuditID = int64(f.nextID)
	return d
}

func TestWideBlockLimitDropsLowestScore(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.MaxWideBlocks = 1 })
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.adminWide("203.0.0.0/16", 9), f.adminWide("203.1.0.0/16", 1)))
	if !f.be.contains("203.0.1.1") || f.be.contains("203.1.1.1") {
		t.Fatalf("entries = %v, want the higher score set and the lower one dropped", f.nets())
	}
	if n := f.core.Status(f.now).Counters["rejected_wide_blocks"]; n != 1 {
		t.Fatalf("rejected_wide_blocks = %d, want 1", n)
	}
}

func TestHardLimitsEvictLowestScoreAndBudgetRejects(t *testing.T) {
	t.Run("set entries", func(t *testing.T) {
		f := newFixture(t, func(c *Config) { c.MaxSetEntries = 2 })
		f.live()
		f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour,
			f.scored("93.184.216.1/32", 1), f.scored("93.184.216.2/32", 9), f.scored("93.184.216.3/32", 5)))
		if got := f.nets(); !slices.Equal(got, []string{"93.184.216.2/32", "93.184.216.3/32"}) {
			t.Fatalf("entries = %v, want the two highest scores", got)
		}
		// The list receiver applies the size limit when the list arrives and counts it as receiver_evicted.
		c := f.core.Status(f.now).Counters
		if n := c["receiver_evicted"] + c["evicted_set_entries"]; n != 1 {
			t.Fatalf("evictions counted = %d, want 1: %v", n, c)
		}
	})
	t.Run("sub-prefix budget", func(t *testing.T) {
		f := newFixture(t, func(c *Config) { c.MaxParts = 1 }, netip.MustParsePrefix("93.184.216.77/32"))
		f.live()
		f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.scored("93.184.216.0/24", 5)))
		if len(f.be.entries) != 0 {
			t.Fatalf("partly set entries: %v", f.nets())
		}
		if n := f.core.Status(f.now).Counters["rejected_entries"]; n != 1 {
			t.Fatalf("rejected_entries = %d, want 1", n)
		}
	})
}

func TestImmediateTTLIsCapped(t *testing.T) {
	f := newFixture(t, nil) // ImmediateMaxTTL is one hour
	f.live()
	resp := f.core.Handle(context.Background(), ipc.Request{Kind: ipc.KindImmediate, Immediate: &ipc.Immediate{
		IP: netip.MustParseAddr("93.184.216.1"), Scope: ipc.ScopeAddress, Scenario: "sshd", TTLSecs: math.MaxUint32}})
	if resp.Outcome != ipc.Blocked {
		t.Fatalf("immediate block: %+v", resp)
	}
	exp := time.UnixMilli(f.be.entries[netip.MustParsePrefix("93.184.216.1/32")])
	if now := time.Now(); exp.After(now.Add(time.Hour+5*time.Second)) || exp.Before(now.Add(time.Hour-time.Minute)) {
		t.Fatalf("expiry %v, want about one hour from now", exp)
	}
}

func TestDryRunMaxDurationEndsDryRunWithoutExtension(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.LocalDryRun = true; c.DryRunMax = 10 * time.Second })
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.scored("93.184.216.1/32", 5)))
	if len(f.be.entries) != 0 {
		t.Fatalf("dry run set entries: %v", f.nets())
	}
	f.now = f.now.Add(5 * time.Second)
	f.tick()
	if len(f.be.entries) != 0 {
		t.Fatalf("dry run ended after 5 s: %v", f.nets())
	}
	f.now = f.now.Add(6 * time.Second)
	f.tick()
	if got := f.nets(); !slices.Equal(got, []string{"93.184.216.1/32"}) {
		t.Fatalf("entries after the maximum duration = %v", got)
	}
	if st := f.core.Status(f.now); !st.MaxReached || st.DryRun {
		t.Fatalf("status: max_reached=%v dry_run=%v", st.MaxReached, st.DryRun)
	}
	f.now = f.now.Add(10 * time.Second)
	f.tick()
	if len(f.be.entries) != 1 {
		t.Fatalf("dry run came back after its maximum: %v", f.nets())
	}
}

func TestMasterAllowlistRemovalAppliesInDryRun(t *testing.T) {
	f := newFixture(t, nil)
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.scored("93.184.216.1/32", 5), f.scored("93.184.216.2/32", 5)))
	if len(f.be.entries) != 2 {
		t.Fatalf("setup: %v", f.nets())
	}
	f.forward(ipc.MsgControl, f.sign(sign.ContextControl, wire.Control{Zone: "z", Target: "c1", Version: 2,
		ValidUntilMs: f.now.Add(time.Hour).UnixMilli(), MasterTimeMs: f.now.UnixMilli(), Master: wire.DryRun{Enabled: true}}))
	// The master adds 93.184.216.2 to its allowlist while in dry run: that block must be removed anyway.
	l := wire.List{Zone: "z", Version: 2, ValidUntilMs: f.now.Add(time.Hour).UnixMilli(), MasterTimeMs: f.now.UnixMilli(),
		Upserts:   []wire.Decision{f.scored("93.184.216.1/32", 5), f.scored("93.184.216.2/32", 5)},
		Allowlist: []netip.Prefix{netip.MustParsePrefix("93.184.216.2/32")}}
	s := f.sign(sign.ContextList, l)
	if r := f.forward(ipc.MsgSnapshot, s); r.Outcome != ipc.Applied {
		t.Fatalf("snapshot: %+v", r)
	}
	if got := f.nets(); !slices.Equal(got, []string{"93.184.216.1/32"}) {
		t.Fatalf("entries = %v, want the allowlisted block removed", got)
	}
}

func TestLiftedBlockDisappearsWithNewValidList(t *testing.T) {
	dir := t.TempDir()
	f := newFixture(t, func(c *Config) { c.StateFile = filepath.Join(dir, "state.json") })
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(5, 0, time.Hour, f.block("93.184.216.10/32", 10*time.Minute)))
	g := f.restart(dir, nil)
	g.tick()
	if !g.be.contains("93.184.216.10") {
		t.Fatalf("restored block not enforced: %v", g.nets())
	}
	// The master has lifted the block: a new valid list without it removes it.
	if r := g.forward(ipc.MsgSnapshot, g.list(6, 0, time.Hour)); r.Outcome != ipc.Applied {
		t.Fatalf("new list: %+v", r)
	}
	if len(g.be.entries) != 0 {
		t.Fatalf("lifted block still set: %v", g.nets())
	}
	if g.core.Status(g.now).Fallback {
		t.Fatal("fallback still active with a valid list")
	}
}

func TestRestoredBootKeepsNewImmediateBlocksInDryRun(t *testing.T) {
	dir := t.TempDir()
	f := newFixture(t, func(c *Config) { c.StateFile = filepath.Join(dir, "state.json") })
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(5, 0, time.Hour, f.block("93.184.216.10/32", 10*time.Minute)))
	g := f.restart(dir, nil) // boot without a control frame: fail-safe
	g.tick()
	if !g.be.contains("93.184.216.10") {
		t.Fatalf("restored block missing: %v", g.nets())
	}
	resp := g.core.Handle(context.Background(), ipc.Request{Kind: ipc.KindImmediate, Immediate: &ipc.Immediate{
		IP: netip.MustParseAddr("93.184.216.50"), Scope: ipc.ScopeAddress, Scenario: "ssh-bruteforce", TTLSecs: 60}})
	if resp.Outcome != ipc.WouldBlock {
		t.Fatalf("immediate block after a restored boot: %+v", resp)
	}
	if got := g.nets(); !slices.Equal(got, []string{"93.184.216.10/32"}) {
		t.Fatalf("entries = %v", got)
	}
}

func TestClockBehindLastWriteRemovesProtectedEntries(t *testing.T) {
	dir := t.TempDir()
	f := newFixture(t, func(c *Config) { c.StateFile = filepath.Join(dir, "state.json") })
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.block("93.184.216.10/32", time.Hour), f.block("93.184.216.20/32", time.Hour)))
	g := f.restart(dir, nil)
	g.tick()
	if len(g.be.entries) != 2 {
		t.Fatalf("setup: %v", g.nets())
	}
	g.core.SetDerived(context.Background(), []netip.Prefix{netip.MustParsePrefix("93.184.216.10/32")})
	// The clock is behind the last write: the entries are held, but the protected one leaves.
	g.now = g.now.Add(-time.Minute)
	g.tick()
	if got := g.nets(); !slices.Equal(got, []string{"93.184.216.20/32"}) {
		t.Fatalf("entries = %v, want only the unprotected block", got)
	}
}

func TestCasesAreBoundedToTwenty(t *testing.T) {
	f := newFixture(t, nil, netip.MustParsePrefix("93.184.216.10/32"))
	f.live()
	for range 25 {
		resp := f.core.Handle(context.Background(), ipc.Request{Kind: ipc.KindImmediate, Immediate: &ipc.Immediate{
			IP: netip.MustParseAddr("93.184.216.10"), Scope: ipc.ScopeAddress, Scenario: "sshd", TTLSecs: 60}})
		if resp.Outcome != ipc.RejectedProtected {
			t.Fatalf("immediate on a protected address: %+v", resp)
		}
	}
	cases := f.core.Status(f.now).Cases
	if len(cases) != caseCapacity {
		t.Fatalf("cases kept = %d, want %d", len(cases), caseCapacity)
	}
	for _, c := range cases {
		if c.Kind != caseImmediateProtected {
			t.Fatalf("case kind %q", c.Kind)
		}
	}
}

func TestEightExtraAddressesDoNotDropAWideBlock(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.MaxParts = 4096; c.MaxWideBlocks = 16 })
	f.live()
	// Set before the admin_wide block arrives: the addresses are outside every block at that time.
	var addrs []netip.Addr
	for i := range maxExtra {
		addrs = append(addrs, netip.MustParseAddr(fmt.Sprintf("203.0.%d.%d", i*4+1, (i*37)%256)))
	}
	if r := f.core.Handle(context.Background(), ipc.Request{Kind: ipc.KindExtraProtected, Addrs: addrs}); r.Outcome != ipc.Applied {
		t.Fatalf("extra protected: %+v", r)
	}
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.adminWide("203.0.0.0/16", 5)))
	st := f.core.Status(f.now)
	if st.Counters["rejected_wide_blocks"] != 0 || st.Counters["rejected_entries"] != 0 {
		t.Fatalf("wide block dropped: %v", st.Counters)
	}
	for _, a := range addrs {
		if f.be.contains(a.String()) {
			t.Fatalf("%s is protected but blocked", a)
		}
	}
	if !f.be.contains("203.0.200.200") {
		t.Fatal("address outside the protected set is not blocked")
	}
}

func TestNineExtraAddressesAreRefused(t *testing.T) {
	f := newFixture(t, nil)
	var addrs []netip.Addr
	for i := range maxExtra + 1 {
		addrs = append(addrs, netip.AddrFrom4([4]byte{198, 51, 0, byte(i + 1)}))
	}
	if r := f.core.Handle(context.Background(), ipc.Request{Kind: ipc.KindExtraProtected, Addrs: addrs}); r.Outcome != ipc.RejectedLimit {
		t.Fatalf("nine extra addresses: %+v", r)
	}
}

func TestExtraProtectedRejectsNonHostAddresses(t *testing.T) {
	f := newFixture(t, nil)
	for name, a := range map[string]netip.Addr{"unspecified": netip.IPv4Unspecified(), "missing": {}} {
		r := f.core.Handle(context.Background(), ipc.Request{Kind: ipc.KindExtraProtected, Addrs: []netip.Addr{a}})
		if r.Outcome != ipc.RejectedInvalid {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestExtraProtectedSetReplacesOldAndKeepsDerived(t *testing.T) {
	f := newFixture(t, nil, netip.MustParsePrefix("93.184.216.5/32"))
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.block("93.184.216.0/24", time.Hour)))
	set := func(addr string) ipc.Response {
		return f.core.Handle(context.Background(), ipc.Request{Kind: ipc.KindExtraProtected,
			Addrs: []netip.Addr{netip.MustParseAddr(addr)}})
	}
	if r := set("151.101.1.7"); r.Outcome != ipc.Applied || f.be.contains("151.101.1.7") {
		t.Fatalf("first extra set: %+v", r)
	}
	if r := set("151.101.2.9"); r.Outcome != ipc.RejectedLimit {
		t.Fatalf("second extra set within the rate limit: %+v", r)
	}
	f.now = f.now.Add(extraInterval)
	if r := set("151.101.2.9"); r.Outcome != ipc.Applied {
		t.Fatalf("second extra set: %+v", r)
	}
	if f.be.contains("151.101.2.9") {
		t.Fatal("the address of the new extra set is blocked")
	}
	if f.be.contains("93.184.216.5") {
		t.Fatal("derived protection was lost with the new extra set")
	}
	if st := f.core.Status(f.now); !slices.Equal(st.Extra, []string{"151.101.2.9"}) {
		t.Fatalf("status extra: %v", st.Extra)
	}
}

func TestLeavingMasterDryRunWithoutValidListEnforcesLastValidState(t *testing.T) {
	f := newFixture(t, nil)
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Minute, f.block("93.184.216.0/24", time.Hour)))
	f.forward(ipc.MsgControl, f.sign(sign.ContextControl, wire.Control{Zone: "z", Target: "c1", Version: 2,
		ValidUntilMs: f.now.Add(time.Hour).UnixMilli(), MasterTimeMs: f.now.UnixMilli(), Master: wire.DryRun{Enabled: true}}))
	f.now = f.now.Add(2 * time.Minute) // the list has expired while the master is in dry run
	f.tick()
	if r := f.forward(ipc.MsgControl, f.sign(sign.ContextControl, wire.Control{Zone: "z", Target: "c1", Version: 3,
		ValidUntilMs: f.now.Add(time.Hour).UnixMilli(), MasterTimeMs: f.now.UnixMilli()})); r.Outcome != ipc.Applied {
		t.Fatalf("leaving dry run: %+v", r)
	}
	if !f.be.contains("93.184.216.1") {
		t.Fatalf("last valid state not enforced: %v", f.nets())
	}
	if st := f.core.Status(f.now); !st.Fallback || st.DryRun {
		t.Fatalf("status: fallback=%v dry_run=%v", st.Fallback, st.DryRun)
	}
}
