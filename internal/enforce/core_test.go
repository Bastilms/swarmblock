package enforce

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// memBackend is an in-memory backend: Sync replaces the whole set, like the firewall backends do.
type memBackend struct {
	entries map[netip.Prefix]int64
	fail    bool
}

func (m *memBackend) Name() string { return "memory" }

func (m *memBackend) Sync(_ context.Context, want []Entry) error {
	if m.fail {
		return errors.New("backend down")
	}
	m.entries = map[netip.Prefix]int64{}
	for _, e := range want {
		m.entries[e.Net] = e.ExpiresMs
	}
	return nil
}

func (m *memBackend) AddTemporary(_ context.Context, p netip.Prefix, ttl time.Duration) error {
	if m.fail {
		return errors.New("backend down")
	}
	m.entries[p] = time.Now().Add(ttl).UnixMilli()
	return nil
}

func (m *memBackend) Remove(_ context.Context, p netip.Prefix) error {
	delete(m.entries, p)
	return nil
}

func (m *memBackend) List(context.Context) ([]Entry, error) {
	var out []Entry
	for p, exp := range m.entries {
		out = append(out, Entry{Net: p, ExpiresMs: exp})
	}
	return out, nil
}

// contains reports whether some entry covers the address.
func (m *memBackend) contains(addr string) bool {
	a := netip.MustParseAddr(addr)
	for p := range m.entries {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// fixture is one enforcer core with a fake clock and a master key.
type fixture struct {
	t      *testing.T
	kp     *sign.KeyPair
	core   *Core
	be     *memBackend
	now    time.Time
	nextID byte
}

var testBase = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

func newFixture(t *testing.T, mut func(*Config), derived ...netip.Prefix) *fixture {
	t.Helper()
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, kp: kp, be: &memBackend{entries: map[netip.Prefix]int64{}}, now: testBase}
	f.core = f.newCore(mut, derived)
	return f
}

func (f *fixture) newCore(mut func(*Config), derived []netip.Prefix) *Core {
	cfg := Config{
		Zone: "z", ClientID: "c1",
		DryRunAlarmEvery: time.Hour, MasterSilence: 5 * time.Minute,
		MaxSetEntries: 1000, MaxParts: 1000, MaxWideBlocks: 16,
		ImmediateMaxTTL: time.Hour, ImmediateRate: 3, ImmediatePeriod: time.Minute, ImmediateMaxActive: 100,
	}
	if mut != nil {
		mut(&cfg)
	}
	c := NewCore(cfg, f.be, f.kp.Public(), derived)
	c.now = func() time.Time { return f.now }
	return c
}

func (f *fixture) sign(ctx sign.Context, v any) wire.Signed {
	f.t.Helper()
	s, err := f.kp.Sign(ctx, v)
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

func (f *fixture) control(master, zone, target bool) wire.Signed {
	return f.sign(sign.ContextControl, wire.Control{
		Zone: "z", Target: "c1", Version: 1, ValidUntilMs: f.now.Add(time.Hour).UnixMilli(),
		MasterTimeMs: f.now.UnixMilli(),
		Master:       wire.DryRun{Enabled: master}, ZoneDry: wire.DryRun{Enabled: zone}, TargetDry: wire.DryRun{Enabled: target},
	})
}

// block returns a block decision that expires in ttl.
func (f *fixture) block(net string, ttl time.Duration) wire.Decision {
	f.nextID++
	return wire.Decision{
		ID: hex.EncodeToString(append(make([]byte, 15), f.nextID)), Zone: "z",
		Target: netip.MustParsePrefix(net), Action: wire.Block, Source: wire.Peer,
		Score: 1, Confidence: 1, CreatedAtMs: f.now.UnixMilli(), ExpiresAtMs: f.now.Add(ttl).UnixMilli(), Origin: "m1",
	}
}

func (f *fixture) allow(net string) wire.Decision {
	d := f.block(net, time.Hour)
	d.Action = wire.Allow
	return d
}

// list builds a signed snapshot (from == 0) or delta of the given version.
func (f *fixture) list(version, from uint64, validFor time.Duration, upserts ...wire.Decision) wire.Signed {
	return f.sign(sign.ContextList, wire.List{
		Zone: "z", From: from, Version: version, ValidUntilMs: f.now.Add(validFor).UnixMilli(),
		MasterTimeMs: f.now.UnixMilli(), Upserts: upserts,
	})
}

func (f *fixture) send(c *Core, kind, msg string, s wire.Signed) ipc.Response {
	f.t.Helper()
	return c.Handle(context.Background(), ipc.Request{Kind: kind, Message: msg, Signed: &s})
}

func (f *fixture) forward(msg string, s wire.Signed) ipc.Response {
	return f.send(f.core, ipc.KindForward, msg, s)
}

func (f *fixture) tick() {
	f.core.Tick(context.Background())
}

// live enables the master's dry run off and accepts a control frame, so that lists take effect.
func (f *fixture) live() {
	f.t.Helper()
	if r := f.forward(ipc.MsgControl, f.control(false, false, false)); r.Outcome != ipc.Applied {
		f.t.Fatalf("control: %+v", r)
	}
}

func TestSnapshotBlocksOnlyWithControlAndRejectsForgery(t *testing.T) {
	f := newFixture(t, nil)
	snap := f.list(1, 0, time.Hour, f.block("93.184.216.0/24", 10*time.Minute), f.block("151.101.1.7/32", 10*time.Minute))

	// Fail-safe: without a control frame a new list sets nothing.
	if r := f.forward(ipc.MsgSnapshot, snap); r.Outcome != ipc.Applied {
		t.Fatalf("snapshot: %+v", r)
	}
	if len(f.be.entries) != 0 {
		t.Fatalf("entries before control: %v", f.be.entries)
	}
	f.live()
	if !f.be.contains("93.184.216.9") || !f.be.contains("151.101.1.7") {
		t.Fatalf("blocks after control: %v", f.be.entries)
	}

	// A changed payload and a foreign key are refused.
	forged := snap
	forged.Payload = append([]byte(nil), snap.Payload...)
	forged.Payload[len(forged.Payload)-2] ^= 1
	if r := f.forward(ipc.MsgSnapshot, forged); r.Outcome != ipc.RejectedSignature {
		t.Fatalf("forged payload: %+v", r)
	}
	other, _ := sign.GenerateKeyPair()
	foreign, _ := other.Sign(sign.ContextList, wire.List{Zone: "z", Version: 2, ValidUntilMs: f.now.Add(time.Hour).UnixMilli()})
	if r := f.forward(ipc.MsgSnapshot, foreign); r.Outcome != ipc.RejectedSignature {
		t.Fatalf("foreign key: %+v", r)
	}
}

func TestRollbackAndNeedSnapshot(t *testing.T) {
	f := newFixture(t, nil)
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(5, 0, time.Hour, f.block("93.184.216.0/24", time.Hour)))
	if r := f.forward(ipc.MsgSnapshot, f.list(4, 0, time.Hour)); r.Outcome != ipc.RejectedInvalid {
		t.Fatalf("older snapshot: %+v", r)
	}
	if r := f.forward(ipc.MsgDelta, f.list(7, 6, time.Hour)); r.Outcome != ipc.NeedSnapshot {
		t.Fatalf("delta from unknown version: %+v", r)
	}
	if r := f.forward(ipc.MsgDelta, f.list(6, 5, time.Hour, f.block("8.8.8.0/24", time.Hour))); r.Outcome != ipc.Applied {
		t.Fatalf("delta: %+v", r)
	}
	if !f.be.contains("8.8.8.1") {
		t.Fatalf("delta block missing: %v", f.be.entries)
	}
}

func TestAllowAndDerivedProtectionCutBlocks(t *testing.T) {
	gw := netip.MustParsePrefix("151.101.1.1/32")
	f := newFixture(t, nil, gw)
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour,
		f.block("8.8.8.0/24", time.Hour), f.allow("8.8.8.9/32"), f.block("151.101.1.0/24", time.Hour)))
	if f.be.contains("8.8.8.9") {
		t.Fatalf("allowed address is blocked: %v", f.be.entries)
	}
	if !f.be.contains("8.8.8.10") {
		t.Fatalf("rest of the /24 is not blocked: %v", f.be.entries)
	}
	if f.be.contains("151.101.1.1") {
		t.Fatalf("never-block gateway is blocked: %v", f.be.entries)
	}
	if !f.be.contains("151.101.1.2") {
		t.Fatalf("neighbour of the gateway is not blocked: %v", f.be.entries)
	}
}

func TestDryRunCountsWouldBlockAndSetsNothing(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.LocalDryRun = true })
	f.forward(ipc.MsgControl, f.control(false, false, false))
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.block("93.184.216.0/24", time.Hour)))
	if len(f.be.entries) != 0 {
		t.Fatalf("dry run set blocks: %v", f.be.entries)
	}
	st := f.core.Status(f.now)
	if !st.DryRun || st.Counters["would_block_current"] != 1 {
		t.Fatalf("status: dry=%v would_block_current=%d", st.DryRun, st.Counters["would_block_current"])
	}
	// Immediate blocks are refused as "would block" too.
	resp := f.core.Handle(context.Background(), ipc.Request{Kind: ipc.KindImmediate, Immediate: &ipc.Immediate{
		IP: netip.MustParseAddr("93.184.216.50"), Scope: ipc.ScopeAddress, Scenario: "sshd", TTLSecs: 60}})
	if resp.Outcome != ipc.WouldBlock || len(f.be.entries) != 0 {
		t.Fatalf("immediate in dry run: %+v entries=%v", resp, f.be.entries)
	}
}

func TestMasterDryRunKeepsExistingAndLeavingReconciles(t *testing.T) {
	f := newFixture(t, nil)
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.block("93.184.216.0/24", time.Hour)))
	if !f.be.contains("93.184.216.1") {
		t.Fatal("setup: block missing")
	}
	// The master switches dry run on: the existing entry stays, a new one is not set.
	f.forward(ipc.MsgControl, f.sign(sign.ContextControl, wire.Control{Zone: "z", Target: "c1", Version: 2,
		ValidUntilMs: f.now.Add(time.Hour).UnixMilli(), MasterTimeMs: f.now.UnixMilli(), Master: wire.DryRun{Enabled: true}}))
	f.forward(ipc.MsgDelta, f.list(2, 1, time.Hour, f.block("151.101.1.0/24", time.Hour)))
	if !f.be.contains("93.184.216.1") || f.be.contains("151.101.1.1") {
		t.Fatalf("master dry run: %v", f.be.entries)
	}
	// Leaving dry run applies the whole target.
	f.forward(ipc.MsgControl, f.sign(sign.ContextControl, wire.Control{Zone: "z", Target: "c1", Version: 3,
		ValidUntilMs: f.now.Add(time.Hour).UnixMilli(), MasterTimeMs: f.now.UnixMilli()}))
	if !f.be.contains("151.101.1.1") {
		t.Fatalf("leaving dry run did not reconcile: %v", f.be.entries)
	}
}

func TestExpiredListKeepsBlocksUntilTheirOwnExpiry(t *testing.T) {
	f := newFixture(t, nil)
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Minute,
		f.block("93.184.216.0/24", 3*time.Minute), f.block("151.101.1.0/24", 10*time.Minute)))
	f.now = f.now.Add(2 * time.Minute) // valid_until has passed, the first block is still in force
	f.tick()
	st := f.core.Status(f.now)
	if st.ListState != "expired" || !st.Fallback {
		t.Fatalf("status after expiry: list=%s fallback=%v", st.ListState, st.Fallback)
	}
	if !f.be.contains("93.184.216.1") || !f.be.contains("151.101.1.1") {
		t.Fatalf("expired list dropped blocks: %v", f.be.entries)
	}
	f.now = f.now.Add(2 * time.Minute) // 4 min: the first block has run out
	f.tick()
	if f.be.contains("93.184.216.1") || !f.be.contains("151.101.1.1") {
		t.Fatalf("own expiry not respected: %v", f.be.entries)
	}
}

func TestImmediateBlockLimitsAndProtection(t *testing.T) {
	f := newFixture(t, nil, netip.MustParsePrefix("151.101.1.1/32"))
	f.live()
	do := func(ip string) ipc.Response {
		return f.core.Handle(context.Background(), ipc.Request{Kind: ipc.KindImmediate, Immediate: &ipc.Immediate{
			IP: netip.MustParseAddr(ip), Scope: ipc.ScopeAddress, Scenario: "sshd", TTLSecs: 600}})
	}
	if r := do("93.184.216.50"); r.Outcome != ipc.Blocked || !f.be.contains("93.184.216.50") {
		t.Fatalf("first immediate block: %+v", r)
	}
	if r := do("151.101.1.1"); r.Outcome != ipc.RejectedProtected {
		t.Fatalf("gateway: %+v", r)
	}
	if r := do("93.184.216.51"); r.Outcome != ipc.Blocked {
		t.Fatalf("second: %+v", r)
	}
	if r := do("93.184.216.52"); r.Outcome != ipc.Blocked {
		t.Fatalf("third: %+v", r)
	}
	if r := do("93.184.216.53"); r.Outcome != ipc.RejectedLimit {
		t.Fatalf("rate limit: %+v", r)
	}
	if r := f.core.Handle(context.Background(), ipc.Request{Kind: ipc.KindImmediate, Immediate: &ipc.Immediate{
		IP: netip.MustParseAddr("93.184.216.9"), Scope: ipc.ScopeSlash64, Scenario: "x", TTLSecs: 60}}); r.Outcome != ipc.RejectedInvalid {
		t.Fatalf("slash64 for IPv4: %+v", r)
	}
	st := f.core.Status(f.now)
	if st.Counters["immediate_blocked"] != 3 || st.Counters["immediate_rejected_limit"] != 1 || len(st.Cases) == 0 {
		t.Fatalf("counters %v cases %v", st.Counters, st.Cases)
	}
}

func TestAllowOverrideRemovesLocalImmediateBlock(t *testing.T) {
	f := newFixture(t, nil)
	f.live()
	f.core.Handle(context.Background(), ipc.Request{Kind: ipc.KindImmediate, Immediate: &ipc.Immediate{
		IP: netip.MustParseAddr("8.8.8.7"), Scope: ipc.ScopeAddress, Scenario: "sshd", TTLSecs: 600}})
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.allow("8.8.8.7/32")))
	if f.be.contains("8.8.8.7") {
		t.Fatalf("allow override did not remove the local block: %v", f.be.entries)
	}
}

func TestExtraProtectedRefusesAddressInsideBlock(t *testing.T) {
	f := newFixture(t, nil)
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.block("151.101.1.0/24", time.Hour)))
	r := f.core.Handle(context.Background(), ipc.Request{Kind: ipc.KindExtraProtected,
		Addrs: []netip.Addr{netip.MustParseAddr("151.101.1.7")}})
	if r.Outcome != ipc.RejectedProtected || !f.be.contains("151.101.1.7") {
		t.Fatalf("extra protected inside a block: %+v %v", r, f.be.entries)
	}
	if st := f.core.Status(f.now); len(st.Extra) != 0 {
		t.Fatalf("refused address reported: %v", st.Extra)
	}
}

func TestExtraProtectedMasterEndpointIsCut(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Masters = []netip.Addr{netip.MustParseAddr("151.101.1.7")} })
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.block("151.101.1.0/24", time.Hour)))
	master := netip.MustParseAddr("151.101.1.7")
	r := f.core.Handle(context.Background(), ipc.Request{Kind: ipc.KindExtraProtected, Addrs: []netip.Addr{master}})
	if r.Outcome != ipc.Applied || f.be.contains("151.101.1.7") || !f.be.contains("151.101.1.8") {
		t.Fatalf("extra protected master: %+v %v", r, f.be.entries)
	}
	if st := f.core.Status(f.now); !slices.Equal(st.Extra, []string{"151.101.1.7"}) {
		t.Fatalf("status extra: %v", st.Extra)
	}
}

func TestBackendFailureIsCountedNotFatal(t *testing.T) {
	f := newFixture(t, nil)
	f.live()
	f.be.fail = true
	r := f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.block("93.184.216.0/24", time.Hour)))
	if r.Outcome != ipc.Applied {
		t.Fatalf("forward with failing backend: %+v", r)
	}
	if st := f.core.Status(f.now); st.Counters["sync_errors"] == 0 {
		t.Fatal("sync error not counted")
	}
}

// newRestart returns a core over the same state file, as after a restart; the file lives in dir.
func (f *fixture) restart(dir string, mut func(*Config)) *fixture {
	g := &fixture{t: f.t, kp: f.kp, be: &memBackend{entries: map[netip.Prefix]int64{}}, now: f.now}
	g.core = g.newCore(func(c *Config) {
		c.StateFile = filepath.Join(dir, "state.json")
		if mut != nil {
			mut(c)
		}
	}, nil)
	if err := g.core.LoadState(); err != nil {
		f.t.Fatalf("load state: %v", err)
	}
	return g
}

func TestRestartRestoresBlocksWithoutControlWhenMasterWasLive(t *testing.T) {
	dir := t.TempDir()
	f := newFixture(t, func(c *Config) { c.StateFile = filepath.Join(dir, "state.json") })
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(5, 0, time.Hour, f.block("93.184.216.0/24", 10*time.Minute)))

	g := f.restart(dir, nil)
	g.tick()
	if !g.be.contains("93.184.216.9") {
		t.Fatalf("restored block not enforced: %v", g.be.entries)
	}
	// Older lists stay refused after the restart: the rollback floor is stored.
	if r := g.forward(ipc.MsgSnapshot, g.list(4, 0, time.Hour)); r.Outcome != ipc.RejectedInvalid {
		t.Fatalf("rollback after restart: %+v", r)
	}
	if r := g.forward(ipc.MsgDelta, g.list(6, 5, time.Hour)); r.Outcome != ipc.NeedSnapshot {
		t.Fatalf("delta after restart needs a snapshot: %+v", r)
	}
}

func TestRebootWithMasterDryRunSetsNothingWithoutControl(t *testing.T) {
	dir := t.TempDir()
	f := newFixture(t, func(c *Config) { c.StateFile = filepath.Join(dir, "state.json") })
	f.forward(ipc.MsgControl, f.sign(sign.ContextControl, wire.Control{Zone: "z", Target: "c1", Version: 1,
		ValidUntilMs: f.now.Add(time.Hour).UnixMilli(), MasterTimeMs: f.now.UnixMilli(), Master: wire.DryRun{Enabled: true}}))
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.block("93.184.216.0/24", 10*time.Minute)))

	g := f.restart(dir, nil)
	g.tick()
	if len(g.be.entries) != 0 {
		t.Fatalf("reboot in master dry run set blocks: %v", g.be.entries)
	}
}

func TestRebootWithLocalDryRunSetsNothingWithoutControl(t *testing.T) {
	dir := t.TempDir()
	f := newFixture(t, func(c *Config) { c.StateFile = filepath.Join(dir, "state.json") })
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.block("93.184.216.0/24", 10*time.Minute)))
	g := f.restart(dir, func(c *Config) { c.LocalDryRun = true })
	g.tick()
	if len(g.be.entries) != 0 {
		t.Fatalf("local dry run after reboot set blocks: %v", g.be.entries)
	}
}

func TestControlVersionIsStoredAgainstReplay(t *testing.T) {
	dir := t.TempDir()
	f := newFixture(t, func(c *Config) { c.StateFile = filepath.Join(dir, "state.json") })
	mk := func(v uint64, master bool) wire.Signed {
		return f.sign(sign.ContextControl, wire.Control{Zone: "z", Target: "c1", Version: v,
			ValidUntilMs: f.now.Add(time.Hour).UnixMilli(), MasterTimeMs: f.now.UnixMilli(), Master: wire.DryRun{Enabled: master}})
	}
	f.forward(ipc.MsgControl, mk(2, false))
	g := f.restart(dir, nil)
	// An old frame with dry run off must not switch the master's current state back.
	if r := g.forward(ipc.MsgControl, mk(1, false)); r.Outcome != ipc.RejectedInvalid {
		t.Fatalf("replayed control frame after restart: %+v", r)
	}
}

func TestCorruptStateFailsStartAndOtherZoneIsIgnored(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, func(c *Config) { c.StateFile = path })
	if err := f.core.LoadState(); err == nil {
		t.Fatal("corrupt state accepted")
	}
	writeStored(t, path, storedState{Zone: "other", Version: 9})
	if err := f.core.LoadState(); err != nil || f.core.recv.Version() != 0 {
		t.Fatalf("state of another zone: err=%v version=%d", err, f.core.recv.Version())
	}
}

func TestEntryWritesAreThrottledToOncePerMinute(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	f := newFixture(t, func(c *Config) { c.StateFile = path })
	f.live()
	short := f.block("93.184.216.0/24", 30*time.Second)
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, short, f.block("151.101.1.0/24", time.Hour)))
	entries := func() int {
		_, s := readStored(t, path)
		return len(s.Entries)
	}
	if n := entries(); n != 2 {
		t.Fatalf("first list written with %d entries, want 2", n)
	}
	// The short block expires: an entry change without a new version waits for the interval.
	f.now = f.now.Add(40 * time.Second)
	f.tick()
	if n := entries(); n != 2 {
		t.Fatalf("entry change written within a minute: %d entries", n)
	}
	f.now = f.now.Add(30 * time.Second)
	f.tick()
	if n := entries(); n != 1 {
		t.Fatalf("pending entry change not written after the interval: %d entries", n)
	}
}

func TestClockBehindLastWriteHoldsRestoredBlocks(t *testing.T) {
	dir := t.TempDir()
	f := newFixture(t, func(c *Config) { c.StateFile = filepath.Join(dir, "state.json") })
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.block("93.184.216.0/24", 10*time.Minute)))
	g := f.restart(dir, nil)
	g.now = g.now.Add(-time.Hour) // no NTP after a boot: the clock is behind the last write
	g.tick()
	if len(g.be.entries) != 0 {
		t.Fatalf("clock behind the last write: blocks added %v", g.be.entries)
	}
}

func TestStatusReportsAlarmsAndListState(t *testing.T) {
	f := newFixture(t, nil)
	f.tick()
	st := f.core.Status(f.now)
	if st.ListState != "empty" || !st.DryRun || len(st.DrySources) == 0 {
		t.Fatalf("fresh core: %+v", st.EnforcerReport)
	}
	if st.Backend != "memory" || st.Counters["forwards_accepted"] != 0 {
		t.Fatalf("status fields: backend=%q counters=%v", st.Backend, st.Counters)
	}
}
