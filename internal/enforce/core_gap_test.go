package enforce

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
	"git.ar21.de/sebleh/swarmblock/internal/liststore"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// storedState is one previous run's state. The tests write and read it through liststore, the format of the
// files itself.
type storedState struct {
	Zone           string
	StoredAtMs     int64
	Version        uint64
	ValidUntilMs   int64
	ControlVersion uint64
	MasterDryRun   *bool
	Entries        []liststore.Entry
}

type storedEntry = liststore.Entry

// writeStored writes the state files as a previous run left them.
func writeStored(t *testing.T, path string, s storedState) {
	t.Helper()
	st := liststore.New(path, 1<<20)
	if err := st.SaveFloor(liststore.Floor{Zone: s.Zone, Version: s.Version, ValidUntilMs: s.ValidUntilMs,
		ControlVersion: s.ControlVersion, MasterDryRun: s.MasterDryRun}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEntries(time.UnixMilli(s.StoredAtMs), s.Zone, s.Entries); err != nil {
		t.Fatal(err)
	}
}

// readStored returns the files of the state as text (for messages) and as parsed state.
func readStored(t *testing.T, path string) (string, storedState) {
	t.Helper()
	r, err := liststore.New(path, 1<<20).Load("z")
	if err != nil {
		t.Fatal(err)
	}
	s := storedState{Zone: "z", StoredAtMs: r.StoredAtMs, Version: r.Floor.Version, ValidUntilMs: r.Floor.ValidUntilMs,
		ControlVersion: r.Floor.ControlVersion, MasterDryRun: r.Floor.MasterDryRun, Entries: r.Entries}
	return fmt.Sprintf("%+v", s), s
}

func boolPtr(b bool) *bool { return &b }

func entry(net string, expiresMs int64) storedEntry {
	return storedEntry{Net: netip.MustParsePrefix(net), ExpiresMs: expiresMs}
}

func (f *fixture) control2(version uint64, master bool) wire.Signed {
	return f.sign(sign.ContextControl, wire.Control{Zone: "z", Target: "c1", Version: version,
		ValidUntilMs: f.now.Add(time.Hour).UnixMilli(), MasterTimeMs: f.now.UnixMilli(), Master: wire.DryRun{Enabled: master}})
}

func TestMasterDryRunChangeIsPersistedAtOnce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	now := testBase.UnixMilli()
	writeStored(t, path, storedState{Zone: "z", StoredAtMs: now, MasterDryRun: boolPtr(false),
		Entries: []storedEntry{entry("93.184.216.10/32", now+600_000)}})
	f := newFixture(t, nil)
	g := f.restart(dir, nil)
	if r := g.forward(ipc.MsgControl, g.control2(1, true)); r.Outcome != ipc.Applied {
		t.Fatalf("control: %+v", r)
	}
	text, s := readStored(t, path)
	if s.MasterDryRun == nil || !*s.MasterDryRun || len(s.Entries) != 1 {
		t.Fatalf("master dry run not written at once: %s", text)
	}
}

func TestMasterDryRunChangeIsWrittenWhileTheClockIsBehind(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	now := testBase.UnixMilli()
	storedAt := now + 3_600_000
	writeStored(t, path, storedState{Zone: "z", StoredAtMs: storedAt, MasterDryRun: boolPtr(false),
		Entries: []storedEntry{entry("93.184.216.10/32", now+7_200_000)}})
	f := newFixture(t, nil)
	g := f.restart(dir, nil)
	if r := g.forward(ipc.MsgControl, g.control2(1, true)); r.Outcome != ipc.Applied {
		t.Fatalf("control: %+v", r)
	}
	_, s := readStored(t, path)
	if s.MasterDryRun == nil || !*s.MasterDryRun {
		t.Fatal("master dry run not written while the clock is behind")
	}
	if s.StoredAtMs != storedAt {
		t.Fatalf("time of the last write changed to %d, want %d", s.StoredAtMs, storedAt)
	}
}

func TestExpiredEntryStaysInFileAfterTickThatWritesAChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	now := testBase.UnixMilli()
	writeStored(t, path, storedState{Zone: "z", StoredAtMs: now, MasterDryRun: boolPtr(false),
		Entries: []storedEntry{entry("93.184.216.10/32", now-1)}})
	f := newFixture(t, nil)
	g := f.restart(dir, nil)
	g.forward(ipc.MsgControl, g.control2(1, true)) // master dry run on: the file is written
	g.now = g.now.Add(time.Second)
	g.tick()
	text, s := readStored(t, path)
	if len(s.Entries) != 1 || s.MasterDryRun == nil || !*s.MasterDryRun {
		t.Fatalf("expired entry dropped from the file: %s", text)
	}
	if len(g.be.entries) != 0 {
		t.Fatalf("expired entry enforced: %v", g.be.entries)
	}
}

func TestRestoredBlocksEndAtTheirOwnExpiryNotAtValidUntil(t *testing.T) {
	dir := t.TempDir()
	now := testBase.UnixMilli()
	writeStored(t, filepath.Join(dir, "state.json"), storedState{Zone: "z", StoredAtMs: now, MasterDryRun: boolPtr(false),
		Entries: []storedEntry{entry("93.184.216.10/32", now+600_000)}})
	f := newFixture(t, nil)
	g := f.restart(dir, nil)
	g.forward(ipc.MsgControl, g.control2(1, false))
	g.now = g.now.Add(30 * time.Second)
	g.tick()
	if !g.be.contains("93.184.216.10") {
		t.Fatalf("restored block dropped before its own expiry: %v", g.be.entries)
	}
	g.now = g.now.Add(571 * time.Second)
	g.tick()
	if len(g.be.entries) != 0 {
		t.Fatalf("restored block kept after its own expiry: %v", g.be.entries)
	}
}

func TestExpiredPersistedEntriesAreNotRestored(t *testing.T) {
	dir := t.TempDir()
	now := testBase.UnixMilli()
	writeStored(t, filepath.Join(dir, "state.json"), storedState{Zone: "z", StoredAtMs: now, MasterDryRun: boolPtr(false),
		Entries: []storedEntry{entry("93.184.216.10/32", now-1)}})
	f := newFixture(t, nil)
	g := f.restart(dir, nil)
	g.forward(ipc.MsgControl, g.control2(1, false))
	g.tick()
	if len(g.be.entries) != 0 {
		t.Fatalf("expired persisted entry restored: %v", g.be.entries)
	}
	if st := g.core.Status(g.now); st.Fallback {
		t.Fatal("fallback active with only expired entries")
	}
}

func TestRestartKeepsKernelBlockDuringFailSafeDryRun(t *testing.T) {
	dir := t.TempDir()
	now := testBase.UnixMilli()
	until := now + 60_000
	writeStored(t, filepath.Join(dir, "state.json"), storedState{Zone: "z", StoredAtMs: now,
		Entries: []storedEntry{entry("93.184.216.10/32", until)}})
	f := newFixture(t, nil)
	g := f.restart(dir, nil)
	g.be.entries[netip.MustParsePrefix("93.184.216.10/32")] = until // already in the kernel
	// No control frame: the fail-safe dry run must not remove the entry the kernel holds.
	g.tick()
	if _, ok := g.be.entries[netip.MustParsePrefix("93.184.216.10/32")]; !ok {
		t.Fatalf("kernel block removed during the fail-safe dry run: %v", g.be.entries)
	}
}

// A restored block that covers a master endpoint is cut around it in the fallback; another address of the same
// restored block is refused.
func TestMasterEndpointCutsRestoredEntryAndOtherAddressIsRefused(t *testing.T) {
	dir := t.TempDir()
	now := testBase.UnixMilli()
	writeStored(t, filepath.Join(dir, "state.json"), storedState{Zone: "z", StoredAtMs: now, MasterDryRun: boolPtr(false),
		Entries: []storedEntry{entry("93.184.216.10/32", now+60_000), entry("93.184.216.11/32", now+60_000)}})
	f := newFixture(t, nil)
	g := f.restart(dir, func(c *Config) { c.Masters = []netip.Addr{netip.MustParseAddr("93.184.216.10")} })
	g.forward(ipc.MsgControl, g.control2(1, false))
	g.tick()
	if len(g.be.entries) != 2 {
		t.Fatalf("restored entries: %v", g.be.entries)
	}
	r := g.core.Handle(context.Background(), ipc.Request{Kind: ipc.KindExtraProtected, Addrs: []netip.Addr{netip.MustParseAddr("93.184.216.11")}})
	if r.Outcome != ipc.RejectedProtected {
		t.Fatalf("extra protected inside a restored block: %+v", r)
	}
	r = g.core.Handle(context.Background(), ipc.Request{Kind: ipc.KindExtraProtected, Addrs: []netip.Addr{netip.MustParseAddr("93.184.216.10")}})
	if r.Outcome != ipc.Applied {
		t.Fatalf("extra protected master: %+v", r)
	}
	if g.be.contains("93.184.216.10") || !g.be.contains("93.184.216.11") {
		t.Fatalf("entries after master protection: %v", g.be.entries)
	}
}

func TestRestoredBlocksAreEnforcedAndNotReportedAsDryRun(t *testing.T) {
	dir := t.TempDir()
	now := testBase.UnixMilli()
	writeStored(t, filepath.Join(dir, "state.json"), storedState{Zone: "z", StoredAtMs: now, MasterDryRun: boolPtr(false),
		Entries: []storedEntry{entry("93.184.216.10/32", now+600_000)}})
	f := newFixture(t, nil)
	g := f.restart(dir, nil)
	g.tick()
	if !g.be.contains("93.184.216.10") {
		t.Fatalf("restored block not enforced: %v", g.be.entries)
	}
	st := g.core.Status(g.now)
	if st.DryRun {
		t.Fatal("restored blocks reported as dry run")
	}
	if !containsSource(st.DrySources, wire.DryAwaitingControl) {
		t.Fatalf("awaiting control not shown: %v", st.DrySources)
	}
}

func containsSource(ss []wire.DrySource, want wire.DrySource) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func TestCasesAreRecordedOnceAndReported(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.MaxParts = 1 }, netip.MustParsePrefix("93.184.216.77/32"))
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.block("93.184.216.0/24", time.Hour)))
	f.tick()
	f.tick()
	st := f.core.Status(f.now)
	if len(st.Cases) != 1 || st.Cases[0].Kind != "rejected_budget" || st.Cases[0].Target.Bits() != 24 {
		t.Fatalf("cases after two ticks: %+v", st.Cases)
	}

	f = newFixture(t, nil, netip.MustParsePrefix("93.184.216.77/32"))
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.block("93.184.216.64/26", time.Hour)))
	f.tick()
	st = f.core.Status(f.now)
	if len(st.Cases) != 1 || st.Cases[0].Kind != "cut" || f.be.contains("93.184.216.77") {
		t.Fatalf("cut case: %+v entries=%v", st.Cases, f.be.entries)
	}
}

func TestMasterAllowlistCutsBlocksAndImmediateBlocks(t *testing.T) {
	f := newFixture(t, nil)
	f.live()
	// Same version twice: a snapshot may replace the allowlist without a new version.
	allow := func(net string) wire.Signed {
		return f.sign(sign.ContextList, wire.List{Zone: "z", Version: 1, ValidUntilMs: f.now.Add(time.Hour).UnixMilli(),
			MasterTimeMs: f.now.UnixMilli(), Allowlist: []netip.Prefix{netip.MustParsePrefix(net)},
			Upserts: []wire.Decision{f.block("93.184.216.0/24", time.Hour)}})
	}
	f.forward(ipc.MsgSnapshot, allow("93.184.216.128/25"))
	if f.be.contains("93.184.216.200") || !f.be.contains("93.184.216.5") {
		t.Fatalf("master allowlist not cut out of blocks: %v", f.be.entries)
	}
	do := func(ip string) ipc.Response {
		return f.core.Handle(context.Background(), ipc.Request{Kind: ipc.KindImmediate, Immediate: &ipc.Immediate{
			IP: netip.MustParseAddr(ip), Scope: ipc.ScopeAddress, Scenario: "sshd", TTLSecs: 120}})
	}
	if r := do("93.184.216.200"); r.Outcome != ipc.RejectedProtected {
		t.Fatalf("immediate block inside master allowlist: %+v", r)
	}
	if r := do("8.8.8.5"); r.Outcome != ipc.Blocked || !f.be.contains("8.8.8.5") {
		t.Fatalf("immediate block outside master allowlist: %+v", r)
	}
	// A new master allowlist with the same version removes the immediate block at once.
	f.forward(ipc.MsgSnapshot, allow("8.8.8.0/24"))
	if f.be.contains("8.8.8.5") {
		t.Fatalf("immediate block kept under the new master allowlist: %v", f.be.entries)
	}
	if !f.be.contains("93.184.216.5") {
		t.Fatalf("block lost: %v", f.be.entries)
	}
}

// TestStatusReportsMasterReachability: the master counts as unreachable before its first valid message and after
// the silence limit.
func TestStatusReportsMasterReachability(t *testing.T) {
	f := newFixture(t, nil)
	if f.core.Status(f.now).MasterReachable {
		t.Fatal("master reachable before any message")
	}
	f.live()
	if !f.core.Status(f.now).MasterReachable {
		t.Fatal("master unreachable after a control frame")
	}
	if f.core.Status(f.now.Add(6 * time.Minute)).MasterReachable {
		t.Fatal("master reachable after the silence limit")
	}
}

// A control frame made for another target is refused and changes nothing; a replay is accepted without effect.
func TestControlForAnotherTargetRefusedAndReplayIgnored(t *testing.T) {
	f := newFixture(t, nil)
	f.live()
	f.forward(ipc.MsgSnapshot, f.list(1, 0, time.Hour, f.block("93.184.216.0/24", time.Hour)))
	foreign := f.sign(sign.ContextControl, wire.Control{Zone: "z", Target: "c2", Version: 2,
		ValidUntilMs: f.now.Add(time.Hour).UnixMilli(), MasterTimeMs: f.now.UnixMilli(), Master: wire.DryRun{Enabled: true}})
	if r := f.forward(ipc.MsgControl, foreign); r.Outcome != ipc.RejectedInvalid {
		t.Fatalf("frame for another target: %+v", r)
	}
	if st := f.core.Status(f.now); st.DryRun {
		t.Fatal("a frame for another client switched on dry run")
	}
	ok := f.control2(2, false)
	if r := f.forward(ipc.MsgControl, ok); r.Outcome != ipc.Applied {
		t.Fatalf("own frame: %+v", r)
	}
	before := f.core.Status(f.now).Counters["forwards_accepted"]
	if r := f.forward(ipc.MsgControl, ok); r.Outcome != ipc.Applied || r.Detail != "control frame not newer: ignored" {
		t.Fatalf("replay: %+v", r)
	}
	if after := f.core.Status(f.now).Counters["forwards_accepted"]; after != before {
		t.Fatalf("replay counted as accepted: %d -> %d", before, after)
	}
}
