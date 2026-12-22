package list

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

const (
	zone = "zone-a"
	now  = int64(1_000_000)
	hour = int64(3_600_000)
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func dec(id int, target string, action wire.Action) wire.Decision {
	return wire.Decision{
		ID: fmt.Sprintf("%032x", id), Zone: zone, Target: pfx(target), Action: action,
		Source: wire.Local, Score: 1, Confidence: 0.5,
		CreatedAtMs: now, ExpiresAtMs: now + 100_000, Origin: "master-1",
	}
}

func snapshot(version uint64, ups ...wire.Decision) wire.List {
	return wire.List{Zone: zone, Version: version, ValidUntilMs: now + hour, MasterTimeMs: now, Upserts: ups}
}

func apply(t *testing.T, r *Receiver, l wire.List) {
	t.Helper()
	if err := r.Apply(l, now); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotStatusAndOwnExpiry(t *testing.T) {
	r := NewReceiver(zone, 100)
	if r.Status(now) != Empty {
		t.Fatal("new receiver must be Empty")
	}
	long := dec(1, "192.0.2.1/32", wire.Block)
	long.ExpiresAtMs = now + 2*hour
	apply(t, r, snapshot(1, long))
	if r.Status(now) != Valid || r.Version() != 1 {
		t.Fatalf("status %v version %d", r.Status(now), r.Version())
	}
	// Past valid_until the state is Expired, but its block lives until its own expiry (ADR-0025).
	late := now + hour + 1
	if r.Status(late) != Expired {
		t.Fatalf("status after valid_until = %v", r.Status(late))
	}
	if n := len(r.DesiredBlocks(late, netset.New(), Limits{MaxParts: 10, MaxWide: 10, MaxBlocks: 10}).Blocks); n != 1 {
		t.Errorf("expired list: %d blocks, want 1", n)
	}
	if n := len(r.DesiredBlocks(now+2*hour, netset.New(), Limits{MaxParts: 10, MaxWide: 10, MaxBlocks: 10}).Blocks); n != 0 {
		t.Errorf("block after its own expiry: %d blocks", n)
	}
}

func TestVersionRules(t *testing.T) {
	r := NewReceiver(zone, 100)
	apply(t, r, snapshot(1, dec(1, "192.0.2.1/32", wire.Block)))

	if err := r.Apply(snapshot(1), now); err != nil {
		t.Errorf("same version must be accepted: %v", err)
	}
	if err := r.Apply(snapshot(0), now); !errors.Is(err, ErrRollback) {
		t.Errorf("rollback: %v", err)
	}
	gap := wire.List{Zone: zone, From: 2, Version: 3, ValidUntilMs: now + hour, MasterTimeMs: now}
	if err := r.Apply(gap, now); !errors.Is(err, ErrNeedSnap) {
		t.Errorf("gap: %v", err)
	}
	bad := wire.List{Zone: zone, From: 1, Version: 1, ValidUntilMs: now + hour, MasterTimeMs: now}
	if err := r.Apply(bad, now); !errors.Is(err, ErrVersions) {
		t.Errorf("to_version == from_version: %v", err)
	}
	if r.Version() != 1 {
		t.Fatalf("failed applications changed the version to %d", r.Version())
	}

	delta := wire.List{
		Zone: zone, From: 1, Version: 2, ValidUntilMs: now + hour, MasterTimeMs: now,
		Upserts: []wire.Decision{dec(2, "192.0.2.2/32", wire.Block)},
		Removes: []string{fmt.Sprintf("%032x", 1)},
	}
	apply(t, r, delta)
	ids := map[string]bool{}
	for _, d := range r.DesiredBlocks(now, netset.New(), Limits{MaxParts: 10, MaxWide: 10, MaxBlocks: 10}).Blocks {
		ids[d.Net.String()] = true
	}
	if len(ids) != 1 || !ids["192.0.2.2/32"] {
		t.Errorf("after delta: %v", ids)
	}
}

func TestClockAndExpiry(t *testing.T) {
	r := NewReceiver(zone, 100)
	// A local clock that is behind must not cost the protection.
	ahead := snapshot(1)
	ahead.MasterTimeMs = now + 24*3600*1000
	if err := r.Apply(ahead, now); err != nil {
		t.Errorf("master clock ahead: %v", err)
	}
	expired := snapshot(2)
	expired.ValidUntilMs = now
	if err := r.Apply(expired, now); !errors.Is(err, ErrExpired) {
		t.Errorf("valid_until == now: %v", err)
	}
}

func TestEntryValidation(t *testing.T) {
	admin := func(d wire.Decision) wire.Decision {
		d.AdminWide, d.Source, d.AuditID, d.ExpiresAtMs = true, wire.Manual, 7, now+hour
		return d
	}
	tests := []struct {
		name string
		d    wire.Decision
	}{
		{"wide without admin_wide", dec(1, "10.0.0.0/16", wire.Block)},
		{"default route", dec(2, "0.0.0.0/0", wire.Block)},
		{"admin_wide not manual", func() wire.Decision { d := admin(dec(3, "10.0.0.0/16", wire.Block)); d.Source = wire.Local; return d }()},
		{"admin_wide without audit", func() wire.Decision { d := admin(dec(4, "10.0.0.0/16", wire.Block)); d.AuditID = 0; return d }()},
		{"admin_wide shareable", func() wire.Decision { d := admin(dec(5, "10.0.0.0/16", wire.Block)); d.Shareable = true; return d }()},
		{"admin_wide ttl too long", func() wire.Decision {
			d := admin(dec(6, "10.0.0.0/16", wire.Block))
			d.ExpiresAtMs = now + 8*24*hour
			return d
		}()},
		{"foreign zone", func() wire.Decision { d := dec(7, "192.0.2.7/32", wire.Block); d.Zone = "zone-b"; return d }()},
		{"strike above 255", func() wire.Decision { d := dec(8, "192.0.2.8/32", wire.Block); d.Strike = 256; return d }()},
		{"expires before created", func() wire.Decision { d := dec(9, "192.0.2.9/32", wire.Block); d.ExpiresAtMs = now; return d }()},
		{"unknown action", dec(10, "192.0.2.10/32", "punish")},
		{"bad id", func() wire.Decision { d := dec(11, "192.0.2.11/32", wire.Block); d.ID = "ABCD"; return d }()},
		{"ipv4 mapped default route", dec(12, "::ffff:0:0/96", wire.Block)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewReceiver(zone, 100)
			apply(t, r, snapshot(1, dec(100, "192.0.2.100/32", wire.Block), tt.d))
			if len(r.entries) != 1 || r.Discarded != 1 {
				t.Errorf("entries %d, discarded %d; want the valid entry only", len(r.entries), r.Discarded)
			}
		})
	}
	// admin_wide done right is kept and marked wide.
	r := NewReceiver(zone, 100)
	apply(t, r, snapshot(1, admin(dec(20, "10.0.0.0/16", wire.Block))))
	if e := r.entries[fmt.Sprintf("%032x", 20)]; !e.Wide || e.Target != pfx("10.0.0.0/16") {
		t.Errorf("admin_wide entry: %+v", e)
	}
}

func TestDesiredFiltersAndAllowWins(t *testing.T) {
	r := NewReceiver(zone, 100)
	expired := dec(2, "192.0.2.2/32", wire.Block)
	expired.ExpiresAtMs = now + 1
	apply(t, r, snapshot(1,
		dec(1, "192.0.2.0/24", wire.Block),
		expired,
		dec(3, "198.51.100.1/32", wire.Observe),
		dec(4, "192.0.2.128/25", wire.Allow),
	))
	d := r.DesiredBlocks(now+10, netset.New(), Limits{MaxParts: 100, MaxWide: 10, MaxBlocks: 100})
	if len(d.Blocks) != 1 || d.Blocks[0].Net != pfx("192.0.2.0/25") || d.Blocks[0].ExpiresMs != now+100_000 {
		t.Fatalf("blocks = %+v", d.Blocks)
	}
	if len(d.Cases) != 1 || d.Cases[0].Kind != CaseCut {
		t.Errorf("cases = %+v", d.Cases)
	}
}

func TestDesiredBudgetsAndProtected(t *testing.T) {
	r := NewReceiver(zone, 100)
	apply(t, r, snapshot(1, dec(1, "192.0.2.0/24", wire.Block)))
	protected := netset.New(pfx("192.0.2.10/32"))

	d := r.DesiredBlocks(now, protected, Limits{MaxParts: 100, MaxWide: 10, MaxBlocks: 100})
	if len(d.Blocks) != 8 {
		t.Errorf("cut around one address: %d blocks, want 8", len(d.Blocks))
	}
	for _, b := range d.Blocks {
		if b.Net.Contains(pfx("192.0.2.10/32").Addr()) {
			t.Errorf("protected address inside %s", b.Net)
		}
	}

	d = r.DesiredBlocks(now, protected, Limits{MaxParts: 3, MaxWide: 10, MaxBlocks: 100})
	if len(d.Blocks) != 0 || len(d.Cases) != 1 || d.Cases[0].Kind != CaseRejectedPart {
		t.Errorf("budget 3: blocks %v, cases %+v; want the entry rejected whole", d.Blocks, d.Cases)
	}
}

func TestDesiredWideLimitTieBreak(t *testing.T) {
	r := NewReceiver(zone, 100)
	var ups []wire.Decision
	for i, score := range []float64{5, 1, 1, 3} {
		d := dec(i+1, fmt.Sprintf("10.%d.0.0/16", i), wire.Block)
		d.AdminWide, d.Source, d.AuditID, d.ExpiresAtMs = true, wire.Manual, 9, now+hour
		d.Score = score
		if i == 2 {
			d.ExpiresAtMs = now + hour - 1 // same score as decision 2, shorter life: dropped first
		}
		ups = append(ups, d)
	}
	apply(t, r, snapshot(1, ups...))
	d := r.DesiredBlocks(now, netset.New(), Limits{MaxParts: 100, MaxWide: 2, MaxBlocks: 100})
	got := map[string]bool{}
	for _, b := range d.Blocks {
		got[b.Net.String()] = true
	}
	// Scores 1, 1 (decision 3 dropped as it expires first) and 3: the two lowest go, leaving 10.0.0.0/16 (score 5)
	// and 10.3.0.0/16 (score 3).
	if !got["10.0.0.0/16"] || !got["10.3.0.0/16"] || len(got) != 2 {
		t.Errorf("wide blocks kept: %v", got)
	}
	var wide int
	for _, c := range d.Cases {
		if c.Kind == CaseRejectedWide {
			wide++
		}
	}
	if wide != 2 {
		t.Errorf("wide cases = %d, want 2", wide)
	}
}

func TestEvictionAtLimit(t *testing.T) {
	r := NewReceiver(zone, 2)
	a, b, c := dec(1, "192.0.2.1/32", wire.Block), dec(2, "192.0.2.2/32", wire.Block), dec(3, "192.0.2.3/32", wire.Block)
	a.Score, b.Score, c.Score = 1, 9, 5
	apply(t, r, snapshot(1, a, b, c))
	if r.Evicted != 1 || len(r.entries) != 2 {
		t.Fatalf("evicted %d, entries %d", r.Evicted, len(r.entries))
	}
	if _, ok := r.entries[a.ID]; ok {
		t.Error("lowest score must be evicted")
	}
	// An allow with the lowest score is kept over a block (evicting it would re-activate a block).
	r = NewReceiver(zone, 1)
	blk, alw := dec(1, "192.0.2.1/32", wire.Block), dec(2, "192.0.2.2/32", wire.Allow)
	blk.Score, alw.Score = 5, 1
	apply(t, r, snapshot(1, blk, alw))
	if _, ok := r.entries[alw.ID]; !ok {
		t.Error("allow must be kept over a block")
	}
	if _, ok := r.entries[blk.ID]; ok {
		t.Error("block must be evicted before an allow")
	}
}

func TestAllowlist(t *testing.T) {
	r := NewReceiver(zone, 100)
	l := snapshot(1, dec(1, "192.0.2.0/24", wire.Block))
	l.Allowlist = []netip.Prefix{pfx("192.0.2.128/25")}
	apply(t, r, l)
	if got := r.Allowlist(); len(got) != 1 || got[0] != pfx("192.0.2.128/25") {
		t.Fatalf("allowlist = %v", got)
	}
	d := r.DesiredBlocks(now, netset.New(), Limits{MaxParts: 100, MaxWide: 10, MaxBlocks: 100})
	for _, b := range d.Blocks {
		if b.Net.Overlaps(pfx("192.0.2.128/25")) {
			t.Errorf("allowlisted range set: %v", b.Net)
		}
	}
	// The allowlist stays in force after valid_until.
	if len(r.Allowlist()) != 1 {
		t.Error("allowlist dropped at expiry")
	}

	zeroList := snapshot(2)
	zeroList.Allowlist = []netip.Prefix{pfx("::/0")}
	if err := r.Apply(zeroList, now); !errors.Is(err, ErrAllowlist) {
		t.Errorf("::/0 allowlist: %v", err)
	}
	tooMany := snapshot(2)
	for i := 0; i <= wire.MaxAllowlist; i++ {
		tooMany.Allowlist = append(tooMany.Allowlist, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}), 32))
	}
	if err := r.Apply(tooMany, now); !errors.Is(err, ErrAllowlist) {
		t.Errorf("oversized allowlist: %v", err)
	}
	if r.Version() != 1 || len(r.Allowlist()) != 1 {
		t.Error("rejected lists changed the state")
	}
}

func TestDeltaReplacesAllowlist(t *testing.T) {
	r := NewReceiver(zone, 100)
	l := snapshot(1)
	l.Allowlist = []netip.Prefix{pfx("203.0.113.0/24")}
	apply(t, r, l)
	delta := wire.List{Zone: zone, From: 1, Version: 2, ValidUntilMs: now + hour, MasterTimeMs: now,
		Allowlist: []netip.Prefix{pfx("198.51.100.0/24")}}
	apply(t, r, delta)
	if got := r.Allowlist(); len(got) != 1 || got[0] != pfx("198.51.100.0/24") {
		t.Errorf("delta allowlist = %v", got)
	}
}
