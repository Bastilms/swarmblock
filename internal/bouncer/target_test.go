package bouncer

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

// fakeTarget is an in-memory target; applies counts the calls that write.
type fakeTarget struct {
	max     int
	entries map[netip.Prefix]bool
	applies int
	failAdd bool
}

func (f *fakeTarget) Name() string              { return "fake" }
func (f *fakeTarget) Kind() string              { return "fake" }
func (f *fakeTarget) Max() int                  { return f.max }
func (f *fakeTarget) Accepts(netip.Prefix) bool { return true }
func (f *fakeTarget) Foreign() int              { return 0 }
func (f *fakeTarget) List(context.Context) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for p := range f.entries {
		out = append(out, p)
	}
	slices.SortFunc(out, comparePrefix)
	return out, nil
}

func (f *fakeTarget) Apply(_ context.Context, add, remove []netip.Prefix) (Applied, error) {
	f.applies++
	var done Applied
	for _, p := range remove {
		delete(f.entries, p)
		done.Removed++
	}
	if f.failAdd {
		return done, errors.New("refused")
	}
	for _, p := range add {
		f.entries[p] = true
		done.Added++
	}
	return done, nil
}

func prefixes(t *testing.T, items ...string) []netip.Prefix {
	t.Helper()
	var out []netip.Prefix
	for _, s := range items {
		p, ok := parseEntry(s)
		if !ok {
			t.Fatalf("bad entry %q", s)
		}
		out = append(out, p)
	}
	return out
}

func TestDiffSplitsAddRemoveUnchanged(t *testing.T) {
	cur := prefixes(t, "1.1.1.1", "2.2.2.0/24", "2001:db8::/64")
	want := prefixes(t, "2.2.2.0/24", "3.3.3.3")
	add, remove, unchanged := diff(cur, want)
	if !slices.Equal(add, prefixes(t, "3.3.3.3")) {
		t.Errorf("add = %v", add)
	}
	if !slices.Equal(remove, prefixes(t, "1.1.1.1", "2001:db8::/64")) {
		t.Errorf("remove = %v", remove)
	}
	if unchanged != 1 {
		t.Errorf("unchanged = %d, want 1", unchanged)
	}
}

func TestEntryTextRoundtrip(t *testing.T) {
	for _, s := range []string{"1.2.3.4", "1.2.3.0/24", "2001:db8::1", "2001:db8::/64"} {
		p, ok := parseEntry(s)
		if !ok || entryText(p) != s {
			t.Errorf("roundtrip %q -> %v %q", s, ok, entryText(p))
		}
	}
	a, _ := parseEntry("1.2.3.4/32")
	b, _ := parseEntry("1.2.3.4")
	if a != b {
		t.Error("host route differs from address")
	}
	if _, ok := parseEntry("not an ip"); ok {
		t.Error("garbage accepted")
	}
}

func TestReconcileWritesOnlyTheDifference(t *testing.T) {
	f := &fakeTarget{max: 10, entries: map[netip.Prefix]bool{prefixes(t, "1.1.1.1")[0]: true, prefixes(t, "9.9.9.9")[0]: true}}
	want := prefixes(t, "1.1.1.1", "2.2.2.2")
	r, err := Reconcile(context.Background(), f, want, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.Added != 1 || r.Removed != 1 || r.Unchanged != 1 || r.Total != 2 {
		t.Fatalf("report = %+v", r)
	}
	if _, err := Reconcile(context.Background(), f, want, false); err != nil || f.applies != 1 {
		t.Fatalf("second run wrote again: applies=%d err=%v", f.applies, err)
	}
}

func TestReconcileRejectsMoreThanTheLimit(t *testing.T) {
	f := &fakeTarget{max: 1, entries: map[netip.Prefix]bool{}}
	_, err := Reconcile(context.Background(), f, prefixes(t, "1.1.1.1", "2.2.2.2"), false)
	if !errors.Is(err, ErrLimit) || len(f.entries) != 0 {
		t.Fatalf("err = %v, entries = %d", err, len(f.entries))
	}
}

func TestDryRunWritesNothingNewButRemoves(t *testing.T) {
	f := &fakeTarget{max: 10, entries: map[netip.Prefix]bool{prefixes(t, "1.1.1.1")[0]: true, prefixes(t, "9.9.9.9")[0]: true}}
	r, err := Reconcile(context.Background(), f, prefixes(t, "1.1.1.1", "2.2.2.2"), true)
	if err != nil {
		t.Fatal(err)
	}
	if r.Added != 0 || r.Removed != 1 || r.Unchanged != 1 {
		t.Fatalf("report = %+v", r)
	}
	if !slices.Equal(r.WouldBlock, prefixes(t, "2.2.2.2")) {
		t.Errorf("would block = %v", r.WouldBlock)
	}
	if len(f.entries) != 1 {
		t.Errorf("entries after dry run = %d, want 1", len(f.entries))
	}
}

func TestCapBlocksKeepsHighestScore(t *testing.T) {
	type e struct {
		score float64
		exp   int64
	}
	in := []e{{1, 10}, {3, 5}, {3, 9}, {2, 100}}
	got := capBlocks(in, 2, func(x e) float64 { return x.score }, func(x e) int64 { return x.exp })
	want := []e{{3, 9}, {3, 5}}
	if !slices.Equal(got, want) {
		t.Fatalf("capBlocks = %v, want %v", got, want)
	}
}
