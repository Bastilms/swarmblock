package master

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// Every address of a peer name is protected once two resolutions agree, not only the first one.
func TestConfirmResolutionProtectsAllAddresses(t *testing.T) {
	f := newFederation(newMetrics())
	a := netip.MustParseAddr("192.0.2.10")
	b := netip.MustParseAddr("192.0.2.11")
	if _, fresh := f.observe("peer.example", []netip.Addr{b, a}); fresh {
		t.Fatal("first resolution confirmed")
	}
	got, fresh := f.observe("peer.example", []netip.Addr{a, b, a})
	if want := []netip.Addr{a, b}; !fresh || !slices.Equal(got, want) {
		t.Fatalf("confirmed %v (fresh %v), want %v", got, fresh, want)
	}
	// A changed set is not confirmed until the next resolution agrees with it.
	c := netip.MustParseAddr("192.0.2.12")
	if got, fresh := f.observe("peer.example", []netip.Addr{c}); fresh || !slices.Equal(got, []netip.Addr{a, b}) {
		t.Fatalf("changed set confirmed at once: %v (fresh %v)", got, fresh)
	}
}

// A refusal reason of one peer is audited once per window; the memory of these entries is bounded.
func TestShouldAuditOncePerWindowAndBounded(t *testing.T) {
	f := newFederation(newMetrics())
	if !f.shouldAudit("alpha/malformed", 0) || f.shouldAudit("alpha/malformed", auditWindowMs-1) {
		t.Fatal("repeat inside the window was audited")
	}
	if !f.shouldAudit("alpha/malformed", auditWindowMs) {
		t.Fatal("no audit after the window")
	}
	if !f.shouldAudit("beta/malformed", 1) {
		t.Fatal("another peer was not audited")
	}
	for i := range auditedMax {
		f.shouldAudit(string(rune('a'+i%26))+strings.Repeat("x", i), 1)
	}
	if len(f.audited) > auditedMax {
		t.Fatalf("%d audit entries, bound is %d", len(f.audited), auditedMax)
	}
}
