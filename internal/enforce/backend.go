// Package enforce applies the block set to the firewall: the core checks the signed messages, computes the
// blocks with its own never-block set and allowlist, and hands the result to a backend (nftables, ipset or ufw).
// The process needs CAP_NET_ADMIN and no IP network (ADR-0010).
package enforce

import (
	"context"
	"net/netip"
	"sort"
	"time"
)

// Entry is a prefix in a backend. ExpiresMs is the Unix time in milliseconds; 0 means the backend does not
// know it (only in what a backend reports).
type Entry struct {
	Net       netip.Prefix
	ExpiresMs int64
}

// Backend holds the block set in one firewall object. Methods are idempotent and only touch their own objects.
type Backend interface {
	Name() string
	// Sync makes the own objects equal to want: missing entries are added, no longer wanted ones removed,
	// and entries whose expiry deviates are renewed.
	Sync(ctx context.Context, want []Entry) error
	AddTemporary(ctx context.Context, p netip.Prefix, ttl time.Duration) error
	Remove(ctx context.Context, p netip.Prefix) error
	List(ctx context.Context) ([]Entry, error)
}

// refreshSlackMs is the tolerance from which a deviating expiry is renewed.
const refreshSlackMs = 5_000

// diff returns the entries to add (with their expiry) and the prefixes to delete. An entry present in both
// is renewed (deleted and added) only if the backend knows its expiry and it deviates by more than the slack.
func diff(current, want []Entry) (add []Entry, del []netip.Prefix) {
	cur := make(map[netip.Prefix]int64, len(current))
	for _, e := range current {
		cur[e.Net] = e.ExpiresMs
	}
	wantSet := make(map[netip.Prefix]bool, len(want))
	for _, w := range want {
		wantSet[w.Net] = true
		exp, ok := cur[w.Net]
		switch {
		case !ok:
			add = append(add, w)
		case exp != 0 && abs64(exp-w.ExpiresMs) > refreshSlackMs:
			del = append(del, w.Net)
			add = append(add, w)
		}
	}
	for _, e := range current {
		if !wantSet[e.Net] {
			del = append(del, e.Net)
		}
	}
	return add, del
}

// remainingSecs is the time left until expiresMs, at least 1 and at most MaxUint32 seconds.
func remainingSecs(expiresMs, nowMs int64) uint32 {
	ms := max(expiresMs-nowMs, 0)
	secs := ms/1000 + min(ms%1000, 1)
	return uint32(min(max(secs, 1), 1<<32-1))
}

// contains reports whether inner lies completely inside outer.
func contains(outer, inner netip.Prefix) bool {
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}

// dropContained removes entries that lie inside another entry (nftables rejects overlapping intervals).
// The result is sorted by address and width.
func dropContained(want []Entry) []Entry {
	v := append([]Entry(nil), want...)
	sort.Slice(v, func(i, j int) bool {
		a, b := v[i].Net, v[j].Net
		if a.Addr().Is4() != b.Addr().Is4() {
			return a.Addr().Is4()
		}
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c < 0
		}
		return a.Bits() < b.Bits()
	})
	var out []Entry
	for _, e := range v {
		if n := len(out); n > 0 && contains(out[n-1].Net, e.Net) && out[n-1].Net.Addr().Is4() == e.Net.Addr().Is4() {
			continue
		}
		if n := len(out); n > 0 && out[n-1].Net == e.Net {
			continue
		}
		out = append(out, e)
	}
	return out
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
