// Package bouncer is the remote bouncer: it receives the signed block list like a client, sets the desired
// block set in external targets (Cloudflare lists, AWS WAF IP sets, OPNsense aliases), and serves the list to
// its own consumers and to bouncer agents.
package bouncer

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"git.ar21.de/sebleh/swarmblock/internal/list"
	"git.ar21.de/sebleh/swarmblock/internal/netset"
)

// ErrLimit is returned when the desired set does not fit a target.
var ErrLimit = errors.New("desired entries exceed the target limit")

// Target is an external system that holds the block set. A target manages only its own entries and reads
// its actual state before every change.
type Target interface {
	Name() string
	Kind() string
	// Max is the number of entries the target accepts.
	Max() int
	// Accepts tells whether the target can hold the prefix, for example IPv6 without an IPv6 set.
	Accepts(p netip.Prefix) bool
	// Foreign counts entries seen by the last List that were not written by this bouncer and are left alone.
	Foreign() int
	// List reads the own entries.
	List(ctx context.Context) ([]netip.Prefix, error)
	// Apply executes a difference: removals first, then additions. It reports what was executed; a failing
	// single change is counted, not returned, so the others still run.
	Apply(ctx context.Context, add, remove []netip.Prefix) (Applied, error)
}

// Applied counts the changes a target executed.
type Applied struct {
	Added, Removed, Failed, Deferred int
}

// Report is the outcome of one reconciliation.
type Report struct {
	Added, Removed, Unchanged, Total, Failed, Deferred int
	// WouldBlock lists the prefixes a dry run did not write.
	WouldBlock []netip.Prefix
}

// Reconcile makes the target hold want. In dry run nothing new is written: removals continue and the missing
// prefixes are reported as would-block.
func Reconcile(ctx context.Context, t Target, want []netip.Prefix, dry bool) (Report, error) {
	if len(want) > t.Max() {
		return Report{}, fmt.Errorf("%w: %d > %d", ErrLimit, len(want), t.Max())
	}
	cur, err := t.List(ctx)
	if err != nil {
		return Report{}, err
	}
	add, remove, unchanged := diff(cur, want)
	if dry {
		add = nil
	}
	var done Applied
	if len(add)+len(remove) > 0 {
		if done, err = t.Apply(ctx, add, remove); err != nil {
			return Report{}, err
		}
	}
	r := Report{
		Added:     done.Added,
		Removed:   done.Removed,
		Unchanged: unchanged,
		Total:     unchanged + done.Added + (len(remove) - done.Removed),
		Failed:    done.Failed,
		Deferred:  done.Deferred,
	}
	if dry {
		r.WouldBlock = diffAdd(cur, want)
	}
	return r, nil
}

// diff splits actual and desired state. Both are sets of normalised prefixes.
func diff(cur, want []netip.Prefix) (add, remove []netip.Prefix, unchanged int) {
	have := make(map[netip.Prefix]bool, len(cur))
	for _, p := range cur {
		have[p] = true
	}
	need := make(map[netip.Prefix]bool, len(want))
	for _, p := range want {
		need[p] = true
		if !have[p] {
			add = append(add, p)
		} else {
			unchanged++
		}
	}
	for _, p := range cur {
		if !need[p] {
			remove = append(remove, p)
		}
	}
	return add, remove, unchanged
}

func diffAdd(cur, want []netip.Prefix) []netip.Prefix {
	add, _, _ := diff(cur, want)
	return add
}

// parseEntry reads an entry of a target: an address or a prefix. Host prefixes are the same as addresses.
func parseEntry(text string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(text); err == nil {
		return netset.Normalize(p), true
	}
	a, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netset.Normalize(netip.PrefixFrom(a, a.BitLen())), true
}

// entryText is the notation for a target: single addresses without /32 or /128.
func entryText(p netip.Prefix) string {
	if p.Bits() == p.Addr().BitLen() {
		return p.Addr().String()
	}
	return p.String()
}

// capBlocks keeps the max prefixes with the highest score, then the latest expiry. Entries that a target
// cannot hold are removed first by the caller.
func capBlocks[T any](items []T, max int, score func(T) float64, expires func(T) int64) []T {
	if len(items) <= max {
		return items
	}
	out := slices.Clone(items)
	slices.SortStableFunc(out, func(a, b T) int {
		if s := cmpFloat(score(b), score(a)); s != 0 {
			return s
		}
		return cmpInt(expires(b), expires(a))
	})
	return out[:max]
}

func cmpFloat(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func cmpInt(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// ParseEntry reads an address or prefix of a target, normalised.
func ParseEntry(text string) (netip.Prefix, bool) { return parseEntry(text) }

// EntryText is the notation of an entry in targets and firewall tables: a single address without its mask.
func EntryText(p netip.Prefix) string { return entryText(p) }

// Wanted turns the blocks of a list into the prefixes a target should hold: the blocks it accepts, at most its
// limit, lowest score evicted first. evicted counts what the limit dropped.
func Wanted(t Target, blocks []list.Block) (want []netip.Prefix, evicted int) {
	var accepted []list.Block
	for _, b := range blocks {
		if t.Accepts(b.Net) {
			accepted = append(accepted, b)
		}
	}
	capped := capBlocks(accepted, t.Max(), func(x list.Block) float64 { return x.Score },
		func(x list.Block) int64 { return x.ExpiresMs })
	for _, b := range capped {
		want = append(want, b.Net)
	}
	return want, len(accepted) - len(capped)
}
