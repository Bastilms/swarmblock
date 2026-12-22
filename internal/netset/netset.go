// Package netset does the prefix arithmetic of swarmblock: normalisation, width limits (ADR-0016),
// an immutable set of protected prefixes, cutting around them and merging siblings.
package netset

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// Errors of Check and Cut.
var (
	ErrInvalid           = errors.New("invalid prefix")
	ErrDefaultRoute      = errors.New("default route is never permitted")
	ErrTooWide           = errors.New("prefix is wider than permitted")
	ErrCoversMapped      = errors.New("ipv6 prefix covers the IPv4-mapped range")
	ErrCoversTranslation = errors.New("ipv6 prefix covers the NAT64 or IPv4-compatible range")
	ErrTooManyParts      = errors.New("cutting produces too many parts")
)

// Widths of automatic blocks and the absolute floors of admin_wide blocks (ADR-0016).
const (
	MaxWidthV4 = 24
	MaxWidthV6 = 64
	FloorV4    = 16
	FloorV6    = 32
)

// Class is the width class of a permitted prefix.
type Class int

const (
	// Standard is within the automatic width.
	Standard Class = iota
	// Wide is wider than the automatic width; only permitted with admin_wide.
	Wide
)

// NormalizeAddr maps an IPv4-mapped IPv6 address (::ffff:a.b.c.d) to IPv4. Other addresses are unchanged.
func NormalizeAddr(a netip.Addr) netip.Addr {
	return a.Unmap()
}

// Normalize maps IPv4-mapped prefixes (::ffff:0:0/96 and narrower) to IPv4 and masks the host bits.
// NAT64, IPv4-compatible and 6to4 prefixes stay IPv6. The zero prefix is returned unchanged.
func Normalize(p netip.Prefix) netip.Prefix {
	if !p.IsValid() {
		return p
	}
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(a.Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

// Key is the counting key of an address: the address itself for IPv4, its /64 for IPv6.
func Key(a netip.Addr) netip.Prefix {
	a = NormalizeAddr(a)
	if a.Is4() {
		return netip.PrefixFrom(a, 32)
	}
	return netip.PrefixFrom(a, 64).Masked()
}

// Check returns the class of p or the reason it is refused. Without adminWide only prefixes at least as
// narrow as the automatic width pass; with adminWide prefixes down to the absolute floor pass as Wide.
// Default routes, and IPv6 prefixes covering the mapped, NAT64 or IPv4-compatible ranges, never pass.
func Check(p netip.Prefix, adminWide bool) (Class, error) {
	p = Normalize(p)
	if !p.IsValid() {
		return 0, ErrInvalid
	}
	if p.Bits() == 0 {
		return 0, fmt.Errorf("%w: %v", ErrDefaultRoute, p)
	}
	if p.Addr().Is6() {
		if covers(p, mappedBase, 96) {
			return 0, fmt.Errorf("%w: %v", ErrCoversMapped, p)
		}
		if covers(p, nat64Base, 96) || covers(p, netip.IPv6Unspecified(), 96) {
			return 0, fmt.Errorf("%w: %v", ErrCoversTranslation, p)
		}
	}
	standard, floor := MaxWidthV4, FloorV4
	if p.Addr().Is6() {
		standard, floor = MaxWidthV6, FloorV6
	}
	switch {
	case p.Bits() >= standard:
		return Standard, nil
	case adminWide && p.Bits() >= floor:
		return Wide, nil
	case adminWide:
		return 0, fmt.Errorf("%w: %v (minimum /%d)", ErrTooWide, p, floor)
	}
	return 0, fmt.Errorf("%w: %v (minimum /%d)", ErrTooWide, p, standard)
}

// Base addresses of the /96 ranges that a prefix must not cover.
var (
	mappedBase = netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff})        // ::ffff:0:0
	nat64Base  = netip.AddrFrom16([16]byte{1: 0x64, 2: 0xff, 3: 0x9b}) // 64:ff9b::
)

// covers reports whether p is at least as wide as /bits and contains base.
func covers(p netip.Prefix, base netip.Addr, bits int) bool {
	return p.Bits() <= bits && p.Contains(base)
}

// Set is an immutable set of prefixes, stored as disjoint networks sorted by address.
type Set struct {
	nets []netip.Prefix
}

// New builds a set. Invalid prefixes are ignored, so callers validate their input first; contained
// prefixes are dropped, so the members are disjoint.
func New(ps ...netip.Prefix) *Set {
	sorted := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		if p = Normalize(p); p.IsValid() {
			sorted = append(sorted, p)
		}
	}
	slices.SortFunc(sorted, Compare)
	out := sorted[:0]
	for _, p := range sorted {
		// Sorted by start, then width: a container of p is always the last kept member.
		if n := len(out); n > 0 && out[n-1].Contains(p.Addr()) {
			continue
		}
		out = append(out, p)
	}
	return &Set{nets: out}
}

// Builtin returns the never-block set (ADR-0016): loopback, private, link-local, CGNAT, multicast,
// reserved and documentation networks.
func Builtin() *Set {
	return New(parse(
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "100::/64", "2001:2::/48", "2001:db8::/32", "3fff::/20",
		"fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	)...)
}

// parse converts constant prefix texts; a text that does not parse is dropped and TestBuiltin catches it.
func parse(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// Prefixes returns the members in ascending order. The slice is a copy.
func (s *Set) Prefixes() []netip.Prefix {
	return slices.Clone(s.nets)
}

// Len returns the number of members.
func (s *Set) Len() int {
	return len(s.nets)
}

// Match returns the member that contains a: the longest match. Members are disjoint, so it is unique.
func (s *Set) Match(a netip.Addr) (netip.Prefix, bool) {
	a = NormalizeAddr(a)
	i, _ := slices.BinarySearchFunc(s.nets, a, func(p netip.Prefix, a netip.Addr) int {
		return p.Addr().Compare(a)
	})
	// i is the first member starting after a, or the one starting at a; a container starts at or before a.
	if i < len(s.nets) && s.nets[i].Addr() == a {
		return s.nets[i], true
	}
	if i > 0 && s.nets[i-1].Contains(a) {
		return s.nets[i-1], true
	}
	return netip.Prefix{}, false
}

// Covers reports whether one member contains all of p.
func (s *Set) Covers(p netip.Prefix) bool {
	p = Normalize(p)
	m, ok := s.Match(p.Addr())
	return ok && m.Bits() <= p.Bits()
}

// Overlaps reports whether p shares an address with a member: equal, containing or contained.
func (s *Set) Overlaps(p netip.Prefix) bool {
	p = Normalize(p)
	// The first member starting at or after p's start is the only one inside p that can exist.
	i, _ := slices.BinarySearchFunc(s.nets, p.Addr(), func(m netip.Prefix, a netip.Addr) int {
		return m.Addr().Compare(a)
	})
	if i < len(s.nets) && p.Contains(s.nets[i].Addr()) {
		return true
	}
	// Only the member before i can start before p and still contain p's start.
	return i > 0 && s.nets[i-1].Contains(p.Addr())
}

// Cut splits p into the largest prefixes that cover p without any address of the set, sorted ascending.
// Fully protected p gives no parts. It fails with ErrTooManyParts as soon as more than maxParts arise.
func (s *Set) Cut(p netip.Prefix, maxParts int) ([]netip.Prefix, error) {
	var out []netip.Prefix
	stack := []netip.Prefix{Normalize(p)}
	for len(stack) > 0 {
		q := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if s.Covers(q) {
			continue
		}
		if !s.Overlaps(q) {
			if len(out) >= maxParts {
				return nil, ErrTooManyParts
			}
			out = append(out, q)
			continue
		}
		// q overlaps a member it does not cover, so q is wider than that member and can be split.
		lo, hi := halves(q)
		stack = append(stack, hi, lo)
	}
	return out, nil
}

// halves splits p into its two children, lower first.
func halves(p netip.Prefix) (lo, hi netip.Prefix) {
	bits := p.Bits()
	b := p.Addr().AsSlice()
	b[bits/8] |= 0x80 >> (bits % 8)
	upper, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(p.Addr(), bits+1), netip.PrefixFrom(upper, bits+1)
}

// Merge joins sibling prefixes into their parent, repeatedly, and drops prefixes contained in others.
// The covered addresses do not change. A parent is only formed if it stays within the automatic width,
// so Merge never creates a block that Check would refuse.
func Merge(ps []netip.Prefix) []netip.Prefix {
	nets := New(ps...).nets
	out := make([]netip.Prefix, 0, len(nets))
	for _, p := range nets {
		out = append(out, p)
		for len(out) >= 2 {
			parent, ok := joinSiblings(out[len(out)-2], out[len(out)-1])
			if !ok {
				break
			}
			out = append(out[:len(out)-2], parent)
		}
	}
	return out
}

// joinSiblings returns the parent of a and b if they are the two children of it and the parent is not
// wider than the automatic width.
func joinSiblings(a, b netip.Prefix) (netip.Prefix, bool) {
	if a.Bits() != b.Bits() || a.Bits() == 0 {
		return netip.Prefix{}, false
	}
	parent := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
	standard := MaxWidthV4
	if a.Addr().Is6() {
		standard = MaxWidthV6
	}
	if parent.Bits() < standard || parent != netip.PrefixFrom(b.Addr(), b.Bits()-1).Masked() {
		return netip.Prefix{}, false
	}
	return parent, true
}

// Compare orders prefixes by address, then by width, the wider prefix first.
func Compare(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}
