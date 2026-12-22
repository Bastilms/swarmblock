package netset

import (
	"errors"
	"net/netip"
	"testing"
)

func pfx(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNormalize(t *testing.T) {
	tests := []struct{ in, want string }{
		{"::ffff:192.0.2.5/120", "192.0.2.0/24"},
		{"::ffff:192.0.2.5/128", "192.0.2.5/32"},
		{"192.0.2.77/24", "192.0.2.0/24"},
		{"2001:db8::1234/64", "2001:db8::/64"},
		{"64:ff9b::102:304/128", "64:ff9b::102:304/128"},
		{"2002:102:304::/48", "2002:102:304::/48"},
	}
	for _, tt := range tests {
		if got := Normalize(pfx(t, tt.in)); got != pfx(t, tt.want) {
			t.Errorf("Normalize(%s) = %s, want %s", tt.in, got, tt.want)
		}
	}
	if a := NormalizeAddr(netip.MustParseAddr("::ffff:1.2.3.4")); a.String() != "1.2.3.4" {
		t.Errorf("NormalizeAddr = %s", a)
	}
}

func TestCheck(t *testing.T) {
	tests := []struct {
		in        string
		adminWide bool
		want      Class
		err       error
	}{
		{"192.0.2.0/24", false, Standard, nil},
		{"192.0.2.1/32", false, Standard, nil},
		{"192.0.2.0/23", false, 0, ErrTooWide},
		{"2001:db8::/64", false, Standard, nil},
		{"2001:db8::/63", false, 0, ErrTooWide},
		{"192.0.2.0/23", true, Wide, nil},
		{"10.0.0.0/16", true, Wide, nil},
		{"10.0.0.0/15", true, 0, ErrTooWide},
		{"2001:db8::/63", true, Wide, nil},
		{"2001:db8::/31", true, 0, ErrTooWide},
		{"0.0.0.0/0", true, 0, ErrDefaultRoute},
		{"::/0", false, 0, ErrDefaultRoute},
		{"::/64", true, 0, ErrCoversMapped},
		{"::ffff:0:0/95", false, 0, ErrCoversMapped},
		{"::ffff:192.0.2.0/120", false, Standard, nil},
		{"::ffff:192.0.2.0/119", false, 0, ErrTooWide},
		{"64:ff9b::/96", true, 0, ErrCoversTranslation},
		{"64:ff9b::/48", true, 0, ErrCoversTranslation},
		{"::/96", true, 0, ErrCoversTranslation},
		{"64:ff9b::/97", false, Standard, nil},
		{"64:ff9b::1.2.3.0/120", false, Standard, nil},
		{"2002:102:304::/64", false, Standard, nil},
	}
	for _, tt := range tests {
		got, err := Check(pfx(t, tt.in), tt.adminWide)
		if !errors.Is(err, tt.err) || (err == nil && got != tt.want) {
			t.Errorf("Check(%s, admin=%v) = %v, %v; want %v, %v", tt.in, tt.adminWide, got, err, tt.want, tt.err)
		}
	}
}

func TestKey(t *testing.T) {
	tests := map[string]string{
		"192.0.2.5":                 "192.0.2.5/32",
		"::ffff:1.2.3.4":            "1.2.3.4/32",
		"2001:db8:1:2:aaaa:bbbb::1": "2001:db8:1:2::/64",
		"64:ff9b::1.2.3.4":          "64:ff9b::/64",
	}
	for in, want := range tests {
		if got := Key(netip.MustParseAddr(in)); got != pfx(t, want) {
			t.Errorf("Key(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestSetQueries(t *testing.T) {
	s := New(pfx(t, "10.0.5.7/32"), pfx(t, "192.0.2.1/32"), pfx(t, "10.0.0.0/8"), pfx(t, "2001:db8::/32"))
	// 10.0.5.7/32 is inside 10/8 and must be dropped.
	if s.Len() != 3 {
		t.Fatalf("Len = %d, want 3", s.Len())
	}
	overlaps := map[string]bool{
		"10.0.0.0/16":     true,  // contains members
		"10.0.5.0/24":     true,  // inside a member
		"10.0.5.7/32":     true,  // equal
		"11.0.0.0/8":      false, // disjoint
		"192.0.2.0/24":    true,  // contains a host member
		"192.0.2.2/32":    false,
		"2001:db9::/64":   false,
		"2001:db8:5::/64": true,
	}
	for in, want := range overlaps {
		if got := s.Overlaps(pfx(t, in)); got != want {
			t.Errorf("Overlaps(%s) = %v, want %v", in, got, want)
		}
	}
	if m, ok := s.Match(netip.MustParseAddr("10.1.2.3")); !ok || m != pfx(t, "10.0.0.0/8") {
		t.Errorf("Match(10.1.2.3) = %v, %v", m, ok)
	}
	if _, ok := s.Match(netip.MustParseAddr("11.0.0.1")); ok {
		t.Error("Match(11.0.0.1) found a member")
	}
	if !s.Covers(pfx(t, "10.1.0.0/16")) || s.Covers(pfx(t, "10.0.0.0/7")) {
		t.Error("Covers wrong")
	}
	if !s.Covers(pfx(t, "::ffff:10.1.0.0/112")) {
		t.Error("Covers must normalise the mapped form")
	}
	if !Builtin().Overlaps(pfx(t, "::ffff:10.0.0.0/120")) {
		t.Error("mapped form must hit the IPv4 built-in set")
	}
}

func TestBuiltin(t *testing.T) {
	b := Builtin()
	if b.Len() != 25 {
		t.Fatalf("built-in set has %d members, want 25 (every constant must parse)", b.Len())
	}
	for _, a := range []string{"10.1.2.3", "172.16.0.1", "127.0.0.1", "100.64.0.1", "::1", "fd00::1", "fe80::1", "ff02::1", "2001:db8::1", "::ffff:10.0.0.1"} {
		if !overlapsAddr(b, a) {
			t.Errorf("%s must be protected", a)
		}
	}
	for _, a := range []string{"45.33.32.156", "8.8.8.8", "172.32.0.1", "2606:4700::1111"} {
		if overlapsAddr(b, a) {
			t.Errorf("%s must not be protected", a)
		}
	}
}

func overlapsAddr(s *Set, a string) bool {
	addr := netip.MustParseAddr(a)
	return s.Overlaps(netip.PrefixFrom(addr, addr.BitLen()))
}

func TestCutSingleAddressInSlash16(t *testing.T) {
	s := New(pfx(t, "10.0.5.7/32"))
	parts, err := s.Cut(pfx(t, "10.0.0.0/16"), 16)
	if err != nil {
		t.Fatal(err)
	}
	// One sibling per level from /17 to /32: 16 parts.
	if len(parts) != 16 {
		t.Fatalf("got %d parts, want 16: %v", len(parts), parts)
	}
	if !contains(parts, pfx(t, "10.0.128.0/17")) {
		t.Errorf("parts %v lack 10.0.128.0/17", parts)
	}
	if !contains(parts, pfx(t, "10.0.5.6/32")) {
		t.Errorf("parts %v lack 10.0.5.6/32", parts)
	}
	checkExactCover(t, pfx(t, "10.0.0.0/16"), s, parts)
	if _, err := s.Cut(pfx(t, "10.0.0.0/16"), 15); !errors.Is(err, ErrTooManyParts) {
		t.Errorf("limit 15: err = %v, want ErrTooManyParts", err)
	}
	if parts, err := New(pfx(t, "10.0.5.7/32")).Cut(pfx(t, "10.0.5.7/32"), 0); err != nil || len(parts) != 0 {
		t.Errorf("fully protected: %v, %v", parts, err)
	}
}

func TestCutMultipleAndEdges(t *testing.T) {
	s := New(pfx(t, "10.0.5.7/32"), pfx(t, "10.0.8.0/22"), pfx(t, "10.0.0.0/32"), pfx(t, "10.9.0.0/24"))
	net := pfx(t, "10.0.0.0/16")
	parts, err := s.Cut(net, 1000)
	if err != nil {
		t.Fatal(err)
	}
	checkExactCover(t, net, s, parts)

	none := New(pfx(t, "10.0.0.0/8"))
	if parts, _ := none.Cut(pfx(t, "192.0.2.0/24"), 1); len(parts) != 1 || parts[0] != pfx(t, "192.0.2.0/24") {
		t.Errorf("no overlap: %v", parts)
	}
	if parts, _ := none.Cut(pfx(t, "10.1.0.0/24"), 0); len(parts) != 0 {
		t.Errorf("inside protected: %v", parts)
	}
}

func TestCutIPv6(t *testing.T) {
	s := New(pfx(t, "2001:db8::1/128"))
	net := pfx(t, "2001:db8::/64")
	parts, err := s.Cut(net, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) != 64 {
		t.Fatalf("got %d parts, want 64", len(parts))
	}
	// The address space left is 2^64 - 1.
	var total uint64
	for _, p := range parts {
		total += uint64(1) << (128 - p.Bits())
		if s.Overlaps(p) || !net.Contains(p.Addr()) {
			t.Errorf("part %s overlaps or leaves %s", p, net)
		}
	}
	if total != 1<<64-1 {
		t.Errorf("covered space %d, want 2^64-1", total)
	}
	checkExactCover(t, net, s, parts)
}

func TestMerge(t *testing.T) {
	ps := []netip.Prefix{
		pfx(t, "10.0.0.0/24"), pfx(t, "10.0.1.0/24"), pfx(t, "10.0.0.0/25"), pfx(t, "10.0.0.128/25"),
	}
	// /23 would be wider than the automatic width, so 10.0.0.0/24 and 10.0.1.0/24 stay apart.
	got := Merge(ps)
	want := []netip.Prefix{pfx(t, "10.0.0.0/24"), pfx(t, "10.0.1.0/24")}
	if !equal(got, want) {
		t.Errorf("Merge = %v, want %v", got, want)
	}
	got = Merge([]netip.Prefix{pfx(t, "10.0.0.0/25"), pfx(t, "10.0.0.128/25"), pfx(t, "10.0.0.2/32"), pfx(t, "10.0.0.128/26")})
	want = []netip.Prefix{pfx(t, "10.0.0.0/24")}
	if !equal(got, want) {
		t.Errorf("Merge = %v, want %v", got, want)
	}
	got = Merge([]netip.Prefix{pfx(t, "10.0.0.0/25"), pfx(t, "10.0.1.128/25")})
	if len(got) != 2 {
		t.Errorf("adjacent non-siblings merged: %v", got)
	}
}

func TestLargeSetQueries(t *testing.T) {
	// Hosts 10.0.0.0, 10.0.0.2, ... : 100,000 distinct members.
	ps := make([]netip.Prefix, 0, 100_000)
	for i := uint32(0); i < 100_000; i++ {
		v := 0x0a000000 + 2*i
		ps = append(ps, netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), 32))
	}
	s := New(ps...)
	if s.Len() != 100_000 {
		t.Fatalf("Len = %d", s.Len())
	}
	if !s.Overlaps(pfx(t, "10.0.0.0/16")) || s.Overlaps(pfx(t, "11.0.0.0/8")) {
		t.Error("overlap on large set wrong")
	}
	if !s.Overlaps(pfx(t, "10.0.0.0/32")) || s.Overlaps(pfx(t, "10.0.0.1/32")) {
		t.Error("host query on large set wrong")
	}
}

// checkExactCover verifies that parts are disjoint, inside net, avoid s and cover all other addresses of net.
func checkExactCover(t *testing.T, net netip.Prefix, s *Set, parts []netip.Prefix) {
	t.Helper()
	for i, a := range parts {
		if !net.Contains(a.Addr()) || a.Bits() < net.Bits() {
			t.Errorf("part %s not inside %s", a, net)
		}
		if s.Overlaps(a) {
			t.Errorf("part %s overlaps protected set", a)
		}
		for _, b := range parts[i+1:] {
			if a.Overlaps(b) {
				t.Errorf("parts %s and %s overlap", a, b)
			}
		}
	}
	// Enumerate the addresses of an IPv4 network of at most a /16.
	if net.Addr().Is6() || net.Bits() < 16 {
		return
	}
	base := net.Masked().Addr().As4()
	first := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	for x := uint32(0); x < 1<<(32-net.Bits()); x++ {
		v := first + x
		addr := netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
		host := netip.PrefixFrom(addr, 32)
		covered := contains(parts, host)
		if covered == s.Overlaps(host) {
			t.Fatalf("address %s: covered by parts=%v, protected=%v", addr, covered, s.Overlaps(host))
		}
	}
}

func contains(ps []netip.Prefix, p netip.Prefix) bool {
	for _, q := range ps {
		if q.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

func equal(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
