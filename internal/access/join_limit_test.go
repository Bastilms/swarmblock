package access

import (
	"errors"
	"net/netip"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// The join limit counts an IPv6 source per /64: the addresses of one host cannot escape it.
func TestJoinLimitCountsIPv6PerSixtyFour(t *testing.T) {
	f := newFixture(t, nil)
	junk := func(addr string) error {
		_, err := f.svc.Join(f.ctx, netip.MustParseAddr(addr), wire.JoinRequest{Token: "swba1.!!"})
		return err
	}
	// The limit is checked before the token is read: the refusals are ErrDenied, the limit shows as ErrRateLimited.
	for i := 1; i <= 20; i++ {
		if err := junk(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, byte(i)}).String()); errors.Is(err, ErrRateLimited) {
			t.Fatalf("join %d of the /64 refused early", i)
		}
	}
	if err := junk("2001:db8:1:2::ff"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("21st join of one /64 = %v, want ErrRateLimited", err)
	}
	if err := junk("2001:db8:1:3::1"); errors.Is(err, ErrRateLimited) {
		t.Fatal("another /64 is limited with the first one")
	}
}
