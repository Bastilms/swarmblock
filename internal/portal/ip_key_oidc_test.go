package portal

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// Open sign-in attempts count per /64 of an IPv6 address: one host cannot open more by changing its address.
func TestPendingOIDCAttemptsCountPerSixtyFour(t *testing.T) {
	s := stateTest(t)
	t0 := time.Now()
	for i := 0; i < oidcOpenPerIP; i++ {
		addr := netip.MustParseAddr(fmt.Sprintf("2001:db8:1:2::%x", i+1))
		if err := s.put(fmt.Sprint("state", i), pendingLogin{expires: t0.Add(oidcStateTTL), ip: addr}, t0); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	other := netip.MustParseAddr("2001:db8:1:2::1234")
	if err := s.put("same-net", pendingLogin{expires: t0.Add(oidcStateTTL), ip: other}, t0); !errors.Is(err, errOIDCAddrBusy) {
		t.Fatalf("attempt from the same /64 = %v, want errOIDCAddrBusy", err)
	}
	if err := s.put("elsewhere", pendingLogin{expires: t0.Add(oidcStateTTL), ip: netip.MustParseAddr("2001:db8:1:3::1")}, t0); err != nil {
		t.Fatalf("attempt from another /64: %v", err)
	}
}
