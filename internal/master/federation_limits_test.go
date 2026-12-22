package master

import (
	"net/netip"
	"testing"
)

func TestAddressUnits(t *testing.T) {
	cases := map[string]uint64{
		"192.0.2.1/32":    1,
		"192.0.2.0/24":    256,
		"0.0.0.0/0":       1 << 32,
		"2001:db8::1/128": 1,
		"2001:db8::/64":   256,
	}
	for s, want := range cases {
		if got := addressUnits(netip.MustParsePrefix(s)); got != want {
			t.Errorf("%s: %d units, want %d", s, got, want)
		}
	}
}

// The new-decision count of a peer restarts with each hour and is kept per peer.
func TestSourceCountResetsEachHour(t *testing.T) {
	f := newFederation(newMetrics())
	for range sourceMaxNewPerHour {
		f.countAdopted("alpha", 1000)
	}
	if f.hourCount("alpha", 2000).n < sourceMaxNewPerHour {
		t.Fatal("count lost inside the hour")
	}
	if f.hourCount("beta", 2000).n != 0 {
		t.Fatal("count shared between peers")
	}
	if f.hourCount("alpha", 1000+sourceWindowMs).n != 0 {
		t.Fatal("count not reset after the hour")
	}
}
