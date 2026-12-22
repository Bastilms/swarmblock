package portal

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestIPv6LimitsUseTheSixtyFourBitPrefix(t *testing.T) {
	a := ipKey(netip.MustParseAddr("2001:db8:1:2:aaaa::1"))
	if a != ipKey(netip.MustParseAddr("2001:db8:1:2:bbbb::2")) {
		t.Fatal("two addresses of one /64 have two limits")
	}
	if a == ipKey(netip.MustParseAddr("2001:db8:1:3::1")) {
		t.Fatal("addresses of two /64 share a limit")
	}
	if ipKey(netip.MustParseAddr("::ffff:192.0.2.1")) != "192.0.2.1" {
		t.Fatal("IPv4-mapped address not judged as IPv4")
	}
}

func TestOIDCSigningAlgorithmsAreAsymmetricOnly(t *testing.T) {
	for _, alg := range oidcSigningAlgs {
		if strings.HasPrefix(alg, "HS") || alg == "none" {
			t.Fatalf("symmetric or unsigned algorithm allowed: %s", alg)
		}
	}
	if !slices.Contains(oidcSigningAlgs, "ES256") {
		t.Fatal("ES256 missing")
	}
}

func TestLoadDisposableMissingFileIsAnError(t *testing.T) {
	if _, err := LoadDisposable("/nonexistent/disposable-domains.txt"); err == nil {
		t.Fatal("missing list accepted")
	}
}

// Times are shown in UTC. An unset time (0) is shown as "-"; the reference shows the epoch instead.
func TestTimesAreFormattedAsUTC(t *testing.T) {
	cases := map[int64]string{
		0:                           "-",
		1_766_233_500_000:           "2025-12-20 12:25 UTC",
		951_782_400_000 + 3_600_000: "2000-02-29 01:00 UTC",
	}
	for ms, want := range cases {
		if got := formatTime(ms); got != want {
			t.Fatalf("formatTime(%d) = %q, want %q", ms, got, want)
		}
	}
}

func TestNetKeysAggregateIPv4_24AndIPv6_48(t *testing.T) {
	if netKey(netip.MustParseAddr("203.0.113.5")) != netKey(netip.MustParseAddr("203.0.113.200")) {
		t.Fatal("IPv4 addresses of one /24 have two network keys")
	}
	if netKey(netip.MustParseAddr("203.0.113.5")) == netKey(netip.MustParseAddr("203.0.114.5")) {
		t.Fatal("IPv4 addresses of two /24 share a network key")
	}
	if netKey(netip.MustParseAddr("2001:db8:1:2::1")) != netKey(netip.MustParseAddr("2001:db8:1:ffff::9")) {
		t.Fatal("IPv6 addresses of one /48 have two network keys")
	}
	if netKey(netip.MustParseAddr("2001:db8:1::1")) == netKey(netip.MustParseAddr("2001:db8:2::1")) {
		t.Fatal("IPv6 addresses of two /48 share a network key")
	}
}
