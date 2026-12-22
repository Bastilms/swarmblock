//go:build unix

package agent

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// ownIPv4 is an address of this host that is not loopback (the host's own addresses are never blocked).
func ownIPv4(t *testing.T) netip.Addr {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if p, ok := netip.AddrFromSlice(ipn.IP); ok && p.Unmap().Is4() && !p.IsLoopback() {
				return p.Unmap()
			}
		}
	}
	t.Skip("no non-loopback IPv4 address on this host")
	return netip.Addr{}
}

func containsAddr(prefixes []string, a netip.Addr) bool {
	for _, s := range prefixes {
		if p := netip.MustParsePrefix(s); p.Contains(a) {
			return true
		}
	}
	return false
}

// The never-block set, the allowlists of the config and of the master, and the derived addresses (default
// gateway, resolver, bouncer endpoint) are cut out of the blocks of the list, also when a block contains them.
// Cut means the rest of the block is still set. Public addresses are used: the built-in set already covers the
// private ranges, which would hide a missing check.
func TestProtectedAddressesAreCutOutOfListedBlocks(t *testing.T) {
	cfg := Config{NeverBlock: []string{"45.33.32.5"}, Allowlist: []string{"45.33.33.0/24"},
		BouncerURL: "https://45.33.35.5:8443"}
	h := newHarness(t, cfg)
	h.live()

	resolv := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(resolv, []byte("nameserver 45.33.36.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	nets := localProtection(context.Background(), cfg.BouncerURL, resolv)
	nets = append(nets, netip.MustParsePrefix("45.33.34.1/32")) // default gateway, as readGateways gives it
	h.a.eng.SetResolved(nets)

	until := time.Now().Add(time.Hour)
	masterAllow := []netip.Prefix{netip.MustParsePrefix("45.33.37.0/24")}
	snap := h.signedZone(testZone, 0, 1, until, masterAllow,
		block(1, "45.33.32.0/24", until), block(2, "45.33.33.0/24", until), block(3, "45.33.37.0/24", until),
		block(4, "45.33.34.0/24", until), block(5, "45.33.35.0/24", until), block(6, "45.33.36.0/24", until))
	if _, err := h.deliver(wire.SyncMessage{Snapshot: &snap}); err != nil {
		t.Fatal(err)
	}
	active := h.sync()

	for _, a := range []string{"45.33.32.5", "45.33.33.1", "45.33.37.1", "45.33.34.1", "45.33.35.5", "45.33.36.53"} {
		if containsAddr(active, netip.MustParseAddr(a)) {
			t.Errorf("protected %s is set: %v", a, active)
		}
	}
	// The rest of each cut block is set, not dropped.
	for _, a := range []string{"45.33.32.6", "45.33.34.2", "45.33.35.6", "45.33.36.54"} {
		if !containsAddr(active, netip.MustParseAddr(a)) {
			t.Errorf("%s is not set although its block was listed: %v", a, active)
		}
	}
}

// The derived addresses: resolver lines are read, the bouncer's address is taken as IPv4 (the blocks of the list
// are IPv4), and the host's own non-loopback address is included.
func TestLocalProtectionDerivesResolversBouncerAndOwnAddress(t *testing.T) {
	own := ownIPv4(t)
	resolv := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(resolv, []byte("search example\nnameserver 45.33.36.53\nnameserver fe80::53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := localProtection(context.Background(), "https://45.33.35.5:8443", resolv)
	for _, a := range []netip.Addr{netip.MustParseAddr("45.33.36.53"), netip.MustParseAddr("fe80::53"),
		netip.MustParseAddr("45.33.35.5"), own} {
		if !slices.ContainsFunc(got, func(p netip.Prefix) bool { return p.Addr() == a }) {
			t.Errorf("%s not derived: %v", a, got)
		}
	}
}
