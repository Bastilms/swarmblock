package master

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
)

// ownState holds the addresses of this host (ADR-0016, own_addresses.rs). Interface addresses protect new blocks
// and, once read, existing blocks. A default gateway protects new blocks from the read that finds it; existing
// blocks only after it was seen in two consecutive successful reads, because the local network can inject one.
// Guarded by allowMu.
type ownState struct {
	interfaces  []netip.Prefix
	gateways    []netip.Prefix // seen in the last successful read
	gwConfirmed []netip.Prefix // seen in the last two successful reads
}

// protectNew are the networks that protect new blocks.
func (o ownState) protectNew() []netip.Prefix {
	return append(append([]netip.Prefix{}, o.interfaces...), o.gateways...)
}

// protectAdjust are the networks that protect existing blocks.
func (o ownState) protectAdjust() []netip.Prefix {
	return append(append([]netip.Prefix{}, o.interfaces...), o.gwConfirmed...)
}

// ownRaw is what one read of the host returned. A nil interfaces list or an empty route table name a failed part.
type ownRaw struct {
	interfaces []netip.Addr
	routeV4    string
	routeV6    string
}

// readOwnSystem reads the interface addresses and the default routes (Linux /proc; missing tables list no gateway).
// Each part fails on its own: the other part is still returned.
func readOwnSystem() (r ownRaw, ifaceErr, routeErr error) {
	addrs, ifaceErr := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
				r.interfaces = append(r.interfaces, ip)
			}
		}
	}
	v4, err4 := readOptional("/proc/net/route")
	v6, err6 := readOptional("/proc/net/ipv6_route")
	r.routeV4, r.routeV6 = v4, v6
	return r, ifaceErr, errors.Join(err4, err6)
}

// readOptional returns the file text, or "" if the file does not exist.
func readOptional(path string) (string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return string(b), err
}

// isOwnCandidate reports whether a is a host address worth protecting: loopback, link-local, multicast and
// unspecified addresses are left to the built-in set.
func isOwnCandidate(a netip.Addr) bool {
	return !(a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast())
}

// hostNets returns the /32 and /128 networks of the candidate addresses, IPv4-mapped ones normalised, sorted and
// without duplicates. Host networks are never merged: two neighbours are two hosts.
func hostNets(ips []netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range ips {
		a = a.Unmap()
		if isOwnCandidate(a) {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	slices.SortFunc(out, netset.Compare)
	return slices.Compact(out)
}

// parseRouteV4 returns the gateways of the default routes in /proc/net/route: destination and mask 00000000 and a
// non-zero gateway. The gateway is a little-endian hex word.
func parseRouteV4(text string) []netip.Addr {
	var out []netip.Addr
	for i, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		gw, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil || gw == 0 {
			continue
		}
		out = append(out, netip.AddrFrom4([4]byte{byte(gw), byte(gw >> 8), byte(gw >> 16), byte(gw >> 24)}))
	}
	return out
}

// parseRouteV6 returns the next hops of the ::/0 routes in /proc/net/ipv6_route.
func parseRouteV6(text string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || len(f[0]) != 32 || len(f[4]) != 32 || f[1] != "00" || strings.Trim(f[0], "0") != "" {
			continue
		}
		var b [16]byte
		raw, err := hex.DecodeString(f[4])
		if err != nil {
			continue
		}
		copy(b[:], raw)
		if a := netip.AddrFrom16(b); !a.IsUnspecified() {
			out = append(out, a)
		}
	}
	return out
}

// gatewayNets returns the host networks of the default gateways of both tables.
func gatewayNets(r ownRaw) []netip.Prefix {
	return hostNets(append(parseRouteV4(r.routeV4), parseRouteV6(r.routeV6)...))
}

// apply updates the own addresses from one read. A failed part keeps its last set and does not count as a read for
// the gateway rule. It returns the networks that newly protect existing blocks.
func (m *ownState) apply(r ownRaw, hasIfaces, hasRoutes bool) []netip.Prefix {
	before := m.protectAdjust()
	if hasIfaces {
		m.interfaces = hostNets(r.interfaces)
	}
	if hasRoutes {
		gws := gatewayNets(r)
		var confirmed []netip.Prefix
		for _, g := range gws {
			for _, old := range m.gateways {
				if g == old {
					confirmed = append(confirmed, g)
					break
				}
			}
		}
		m.gateways = gws
		m.gwConfirmed = confirmed
	}
	var added []netip.Prefix
	for _, p := range m.protectAdjust() {
		if !containsPrefix(before, p) {
			added = append(added, p)
		}
	}
	return added
}

func containsPrefix(ps []netip.Prefix, p netip.Prefix) bool {
	for _, q := range ps {
		if q == p {
			return true
		}
	}
	return false
}

// readOwnAddrs reads this host and updates its addresses. It returns the networks that newly protect existing
// blocks; the caller adjusts them.
func (m *Master) readOwnAddrs() []netip.Prefix {
	r, ifaceErr, routeErr := m.readOwn()
	if ifaceErr != nil {
		m.log.Warn("cannot read interface addresses; keeping the last known set", "error", ifaceErr)
	}
	if routeErr != nil {
		m.log.Warn("cannot read the routing tables; keeping the last known gateways", "error", routeErr)
	}
	m.allowMu.Lock()
	defer m.allowMu.Unlock()
	return m.own.apply(r, ifaceErr == nil, routeErr == nil)
}
