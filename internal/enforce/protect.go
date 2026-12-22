package enforce

import (
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Sources of the derived never-block set. Paths are fields so that tests can replace them.
type Sources struct {
	RouteV4, RouteV6, Resolv string
	Interfaces               bool
	Masters                  []netip.Addr
}

// SystemSources are the standard paths of the system.
func SystemSources(masters []netip.Addr) Sources {
	return Sources{
		RouteV4:    "/proc/net/route",
		RouteV6:    "/proc/net/ipv6_route",
		Resolv:     "/etc/resolv.conf",
		Interfaces: true,
		Masters:    masters,
	}
}

// ParseMasterEndpoints reads IP literals with or without a port. Host names are refused: the enforcer has no DNS,
// the daemon resolves the master and reports the addresses.
func ParseMasterEndpoints(entries []string) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(entries))
	for _, e := range entries {
		if a, err := netip.ParseAddr(e); err == nil {
			out = append(out, a)
			continue
		}
		ap, err := netip.ParseAddrPort(e)
		if err != nil {
			return nil, &endpointError{e}
		}
		out = append(out, ap.Addr())
	}
	return out, nil
}

type endpointError struct{ entry string }

func (e *endpointError) Error() string {
	return "master endpoint " + strconv.Quote(e.entry) + " is not an IP literal: the enforcer has no DNS, " +
		"so use an IP address here; the client daemon protects the master host from client.toml automatically"
}

// ParseProcNetRoute returns the IPv4 default gateways of /proc/net/route.
func ParseProcNetRoute(text string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		gw, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil || gw == 0 {
			continue
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(gw))
		out = append(out, netip.AddrFrom4(b))
	}
	return out
}

// ParseProcNetIPv6Route returns the IPv6 default gateways of /proc/net/ipv6_route.
func ParseProcNetIPv6Route(text string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || len(f[0]) != 32 || len(f[4]) != 32 || f[1] != "00" || strings.Trim(f[0], "0") != "" {
			continue
		}
		hi, errHi := strconv.ParseUint(f[4][:16], 16, 64)
		lo, errLo := strconv.ParseUint(f[4][16:], 16, 64)
		if errHi != nil || errLo != nil || hi|lo == 0 {
			continue
		}
		var b [16]byte
		binary.BigEndian.PutUint64(b[:8], hi)
		binary.BigEndian.PutUint64(b[8:], lo)
		out = append(out, netip.AddrFrom16(b))
	}
	return out
}

// ParseResolvConf returns the nameservers of resolv.conf.
func ParseResolvConf(text string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "nameserver")
		if !ok {
			continue
		}
		addr, _, _ := strings.Cut(strings.TrimSpace(rest), "%")
		if a, err := netip.ParseAddr(addr); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// Derive returns the never-block hosts of the system and the master addresses, sorted and without duplicates.
func Derive(src Sources) []netip.Prefix {
	var ips []netip.Addr
	if src.Interfaces {
		addrs, err := net.InterfaceAddrs()
		if err != nil {
			slog.Warn("cannot list interface addresses", "err", err)
		}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				ips = append(ips, p.Addr())
			}
		}
	}
	ips = append(ips, ParseProcNetRoute(readOr(src.RouteV4))...)
	ips = append(ips, ParseProcNetIPv6Route(readOr(src.RouteV6))...)
	ips = append(ips, ParseResolvConf(readOr(src.Resolv))...)
	ips = append(ips, src.Masters...)
	out := make([]netip.Prefix, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.IsValid() {
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	return sortUnique(out)
}

func readOr(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}
