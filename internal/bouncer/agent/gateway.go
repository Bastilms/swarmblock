package agent

import (
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// Sources of the default gateways. Commands run with fixed paths and arguments, never through a shell.
const (
	procRoute   = "/proc/net/route"
	procRoute6  = "/proc/net/ipv6_route"
	netstatPath = "/usr/bin/netstat"
	routePath   = `C:\Windows\System32\route.exe`
)

// readGateways returns the default gateways of this host. A gateway is never blocked (ADR-0016), so that the
// agent cannot cut itself off from the network it reaches its master through.
func readGateways(ctx context.Context, run runner) ([]netip.Addr, error) {
	switch runtime.GOOS {
	case "linux":
		v4, err := os.ReadFile(procRoute)
		if err != nil {
			return nil, err
		}
		out := parseProcRoute(string(v4))
		// IPv6 may be switched off: then there is no file and no IPv6 gateway.
		v6, err := os.ReadFile(procRoute6)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return append(out, parseProcRoute6(string(v6))...), nil
	case "freebsd":
		out, err := run.output(ctx, netstatPath, []string{"-rn"}, nil)
		if err != nil {
			return nil, err
		}
		return parseNetstatDefault(string(out)), nil
	case "windows":
		out, err := run.output(ctx, routePath, []string{"print"}, nil)
		if err != nil {
			return nil, err
		}
		return parseRoutePrint(string(out)), nil
	}
	return nil, nil
}

// parseProcRoute reads /proc/net/route: the default rows, whose gateway is little-endian hex.
func parseProcRoute(text string) []netip.Addr {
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
		out = append(out, netip.AddrFrom4([4]byte{byte(gw), byte(gw >> 8), byte(gw >> 16), byte(gw >> 24)}))
	}
	return out
}

// parseProcRoute6 reads /proc/net/ipv6_route: the default rows, whose next hop is 32 hex digits.
func parseProcRoute6(text string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || len(f[0]) != 32 || len(f[4]) != 32 || f[1] != "00" {
			continue
		}
		if strings.Trim(f[0], "0") != "" {
			continue
		}
		nh, err := hex.DecodeString(f[4])
		if err != nil || len(nh) != 16 || allZero(nh) {
			continue
		}
		out = append(out, netip.AddrFrom16([16]byte(nh)))
	}
	return out
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// parseNetstatDefault reads `netstat -rn` (FreeBSD): lines `default <gateway> <flags> ...`. A zone suffix
// (fe80::1%em0) is dropped.
func parseNetstatDefault(text string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "default" {
			continue
		}
		if a, ok := parseGateway(f[1]); ok {
			out = append(out, a)
		}
	}
	return out
}

// parseRoutePrint reads `route print` (Windows): IPv4 lines `0.0.0.0 0.0.0.0 <gateway> <interface> <metric>` and
// IPv6 lines `<if> <metric> ::/0 <gateway>`.
func parseRoutePrint(text string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) >= 5 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0":
			if a, err := netip.ParseAddr(f[2]); err == nil {
				out = append(out, a)
			}
		case len(f) >= 4 && f[2] == "::/0":
			if a, ok := parseGateway(f[3]); ok {
				out = append(out, a)
			}
		}
	}
	return out
}

// parseGateway parses an address, dropping a zone suffix.
func parseGateway(s string) (netip.Addr, bool) {
	s, _, _ = strings.Cut(s, "%")
	a, err := netip.ParseAddr(s)
	return a, err == nil
}
