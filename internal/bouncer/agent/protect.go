package agent

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
)

// resolvConf is where the DNS resolvers of a Unix host are listed; Windows hosts have none here.
const resolvConf = "/etc/resolv.conf"

// staticProtection is the built-in set, the local allowlist and never_block (ADR-0016).
func staticProtection(cfg Config) []netip.Prefix {
	out := netset.Builtin().Prefixes()
	for _, s := range append(append([]string{}, cfg.Allowlist...), cfg.NeverBlock...) {
		if p, ok := parseNet(s); ok {
			out = append(out, p)
		}
	}
	return out
}

// localProtection is what the host derives itself: its own interface addresses, the DNS resolvers, and the
// addresses of the bouncer endpoint. The default gateways come from readGateways.
func localProtection(ctx context.Context, bouncerURL, resolvPath string) []netip.Prefix {
	var out []netip.Prefix
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if p, ok := netip.AddrFromSlice(ipn.IP); ok {
					p = p.Unmap()
					out = append(out, netip.PrefixFrom(p, p.BitLen()))
				}
			}
		}
	}
	if f, err := os.Open(resolvPath); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) == 2 && fields[0] == "nameserver" {
				if a, err := netip.ParseAddr(fields[1]); err == nil {
					out = append(out, netip.PrefixFrom(a, a.BitLen()))
				}
			}
		}
		_ = f.Close()
	}
	if u, err := url.Parse(bouncerURL); err == nil {
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		addrs, err := net.DefaultResolver.LookupNetIP(rctx, "ip", u.Hostname())
		cancel()
		if err == nil {
			for _, a := range addrs {
				a = a.Unmap() // an IPv4 address must match the IPv4 blocks of the list
				out = append(out, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	return out
}
