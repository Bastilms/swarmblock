package api

import (
	"net/http"
	"net/netip"
	"strings"
)

// clientIP is the address of the TCP peer, or, if the peer is a trusted proxy, the first untrusted address
// of X-Forwarded-For read from the right. invalid reports a malformed entry in such a header; the request
// is then refused, not charged to the proxy.
func clientIP(remoteAddr string, h http.Header, trusted []netip.Prefix) (ip netip.Addr, invalid bool) {
	peer := netip.Addr{}
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		peer = ap.Addr().Unmap()
	}
	if len(trusted) == 0 || !containsAddr(trusted, peer) {
		return peer, false
	}
	var entries []string
	for _, line := range h.Values("X-Forwarded-For") {
		entries = append(entries, strings.Split(line, ",")...)
	}
	for i := len(entries) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(strings.TrimSpace(entries[i]))
		if err != nil {
			return peer, true
		}
		addr = addr.Unmap()
		if !containsAddr(trusted, addr) {
			return addr, false
		}
	}
	return peer, false
}
