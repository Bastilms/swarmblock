package master

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
)

// maxKnownBody is the largest body read from one URL.
const maxKnownBody = 1 << 20

// knownFetchTimeout bounds one download, dial and handshake included.
const knownFetchTimeout = 60 * time.Second

// splitHTTPS parses a download URL. Only HTTPS with a host is accepted. The error never contains the URL.
func splitHTTPS(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("url must be https with a host")
	}
	return u, nil
}

// newKnownClient is the HTTP client of the known-service downloads: TLS 1.2 or later with Go's defaults (post-quantum
// key exchange preferred), no redirects, no proxy, and a connection only to public addresses.
func newKnownClient() *http.Client {
	builtin := netset.Builtin()
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return errors.New("address not public")
			}
			if _, bad := builtin.Match(ap.Addr()); bad || !ap.Addr().IsValid() {
				return errors.New("address not public")
			}
			return nil
		},
	}
	return &http.Client{
		Timeout: knownFetchTimeout,
		Transport: &http.Transport{
			DialContext:       dialer.DialContext,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
			Proxy:             nil,
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// fetchPublicHTTPS reads one URL. Errors name no URL: the host is added by the caller.
func (m *Master) fetchPublicHTTPS(ctx context.Context, raw string) ([]byte, error) {
	if _, err := splitHTTPS(raw); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, errors.New("invalid url")
	}
	resp, err := m.knownHTTP.Do(req)
	if err != nil {
		return nil, errors.New("request failed")
	}
	defer resp.Body.Close()
	if resp.TLS != nil && !pki.IsPostQuantum(*resp.TLS) {
		m.met.externalClassical.Inc("known_services")
		m.logClassicalOnce(req.URL.Host)
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	if resp.ContentLength > maxKnownBody {
		return nil, errors.New("response too large")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxKnownBody+1))
	if err != nil {
		return nil, errors.New("reading the response failed")
	}
	if len(body) > maxKnownBody {
		return nil, errors.New("response too large")
	}
	return body, nil
}

// logClassicalOnce logs that a host was reached without post-quantum key exchange, once per host.
func (m *Master) logClassicalOnce(host string) {
	if _, seen := m.classicalLogged.LoadOrStore(host, true); !seen {
		m.log.Warn("known service reached without post-quantum key exchange", "host", host)
	}
}

// fetchKnown downloads all URLs of a service. All must succeed and yield entries. The result is merged and sorted.
func (m *Master) fetchKnown(ctx context.Context, cfg KnownServiceConfig) ([]netip.Prefix, error) {
	var all []netip.Prefix
	for _, raw := range cfg.URLs {
		u, err := splitHTTPS(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", cfg.Name, err)
		}
		body, err := m.httpGet(ctx, raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", cfg.Name, u.Host, err)
		}
		list, err := parseKnownBody(body, m.builtin)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", cfg.Name, u.Host, err)
		}
		// An error page with status 200 must not look like a list that lost its entries.
		if len(list) == 0 {
			return nil, fmt.Errorf("%s: %s: the list has no addresses", cfg.Name, u.Host)
		}
		all = append(all, list...)
	}
	return mergeKnown(all), nil
}

// parseKnownBody reads a downloaded list. A JSON body yields every string value that is an address or network.
// Any other body is read line by line: '#' and ';' start a comment. One entry that is not canonical, not public or
// too wide rejects the whole body; strings that are not addresses (labels, dates, TTLs) are skipped.
func parseKnownBody(body []byte, builtin *netset.Set) ([]netip.Prefix, error) {
	if !utf8.Valid(body) {
		return nil, errors.New("the body is not UTF-8")
	}
	var cands []string
	var v any
	trimmed := strings.TrimLeft(string(body), " \t\r\n")
	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Unmarshal(body, &v) == nil {
		collectStrings(v, &cands)
	} else {
		for _, line := range strings.Split(string(body), "\n") {
			if i := strings.IndexAny(line, "#;"); i >= 0 {
				line = line[:i]
			}
			cands = append(cands, strings.Fields(line)...)
		}
	}
	var nets []netip.Prefix
	for _, c := range cands {
		p, ok := parseCandidate(c)
		if !ok {
			continue
		}
		n, err := checkKnownNet(p, builtin)
		if err != nil {
			return nil, err
		}
		nets = append(nets, n)
	}
	return mergeKnown(nets), nil
}

func collectStrings(v any, out *[]string) {
	switch x := v.(type) {
	case string:
		*out = append(*out, x)
	case []any:
		for _, e := range x {
			collectStrings(e, out)
		}
	case map[string]any:
		for _, e := range x {
			collectStrings(e, out)
		}
	}
}

// parseCandidate reads an address or a network; ok is false for anything else.
func parseCandidate(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// checkKnownNet accepts a canonical, public network no wider than /8 (IPv4) or /19 (IPv6). An IPv4-mapped prefix is
// checked as the IPv4 network it stands for.
func checkKnownNet(p netip.Prefix, builtin *netset.Set) (netip.Prefix, error) {
	if p.Masked() != p {
		return netip.Prefix{}, fmt.Errorf("%v is not a canonical network", p)
	}
	n := netset.Normalize(p)
	if min := knownMinBits[n.Addr().Is4()]; n.Bits() < min {
		return netip.Prefix{}, fmt.Errorf("%v is wider than /%d", n, min)
	}
	if builtin.Overlaps(n) {
		return netip.Prefix{}, fmt.Errorf("%v is not public address space", n)
	}
	return n, nil
}
