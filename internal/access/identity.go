// Package access is the access master (ADR-0014): accounts of small setups, their keys and enrollment
// tokens, the join of small masters, and the aggregation of their votes into decisions with quorum.
// Login identities are kept only as keyed hashes; this file holds the canonical form of e-mail addresses.
package access

import (
	"errors"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

const (
	maxAddressLen = 254
	maxLocalLen   = 64
	maxRawLen     = 1024
)

// domainAliases maps a provider domain to the one it is an alias of.
var domainAliases = map[string]string{"googlemail.com": "gmail.com"}

// dnsLabel: letters, digits and inner hyphens, one to 63 characters.
var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Rules are the canonicalisation settings of the portal.
type Rules struct {
	DotInsensitive  map[string]bool // domains whose local part ignores dots
	PlusInsensitive bool            // "name+tag" counts as "name"
}

// NewRules normalises the configured domains; invalid entries are an error.
func NewRules(dotInsensitive []string, plusInsensitive bool) (Rules, error) {
	r := Rules{DotInsensitive: map[string]bool{}, PlusInsensitive: plusInsensitive}
	for _, d := range dotInsensitive {
		n, ok := normalizeDomain(d)
		if !ok {
			return Rules{}, errors.New("invalid domain in dot_insensitive_domains: " + d)
		}
		r.DotInsensitive[n] = true
	}
	return r, nil
}

// Parsed is a checked address. Canonical is the identity; Delivery is the address for mail.
type Parsed struct {
	Canonical string
	Delivery  string
	Domain    string
}

// ParseEmail checks raw and returns its canonical identity; ok is false for anything that is not a plain
// address (no quoted strings, no IP literals, no control characters).
func ParseEmail(raw string, rules Rules) (Parsed, bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) > maxRawLen {
		return Parsed{}, false
	}
	s := norm.NFKC.String(raw)
	if len(s) > maxAddressLen {
		return Parsed{}, false
	}
	for _, c := range s {
		if c < 0x21 || c == 0x7f {
			return Parsed{}, false
		}
	}
	local, domain, ok := strings.Cut(s, "@")
	if !ok || strings.Contains(domain, "@") || !localOK(local) {
		return Parsed{}, false
	}
	domain, ok = normalizeDomain(domain)
	if !ok {
		return Parsed{}, false
	}
	canonDomain := domain
	if alias, ok := domainAliases[domain]; ok {
		canonDomain = alias
	}
	lower := norm.NFKC.String(strings.ToLower(local))
	if !localOK(lower) {
		return Parsed{}, false
	}
	if rules.PlusInsensitive {
		lower, _, _ = strings.Cut(lower, "+")
	}
	if rules.DotInsensitive[canonDomain] {
		lower = strings.ReplaceAll(lower, ".", "")
	}
	if lower == "" {
		return Parsed{}, false
	}
	p := Parsed{Canonical: lower + "@" + canonDomain, Delivery: local + "@" + domain, Domain: domain}
	if len(p.Canonical) > maxAddressLen || len(p.Delivery) > maxAddressLen {
		return Parsed{}, false
	}
	return p, true
}

// localOK accepts dot-atoms of letters, digits and ._+- only.
func localOK(local string) bool {
	if local == "" || len(local) > maxLocalLen || strings.HasPrefix(local, ".") ||
		strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return false
	}
	for _, c := range local {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._+-", c)) {
			return false
		}
	}
	return true
}

// normalizeDomain returns the lower-case ASCII form (IDNA) of a DNS name with at least two labels.
func normalizeDomain(raw string) (string, bool) {
	d := strings.TrimSuffix(norm.NFKC.String(strings.TrimSpace(raw)), ".")
	if d == "" || len(d) > 253 {
		return "", false
	}
	ascii, err := idna.Lookup.ToASCII(d)
	if err != nil {
		return "", false
	}
	labels := strings.Split(ascii, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, l := range labels {
		if !dnsLabel.MatchString(l) {
			return "", false
		}
	}
	tld := labels[len(labels)-1]
	if strings.Trim(tld, "0123456789") == "" {
		return "", false // all digits: an IPv4 address, not a domain
	}
	return ascii, true
}

// Mask shows the first letter of the local part and the host, never more (for the admin and the owner).
func Mask(canonical string) string {
	local, domain, _ := strings.Cut(canonical, "@")
	host, tld := domain, ""
	if i := strings.LastIndex(domain, "."); i >= 0 {
		host, tld = domain[:i], domain[i+1:]
	}
	return first(local) + "***@" + first(host) + "***." + tld
}

func first(s string) string {
	for _, r := range s {
		return string(r)
	}
	return ""
}
