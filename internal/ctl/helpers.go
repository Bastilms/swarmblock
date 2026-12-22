package ctl

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
)

// Size limits of input files; the policy and allowlist limits are the ones of the admin API.
const (
	maxPolicyBytes    = 256 << 10
	maxAllowlistBytes = 256 << 10
)

// seg escapes one path segment, so that an ID cannot change the path.
func seg(s string) string { return url.PathEscape(s) }

// flagGiven reports whether the option was on the command line, also when its value is empty.
func flagGiven(fs *flag.FlagSet, name string) bool {
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == name })
	return given
}

func needFlag(name, value string) error {
	if value == "" {
		return usagef("--%s is required", name)
	}
	return nil
}

// oneOf checks a value against the allowed ones; an empty value is allowed (the option is optional).
func oneOf(name, value string, allowed ...string) error {
	if value == "" || slices.Contains(allowed, value) {
		return nil
	}
	return usagef("--%s must be one of %s", name, strings.Join(allowed, ", "))
}

// durationFlag parses a required (or optional, when empty) validity.
func durationFlag(name, value string, required bool) (time.Duration, error) {
	if value == "" {
		if required {
			return 0, usagef("--%s is required", name)
		}
		return 0, nil
	}
	d, err := parseDuration(value)
	if err != nil {
		return 0, usagef("--%s: %v", name, err)
	}
	return d, nil
}

// parseDuration reads a number and a unit: s, m, h or d (e.g. 90s, 15m, 12h, 7d).
func parseDuration(text string) (time.Duration, error) {
	i := strings.IndexFunc(text, func(r rune) bool { return r < '0' || r > '9' })
	if i <= 0 {
		return 0, fmt.Errorf("duration %q needs a number and a unit (s, m, h, d)", text)
	}
	factors := map[string]int64{"s": 1, "m": 60, "h": 3600, "d": 86400}
	factor, ok := factors[text[i:]]
	if !ok {
		return 0, fmt.Errorf("unknown duration unit in %q (use s, m, h, d)", text)
	}
	n, err := strconv.ParseInt(text[:i], 10, 64)
	if err != nil || n > math.MaxInt64/int64(time.Second)/factor {
		return 0, fmt.Errorf("duration %q is invalid or too large", text)
	}
	return time.Duration(n*factor) * time.Second, nil
}

// parseOnOff reads the state of a dry run.
func parseOnOff(text string) (bool, error) {
	switch text {
	case "on":
		return true, nil
	case "off":
		return false, nil
	}
	return false, usagef("state must be on or off, not %q", text)
}

// dryRunBody is the body of a dry-run switch; --until gives the expiry from now when switching on.
func dryRunBody(state, until string) (map[string]any, error) {
	on, err := parseOnOff(state)
	if err != nil {
		return nil, err
	}
	d, err := durationFlag("until", until, false)
	if err != nil {
		return nil, err
	}
	if d > 0 && !on {
		return nil, usagef("--until applies only to 'on'")
	}
	body := map[string]any{"enabled": on, "until_ms": nil}
	if d > 0 {
		body["until_ms"] = time.Now().Add(d).UnixMilli()
	}
	return body, nil
}

// parseStartTrust reads a starting trust: finite and greater than 0; the zone's max_trust is checked by the master.
func parseStartTrust(text string) (float64, error) {
	v, err := strconv.ParseFloat(strings.TrimSpace(text), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0, usagef("trust %q must be a finite number greater than 0", text)
	}
	return v, nil
}

// parseClientAddress returns an IPv4 or IPv6 address in canonical form.
func parseClientAddress(text string) (string, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(text))
	if err != nil || a.Zone() != "" {
		return "", usagef("invalid address %q, expected an IPv4 or IPv6 address", text)
	}
	return a.String(), nil
}

// readJSONFile reads a JSON file of at most maxPolicyBytes and checks that it is valid JSON.
func readJSONFile(path string) (json.RawMessage, error) {
	data, err := fsutil.ReadLimited(expandHome(path), maxPolicyBytes, 0)
	if err != nil {
		return nil, err
	}
	if !json.Valid(data) {
		return nil, fmt.Errorf("%s is not valid JSON", path)
	}
	return data, nil
}

// readEntries reads an allowlist: one address or network per line, # starts a comment, "-" is stdin.
func (e *env) readEntries(path string) ([]string, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(io.LimitReader(e.in, maxAllowlistBytes+1))
		if len(data) > maxAllowlistBytes {
			return nil, fmt.Errorf("allowlist is larger than %d bytes", maxAllowlistBytes)
		}
	} else {
		data, err = fsutil.ReadLimited(expandHome(path), maxAllowlistBytes, 0)
	}
	if err != nil {
		return nil, err
	}
	entries := []string{}
	for line := range strings.SplitSeq(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimSpace(line); line != "" {
			entries = append(entries, line)
		}
	}
	return entries, nil
}

// validUserName checks [a-z0-9._-]{1,64}, not "." or "..": the name is a path segment of the API.
func validUserName(name string) bool {
	return len(name) >= 1 && len(name) <= 64 && name != "." && name != ".." &&
		allBytes(name, func(b byte) bool {
			return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '.' || b == '_' || b == '-'
		})
}

// validKnownName checks the name of a known service: [a-z0-9-]{1,48}.
func validKnownName(name string) bool {
	return len(name) >= 1 && len(name) <= 48 && allBytes(name, func(b byte) bool {
		return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-'
	})
}

func allBytes(s string, ok func(byte) bool) bool {
	for i := 0; i < len(s); i++ {
		if !ok(s[i]) {
			return false
		}
	}
	return true
}
