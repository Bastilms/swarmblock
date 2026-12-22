// Package scenario holds the detection scenarios: the TOML source format, validation with the limits of
// ADR-0011, compiled matchers, and the JSON payload of a signed scenario package.
//
// Go's regexp runs in linear time, so there is no backtracking risk; the only limit needed is the size of
// the expanded expression, which regexp does not expose for compiled programs (see checkRegexSize).
package scenario

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"git.ar21.de/sebleh/swarmblock/internal/wire"

	"github.com/BurntSushi/toml"
)

// Errors of this package; wrapped with %w.
var (
	ErrInvalid   = errors.New("invalid scenario")
	ErrTooLarge  = errors.New("scenario package too large")
	ErrMalformed = errors.New("malformed scenario package")
)

const (
	maxScenarios   = 256
	maxPatterns    = 32
	maxSources     = 16
	maxPatternLen  = 2048
	maxThreshold   = 10_000
	maxWindowSecs  = 86_400
	maxSeverity    = 10
	maxRegexNodes  = 256 << 10 // expanded size of one pattern
	maxDescription = 256
)

// IPFieldTrust says where the IP of a pattern comes from.
type IPFieldTrust string

const (
	Structured IPFieldTrust = "structured" // fixed column or journald field
	FreeText   IPFieldTrust = "free_text"  // free text; the IP comes from the anchored group
)

// Ipv6Scope is the aggregation of IPv6 addresses for counting and blocking.
type Ipv6Scope string

const (
	Slash64 Ipv6Scope = "slash64" // default
	Single  Ipv6Scope = "single"
)

// def is the definition as written in the TOML source and as carried in the package. Required fields
// that are not zero-valued by default are pointers, so that absence is detected.
type def struct {
	Name                 string       `toml:"name" json:"name"`
	Description          string       `toml:"description" json:"description"`
	Sources              []string     `toml:"sources" json:"sources"`
	Patterns             []string     `toml:"patterns" json:"patterns"`
	IPFieldTrust         IPFieldTrust `toml:"ip_field_trust" json:"ip_field_trust"`
	Transport            string       `toml:"transport,omitempty" json:"transport,omitempty"`
	RequiresTCPHandshake *bool        `toml:"requires_tcp_handshake" json:"requires_tcp_handshake"`
	Protocol             string       `toml:"protocol" json:"protocol"`
	XFF                  bool         `toml:"xff,omitempty" json:"xff,omitempty"`
	Threshold            *int         `toml:"threshold" json:"threshold"`
	WindowSecs           *int         `toml:"window_secs" json:"window_secs"`
	DistinctUsers        int          `toml:"distinct_users,omitempty" json:"distinct_users,omitempty"`
	DistinctPaths        int          `toml:"distinct_paths,omitempty" json:"distinct_paths,omitempty"`
	Severity             *int         `toml:"severity" json:"severity"`
	Unambiguous          bool         `toml:"unambiguous,omitempty" json:"unambiguous,omitempty"`
	IPv6Scope            Ipv6Scope    `toml:"ipv6_scope,omitempty" json:"ipv6_scope,omitempty"`
}

// Scenario is a validated scenario with compiled patterns.
type Scenario struct {
	Name                 string
	Description          string
	Sources              []string // normalized IDs, for example "journald:sshd" or "file:/var/log/x"
	Patterns             []*regexp.Regexp
	IPFieldTrust         IPFieldTrust
	RequiresTCPHandshake bool
	Protocol             string
	XFF                  bool
	Threshold            int
	WindowSecs           int
	DistinctUsers        int // 0: not required
	DistinctPaths        int // 0: not required
	Severity             int
	Unambiguous          bool
	IPv6Scope            Ipv6Scope

	def def // normalized definition, kept for the package payload
}

// Match holds the captured groups of the first pattern that matches a line. Has* tells whether the
// optional group took part in the match (it may be empty).
type Match struct {
	IP, User, Path, XFF      string
	HasUser, HasPath, HasXFF bool
}

// Set is the content of a signed scenario package.
type Set struct {
	Version    uint64
	IssuedAtMs int64
	Scenarios  []Scenario
}

// MatchesSource reports whether one of the sources of the scenario is the given source ID.
func (s *Scenario) MatchesSource(id string) bool {
	return slices.Contains(s.Sources, id)
}

// Match tries the patterns in order and returns the captures of the first one that matches.
func (s *Scenario) Match(text string) (Match, bool) {
	for _, re := range s.Patterns {
		idx := re.FindStringSubmatchIndex(text)
		if idx == nil {
			continue
		}
		get := func(name string) (string, bool) {
			i := re.SubexpIndex(name)
			if i < 0 || idx[2*i] < 0 {
				return "", false
			}
			return text[idx[2*i]:idx[2*i+1]], true
		}
		var m Match
		m.IP, _ = get("ip")
		m.User, m.HasUser = get("user")
		m.Path, m.HasPath = get("path")
		m.XFF, m.HasXFF = get("xff")
		return m, true
	}
	return Match{}, false
}

// ParseSource parses the TOML source (only [[scenario]] tables; version and issued time are added when
// signing). Unknown keys are rejected.
func ParseSource(text []byte) ([]Scenario, error) {
	if len(text) > wire.MaxPackageBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrTooLarge, len(text))
	}
	var doc struct {
		Scenario []def `toml:"scenario"`
	}
	md, err := toml.Decode(string(text), &doc)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if keys := md.Undecoded(); len(keys) > 0 {
		return nil, fmt.Errorf("%w: unknown key %v", ErrInvalid, keys[0])
	}
	return compileAll(doc.Scenario)
}

// Encode returns the JSON payload of a package. The master signs it with the context "scenarios".
func Encode(set Set) ([]byte, error) {
	defs := make([]def, len(set.Scenarios))
	for i, s := range set.Scenarios {
		defs[i] = s.def
	}
	return json.Marshal(payload{Version: set.Version, IssuedAtMs: set.IssuedAtMs, Scenarios: defs})
}

// Decode checks and compiles the payload of a package whose signature has already been verified.
// Version monotonicity (rollback protection) is the caller's job.
func Decode(p []byte) (Set, error) {
	if len(p) > wire.MaxPackageBytes {
		return Set{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, len(p))
	}
	dec := json.NewDecoder(bytes.NewReader(p))
	dec.DisallowUnknownFields()
	var pl payload
	if err := dec.Decode(&pl); err != nil {
		return Set{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Set{}, fmt.Errorf("%w: data after payload", ErrMalformed)
	}
	scs, err := compileAll(pl.Scenarios)
	if err != nil {
		return Set{}, err
	}
	return Set{Version: pl.Version, IssuedAtMs: pl.IssuedAtMs, Scenarios: scs}, nil
}

type payload struct {
	Version    uint64 `json:"version"`
	IssuedAtMs int64  `json:"issued_at_ms"`
	Scenarios  []def  `json:"scenarios"`
}

func compileAll(defs []def) ([]Scenario, error) {
	if len(defs) > maxScenarios {
		return nil, fmt.Errorf("%w: too many scenarios (max %d)", ErrInvalid, maxScenarios)
	}
	out := make([]Scenario, 0, len(defs))
	names := make(map[string]bool, len(defs))
	for _, d := range defs {
		s, err := compile(d)
		if err != nil {
			return nil, err
		}
		if names[s.Name] {
			return nil, fmt.Errorf("%w: duplicate scenario name %q", ErrInvalid, s.Name)
		}
		names[s.Name] = true
		out = append(out, s)
	}
	return out, nil
}

func compile(d def) (Scenario, error) {
	fail := func(format string, args ...any) (Scenario, error) {
		return Scenario{}, fmt.Errorf("%w: %s: %s", ErrInvalid, d.Name, fmt.Sprintf(format, args...))
	}
	if !validName(d.Name, 64) {
		return Scenario{}, fmt.Errorf("%w: invalid scenario name %q", ErrInvalid, d.Name)
	}
	if len(d.Description) > maxDescription || strings.ContainsFunc(d.Description, unicode.IsControl) {
		return fail("invalid description")
	}
	if d.Transport != "" && d.Transport != "tcp" {
		return fail("UDP scenarios are not signal-capable")
	}
	if !validName(d.Protocol, 32) {
		return fail("invalid protocol")
	}
	if len(d.Sources) == 0 || len(d.Sources) > maxSources {
		return fail("sources: 1 to 16 entries required")
	}
	sources := make([]string, len(d.Sources))
	for i, s := range d.Sources {
		id, err := normalizeSource(s)
		if err != nil {
			return fail("%v", err)
		}
		sources[i] = id
	}
	if len(d.Patterns) == 0 || len(d.Patterns) > maxPatterns {
		return fail("patterns: 1 to 32 entries required")
	}
	if d.Threshold == nil || *d.Threshold < 1 || *d.Threshold > maxThreshold {
		return fail("threshold out of range (1 to 10000)")
	}
	if d.WindowSecs == nil || *d.WindowSecs < 1 || *d.WindowSecs > maxWindowSecs {
		return fail("window_secs out of range (1 to 86400)")
	}
	if d.Severity == nil || *d.Severity < 0 || *d.Severity > maxSeverity {
		return fail("severity out of range (0 to 10)")
	}
	if d.RequiresTCPHandshake == nil {
		return fail("requires_tcp_handshake missing")
	}
	if d.IPFieldTrust != Structured && d.IPFieldTrust != FreeText {
		return fail("ip_field_trust must be structured or free_text")
	}
	if d.IPv6Scope == "" {
		d.IPv6Scope = Slash64
	}
	if d.IPv6Scope != Slash64 && d.IPv6Scope != Single {
		return fail("ipv6_scope must be slash64 or single")
	}
	for _, n := range []int{d.DistinctUsers, d.DistinctPaths} {
		if n != 0 && (n < 0 || n > *d.Threshold) {
			return fail("distinct_* must be in 1 to threshold")
		}
	}
	patterns := make([]*regexp.Regexp, len(d.Patterns))
	for i, p := range d.Patterns {
		re, err := compilePattern(p)
		if err != nil {
			return fail("%v", err)
		}
		has := func(g string) bool { return slices.Contains(re.SubexpNames(), g) }
		if d.DistinctUsers != 0 && !has("user") {
			return fail("distinct_users requires group `user` in every pattern")
		}
		if d.DistinctPaths != 0 && !has("path") {
			return fail("distinct_paths requires group `path` in every pattern")
		}
		if d.XFF != has("xff") {
			return fail("group `xff` must be present in every pattern iff xff = true")
		}
		patterns[i] = re
	}
	return Scenario{
		Name:                 d.Name,
		Description:          d.Description,
		Sources:              sources,
		Patterns:             patterns,
		IPFieldTrust:         d.IPFieldTrust,
		RequiresTCPHandshake: *d.RequiresTCPHandshake,
		Protocol:             d.Protocol,
		XFF:                  d.XFF,
		Threshold:            *d.Threshold,
		WindowSecs:           *d.WindowSecs,
		DistinctUsers:        d.DistinctUsers,
		DistinctPaths:        d.DistinctPaths,
		Severity:             *d.Severity,
		Unambiguous:          d.Unambiguous,
		IPv6Scope:            d.IPv6Scope,
		def:                  normalized(d, sources),
	}, nil
}

// normalized returns the definition with the normalized sources, so that the payload is canonical.
func normalized(d def, sources []string) def {
	d.Sources = sources
	if d.Transport == "tcp" {
		d.Transport = ""
	}
	return d
}

// compilePattern checks the anchors, compiles the core on its own (so that `^a)|(b$` cannot pass) and then
// the hard-anchored form, which prevents circumventing the anchors through alternation.
func compilePattern(p string) (*regexp.Regexp, error) {
	if len(p) > maxPatternLen {
		return nil, errors.New("pattern too long")
	}
	if !strings.HasPrefix(p, "^") || !endsWithUnescapedDollar(p) {
		return nil, fmt.Errorf("pattern must be anchored with ^ and $: %q", p)
	}
	inner := p[1 : len(p)-1]
	if _, err := regexp.Compile(inner); err != nil {
		return nil, fmt.Errorf("regex rejected: %w", err)
	}
	if err := checkRegexSize(inner); err != nil {
		return nil, err
	}
	re, err := regexp.Compile(`\A(?:` + inner + `)\z`)
	if err != nil {
		return nil, fmt.Errorf("regex rejected: %w", err)
	}
	groups := re.SubexpNames()
	hasIP := false
	for _, g := range groups {
		switch g {
		case "", "ip", "user", "path", "xff":
		default:
			return nil, fmt.Errorf("unknown capture group %q", g)
		}
		hasIP = hasIP || g == "ip"
	}
	if !hasIP {
		return nil, errors.New("pattern lacks mandatory group `ip`")
	}
	return re, nil
}

// checkRegexSize bounds the expanded size of nested repetitions, for example (a{1000}){1000}. Go rejects
// single counts above 1000 itself; the product of nested counts is what this walk limits.
func checkRegexSize(expr string) error {
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return fmt.Errorf("regex rejected: %w", err)
	}
	if n := expandedSize(tree, maxRegexNodes+1); n > maxRegexNodes {
		return fmt.Errorf("regex too large (more than %d expanded nodes)", maxRegexNodes)
	}
	return nil
}

func expandedSize(re *syntax.Regexp, limit int) int {
	size := 1
	for _, sub := range re.Sub {
		size += expandedSize(sub, limit)
		if size > limit {
			return limit
		}
	}
	if re.Op == syntax.OpRepeat {
		n := re.Max
		if n < 0 {
			n = re.Min
		}
		size *= max(n, 1)
	}
	return min(size, limit)
}

func endsWithUnescapedDollar(p string) bool {
	rest, ok := strings.CutSuffix(p, "$")
	if !ok {
		return false
	}
	n := len(rest) - len(strings.TrimRight(rest, `\`))
	return n%2 == 0
}

// normalizeSource validates one source entry and returns its normalized ID.
func normalizeSource(s string) (string, error) {
	kind, name, ok := strings.Cut(s, ":")
	if !ok {
		return "", fmt.Errorf("unsupported source %q", s)
	}
	switch kind {
	case "journald":
		unit := strings.TrimSuffix(name, ".service")
		if !ValidUnit(unit) {
			return "", fmt.Errorf("invalid unit name %q", name)
		}
		return "journald:" + unit, nil
	case "file":
		if !path.IsAbs(name) || len(name) > 4096 || strings.ContainsRune(name, 0) {
			return "", fmt.Errorf("invalid file source %q", s)
		}
		if slices.Contains(strings.Split(name, "/"), "..") {
			return "", fmt.Errorf("invalid file source %q", s)
		}
		return "file:" + name, nil
	case "syslog", "docker", "k8s":
		if !ValidAppName(name) {
			return "", fmt.Errorf("invalid %s source %q", kind, s)
		}
		return kind + ":" + name, nil
	}
	return "", fmt.Errorf("unsupported source %q", s)
}

// ValidAppName checks a program name or container source name: [A-Za-z0-9._-]{1,48}.
func ValidAppName(s string) bool {
	if s == "" || len(s) > 48 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(isAlnum(c) || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// ValidUnit checks a journald unit name: [A-Za-z0-9:_.@-]{1,256}, not starting with '-'.
func ValidUnit(s string) bool {
	if s == "" || len(s) > 256 || s[0] == '-' {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(isAlnum(c) || c == ':' || c == '_' || c == '.' || c == '@' || c == '-') {
			return false
		}
	}
	return true
}

// validName checks [a-z0-9-]{1,max}.
func validName(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen || !utf8.ValidString(s) {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
