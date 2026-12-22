package scenario

import (
	"errors"
	"os"
	"strings"
	"testing"
)

const sshdTOML = `
[[scenario]]
name = "ssh-bruteforce"
description = "Fehlgeschlagene SSH-Passwort-Logins"
sources = ["journald:sshd"]
patterns = ['^Failed password for (?:invalid user )?(?P<user>.+) from (?P<ip>[0-9a-fA-F:.]+) port \d+ ssh2$']
ip_field_trust = "free_text"
requires_tcp_handshake = true
protocol = "ssh"
threshold = 5
window_secs = 600
severity = 5
`

// one builds a scenario with a single pattern and otherwise valid fields.
func one(pattern string) string {
	return `
[[scenario]]
name = "t"
description = "d"
sources = ["journald:sshd"]
patterns = ['` + pattern + `']
ip_field_trust = "free_text"
requires_tcp_handshake = true
protocol = "ssh"
threshold = 3
window_secs = 60
severity = 10
`
}

func TestDefaultScenariosParse(t *testing.T) {
	text, err := os.ReadFile("../../scenarios/default.toml")
	if err != nil {
		t.Fatal(err)
	}
	scs, err := ParseSource(text)
	if err != nil {
		t.Fatalf("default.toml: %v", err)
	}
	if len(scs) != 8 {
		t.Fatalf("got %d scenarios, want 8", len(scs))
	}
}

func TestSourcesAreNormalized(t *testing.T) {
	scs, err := ParseSource([]byte(strings.Replace(sshdTOML, `"journald:sshd"`, `"journald:postfix@-.service", "docker:web", "k8s:api", "syslog:web", "file:/var/log/x.log"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	s := scs[0]
	for _, id := range []string{"journald:postfix@-", "docker:web", "k8s:api", "syslog:web", "file:/var/log/x.log"} {
		if !s.MatchesSource(id) {
			t.Errorf("source %q not matched", id)
		}
	}
	if s.MatchesSource("docker:api") || s.MatchesSource("k8s:web") {
		t.Error("container namespaces must not mix")
	}
	for _, bad := range []string{"docker:", "docker:a b", "k8s:a/b", "journald:-x", "file:relative", "file:/var/../etc/shadow", "udp:53"} {
		if _, err := normalizeSource(bad); err == nil {
			t.Errorf("source %q accepted", bad)
		}
	}
}

func TestRejectsBadPatterns(t *testing.T) {
	for _, p := range []string{
		`from (?P<ip>\S+)$`,
		`^from (?P<ip>\S+)`,
		`^from (?P<ip>\S+)\$`,
		`^from (?P<host>\S+)$`,
		`^from (\S+)$`,
		`^(?P<ip>\S+) (?P<evil>\S+)$`,
		`^a)|(b(?P<ip>x)$`,
		`^(?P<ip>(?:[a-z]{1000}){1000})$`,
	} {
		if _, err := ParseSource([]byte(one(p))); err == nil {
			t.Errorf("pattern %q accepted", p)
		}
	}
	if _, err := ParseSource([]byte(one(`^from (?P<ip>\S+)$`))); err != nil {
		t.Errorf("valid pattern rejected: %v", err)
	}
}

func TestAlternationStaysAnchored(t *testing.T) {
	scs, err := ParseSource([]byte(one(`^a(?P<ip>x)|b$`)))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := scs[0].Match("zzbzz"); ok {
		t.Error("alternation escaped the anchors")
	}
	if _, ok := scs[0].Match("b zz"); ok {
		t.Error("alternation escaped the anchors")
	}
	if m, ok := scs[0].Match("b"); !ok || m.IP != "" && m.IP != "x" {
		t.Errorf("b: %+v %v", m, ok)
	}
}

func TestMatchTakesIPFromAnchoredGroup(t *testing.T) {
	scs, err := ParseSource([]byte(sshdTOML))
	if err != nil {
		t.Fatal(err)
	}
	m, ok := scs[0].Match("Failed password for invalid user user 1.2.3.4 from 5.6.7.8 from 45.33.32.156 port 22 ssh2")
	if !ok || m.IP != "45.33.32.156" || m.User != "user 1.2.3.4 from 5.6.7.8" || !m.HasUser {
		t.Errorf("got %+v %v", m, ok)
	}
}

func TestBadFields(t *testing.T) {
	base := one(`^(?P<ip>\S+)$`)
	for _, t2 := range []string{
		strings.Replace(base, `name = "t"`, `name = "Bad_Name"`, 1),
		strings.Replace(base, "threshold = 3", "threshold = 0", 1),
		strings.Replace(base, "window_secs = 60", "window_secs = 0", 1),
		strings.Replace(base, "severity = 10", "severity = 11", 1),
		strings.Replace(base, "severity = 10", "severity = 10\ntransport = \"udp\"", 1),
		strings.Replace(base, "severity = 10", "severity = 10\ndistinct_users = 2", 1),
		strings.Replace(base, "severity = 10", "severity = 10\nxff = true", 1),
		strings.Replace(base, "severity = 10", "severity = 10\nbogus = 1", 1),
		strings.Replace(base, "severity = 10", "", 1),
		strings.Replace(base, "requires_tcp_handshake = true", "", 1),
		"version = 1\n" + base,
	} {
		if _, err := ParseSource([]byte(t2)); err == nil {
			t.Errorf("accepted:\n%s", t2)
		}
	}
	for _, sev := range []string{"0", "10"} {
		if _, err := ParseSource([]byte(strings.Replace(base, "severity = 10", "severity = "+sev, 1))); err != nil {
			t.Errorf("severity %s: %v", sev, err)
		}
	}
	_, err := ParseSource([]byte(strings.Replace(base, "severity = 10", "severity = 11", 1)))
	if err == nil || !strings.Contains(err.Error(), "severity out of range") {
		t.Errorf("severity 11: %v", err)
	}
}

func TestDuplicateNames(t *testing.T) {
	one := one(`^(?P<ip>\S+)$`)
	if _, err := ParseSource([]byte(one + one)); err == nil {
		t.Error("duplicate names accepted")
	}
}

func TestPayloadRoundTrip(t *testing.T) {
	scs, err := ParseSource([]byte(sshdTOML))
	if err != nil {
		t.Fatal(err)
	}
	p, err := Encode(Set{Version: 7, IssuedAtMs: 1000, Scenarios: scs})
	if err != nil {
		t.Fatal(err)
	}
	set, err := Decode(p)
	if err != nil {
		t.Fatal(err)
	}
	if set.Version != 7 || set.IssuedAtMs != 1000 || len(set.Scenarios) != 1 || set.Scenarios[0].Name != "ssh-bruteforce" {
		t.Errorf("round trip: %+v", set)
	}
	if set.Scenarios[0].IPv6Scope != Slash64 {
		t.Errorf("default ipv6_scope: %q", set.Scenarios[0].IPv6Scope)
	}
}

func TestDecodeRejects(t *testing.T) {
	good := `{"version":1,"issued_at_ms":1,"scenarios":[]}`
	for _, p := range []string{
		`{"version":1,"issued_at_ms":1,"scenarios":[],"extra":1}`,
		`{"version":1,"issued_at_ms":1,"scenarios":[{"name":"x","bogus":1}]}`,
		good + ` {}`,
		`not json`,
	} {
		if _, err := Decode([]byte(p)); err == nil {
			t.Errorf("accepted %s", p)
		}
	}
	if _, err := Decode([]byte(good)); err != nil {
		t.Errorf("valid payload: %v", err)
	}
	big := []byte(`{"version":1,"issued_at_ms":1,"scenarios":[],"x":"` + strings.Repeat("x", 1<<20) + `"}`)
	if _, err := Decode(big); !errors.Is(err, ErrTooLarge) {
		t.Errorf("oversized: %v", err)
	}
}
