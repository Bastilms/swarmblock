package detect

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/client/source"
	"git.ar21.de/sebleh/swarmblock/internal/scenario"
)

const testScenarios = `
[[scenario]]
name = "ssh-bruteforce"
description = "Failed SSH logins"
sources = ["journald:sshd"]
patterns = ['^Failed password for (?:invalid user )?(?P<user>.+) from (?P<ip>[0-9a-fA-F:.]+) port \d+ ssh2$']
ip_field_trust = "free_text"
requires_tcp_handshake = true
protocol = "ssh"
threshold = 5
window_secs = 600
severity = 5

[[scenario]]
name = "http-probe"
description = "Many 404 paths"
sources = ["file:/var/log/nginx/access.log"]
patterns = ['^(?P<ip>\S+) - \S+ \[[^\]]+\] "[A-Z]+ (?P<path>\S+) HTTP/[0-9.]+" 404 \d+ "[^"]*" "[^"]*" "(?P<xff>[^"]*)"$']
ip_field_trust = "structured"
requires_tcp_handshake = true
protocol = "http"
xff = true
threshold = 4
window_secs = 60
distinct_paths = 3
severity = 4
unambiguous = true
`

const sshSrc = "journald:sshd"
const nginxSrc = "file:/var/log/nginx/access.log"

func scenarios(t *testing.T) []scenario.Scenario {
	t.Helper()
	scs, err := scenario.ParseSource([]byte(testScenarios))
	if err != nil {
		t.Fatal(err)
	}
	return scs
}

func at(ms int64) time.Time { return time.UnixMilli(1_800_000_000_000 + ms) }

func sshLine(user, ip string, ms int64) source.Line {
	return source.Line{
		SourceID:   sshSrc,
		Text:       "Failed password for invalid user " + user + " from " + ip + " port 22 ssh2",
		ReceivedAt: at(ms),
		Trust:      source.Journald,
	}
}

func nginxLine(path, peer, xff string, trust source.Trust, ms int64) source.Line {
	return source.Line{
		SourceID:   nginxSrc,
		Text:       peer + ` - - [10/Oct/2025:13:55:36 +0000] "GET ` + path + ` HTTP/1.1" 404 153 "-" "curl" "` + xff + `"`,
		ReceivedAt: at(ms),
		Trust:      trust,
	}
}

func TestSSHFiresAfterThresholdAndResets(t *testing.T) {
	d := New(scenarios(t), Config{})
	for i := range 4 {
		if got := d.Process(sshLine("u"+string(rune('a'+i)), "45.33.32.156", int64(i*1000))); len(got) != 0 {
			t.Fatalf("fired early at %d", i)
		}
	}
	got := d.Process(sshLine("ue", "45.33.32.156", 4000))
	if len(got) != 1 {
		t.Fatalf("no signal at threshold: %v", got)
	}
	s := got[0].Signal
	if s.Scenario != "ssh-bruteforce" || s.IP != netip.MustParseAddr("45.33.32.156") || s.Count != 5 ||
		s.Accounts != 5 || s.FirstSeenMs != at(0).UnixMilli() || s.LastSeenMs != at(4000).UnixMilli() ||
		s.Severity != 5 || s.Protocol != "ssh" || !s.TCPEstablished {
		t.Errorf("signal: %+v", s)
	}
	if len(s.ID) != 32 {
		t.Errorf("signal id %q", s.ID)
	}
	if got[0].ImmediateBlock {
		t.Error("non-unambiguous scenario must not be eligible")
	}
	// The bucket was reset: a single event does not fire again.
	if got := d.Process(sshLine("u", "45.33.32.156", 5000)); len(got) != 0 {
		t.Error("bucket not reset after signal")
	}
}

func TestEventsOutsideWindowExpire(t *testing.T) {
	d := New(scenarios(t), Config{})
	for i := range 4 {
		d.Process(sshLine("u", "45.33.32.156", int64(i*1000)))
	}
	if got := d.Process(sshLine("u", "45.33.32.156", 700_000)); len(got) != 0 {
		t.Error("expired events counted")
	}
}

func TestProtectedAddressesNeverFire(t *testing.T) {
	d := New(scenarios(t), Config{Allowlist: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}})
	for _, ip := range []string{"10.1.2.3", "192.168.0.9", "127.0.0.1", "169.254.1.1", "::1", "fd00::1", "198.51.100.7", "::ffff:10.0.0.1"} {
		for i := range 10 {
			if got := d.Process(sshLine("u", ip, int64(i))); len(got) != 0 {
				t.Errorf("%s fired", ip)
			}
		}
	}
}

func TestInjectionUsesOnlyAnchoredIP(t *testing.T) {
	d := New(scenarios(t), Config{})
	var all []Detection
	for i := range 5 {
		l := source.Line{
			SourceID:   sshSrc,
			Text:       "Failed password for invalid user user 1.2.3.4 from 5.6.7.8 from 45.33.32.156 port 22 ssh2",
			ReceivedAt: at(int64(i)),
			Trust:      source.Journald,
		}
		all = append(all, d.Process(l)...)
	}
	if len(all) != 1 || all[0].Signal.IP != netip.MustParseAddr("45.33.32.156") {
		t.Fatalf("got %+v", all)
	}
}

func TestControlCharactersAndMultilineRejected(t *testing.T) {
	d := New(scenarios(t), Config{})
	for i := range 10 {
		for _, text := range []string{
			"Failed password for invalid user x from 45.33.32.156 port 22 ssh2\nFailed password for invalid user y from 8.8.8.8 port 22 ssh2",
			"Failed password for invalid user x\x1b[31m from 45.33.32.156 port 22 ssh2",
		} {
			l := source.Line{SourceID: sshSrc, Text: text, ReceivedAt: at(int64(i)), Trust: source.Journald}
			if got := d.Process(l); len(got) != 0 {
				t.Fatalf("accepted %q", text)
			}
		}
	}
}

func TestWrongSourceDoesNotMatch(t *testing.T) {
	d := New(scenarios(t), Config{})
	for i := range 10 {
		l := sshLine("x", "45.33.32.156", int64(i))
		l.SourceID = "journald:evil"
		if got := d.Process(l); len(got) != 0 {
			t.Fatal("matched a foreign source")
		}
	}
}

func TestXFFTrustedProxyAndForgedEntries(t *testing.T) {
	cfg := Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}}
	run := func(cfg Config, peer, xff string, trust source.Trust) []Detection {
		d := New(scenarios(t), cfg)
		var out []Detection
		for i, p := range []string{"/a", "/b", "/c", "/d"} {
			out = d.Process(nginxLine(p, peer, xff, trust, int64(1000+i)))
		}
		return out
	}
	r := run(cfg, "10.0.0.5", "1.2.3.4, 45.33.32.156, 10.0.0.9", source.LocalFile)
	if len(r) != 1 || r[0].Signal.IP != netip.MustParseAddr("45.33.32.156") {
		t.Fatalf("trusted proxy: %+v", r)
	}
	if r[0].ImmediateBlock {
		t.Error("X-Forwarded-For derived address must not be eligible")
	}
	r = run(cfg, "45.33.32.9", "45.33.32.156", source.LocalFile)
	if len(r) != 1 || r[0].Signal.IP != netip.MustParseAddr("45.33.32.9") {
		t.Errorf("untrusted peer: header must be ignored: %+v", r)
	}
	if r := run(cfg, "10.0.0.5", "10.0.0.7, 10.0.0.8", source.LocalFile); len(r) != 0 {
		t.Error("whole chain trusted: must be discarded")
	}
	if r := run(cfg, "10.0.0.5", "45.33.32.156, garbage", source.LocalFile); len(r) != 0 {
		t.Error("unparseable entry: must be discarded")
	}
}

func TestDistinctPathsRequired(t *testing.T) {
	d := New(scenarios(t), Config{})
	for i := range 10 {
		if got := d.Process(nginxLine("/same", "45.33.32.9", "-", source.LocalFile, int64(i))); len(got) != 0 {
			t.Fatal("one path fired")
		}
	}
	d = New(scenarios(t), Config{})
	for i, q := range []string{"/x?a=1", "/x?a=2", "/x?a=3", "/x?a=4"} {
		if got := d.Process(nginxLine(q, "45.33.32.9", "-", source.LocalFile, int64(i))); len(got) != 0 {
			t.Fatal("query string counted as a path")
		}
	}
}

func TestImmediateBlockRules(t *testing.T) {
	for _, tc := range []struct {
		trust  source.Trust
		expect bool
	}{
		{source.LocalFile, true},
		{source.Journald, true},
		{source.SyslogTLS, true},
		{source.SyslogPlain, false},
		{source.Container, false},
		{source.LocalFileUntrusted, false},
	} {
		d := New(scenarios(t), Config{})
		var r []Detection
		for i, p := range []string{"/a", "/b", "/c", "/d"} {
			r = d.Process(nginxLine(p, "45.33.32.9", "-", tc.trust, int64(i)))
		}
		if len(r) != 1 || r[0].ImmediateBlock != tc.expect {
			t.Errorf("trust %d: %+v, want eligible %v", tc.trust, r, tc.expect)
		}
	}
}

func TestImmediateBlockLimitPerPeriod(t *testing.T) {
	d := New(scenarios(t), Config{ImmediateBlockLimit: 2, ImmediateBlockPeriod: time.Hour})
	eligible := 0
	for round := range 3 {
		for i, p := range []string{"/a", "/b", "/c", "/d"} {
			for _, det := range d.Process(nginxLine(p, "45.33.32.9", "-", source.LocalFile, int64(round*10+i))) {
				if det.ImmediateBlock {
					eligible++
				}
			}
		}
	}
	if eligible != 2 {
		t.Errorf("eligible signals = %d, want 2", eligible)
	}
}

func TestIPv6CountsPerSlash64(t *testing.T) {
	d := New(scenarios(t), Config{})
	var got []Detection
	for i := range 5 {
		got = d.Process(sshLine("u"+string(rune('a'+i)), "2a02:1:2:3::"+string(rune('1'+i)), int64(i)))
	}
	if len(got) != 1 {
		t.Fatalf("five addresses in one /64: %d signals, want 1", len(got))
	}
	if got[0].Aggregate != netip.MustParsePrefix("2a02:1:2:3::/64") {
		t.Errorf("aggregate %v", got[0].Aggregate)
	}
}

func TestBucketTableIsBounded(t *testing.T) {
	d := New(scenarios(t), Config{MaxBuckets: 3})
	for i := range 10 {
		d.Process(sshLine("u", "45.33.32."+string(rune('1'+i)), int64(i)))
	}
	if len(d.buckets) > 3 || d.Dropped() == 0 {
		t.Errorf("buckets %d dropped %d", len(d.buckets), d.Dropped())
	}
}

func TestGlobalEventBudgetEvictsOldest(t *testing.T) {
	d := New(scenarios(t), Config{MaxEvents: 10})
	for i := range 20 {
		d.Process(sshLine("u", "45.33.32."+string(rune('1'+i%9)), int64(i)))
	}
	if d.total > 10 {
		t.Errorf("events %d above budget", d.total)
	}
}

func TestReplaceScenariosKeepsBucketsByName(t *testing.T) {
	d := New(scenarios(t), Config{})
	for i := range 3 {
		d.Process(sshLine("u", "45.33.32.156", int64(i)))
	}
	// Same name, changed threshold: the three events still count.
	changed := strings.Replace(testScenarios, "threshold = 5", "threshold = 4", 1)
	scs, err := scenario.ParseSource([]byte(changed))
	if err != nil {
		t.Fatal(err)
	}
	d.ReplaceScenarios(scs)
	if got := d.Process(sshLine("u", "45.33.32.156", 3)); len(got) != 1 || got[0].Signal.Count != 4 {
		t.Fatalf("bucket not kept by name: %+v", got)
	}
	// Removed scenario: its buckets are discarded.
	for i := range 3 {
		d.Process(sshLine("u", "45.33.32.157", int64(10+i)))
	}
	d.ReplaceScenarios(scs[1:])
	for _, k := range keysOf(d) {
		if k.scenario == "ssh-bruteforce" {
			t.Error("bucket of removed scenario kept")
		}
	}
}

func keysOf(d *Detector) []bucketKey {
	var out []bucketKey
	for k := range d.buckets {
		out = append(out, k)
	}
	return out
}
