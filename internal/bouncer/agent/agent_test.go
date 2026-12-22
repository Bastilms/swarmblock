package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer"
)

// fakeRunner records the tool calls and answers with a fixed output.
type fakeRunner struct {
	out   string
	calls [][]string
	stdin [][]byte
}

func (f *fakeRunner) output(_ context.Context, name string, args []string, stdin []byte) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	f.stdin = append(f.stdin, stdin)
	return []byte(f.out), nil
}

func prefixes(t *testing.T, items ...string) []netip.Prefix {
	t.Helper()
	var out []netip.Prefix
	for _, s := range items {
		p, ok := bouncer.ParseEntry(s)
		if !ok {
			t.Fatalf("bad entry %q", s)
		}
		out = append(out, p)
	}
	return out
}

func TestFrameLimitIsCheckedBeforeAllocation(t *testing.T) {
	var buf bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], maxFrame+1)
	buf.Write(hdr[:])
	var req request
	if err := readFrame(&buf, &req); err == nil {
		t.Fatal("oversized frame accepted")
	}
}

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := writeFrame(&buf, reply{Version: 7}); err != nil {
		t.Fatal(err)
	}
	var got reply
	if err := readFrame(&buf, &got); err != nil || got.Version != 7 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestPFReplacesTheTableOnceWithTheNextSet(t *testing.T) {
	r := &fakeRunner{out: "   1.1.1.1\n   2.2.2.0/24 Cleared\n"}
	p := &pfTable{name: "swb", pfctl: "/sbin/pfctl", max: 100, run: r}
	cur, err := p.List(context.Background())
	if err != nil || len(cur) != 2 {
		t.Fatalf("list = %v, %v", cur, err)
	}
	if _, err := p.Apply(context.Background(), prefixes(t, "3.3.3.3"), prefixes(t, "1.1.1.1")); err != nil {
		t.Fatal(err)
	}
	last := r.calls[len(r.calls)-1]
	if strings.Join(last, " ") != "/sbin/pfctl -t swb -T replace -f -" {
		t.Fatalf("call = %v", last)
	}
	if got := string(r.stdin[len(r.stdin)-1]); got != "2.2.2.0/24\n3.3.3.3\n" {
		t.Fatalf("table = %q", got)
	}
}

func TestWindowsScriptChunksAndRemovesStaleRules(t *testing.T) {
	addrs := prefixes(t, "1.1.1.1", "2.2.2.2")
	script, err := buildScript([]string{"inbound"}, addrs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "'swarmblock-inbound-0'") || strings.Contains(script, "swarmblock-inbound-1'") {
		t.Fatalf("expected one chunk: %s", script)
	}
	if !strings.Contains(script, "Remove-NetFirewallRule") {
		t.Fatal("stale rules are not removed")
	}
	if _, err := buildScript([]string{"sideways"}, addrs); err == nil {
		t.Fatal("unknown direction accepted")
	}
}

func TestConfigRejectsUnknownBackend(t *testing.T) {
	c := Config{StateDir: "a", ApplyStateDir: "b", Zone: "z", MasterKeyFile: "m", SocketPath: "s",
		BouncerURL: "https://b:8444", Backend: Backend{Type: "iptables"}}
	c.applyDefaults()
	if err := c.validate(); err == nil {
		t.Fatal("unknown backend accepted")
	}
}

func TestParseAddressesIgnoresOtherLines(t *testing.T) {
	got := parseAddresses("  1.1.1.1 Cleared\nnot-an-address\n\n  2001:db8::/64\n")
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
}

// Injection text in an address list never reaches the PowerShell script: only parsed prefixes are written.
func TestInjectionTextNeverReachesTheScript(t *testing.T) {
	hostile := "1.1.1.1; Remove-Item -Recurse C:\\\n\"2.2.2.2\" $(calc)\n3.3.3.3`whoami`\n4.4.4.4/32 -Force\n"
	addrs := parseAddresses(hostile)
	script, err := buildScript([]string{"inbound"}, addrs)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"Remove-Item", "calc", "whoami", "-Force", "\"2.2.2.2\"", "`", "$("} {
		if strings.Contains(script, bad) {
			t.Fatalf("script contains %q:\n%s", bad, script)
		}
	}
}

// The pf table name is one word of at most 31 characters, and pfctl is started by its absolute path.
func TestPFBackendNeedsAValidTableAndAbsolutePath(t *testing.T) {
	cases := []struct {
		name, table, pfctl string
		ok                 bool
	}{
		{"valid", "swarmblock", "/sbin/pfctl", true},
		{"table with a space", "a b", "/sbin/pfctl", false},
		{"table of 32 characters", strings.Repeat("a", 32), "/sbin/pfctl", false},
		{"relative pfctl", "swarmblock", "pfctl", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := Config{StateDir: "a", ApplyStateDir: "b", Zone: "z", MasterKeyFile: "m", SocketPath: "s",
				BouncerURL: "https://b:8444", Backend: Backend{Type: "pf", Table: c.table, PfctlPath: c.pfctl}}
			cfg.applyDefaults()
			if err := cfg.validate(); (err == nil) != c.ok {
				t.Fatalf("validate = %v, want ok=%v", err, c.ok)
			}
		})
	}
}
