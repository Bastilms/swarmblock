package agent

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Every lookup of an own rule by name also checks the group: a rule of another owner that has a similar name
// is never changed (only the group is ours).
func TestWindowsRuleLookupsCheckTheGroup(t *testing.T) {
	script, err := buildScript([]string{"inbound", "outbound"}, prefixes(t, "1.1.1.1", "2.2.2.2"))
	if err != nil {
		t.Fatal(err)
	}
	lookups := strings.Count(script, "Get-NetFirewallRule -Name '")
	grouped := regexp.MustCompile(`Get-NetFirewallRule -Name '[^']*' -Group 'swarmblock' -ErrorAction`).FindAllString(script, -1)
	if lookups == 0 || len(grouped) != lookups {
		t.Fatalf("%d name lookups, %d with the group: %s", lookups, len(grouped), script)
	}
	if strings.Contains(script, "Set-NetFirewallRule") && !strings.Contains(script, "Get-NetFirewallRule -Name 'swarmblock-inbound-0' -Group 'swarmblock'") {
		t.Fatal("update is not guarded by the group")
	}
}

// The listing of the group's rules: one address per line. Empty output is an empty listing, a prefix in mask
// notation is read as its prefix length, and text that is not a single prefix or address is no entry.
func TestWindowsListingFormats(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want []string
	}{
		{name: "empty output", out: "", want: nil},
		{name: "single address", out: "1.2.3.4\r\n", want: []string{"1.2.3.4/32"}},
		{name: "array of addresses", out: "1.2.3.4\n10.0.0.0/8\n2001:db8::/32\n",
			want: []string{"1.2.3.4/32", "10.0.0.0/8", "2001:db8::/32"}},
		{name: "prefixes in mask notation", out: "10.0.0.0/255.0.0.0\n192.0.2.0/255.255.255.0\n",
			want: []string{"10.0.0.0/8", "192.0.2.0/24"}},
		{name: "non-contiguous mask is no entry", out: "10.0.0.0/255.0.255.0\n", want: nil},
		{name: "ranges and keywords are no entries", out: "1.2.3.4-1.2.3.9\nAny\nLocalSubnet\n", want: nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := &windowsFirewall{powershell: "powershell.exe", dirs: []string{"inbound"}, max: 100,
				run: &fakeRunner{out: c.out}}
			got, err := w.List(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var text []string
			for _, p := range got {
				text = append(text, p.String())
			}
			if !slices.Equal(text, c.want) {
				t.Fatalf("listing = %v, want %v", text, c.want)
			}
		})
	}
}

// A failing listing is an error, not an empty set: the next change would otherwise write over unknown rules.
func TestWindowsListingErrorIsReported(t *testing.T) {
	w := &windowsFirewall{powershell: "powershell.exe", dirs: []string{"inbound"}, max: 100, run: failingRunner{}}
	if _, err := w.List(context.Background()); err == nil {
		t.Fatal("listing error reported as an empty set")
	}
}

type failingRunner struct{}

func (failingRunner) output(context.Context, string, []string, []byte) ([]byte, error) {
	return nil, errors.New("powershell: access denied")
}

// Removal of stale rules is limited to the group: rules of another owner are never removed.
func TestWindowsRemovalIsLimitedToTheGroup(t *testing.T) {
	script, err := buildScript([]string{"inbound"}, prefixes(t, "1.1.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	const scope = "Get-NetFirewallRule -Group 'swarmblock' | Where-Object"
	if !strings.HasSuffix(script, "| Remove-NetFirewallRule") || !strings.Contains(script, scope) {
		t.Fatalf("removal is not limited to the group: %s", script)
	}
}

// The address set goes to PowerShell on stdin: no argument of the command line may approach the Windows limit of
// 32767 characters, however many addresses there are.
func TestWindowsScriptIsNotOnTheCommandLine(t *testing.T) {
	var items []string
	for i := 0; i < 10_000; i++ {
		items = append(items, "10.0."+strconv.Itoa(i/256)+"."+strconv.Itoa(i%256))
	}
	r := &fakeRunner{}
	w := &windowsFirewall{powershell: "powershell.exe", dirs: []string{"inbound", "outbound"}, max: 100000, run: r}
	if _, err := w.Apply(context.Background(), prefixes(t, items...), nil); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 1 {
		t.Fatalf("%d runs, want 1", len(r.calls))
	}
	for _, a := range r.calls[0] {
		if len(a) >= 32767 {
			t.Fatalf("argument of %d characters", len(a))
		}
	}
	if !bytes.Contains(r.stdin[0], []byte("10.0.39.15")) {
		t.Fatal("addresses not on stdin")
	}
	if !bytes.Contains(r.stdin[0], []byte("$ErrorActionPreference = 'Stop'")) || !bytes.Contains(r.stdin[0], []byte("exit 1")) {
		t.Fatal("script does not end with status 1 on errors")
	}
}
