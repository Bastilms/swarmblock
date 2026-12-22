package agent

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer"
)

// Windows firewall rules of the agent: one group, one rule per direction and chunk of addresses.
const (
	fwGroup = "swarmblock"
	fwChunk = 500 // addresses per rule
)

// windowsFirewall keeps the block set in block rules of the Windows firewall, through PowerShell with fixed
// scripts. Only addresses that parsed as entries reach the script, so no other text is interpolated.
type windowsFirewall struct {
	powershell string
	dirs       []string // "inbound", "outbound"
	max        int
	run        runner
	cur        []netip.Prefix
}

func (w *windowsFirewall) Name() string              { return "windows_firewall" }
func (w *windowsFirewall) Kind() string              { return "windows_firewall" }
func (w *windowsFirewall) Max() int                  { return w.max }
func (w *windowsFirewall) Accepts(netip.Prefix) bool { return true }
func (w *windowsFirewall) Foreign() int              { return 0 }

// List reads the addresses of the group's rules; every direction holds the same set, duplicates are merged.
func (w *windowsFirewall) List(ctx context.Context) ([]netip.Prefix, error) {
	script := "Get-NetFirewallRule -Group '" + fwGroup + "' -ErrorAction SilentlyContinue | " +
		"Get-NetFirewallAddressFilter | " +
		"ForEach-Object { $_.RemoteAddress }"
	out, err := w.run.output(ctx, w.powershell, psArgs(), psScript(script))
	if err != nil {
		return nil, err
	}
	w.cur = uniq(parseWindowsAddresses(string(out)))
	return w.cur, nil
}

// Apply sets every direction to the next set: existing chunk rules are updated in place, missing ones created,
// and rules beyond the chunks removed. The whole change is one script.
func (w *windowsFirewall) Apply(ctx context.Context, add, remove []netip.Prefix) (bouncer.Applied, error) {
	next := slices.Clone(w.cur)
	for _, r := range remove {
		next = slices.DeleteFunc(next, func(p netip.Prefix) bool { return p == r })
	}
	next = uniq(append(next, add...))
	script, err := buildScript(w.dirs, next)
	if err != nil {
		return bouncer.Applied{}, err
	}
	if _, err := w.run.output(ctx, w.powershell, psArgs(), psScript(script)); err != nil {
		return bouncer.Applied{}, err
	}
	w.cur = next
	return bouncer.Applied{Added: len(add), Removed: len(remove)}, nil
}

// parseWindowsAddresses reads the RemoteAddress values of the rules. Windows writes a prefix with a dotted mask
// (10.0.0.0/255.0.0.0); it is read as the prefix length. Ranges and keywords such as Any are not entries.
func parseWindowsAddresses(text string) []netip.Prefix {
	var b strings.Builder
	for _, line := range strings.Split(text, "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			b.WriteString(dottedMaskToBits(f[0]) + "\n")
		}
	}
	return parseAddresses(b.String())
}

// dottedMaskToBits turns 10.0.0.0/255.0.0.0 into 10.0.0.0/8. Other text is returned unchanged.
func dottedMaskToBits(s string) string {
	addr, mask, ok := strings.Cut(s, "/")
	if !ok {
		return s
	}
	m, err := netip.ParseAddr(mask)
	if err != nil || !m.Is4() {
		return s
	}
	ones, bits := net.IPMask(m.AsSlice()).Size()
	if bits == 0 { // not a contiguous mask
		return s
	}
	return addr + "/" + strconv.Itoa(ones)
}

// buildScript returns the PowerShell that makes the group hold exactly the addresses in each direction.
func buildScript(dirs []string, addrs []netip.Prefix) (string, error) {
	var names []string
	var b strings.Builder
	for _, dir := range dirs {
		d := map[string]string{"inbound": "Inbound", "outbound": "Outbound"}[dir]
		if d == "" {
			return "", fmt.Errorf("unknown direction %q", dir)
		}
		for i := 0; i*fwChunk < len(addrs); i++ {
			chunk := addrs[i*fwChunk : min((i+1)*fwChunk, len(addrs))]
			name := fmt.Sprintf("swarmblock-%s-%d", strings.ToLower(d), i)
			names = append(names, name)
			list := make([]string, 0, len(chunk))
			for _, a := range chunk {
				list = append(list, "'"+bouncer.EntryText(a)+"'")
			}
			// The lookup needs the group too: a rule of another owner with the same name is never changed.
			fmt.Fprintf(&b, "if (Get-NetFirewallRule -Name '%[1]s' -Group '%[3]s' -ErrorAction SilentlyContinue) { "+
				"Set-NetFirewallRule -Name '%[1]s' -RemoteAddress @(%[2]s) } else { "+
				"New-NetFirewallRule -Name '%[1]s' -DisplayName '%[1]s' -Group '%[3]s' -Direction %[4]s "+
				"-Action Block -RemoteAddress @(%[2]s) | Out-Null }; ",
				name, strings.Join(list, ","), fwGroup, d)
		}
	}
	quoted := make([]string, 0, len(names))
	for _, n := range names {
		quoted = append(quoted, "'"+n+"'")
	}
	fmt.Fprintf(&b, "Get-NetFirewallRule -Group '%s' | Where-Object { @(%s) -notcontains $_.Name } | Remove-NetFirewallRule",
		fwGroup, strings.Join(quoted, ","))
	return b.String(), nil
}

// psArgs runs PowerShell non-interactively without a profile, reading the script from stdin: the address set would
// otherwise go on the command line, which Windows limits to 32767 characters.
func psArgs() []string {
	return []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "-"}
}

// psScript makes a failing command end PowerShell with status 1: a non-terminating error would exit with 0.
func psScript(script string) []byte {
	return []byte("$ErrorActionPreference = 'Stop'\ntry {\n" + script + "\n} catch {\n" +
		"[Console]::Error.WriteLine($_.Exception.Message)\nexit 1\n}\n")
}

func uniq(ps []netip.Prefix) []netip.Prefix {
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(ps)
}
