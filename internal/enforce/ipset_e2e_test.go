package enforce

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// TestIPSetEndToEnd runs the iptables and ipset backend against the kernel. It needs CAP_NET_ADMIN and the
// programs; see the Makefile-free command in the report of the Go rewrite.
func TestIPSetEndToEnd(t *testing.T) {
	if os.Getenv("SWARMBLOCK_IPSET_TEST") != "1" {
		t.Skip("set SWARMBLOCK_IPSET_TEST=1 in a container with CAP_NET_ADMIN, ipset and iptables")
	}
	const ipset, iptables, ip6tables = "/usr/sbin/ipset", "/usr/sbin/iptables", "/usr/sbin/ip6tables"
	for _, p := range []string{ipset, iptables, ip6tables} {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("%s is not installed here", p)
		}
	}
	ctx := context.Background()
	b := NewIPSet(ipset, iptables, ip6tables, 65536, SystemExec)
	t.Cleanup(func() {
		// Leave the kernel as found: the rules of the own sets, then the sets themselves.
		for _, tool := range []string{iptables, ip6tables} {
			for _, chain := range []string{"INPUT", dockerUser} {
				for range 4 { // -D removes one copy per call; there may be copies from earlier runs
					_, _ = SystemExec(ctx, tool, append([]string{"-w", "-D", chain}, ipsetRuleSpec(ipsetV4)...), nil)
					_, _ = SystemExec(ctx, tool, append([]string{"-w", "-D", chain}, ipsetRuleSpec(ipsetV6)...), nil)
				}
			}
		}
		_, _ = SystemExec(ctx, ipset, []string{"destroy", ipsetV4}, nil)
		_, _ = SystemExec(ctx, ipset, []string{"destroy", ipsetV6}, nil)
	})

	exp := time.Now().Add(10 * time.Minute).UnixMilli()
	want := []Entry{
		{Net: mustNet("93.184.216.1/32"), ExpiresMs: exp},
		{Net: mustNet("151.101.1.0/24"), ExpiresMs: exp},
		{Net: mustNet("2001:db8:1::/64"), ExpiresMs: exp},
	}
	if err := b.Sync(ctx, want); err != nil {
		t.Fatalf("sync: %v", err)
	}
	got, err := b.List(ctx)
	if err != nil || len(got) != 3 {
		t.Fatalf("list after sync: %v %v", got, err)
	}
	rules, err := SystemExec(ctx, iptables, []string{"-S", "INPUT"}, nil)
	if err != nil || !strings.Contains(rules.Stdout, "--match-set "+ipsetV4+" src") {
		t.Fatalf("DROP rule missing in INPUT: %q %v", rules.Stdout, err)
	}
	if err := b.Sync(ctx, want); err != nil { // a second sync with the same list changes nothing
		t.Fatalf("second sync: %v", err)
	}
	if err := b.AddTemporary(ctx, mustNet("8.8.8.8/32"), 30*time.Second); err != nil {
		t.Fatalf("add temporary: %v", err)
	}
	if got, _ := b.List(ctx); len(got) != 4 {
		t.Fatalf("list after add: %v", got)
	}
	if err := b.Remove(ctx, mustNet("8.8.8.8/32")); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := b.Remove(ctx, mustNet("8.8.8.8/32")); err != nil { // a missing entry is not an error
		t.Fatalf("remove missing: %v", err)
	}
	if got, _ := b.List(ctx); len(got) != 3 {
		t.Fatalf("list after remove: %v", got)
	}
	if err := b.Sync(ctx, nil); err != nil {
		t.Fatalf("sync to empty: %v", err)
	}
	if got, _ := b.List(ctx); len(got) != 0 {
		t.Fatalf("entries after empty sync: %v", got)
	}
}
