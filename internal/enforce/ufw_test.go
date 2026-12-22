package enforce

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeUFW keeps a list of rules like ufw does: numbers start at 1, a deletion renumbers the rest.
type fakeUFW struct {
	rules []fakeRule
	calls []string
	// invalidPos makes `insert 1` fail with ufw's "Invalid position" error (no rules yet).
	invalidPos bool
	insertErr  string
}

type fakeRule struct {
	net string // empty for rules that are not ours
}

func (f *fakeUFW) exec(_ context.Context, _ string, args []string, _ []byte) (Output, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	switch {
	case slices.Equal(args, []string{"status", "numbered"}):
		var b strings.Builder
		b.WriteString("Status: active\n\n     To                         Action      From\n")
		for i, r := range f.rules {
			if r.net == "" {
				fmt.Fprintf(&b, "[%2d] 22/tcp                     ALLOW IN    Anywhere\n", i+1)
				continue
			}
			fmt.Fprintf(&b, "[%2d] Anywhere                   DENY IN     %s           # swarmblock\n", i+1, r.net)
		}
		return Output{Stdout: b.String()}, nil
	case len(args) == 3 && args[0] == "--force" && args[1] == "delete":
		n, err := strconv.Atoi(args[2])
		if err != nil || n < 1 || n > len(f.rules) {
			return Output{Code: 1, Stderr: "ERROR: Could not find rule"}, nil
		}
		f.rules = slices.Delete(f.rules, n-1, n)
		return Output{}, nil
	case len(args) >= 6 && args[0] == "insert" && f.invalidPos:
		return Output{Code: 1, Stderr: "ERROR: Invalid position '1'"}, nil
	case len(args) >= 6 && args[0] == "insert" && f.insertErr != "":
		return Output{Code: 1, Stderr: f.insertErr}, nil
	case len(args) >= 6 && args[0] == "insert":
		f.rules = append([]fakeRule{{net: args[4]}}, f.rules...)
		return Output{}, nil
	case len(args) == 5 && args[0] == "deny":
		f.rules = append(f.rules, fakeRule{net: args[2]})
		return Output{}, nil
	}
	return Output{Code: 1, Stderr: "unexpected: " + strings.Join(args, " ")}, nil
}

// own returns the prefixes of our rules in order.
func (f *fakeUFW) own() []string {
	var out []string
	for _, r := range f.rules {
		if r.net != "" {
			out = append(out, r.net)
		}
	}
	return out
}

func ufwBackend(f *fakeUFW) *UFW { return NewUFW("/usr/sbin/ufw", f.exec) }

func TestUFWSyncDeletesByNumberAndKeepsPresentEntries(t *testing.T) {
	f := &fakeUFW{rules: []fakeRule{{"93.184.216.9/32"}, {}, {"93.184.216.10/32"}, {"93.184.216.11/32"}}}
	u := ufwBackend(f)
	exp := time.Now().Add(time.Hour).UnixMilli()
	want := []Entry{{Net: mustNet("93.184.216.10/32"), ExpiresMs: exp}, {Net: mustNet("8.8.8.8/32"), ExpiresMs: exp}}
	if err := u.Sync(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	// Highest number first, so the numbers of the rules still to delete stay valid.
	var dels []string
	for _, c := range f.calls {
		if strings.HasPrefix(c, "--force delete") {
			dels = append(dels, strings.TrimPrefix(c, "--force delete "))
		}
	}
	if !slices.Equal(dels, []string{"4", "1"}) {
		t.Fatalf("deletions = %v, want [4 1]", dels)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "93.184.216.10") && strings.HasPrefix(c, "insert") {
			t.Fatalf("present entry inserted again: %v", f.calls)
		}
	}
	// Inserts go to position 1, so the new rule comes first.
	if got := f.own(); !slices.Equal(got, []string{"8.8.8.8/32", "93.184.216.10/32"}) {
		t.Fatalf("own rules after sync: %v", got)
	}
	if len(f.rules) != 3 || f.rules[1].net != "" {
		t.Fatalf("the rule of another program was touched: %+v", f.rules)
	}
}

func TestUFWRemoveDeletesOnlyTheOwnRuleForThePrefix(t *testing.T) {
	f := &fakeUFW{rules: []fakeRule{{"93.184.216.10/32"}, {}, {"93.184.216.11/32"}}}
	if err := ufwBackend(f).Remove(context.Background(), mustNet("93.184.216.10/32")); err != nil {
		t.Fatal(err)
	}
	if len(f.rules) != 2 || f.rules[0].net != "" || f.rules[1].net != "93.184.216.11/32" {
		t.Fatalf("rules after remove: %+v", f.rules)
	}
	// Removing an address without a rule changes nothing.
	if err := ufwBackend(f).Remove(context.Background(), mustNet("8.8.8.8/32")); err != nil || len(f.rules) != 2 {
		t.Fatalf("remove of missing entry: err=%v rules=%+v", err, f.rules)
	}
}

func TestUFWAddTemporaryKeepsPresentEntryAndRecordsItsExpiry(t *testing.T) {
	f := &fakeUFW{rules: []fakeRule{{"93.184.216.10/32"}}}
	u := ufwBackend(f)
	if err := u.AddTemporary(context.Background(), mustNet("93.184.216.10/32"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if len(f.rules) != 1 {
		t.Fatalf("present entry added again: %+v", f.rules)
	}
	if err := u.AddTemporary(context.Background(), mustNet("8.8.8.8/32"), time.Minute); err != nil {
		t.Fatal(err)
	}
	got, err := u.List(context.Background())
	if err != nil || len(got) != 2 {
		t.Fatalf("list: %v %v", got, err)
	}
	for _, e := range got {
		if e.Net == mustNet("8.8.8.8/32") && e.ExpiresMs == 0 {
			t.Fatal("expiry of an entry added here is not recorded")
		}
	}
}

func TestUFWHardLimitRejectsBeforeTouchingUFW(t *testing.T) {
	f := &fakeUFW{}
	u := ufwBackend(f)
	big := make([]Entry, ufwMaxEntries+1)
	for i := range big {
		big[i] = Entry{Net: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), 32)}
	}
	if err := u.Sync(context.Background(), big); err == nil {
		t.Fatal("sync above the hard limit accepted")
	}
	if len(f.calls) != 0 {
		t.Fatalf("ufw called for a rejected sync: %v", f.calls)
	}
	for i := 0; i < ufwMaxEntries; i++ {
		f.rules = append(f.rules, fakeRule{net: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), 32).String()})
	}
	f.calls = nil
	if err := u.AddTemporary(context.Background(), mustNet("8.8.8.8/32"), time.Minute); err == nil {
		t.Fatal("entry above the hard limit accepted")
	}
	if len(f.calls) != 1 || f.calls[0] != "status numbered" {
		t.Fatalf("ufw calls for a rejected add: %v", f.calls)
	}
}

func TestUFWInsertFallsBackWhenPositionIsInvalid(t *testing.T) {
	f := &fakeUFW{invalidPos: true}
	if err := ufwBackend(f).AddTemporary(context.Background(), mustNet("8.8.8.8/32"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if got := f.calls[len(f.calls)-1]; got != "deny from 8.8.8.8/32 comment swarmblock" {
		t.Fatalf("fallback call = %q", got)
	}
}

func TestUFWInsertErrorIsReportedWithoutFallback(t *testing.T) {
	f := &fakeUFW{insertErr: "ERROR: something else"}
	if err := ufwBackend(f).AddTemporary(context.Background(), mustNet("8.8.8.8/32"), time.Minute); err == nil {
		t.Fatal("insert error not reported")
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "deny from") {
			t.Fatalf("fallback used for a different error: %v", f.calls)
		}
	}
}
