package master

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// fakeHTTP serves known-service bodies by URL; a URL without body fails with a message that names no URL.
type fakeHTTP struct {
	bodies map[string]string
}

func (f *fakeHTTP) get(_ context.Context, raw string) ([]byte, error) {
	b, ok := f.bodies[raw]
	if !ok {
		return nil, errors.New("request failed")
	}
	return []byte(b), nil
}

const (
	urlGlobal    = "https://cdn.example.test/global.txt"
	urlCommunity = "https://crawler.example.test/community.txt"
)

// knownEnv configures known services on a test master and routes their downloads to a fake.
func knownEnv(t *testing.T, svcs ...KnownServiceConfig) (*env, *fakeHTTP) {
	t.Helper()
	e := newEnv(t)
	fake := &fakeHTTP{bodies: map[string]string{}}
	e.m.httpGet = fake.get
	e.m.cfg.KnownServices = svcs
	if err := e.m.loadKnown(e.ctx); err != nil {
		t.Fatal(err)
	}
	return e, fake
}

// entry is the i-th test network: a /24 in 93.100.0.0/14 with an even third octet, so no two are siblings and
// merging never joins them.
func entry(i int) string {
	return fmt.Sprintf("93.%d.%d.0/24", 100+i/128, 2*(i%128))
}

// listOf returns the networks entry(from) to entry(from+n-1), one per line.
func listOf(from, n int) string {
	var b strings.Builder
	for i := from; i < from+n; i++ {
		b.WriteString(entry(i) + "\n")
	}
	return b.String()
}

func globalSvc() KnownServiceConfig {
	return KnownServiceConfig{Name: "cdn", Scope: globalScope, URLs: []string{urlGlobal}}
}

func TestParseKnownBody(t *testing.T) {
	b := netset.Builtin()
	tests := []struct {
		name    string
		body    string
		want    []string
		wantErr bool
	}{
		{"lines with comments", "# list\n104.16.0.0/12 ; note\n\n2606:4700::/32\n", []string{"104.16.0.0/12", "2606:4700::/32"}, false},
		{"json collects every string", `{"prefixes":["104.16.0.0/12"],"ttl":"300","date":"2026-12-22"}`, []string{"104.16.0.0/12"}, false},
		{"single address is a host", "93.184.216.34\n", []string{"93.184.216.34/32"}, false},
		{"empty body is an empty list", "", nil, false},
		{"too wide", "104.0.0.0/7\n", nil, true},
		{"default route", "0.0.0.0/0\n", nil, true},
		{"not canonical", "104.16.1.0/12\n", nil, true},
		{"private space", "10.0.0.0/8\n", nil, true},
		{"one bad entry rejects the body", "104.16.0.0/12\n192.168.1.0/24\n", nil, true},
		{"not utf-8", "\xff\xfe", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseKnownBody([]byte(tt.body), b)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, want error %v", err, tt.wantErr)
			}
			if !tt.wantErr && !sameStrings(toStrings(got), tt.want) {
				t.Fatalf("got %v, want %v", toStrings(got), tt.want)
			}
		})
	}
}

func TestMergeKnownJoinsSiblingsButNeverWiderThanPermitted(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{"contained network dropped", []string{"104.16.0.0/12", "104.20.0.0/16"}, []string{"104.16.0.0/12"}},
		{"siblings joined", []string{"104.0.0.0/9", "104.128.0.0/9"}, []string{"104.0.0.0/8"}},
		{"joining /8 halves would give /7: kept apart", []string{"96.0.0.0/8", "97.0.0.0/8"}, []string{"96.0.0.0/8", "97.0.0.0/8"}},
		{"ipv6 /19 halves join", []string{"2001:0::/20", "2001:1000::/20"}, []string{"2001::/19"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var in []netip.Prefix
			for _, s := range tt.in {
				in = append(in, netip.MustParsePrefix(s))
			}
			if got := toStrings(mergeKnown(in)); !sameStrings(got, tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// Twenty percent of the entries, or of the covered space of one family, in either direction, is a large change.
func TestLargeChangeCountsEntriesAndSpace(t *testing.T) {
	base := prefixesOf(t, listOf(0, 100))
	tests := []struct {
		name string
		next []netip.Prefix
		want bool
	}{
		{"same", base, false},
		{"19 entries moved", append(append([]netip.Prefix{}, base[10:]...), prefixesOf(t, listOf(200, 9))...), false},
		{"21 entries moved", append(append([]netip.Prefix{}, base[10:]...), prefixesOf(t, listOf(200, 11))...), true},
		{"one /8 among 100 entries", append(append([]netip.Prefix{}, base...), pfx("104.0.0.0/8")), true},
		{"first list counts as large", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			old := base
			if tt.name == "first list counts as large" {
				old = nil
				tt.next = base
			}
			if got := largeChange(old, tt.next); got != tt.want {
				t.Fatalf("largeChange = %v, want %v", got, tt.want)
			}
		})
	}
}

// The first list waits for an operator. Confirming needs the hash of the list the operator saw.
func TestFirstListIsPendingUntilConfirmedWithItsHash(t *testing.T) {
	e, fake := knownEnv(t, globalSvc())
	fake.bodies[urlGlobal] = listOf(0, 3)
	if err := e.m.refreshKnownJob(e.ctx); err != nil {
		t.Fatal(err)
	}
	ks := e.m.KnownServices()
	if len(ks) != 1 || ks[0].Pending == nil || ks[0].Entries != 0 || ks[0].Pending.Entries != 3 {
		t.Fatalf("known services = %+v, want one pending list of 3", ks)
	}
	hash := ks[0].Pending.Hash
	if err := e.m.ConfirmKnownServices(e.ctx, admin(), "cdn", "wrong"); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong hash: %v, want conflict", err)
	}
	if err := e.m.ConfirmKnownServices(e.ctx, operator(), "cdn", hash); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator confirm: %v, want forbidden", err)
	}
	if e.m.KnownServices()[0].Entries != 0 {
		t.Fatal("refused confirmation changed the list")
	}
	if err := e.m.ConfirmKnownServices(e.ctx, admin(), "cdn", hash); err != nil {
		t.Fatal(err)
	}
	ks = e.m.KnownServices()
	if ks[0].Entries != 3 || ks[0].Pending != nil {
		t.Fatalf("after confirm: %+v", ks[0])
	}
	reason, ok, err := e.m.Protection(e.ctx, "z1", pfx("93.100.0.0/24"), true)
	if err != nil || !ok || reason != ReasonKnownService {
		t.Fatalf("protection = %q %v %v", reason, ok, err)
	}
	got, err := e.m.wireAllowlist(e.ctx, "z1")
	if err != nil || len(got) != 3 {
		t.Fatalf("wire allowlist = %v, %v; want the 3 global entries", got, err)
	}
}

// A small change is adopted against the confirmed list; the steps cannot add up past the 20 % rule.
func TestSmallChangesAddUpAgainstTheConfirmedList(t *testing.T) {
	e, fake := knownEnv(t, globalSvc())
	fake.bodies[urlGlobal] = listOf(0, 100)
	mustRefresh(t, e)
	hash := e.m.KnownServices()[0].Pending.Hash
	if err := e.m.ConfirmKnownServices(e.ctx, admin(), "cdn", hash); err != nil {
		t.Fatal(err)
	}
	// Step 1: 10 removed, 10 added: 20 moved, not more than 20 %, so it is adopted.
	fake.bodies[urlGlobal] = listOf(10, 90) + listOf(200, 10)
	mustRefresh(t, e)
	ks := e.m.KnownServices()[0]
	if ks.Pending != nil || ks.Entries != 100 {
		t.Fatalf("small step: %+v, want adopted with 100 entries", ks)
	}
	// Step 2: 10 more removed, 10 more added. Against the confirmed list it is 40 moved: a pending list.
	fake.bodies[urlGlobal] = listOf(20, 80) + listOf(200, 10) + listOf(300, 10)
	mustRefresh(t, e)
	ks = e.m.KnownServices()[0]
	if ks.Pending == nil {
		t.Fatalf("second step adopted against the confirmed list: %+v", ks)
	}
}

// An adoption over the signed limit is refused; the confirmation fails with ErrInvalid and nothing changes.
func TestConfirmRefusesListOverTheWireLimit(t *testing.T) {
	e, fake := knownEnv(t, globalSvc())
	var b strings.Builder
	b.WriteString(listOf(0, wire.MaxAllowlist+1))
	fake.bodies[urlGlobal] = b.String()
	mustRefresh(t, e)
	hash := e.m.KnownServices()[0].Pending.Hash
	if err := e.m.ConfirmKnownServices(e.ctx, admin(), "cdn", hash); !errors.Is(err, ErrInvalid) {
		t.Fatalf("confirm over limit: %v, want invalid", err)
	}
	// A refused list is recorded with its reason, and it leaves no pending list behind.
	ks := e.m.KnownServices()[0]
	if ks.Entries != 0 || ks.Pending != nil || ks.LastError == "" {
		t.Fatalf("refused list: %+v", ks)
	}
}

// A failed download keeps the last state. The error names the service and the host, never the URL.
func TestFailedDownloadKeepsStateAndNamesNoURL(t *testing.T) {
	e, fake := knownEnv(t, globalSvc())
	fake.bodies[urlGlobal] = listOf(0, 5)
	mustRefresh(t, e)
	if err := e.m.ConfirmKnownServices(e.ctx, admin(), "cdn", e.m.KnownServices()[0].Pending.Hash); err != nil {
		t.Fatal(err)
	}
	delete(fake.bodies, urlGlobal)
	if err := e.m.refreshKnownJob(e.ctx); err != nil {
		t.Fatal(err)
	}
	ks := e.m.KnownServices()[0]
	if ks.Entries != 5 {
		t.Fatalf("failed download changed the list: %d entries", ks.Entries)
	}
	if !strings.Contains(ks.LastError, "cdn") || !strings.Contains(ks.LastError, "cdn.example.test") ||
		strings.Contains(ks.LastError, "https://") || strings.Contains(ks.LastError, "global.txt") {
		t.Fatalf("error text = %q", ks.LastError)
	}
}

// Every URL of a service must yield entries: an empty list from one URL fails the whole service.
func TestEveryURLMustYieldEntries(t *testing.T) {
	svc := KnownServiceConfig{Name: "two", Scope: globalScope, URLs: []string{urlGlobal, urlCommunity}}
	e, fake := knownEnv(t, svc)
	fake.bodies[urlGlobal] = listOf(0, 3)
	fake.bodies[urlCommunity] = "# error page\n"
	mustRefresh(t, e)
	ks := e.m.KnownServices()[0]
	if ks.Pending != nil || ks.LastError == "" {
		t.Fatalf("service with an empty URL: %+v", ks)
	}
}

// Community entries neither protect locally nor go to clients; they only feed CommunityAllowlist.
func TestCommunityEntriesNeitherProtectNorSend(t *testing.T) {
	svc := KnownServiceConfig{Name: "crawl", Scope: scopeCommunity, URLs: []string{urlCommunity}}
	e, fake := knownEnv(t, svc)
	fake.bodies[urlCommunity] = listOf(0, 2)
	mustRefresh(t, e)
	if err := e.m.ConfirmKnownServices(e.ctx, admin(), "crawl", e.m.KnownServices()[0].Pending.Hash); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.m.wireAllowlist(e.ctx, "z1"); len(got) != 0 {
		t.Fatalf("community entries sent to clients: %v", got)
	}
	if _, ok, _ := e.m.Protection(e.ctx, "z1", pfx("93.100.0.0/24"), true); ok {
		t.Fatal("community entries protect locally")
	}
	if got := e.m.CommunityAllowlist(); len(got) != 2 {
		t.Fatalf("community allowlist = %v; want the 2 confirmed entries", got)
	}
}

func mustRefresh(t *testing.T, e *env) {
	t.Helper()
	if err := e.m.refreshKnownJob(e.ctx); err != nil {
		t.Fatal(err)
	}
}

func prefixesOf(t *testing.T, list string) []netip.Prefix {
	t.Helper()
	var out []netip.Prefix
	for _, line := range strings.Split(strings.TrimSpace(list), "\n") {
		out = append(out, pfx(strings.TrimSpace(line)))
	}
	return out
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// The operator confirms a hash of the whole list, so the pending view names every change, also past MaxListed
// (50): a wide prefix hidden behind many small entries must show up.
func TestPendingListShowsEveryChange(t *testing.T) {
	e, fake := knownEnv(t, globalSvc())
	fake.bodies[urlGlobal] = listOf(0, 100)
	mustRefresh(t, e)
	if err := e.m.ConfirmKnownServices(e.ctx, admin(), "cdn", e.m.KnownServices()[0].Pending.Hash); err != nil {
		t.Fatal(err)
	}
	wide := "94.0.0.0/12" // not covered by the other entries, so it stays in the list
	fake.bodies[urlGlobal] = listOf(100, 60) + wide + "\n"
	mustRefresh(t, e)
	ks := e.m.KnownServices()[0]
	if ks.Pending == nil || len(ks.Pending.Added) != 61 || len(ks.Pending.Removed) != 100 {
		t.Fatalf("pending = %+v, want all 61 added and all 100 removed", ks.Pending)
	}
	found := false
	for _, p := range ks.Pending.Added {
		found = found || p.String() == wide
	}
	if !found {
		t.Fatalf("wide prefix %s hidden in the pending list", wide)
	}
}
