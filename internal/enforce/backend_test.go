package enforce

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

type call struct {
	prog  string
	args  []string
	stdin []byte
}

// fakeExec records the calls and answers with the output of respond.
func fakeExec(respond func(prog string, args []string) Output) (Exec, *[]call) {
	var calls []call
	run := func(_ context.Context, prog string, args []string, stdin []byte) (Output, error) {
		calls = append(calls, call{prog, args, stdin})
		return respond(prog, args), nil
	}
	return run, &calls
}

func mustNet(s string) netip.Prefix {
	return netip.MustParsePrefix(s)
}

// sameJSON compares two JSON texts by value, so key order and spacing do not matter.
func sameJSON(t *testing.T, got []byte, want string) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("got is not JSON: %v", err)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("want is not JSON: %v", err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Fatalf("JSON differs\n got: %s\nwant: %s", got, want)
	}
}

func TestElementCommandsMatchExpectedJSON(t *testing.T) {
	add := []elemTTL{{mustNet("93.184.216.0/24"), 60}, {mustNet("2001:db8:1::/64"), 120}}
	del := []netip.Prefix{mustNet("93.184.216.9/32")}
	got, err := json.Marshal(M{"nftables": elementCommands(add, del)})
	if err != nil {
		t.Fatal(err)
	}
	sameJSON(t, got, `{"nftables":[
	  {"delete":{"element":{"family":"inet","table":"swarmblock","name":"blocklist_v4","elem":["93.184.216.9"]}}},
	  {"add":{"element":{"family":"inet","table":"swarmblock","name":"blocklist_v4",
	     "elem":[{"elem":{"val":{"prefix":{"addr":"93.184.216.0","len":24}},"timeout":60}}]}}},
	  {"add":{"element":{"family":"inet","table":"swarmblock","name":"blocklist_v6",
	     "elem":[{"elem":{"val":{"prefix":{"addr":"2001:db8:1::","len":64}},"timeout":120}}]}}}]}`)
}

const nftListingSample = `{"nftables":[
 {"metainfo":{"version":"1.0"}},
 {"table":{"family":"inet","name":"swarmblock"}},
 {"set":{"family":"inet","table":"swarmblock","name":"blocklist_v4","type":"ipv4_addr","flags":["interval","timeout"],
   "elem":["93.184.216.9",{"prefix":{"addr":"93.184.0.0","len":16}},{"elem":{"val":"151.101.1.7","timeout":600,"expires":590}},{"range":["151.101.2.0","151.101.2.255"]}]}},
 {"set":{"family":"inet","table":"swarmblock","name":"blocklist_v6","type":"ipv6_addr","flags":["interval","timeout"]}},
 {"chain":{"family":"inet","table":"swarmblock","name":"input","type":"filter","hook":"input","prio":0,"policy":"accept"}},
 {"chain":{"family":"inet","table":"swarmblock","name":"forward","type":"filter","hook":"forward","prio":0,"policy":"accept"}},
 {"rule":{"family":"inet","table":"swarmblock","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@blocklist_v4"}},{"drop":null}]}},
 {"rule":{"family":"inet","table":"swarmblock","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":"@blocklist_v6"}},{"drop":null}]}},
 {"rule":{"family":"inet","table":"swarmblock","chain":"forward","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@blocklist_v4"}},{"drop":null}]}},
 {"rule":{"family":"inet","table":"swarmblock","chain":"forward","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":"@blocklist_v6"}},{"drop":null}]}}
]}`

func TestListingParsesElementsAndInfrastructure(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC).UnixMilli()
	var l nftListing
	if err := json.Unmarshal([]byte(nftListingSample), &l); err != nil {
		t.Fatal(err)
	}
	if !nftInfraOK(&l) {
		t.Fatal("complete table not recognised")
	}
	got := presentEntries(&l, now)
	want := []Entry{
		{Net: mustNet("93.184.216.9/32")},
		{Net: mustNet("93.184.0.0/16")},
		{Net: mustNet("151.101.1.7/32"), ExpiresMs: now + 590_000},
		{Net: mustNet("151.101.2.0/24")},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("elements\n got: %v\nwant: %v", got, want)
	}
	var broken nftListing
	cut := strings.Replace(nftListingSample, `{"rule":{"family":"inet","table":"swarmblock","chain":"forward","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@blocklist_v4"}},{"drop":null}]}},`, "", 1)
	if err := json.Unmarshal([]byte(cut), &broken); err != nil {
		t.Fatal(err)
	}
	if nftInfraOK(&broken) {
		t.Fatal("table without a forward rule accepted")
	}
}

func TestSyncWritesOnlyTheDifference(t *testing.T) {
	run, calls := fakeExec(func(_ string, args []string) Output {
		if len(args) > 1 && args[1] == "list" {
			return Output{Stdout: nftListingSample}
		}
		return Output{}
	})
	n := NewNFT("/usr/sbin/nft", run)
	nowMs := time.Now().UnixMilli()
	want := []Entry{
		{Net: mustNet("93.184.216.9/32"), ExpiresMs: nowMs + 600_000}, // expiry unknown to nft: kept
		{Net: mustNet("151.101.1.7/32"), ExpiresMs: nowMs + 600_000},  // expiry moved: renewed
		{Net: mustNet("8.8.8.8/32"), ExpiresMs: nowMs + 600_000},      // new
	}
	if err := n.Sync(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	last := (*calls)[len(*calls)-1]
	if last.prog != "/usr/sbin/nft" || strings.Join(last.args, " ") != "-j -f -" {
		t.Fatalf("last call %s %v", last.prog, last.args)
	}
	body := string(last.stdin)
	for _, s := range []string{`"8.8.8.8"`, `"151.101.1.7"`, `"93.184.0.0"`, `"151.101.2.0"`, `"delete"`} {
		if !strings.Contains(body, s) {
			t.Fatalf("stdin lacks %s: %s", s, body)
		}
	}
	if strings.Contains(body, `"93.184.216.9"`) {
		t.Fatalf("stdin deletes an entry it must keep: %s", body)
	}
}

func TestDropContainedAndRangeToPrefix(t *testing.T) {
	in := []Entry{{Net: mustNet("93.184.216.5/32")}, {Net: mustNet("93.184.216.0/24")}, {Net: mustNet("151.101.1.0/25")},
		{Net: mustNet("2001:db8::1/128")}, {Net: mustNet("2001:db8::/64")}, {Net: mustNet("151.101.1.0/25")}}
	var nets []netip.Prefix
	for _, e := range dropContained(in) {
		nets = append(nets, e.Net)
	}
	if want := []netip.Prefix{mustNet("93.184.216.0/24"), mustNet("151.101.1.0/25"), mustNet("2001:db8::/64")}; !reflect.DeepEqual(nets, want) {
		t.Fatalf("dropContained = %v", nets)
	}
	p, ok := rangeToPrefix(netip.MustParseAddr("151.101.2.0"), netip.MustParseAddr("151.101.2.255"))
	if !ok || p != mustNet("151.101.2.0/24") {
		t.Fatalf("range /24 = %v %v", p, ok)
	}
	if _, ok := rangeToPrefix(netip.MustParseAddr("151.101.2.1"), netip.MustParseAddr("151.101.2.9")); ok {
		t.Fatal("unaligned range accepted")
	}
}

func TestDiffRulesMatchTheReference(t *testing.T) {
	now := int64(1_000_000)
	current := []Entry{{Net: mustNet("1.1.1.1/32"), ExpiresMs: now + 100_000}, {Net: mustNet("1.1.1.2/32"), ExpiresMs: now + 100_000},
		{Net: mustNet("1.1.1.3/32"), ExpiresMs: now + 100_000}, {Net: mustNet("1.1.1.4/32")}}
	want := []Entry{{Net: mustNet("1.1.1.1/32"), ExpiresMs: now + 102_000}, {Net: mustNet("1.1.1.2/32"), ExpiresMs: now + 200_000},
		{Net: mustNet("1.1.1.4/32"), ExpiresMs: 5}, {Net: mustNet("1.1.1.9/32"), ExpiresMs: 7}}
	add, del := diff(current, want)
	if !reflect.DeepEqual(add, []Entry{{Net: mustNet("1.1.1.2/32"), ExpiresMs: now + 200_000}, {Net: mustNet("1.1.1.9/32"), ExpiresMs: 7}}) {
		t.Fatalf("add = %v", add)
	}
	if !reflect.DeepEqual(del, []netip.Prefix{mustNet("1.1.1.2/32"), mustNet("1.1.1.3/32")}) {
		t.Fatalf("del = %v", del)
	}
}

func TestIPSetRestoreScriptAndSaveParsing(t *testing.T) {
	script := restoreScript([]elemTTL{{mustNet("93.184.216.9/32"), 60}, {mustNet("2001:db8::/64"), 90}}, []netip.Prefix{mustNet("8.8.8.8/32")})
	want := "del swarmblock4 8.8.8.8/32\nadd swarmblock4 93.184.216.9/32 timeout 60\nadd swarmblock6 2001:db8::/64 timeout 90\n"
	if string(script) != want {
		t.Fatalf("restore script:\n%s", script)
	}
	save := "create swarmblock4 hash:net family inet timeout 0 maxelem 100\nadd swarmblock4 93.184.216.9 timeout 60\nadd swarmblock4 93.184.0.0/16\nadd swarmblock6 2001:db8::1 timeout 5\n"
	got := parseSave(save, ipsetV4, 1_000)
	if !reflect.DeepEqual(got, []Entry{{Net: mustNet("93.184.216.9/32"), ExpiresMs: 61_000}, {Net: mustNet("93.184.0.0/16")}}) {
		t.Fatalf("parseSave = %v", got)
	}
}

func TestUFWStatusParsing(t *testing.T) {
	status := `Status: active

     To                         Action      From
     --                         ------      ----
[ 1] Anywhere                   DENY IN     93.184.216.9           # swarmblock
[ 2] 22/tcp                     ALLOW IN    Anywhere
[ 3] Anywhere                   DENY IN     2001:db8::1 (v6)       # swarmblock
[ 4] Anywhere                   DENY IN     10.0.0.1               # admin rule
`
	got := parseUFWStatus(status)
	want := []ufwRule{{num: 1, net: mustNet("93.184.216.9/32")}, {num: 3, net: mustNet("2001:db8::1/128")}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseUFWStatus = %v", got)
	}
}

func TestNFTEndToEnd(t *testing.T) {
	if os.Getenv("SWARMBLOCK_NFT_TEST") != "1" {
		t.Skip("set SWARMBLOCK_NFT_TEST=1 in a container with CAP_NET_ADMIN and nft")
	}
	if _, err := os.Stat("/usr/sbin/nft"); err != nil {
		t.Skip("nft is not installed here")
	}
	ctx := context.Background()
	n := NewNFT("/usr/sbin/nft", SystemExec)
	if err := n.FlushOwned(ctx); err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(10 * time.Minute).UnixMilli()
	want := []Entry{
		{Net: mustNet("93.184.216.1/32"), ExpiresMs: exp},
		{Net: mustNet("151.101.1.0/24"), ExpiresMs: exp},
		{Net: mustNet("151.101.1.7/32"), ExpiresMs: exp},
		{Net: mustNet("2001:db8:1::/64"), ExpiresMs: exp},
	}
	if err := n.Sync(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, err := n.List(ctx)
	if err != nil || len(got) != 3 { // the /32 inside the /24 is dropped by the sync
		t.Fatalf("list after sync: %v %v", got, err)
	}
	if err := n.AddTemporary(ctx, mustNet("8.8.8.8/32"), 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := n.Remove(ctx, mustNet("8.8.8.8/32")); err != nil {
		t.Fatal(err)
	}
	if err := n.FlushOwned(ctx); err != nil {
		t.Fatal(err)
	}
}
