package enforce

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDefaultGatewaysAndResolvers(t *testing.T) {
	route := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\n" +
		"eth0\t0002A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\n"
	if got := ParseProcNetRoute(route); !reflect.DeepEqual(got, []netip.Addr{netip.MustParseAddr("192.168.2.1")}) {
		t.Fatalf("v4 gateway = %v", got)
	}
	v6 := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 eth0\n" +
		"20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n"
	if got := ParseProcNetIPv6Route(v6); !reflect.DeepEqual(got, []netip.Addr{netip.MustParseAddr("fe80::1")}) {
		t.Fatalf("v6 gateway = %v", got)
	}
	resolv := "# comment\nsearch example.org\nnameserver 192.0.2.53\nnameserver fe80::1%eth0\nnameserver bogus\n  nameserver 2001:db8::53 # c\n"
	want := []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("2001:db8::53")}
	if got := ParseResolvConf(resolv); !reflect.DeepEqual(got, want) {
		t.Fatalf("resolvers = %v", got)
	}
}

func TestDeriveCombinesSourcesAndMasters(t *testing.T) {
	dir := t.TempDir()
	route := filepath.Join(dir, "route")
	if err := os.WriteFile(route, []byte("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolv := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(resolv, []byte("nameserver 198.51.100.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := Derive(Sources{RouteV4: route, RouteV6: filepath.Join(dir, "missing"), Resolv: resolv,
		Masters: []netip.Addr{netip.MustParseAddr("203.0.113.5")}})
	var s []string
	for _, p := range got {
		s = append(s, p.String())
	}
	want := []string{"192.168.0.1/32", "198.51.100.53/32", "203.0.113.5/32"}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("derived = %v", s)
	}
}

func TestMasterEndpointsMustBeIPLiterals(t *testing.T) {
	ok, err := ParseMasterEndpoints([]string{"203.0.113.5", "203.0.113.6:8443", "[2001:db8::1]:443"})
	if err != nil || len(ok) != 3 {
		t.Fatalf("literals: %v %v", ok, err)
	}
	for _, bad := range []string{"master.example.org:8443", "master.example.org", ""} {
		if _, err := ParseMasterEndpoints([]string{bad}); err == nil {
			t.Fatalf("hostname %q accepted", bad)
		}
	}
}
