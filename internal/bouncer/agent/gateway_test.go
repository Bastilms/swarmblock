package agent

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func addrs(t *testing.T, items ...string) []netip.Addr {
	t.Helper()
	var out []netip.Addr
	for _, s := range items {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func TestProcRouteDefaultGateway(t *testing.T) {
	text := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"eth0\t0002A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n" +
		"eth1\t0000000A\t0100000A\t0003\t0\t0\t100\t000000FF\t0\t0\t0\n"
	if got := parseProcRoute(text); !slices.Equal(got, addrs(t, "192.168.2.1")) {
		t.Fatalf("gateways = %v", got)
	}
}

func TestProcRoute6DefaultGateway(t *testing.T) {
	text := "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 eth0\n" +
		"20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n" +
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n"
	if got := parseProcRoute6(text); !slices.Equal(got, addrs(t, "fe80::1")) {
		t.Fatalf("gateways = %v", got)
	}
}

func TestNetstatDefaultGateways(t *testing.T) {
	text := "Routing tables\n\nInternet:\nDestination        Gateway            Flags     Netif Expire\n" +
		"default            192.0.2.1          UGS         em0\n" +
		"10.0.0.0/8         link#1             U           em0\n" +
		"\nInternet6:\nDestination                       Gateway                       Flags     Netif Expire\n" +
		"default                           fe80::1%em0                   UGS         em0\n" +
		"::1                               link#2                        UHS         lo0\n"
	if got := parseNetstatDefault(text); !slices.Equal(got, addrs(t, "192.0.2.1", "fe80::1")) {
		t.Fatalf("gateways = %v", got)
	}
}

func TestWindowsRoutePrintGateways(t *testing.T) {
	text := "IPv4 Route Table\n          0.0.0.0          0.0.0.0     192.0.2.254     192.0.2.10     25\n" +
		"          10.0.0.0      255.0.0.0         On-link      10.0.0.5    281\n" +
		"IPv6 Route Table\n  12    281 ::/0                     fe80::1\n"
	if got := parseRoutePrint(text); !slices.Equal(got, addrs(t, "192.0.2.254", "fe80::1")) {
		t.Fatalf("gateways = %v", got)
	}
}

// A failed read keeps the last known gateways; empty reads drop them only after emptyConfirmations in a row.
func TestFailedGatewayReadKeepsLastKnown(t *testing.T) {
	a := &applier{eng: newTestEngine(t), gateways: addrs(t, "192.0.2.254")}
	a.readGW = func(context.Context) ([]netip.Addr, error) { return nil, errors.New("route table unreadable") }
	a.refreshLocal(context.Background())
	if !slices.Equal(a.gateways, addrs(t, "192.0.2.254")) {
		t.Fatalf("after a failed read: %v", a.gateways)
	}
	a.readGW = func(context.Context) ([]netip.Addr, error) { return nil, nil }
	for i := 1; i < emptyConfirmations; i++ {
		a.refreshLocal(context.Background())
		if len(a.gateways) == 0 {
			t.Fatalf("empty read %d already dropped the gateways", i)
		}
	}
	a.refreshLocal(context.Background())
	if len(a.gateways) != 0 {
		t.Fatalf("after %d empty reads: %v", emptyConfirmations, a.gateways)
	}
}
