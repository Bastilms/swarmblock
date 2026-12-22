package liststore

import (
	"net/netip"
	"slices"
	"testing"
)

func nets(entries []Entry) []string {
	var out []string
	for _, e := range entries {
		out = append(out, e.Net.String())
	}
	return out
}

func TestVet(t *testing.T) {
	tests := []struct {
		name    string
		in      []Entry
		maxWide int
		want    []string
	}{
		{"too wide IPv4 is dropped", []Entry{expiring("10.0.0.0/15", 10)}, 16, nil},
		{"too wide IPv6 is dropped", []Entry{expiring("2001:db8::/31", 10)}, 16, nil},
		{"default route is dropped", []Entry{expiring("0.0.0.0/0", 10)}, 16, nil},
		{"zero prefix is dropped", []Entry{{ExpiresMs: 10}}, 16, nil},
		{"wide limit keeps the longest lifetime", []Entry{
			expiring("10.0.0.0/16", 100), expiring("10.1.0.0/16", 300), expiring("10.2.0.0/16", 200),
		}, 2, []string{"10.1.0.0/16", "10.2.0.0/16"}},
		{"normal entries stay unchanged", []Entry{
			expiring("93.184.216.10/32", 10), expiring("2001:db8::1/128", 10),
		}, 16, []string{"93.184.216.10/32", "2001:db8::1/128"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := nets(Vet(tt.in, tt.maxWide))
			if !slices.Equal(got, tt.want) {
				t.Fatalf("Vet = %v, want %v", got, tt.want)
			}
		})
	}
}

func expiring(s string, expiresMs int64) Entry {
	return Entry{Net: netip.MustParsePrefix(s), ExpiresMs: expiresMs}
}
