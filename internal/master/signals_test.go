package master

import (
	"net/netip"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Table test of signal validation without side effects.
func TestValidateSignal(t *testing.T) {
	m := &Master{cfg: DefaultConfig(), builtin: netset.Builtin()}
	z := &zoneRT{policy: scoring.Policy{Scenarios: map[string]scoring.Scenario{"ssh": {Weight: 1}}}}
	const now = int64(1_000_000_000)
	good := wire.Signal{ID: "00112233445566778899aabbccddeeff", IP: netip.MustParseAddr("93.184.100.9"),
		Scenario: "ssh", ObservedAtMs: now}
	tests := []struct {
		name   string
		mutate func(s *wire.Signal)
		want   string
	}{
		{"valid", func(*wire.Signal) {}, ""},
		{"short id", func(s *wire.Signal) { s.ID = "abcd" }, rejectMalformed},
		{"missing scenario", func(s *wire.Signal) { s.Scenario = "" }, rejectMalformed},
		{"future", func(s *wire.Signal) { s.ObservedAtMs = now + 3600_000 }, rejectWindow},
		{"stale", func(s *wire.Signal) { s.ObservedAtMs = now - 3600_000 }, rejectWindow},
		{"private address", func(s *wire.Signal) { s.IP = netip.MustParseAddr("10.1.2.3") }, rejectProtected},
		{"unknown scenario", func(s *wire.Signal) { s.Scenario = "nginx" }, rejectUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := good
			tt.mutate(&s)
			_, reason := m.validateSignal("z1", s, now, z)
			if reason != tt.want {
				t.Fatalf("reason %q, want %q", reason, tt.want)
			}
		})
	}
}
