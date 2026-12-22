package master

import (
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// Table test of the one planner of existing blocks.
func TestPlanAdjust(t *testing.T) {
	block := func(p string, action wire.Action) wire.Decision {
		return wire.Decision{ID: p, Target: pfx(p), Action: action}
	}
	tests := []struct {
		name      string
		blocks    []wire.Decision
		protected []string
		want      map[string]AdjustKind // target -> kind; absent means no change
	}{
		{"no overlap", []wire.Decision{block("198.51.100.0/24", wire.Block)}, []string{"192.0.2.0/24"}, nil},
		{"fully protected lifts", []wire.Decision{block("198.51.100.0/24", wire.Block)}, []string{"198.51.100.0/24"},
			map[string]AdjustKind{"198.51.100.0/24": AdjustLift}},
		{"partly protected cuts", []wire.Decision{block("198.51.100.0/24", wire.Block)}, []string{"198.51.100.10/32"},
			map[string]AdjustKind{"198.51.100.0/24": AdjustCut}},
		{"allow decisions are not planned", []wire.Decision{block("198.51.100.0/24", wire.Allow)},
			[]string{"198.51.100.10/32"}, nil},
		{"too many parts is fragmented", []wire.Decision{block("198.51.0.0/16", wire.Block)},
			[]string{"198.51.1.1/32", "198.51.50.2/32", "198.51.90.3/32", "198.51.130.4/32", "198.51.200.5/32"},
			map[string]AdjustKind{"198.51.0.0/16": AdjustFragmented}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ps []netip.Prefix
			for _, p := range tt.protected {
				ps = append(ps, pfx(p))
			}
			plan := planAdjust(tt.blocks, netset.New(ps...))
			got := map[string]AdjustKind{}
			for _, p := range plan {
				got[p.Decision.Target.String()] = p.Kind
			}
			if len(got) != len(tt.want) {
				t.Fatalf("plan = %v, want %v", got, tt.want)
			}
			for k, v := range tt.want {
				if got[k] != v {
					t.Fatalf("%s: kind %v, want %v", k, got[k], v)
				}
			}
		})
	}
}

func TestRetryBackoff(t *testing.T) {
	tests := []struct {
		failures int
		want     time.Duration
	}{
		{1, 10 * time.Minute}, {2, 20 * time.Minute}, {3, 40 * time.Minute},
		{7, 6 * time.Hour}, {20, 6 * time.Hour},
	}
	for _, tt := range tests {
		if got := retryBackoff(tt.failures); got != tt.want {
			t.Errorf("retryBackoff(%d) = %v, want %v", tt.failures, got, tt.want)
		}
	}
}
