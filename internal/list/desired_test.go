package list

import (
	"fmt"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// TestDesiredBlocks100k checks a full list of 100,000 blocks with protected and allow cuts.
func TestDesiredBlocks100k(t *testing.T) {
	r := NewReceiver(zone, 200_000)
	ups := make([]wire.Decision, 0, 100_000)
	for i := 0; i < 100_000; i++ {
		v := 0x2d000000 + uint32(i)*2 // 45.0.0.0, 45.0.0.2, ... distinct public /32s
		ups = append(ups, dec(i+1, fmt.Sprintf("%d.%d.%d.%d/32", v>>24, byte(v>>16), byte(v>>8), byte(v)), wire.Block))
	}
	ups = append(ups, dec(200_001, "45.0.0.128/25", wire.Allow))
	apply(t, r, snapshot(1, ups...))
	d := r.DesiredBlocks(now, netset.Builtin(), Limits{MaxParts: 1 << 20, MaxWide: 10, MaxBlocks: 200_000})
	// The /25 allow cuts the 64 even hosts of 45.0.0.128/25 out of the blocks.
	if want := 100_000 - 64; len(d.Blocks) != want {
		t.Errorf("blocks = %d, want %d", len(d.Blocks), want)
	}
}
