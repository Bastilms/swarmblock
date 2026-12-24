package peer

import (
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A decision whose signed expiry lies in the past is refused on receipt, so a row that the prune deleted cannot be
// adopted again (ADR-0023 chains).
func TestCheckBodyRefusesAnExpiredDecision(t *testing.T) {
	const now = 1_800_000_000_000
	d := wire.Decision{ID: "00112233445566778899aabbccddeeff", Target: prefix("91.198.174.0/24"),
		Action: wire.Block, Source: wire.Local, Shareable: true, Scenarios: []string{"ssh"},
		CreatedAtMs: now - 2000, ExpiresAtMs: now - 1000, Origin: "alpha"}
	if err := CheckBody(d, now, 0); !isReason(err, ReasonExpired) {
		t.Errorf("CheckBody = %v, want reason %s", err, ReasonExpired)
	}
}
