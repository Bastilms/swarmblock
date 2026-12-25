package enforce

import (
	"slices"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// The master counts only the names it is told are cumulative; each must be a counter the enforcer really reports.
func TestCumulativeCountersAreReportedCounters(t *testing.T) {
	for _, name := range wire.CumulativeCounters {
		if !slices.Contains(counterNames, name) {
			t.Fatalf("%s is not a counter of the enforcer", name)
		}
	}
}
