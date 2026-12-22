package scoring

import (
	"os"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/scenario"
)

// Every scenario of the shipped package needs an entry in the default policy: the master refuses signals of a
// scenario that the zone policy does not know, so a new installation would never block.
func TestDefaultPolicyKnowsTheShippedScenarios(t *testing.T) {
	src, err := os.ReadFile("../../scenarios/default.toml")
	if err != nil {
		t.Fatal(err)
	}
	defs, err := scenario.ParseSource(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) == 0 {
		t.Fatal("no scenarios in the shipped package")
	}
	p := DefaultPolicy()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, d := range defs {
		if _, ok := p.Scenarios[d.Name]; !ok {
			t.Errorf("scenario %s is missing in the default policy", d.Name)
		}
	}
}
