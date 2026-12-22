package agent

import "testing"

// TestExampleConfigLoads keeps the shipped example in step with the configuration keys.
func TestExampleConfigLoads(t *testing.T) {
	if _, err := LoadConfig("../../../packaging/examples/bouncer-agent.toml"); err != nil {
		t.Fatal(err)
	}
}
