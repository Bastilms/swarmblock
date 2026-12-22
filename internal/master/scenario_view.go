package master

import (
	"fmt"

	"git.ar21.de/sebleh/swarmblock/internal/scenario"
)

// ScenarioPackage describes the scenario package in force: its version, its issue time and the scenario names.
type ScenarioPackage struct {
	Version    uint64
	IssuedAtMs int64
	Names      []string
}

// CurrentScenarios returns the scenario package in force. Version 0 means that no package was set.
func (m *Master) CurrentScenarios() (ScenarioPackage, error) {
	m.mu.Lock()
	pkg := m.scenPkg
	m.mu.Unlock()
	if pkg == nil {
		return ScenarioPackage{}, nil
	}
	set, err := scenario.Decode(pkg.Payload)
	if err != nil {
		return ScenarioPackage{}, fmt.Errorf("scenario package in force: %w", err)
	}
	names := make([]string, 0, len(set.Scenarios))
	for _, s := range set.Scenarios {
		names = append(names, s.Name)
	}
	return ScenarioPackage{Version: set.Version, IssuedAtMs: set.IssuedAtMs, Names: names}, nil
}
