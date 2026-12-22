package api

import (
	"fmt"
	"net/http"
	"strings"
)

// scenarioPackageView is the scenario package in force. The source itself is not sent back.
type scenarioPackageView struct {
	Version    uint64   `json:"version"`
	IssuedAtMs int64    `json:"issued_at_ms"`
	Scenarios  []string `json:"scenarios"`
}

func scenarioView(c *call) (scenarioPackageView, error) {
	p, err := c.s.m.CurrentScenarios()
	if err != nil {
		return scenarioPackageView{}, err
	}
	names := p.Names
	if names == nil {
		names = []string{}
	}
	return scenarioPackageView{Version: p.Version, IssuedAtMs: p.IssuedAtMs, Scenarios: names}, nil
}

// getScenarios serves the scenario package in force (viewer, master-wide).
func (s *Server) getScenarios(c *call) error {
	v, err := scenarioView(c)
	if err != nil {
		return fmt.Errorf("scenarios: %w", err)
	}
	return c.json(http.StatusOK, v)
}

// setScenarios signs a TOML scenario source as the next package and sends it to all clients (admin, master-wide).
// The source is a JSON string in {"source": ...}; a source that does not parse leaves the package in force.
func (s *Server) setScenarios(c *call) error {
	var req struct {
		Source string `json:"source"`
	}
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	if strings.TrimSpace(req.Source) == "" {
		return errUnprocessable("scenario source is empty")
	}
	if err := s.m.SetScenarios(c.r.Context(), c.actor(), []byte(req.Source)); err != nil {
		return fromMaster(err)
	}
	v, err := scenarioView(c)
	if err != nil {
		return fmt.Errorf("scenarios: %w", err)
	}
	return c.json(http.StatusOK, v)
}
