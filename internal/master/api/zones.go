package api

import (
	"encoding/json"
	"net/http"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// zoneView is a zone as the panel shows it.
type zoneView struct {
	ZoneID        string `json:"zone_id"`
	DryRun        bool   `json:"dry_run"`
	DryRunUntilMs *int64 `json:"dry_run_until_ms"`
	CreatedAtMs   int64  `json:"created_at_ms"`
	Version       uint64 `json:"version"`
}

func viewZone(z store.Zone) zoneView {
	return zoneView{
		ZoneID: z.ID, DryRun: z.DryRun.Enabled, DryRunUntilMs: untilOf(z.DryRun),
		CreatedAtMs: z.CreatedAtMs, Version: z.Version,
	}
}

// untilOf is the deadline of an active dry run; nil when it is off or has no deadline.
func untilOf(d wire.DryRun) *int64 {
	if !d.Enabled || d.UntilMs == 0 {
		return nil
	}
	return &d.UntilMs
}

// listZones returns the zones in the scope of the caller.
func (s *Server) listZones(c *call) error {
	zs, err := s.m.Zones(c.r.Context())
	if err != nil {
		return fromMaster(err)
	}
	out := make([]zoneView, 0, len(zs))
	for _, z := range zs {
		if c.p.scope.covers(z.ID) {
			out = append(out, viewZone(z))
		}
	}
	return c.json(http.StatusOK, out)
}

type createZoneRequest struct {
	ZoneID string           `json:"zone_id"`
	Policy *json.RawMessage `json:"policy"`
}

// createZone adds a zone; the policy defaults to scoring.DefaultPolicy.
func (s *Server) createZone(c *call) error {
	var req createZoneRequest
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	pol := scoring.DefaultPolicy()
	if req.Policy != nil {
		p, err := scoring.ParsePolicy(*req.Policy)
		if err != nil {
			return errUnprocessable(err.Error())
		}
		pol = p
	}
	ctx := c.r.Context()
	if err := s.m.CreateZone(ctx, c.actor(), req.ZoneID, pol); err != nil {
		return fromMaster(err)
	}
	z, err := s.m.Zone(ctx, req.ZoneID)
	if err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusCreated, viewZone(z))
}

// getPolicy returns the stored policy of a zone as it was saved.
func (s *Server) getPolicy(c *call) error {
	z, err := s.m.Zone(c.r.Context(), c.r.PathValue("zone"))
	if err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusOK, z.Policy)
}

// putPolicy replaces the policy of a zone. The body is a complete policy; unknown fields are refused.
func (s *Server) putPolicy(c *call) error {
	raw, err := readBody(c.r)
	if err != nil {
		return err
	}
	pol, err := scoring.ParsePolicy(raw)
	if err != nil {
		return errUnprocessable(err.Error())
	}
	if err := s.m.SetZonePolicy(c.r.Context(), c.actor(), c.r.PathValue("zone"), pol); err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusOK, pol)
}

// getMasterDryRun returns the dry run of the whole master, with its deadline if it has one.
func (s *Server) getMasterDryRun(c *call) error {
	dry, err := s.m.MasterDryRun(c.r.Context())
	if err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusOK, masterDryRunView{Enabled: dry.Enabled, UntilMs: untilOf(dry)})
}

type masterDryRunView struct {
	Enabled bool   `json:"enabled"`
	UntilMs *int64 `json:"until_ms"`
}

// setZoneDryRun switches the dry run of a zone.
func (s *Server) setZoneDryRun(c *call) error {
	var dry wire.DryRun
	if err := decodeJSON(c.r, &dry); err != nil {
		return err
	}
	if err := s.m.SetZoneDryRun(c.r.Context(), c.actor(), c.r.PathValue("zone"), dry); err != nil {
		return fromMaster(err)
	}
	return c.noContent()
}

// setMasterDryRun switches the dry run of the whole master.
func (s *Server) setMasterDryRun(c *call) error {
	var dry wire.DryRun
	if err := decodeJSON(c.r, &dry); err != nil {
		return err
	}
	if err := s.m.SetMasterDryRun(c.r.Context(), c.actor(), dry); err != nil {
		return fromMaster(err)
	}
	return c.noContent()
}

type clientCounts struct {
	Pending   int `json:"pending"`
	Active    int `json:"active"`
	Suspended int `json:"suspended"`
}

type decisionCounts struct {
	Total     int `json:"total"`
	Block     int `json:"block"`
	Allow     int `json:"allow"`
	AdminWide int `json:"admin_wide"`
}

type topTargetView struct {
	Target      string   `json:"target"`
	Score       float64  `json:"score"`
	ExpiresAtMs int64    `json:"expires_at_ms"`
	Scenarios   []string `json:"scenarios"`
}

type signalView struct {
	ClientID string `json:"client_id"`
	Scenario string `json:"scenario"`
	Count    uint64 `json:"count"`
}

type statsView struct {
	ZoneID        string          `json:"zone_id"`
	GeneratedAtMs int64           `json:"generated_at_ms"`
	SinceMs       int64           `json:"since_ms"`
	Version       uint64          `json:"version"`
	Clients       clientCounts    `json:"clients"`
	Decisions     decisionCounts  `json:"decisions"`
	TopTargets    []topTargetView `json:"top_targets"`
	Signals       []signalView    `json:"signals"`
	SignalsTotal  uint64          `json:"signals_total"`
}

// statsWindow is the period of the signal counts; the master keeps signals for this long.
const statsWindow = 24 * time.Hour

// zoneStats returns the clients per status, the active decisions, the top targets (operator and above)
// and the signals of the last 24 hours.
func (s *Server) zoneStats(c *call) error {
	zone := c.r.PathValue("zone")
	st, err := s.m.Stats(c.r.Context(), c.actor(), zone)
	if err != nil {
		return fromMaster(err)
	}
	now := s.m.Now()
	out := statsView{
		ZoneID:        zone,
		GeneratedAtMs: now,
		SinceMs:       now - statsWindow.Milliseconds(),
		Version:       st.Version,
		Clients: clientCounts{
			Pending:   st.Clients[store.StatusPending],
			Active:    st.Clients[store.StatusActive],
			Suspended: st.Clients[store.StatusSuspended],
		},
		Decisions: decisionCounts{Total: st.Decisions.Total, Block: st.Decisions.Block,
			Allow: st.Decisions.Allow, AdminWide: st.Decisions.AdminWide},
		TopTargets:   make([]topTargetView, 0, len(st.TopTargets)),
		Signals:      make([]signalView, 0, len(st.Signals)),
		SignalsTotal: st.SignalsTotal,
	}
	for _, t := range st.TopTargets {
		out.TopTargets = append(out.TopTargets, topTargetView{Target: t.Target.String(), Score: t.Score,
			ExpiresAtMs: t.ExpiresAtMs, Scenarios: nonNil(t.Scenarios)})
	}
	for _, g := range st.Signals {
		out.Signals = append(out.Signals, signalView{ClientID: g.ClientID, Scenario: g.Scenario, Count: g.Count})
	}
	return c.json(http.StatusOK, out)
}
