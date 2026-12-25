package api

import (
	"net/http"

	"git.ar21.de/sebleh/swarmblock/internal/master"
)

// seriesLineView is one metric with one label. A null point is unknown.
type seriesLineView struct {
	Metric string     `json:"metric"`
	Label  string     `json:"label"`
	Points []*float64 `json:"points"`
}

type clientTotalView struct {
	ClientID string `json:"client_id"`
	Accepted uint64 `json:"accepted"`
	Rejected uint64 `json:"rejected"`
}

// seriesView is the history of a zone, a client or the peers. Clients is only in a zone series without a client.
type seriesView struct {
	Range    string             `json:"range"`
	BucketMs int64              `json:"bucket_ms"`
	FromMs   int64              `json:"from_ms"`
	ToMs     int64              `json:"to_ms"`
	SinceMs  int64              `json:"since_ms"`
	Series   []seriesLineView   `json:"series"`
	Clients  *[]clientTotalView `json:"clients,omitempty"`
}

// seriesRange reads the range parameter, which is required.
func seriesRange(c *call) (string, error) {
	rng := c.r.URL.Query().Get("range")
	if !master.ValidSeriesRange(rng) {
		return "", errBadRequest("range must be 24h, 7d or 30d")
	}
	return rng, nil
}

func viewSeries(res master.SeriesResult) seriesView {
	out := seriesView{Range: res.Range, BucketMs: res.BucketMs, FromMs: res.FromMs, ToMs: res.ToMs,
		SinceMs: res.SinceMs, Series: make([]seriesLineView, 0, len(res.Series))}
	for _, l := range res.Series {
		out.Series = append(out.Series, seriesLineView{Metric: l.Metric, Label: l.Label, Points: l.Points})
	}
	return out
}

// zoneSeries returns the history of a zone, or of one client of it when the client parameter is given (viewer).
// The enforcer counters of a client are shown to operators and above only.
func (s *Server) zoneSeries(c *call) error {
	rng, err := seriesRange(c)
	if err != nil {
		return err
	}
	zone := c.r.PathValue("zone")
	client := c.r.URL.Query().Get("client")
	if client != "" && !validID(client) {
		return errNotFound()
	}
	res, err := s.m.Series(c.r.Context(), c.actor(), zone, client, rng)
	if err != nil {
		return fromMaster(err)
	}
	out := viewSeries(res)
	if client == "" {
		clients := make([]clientTotalView, 0, len(res.Clients))
		for _, t := range res.Clients {
			clients = append(clients, clientTotalView{ClientID: t.ClientID, Accepted: t.Accepted, Rejected: t.Rejected})
		}
		out.Clients = &clients
	}
	return c.json(http.StatusOK, out)
}

// peerSeries returns the history of the peers (viewer), like the peer list.
func (s *Server) peerSeries(c *call) error {
	rng, err := seriesRange(c)
	if err != nil {
		return err
	}
	res, err := s.m.PeerSeries(c.r.Context(), c.actor(), rng)
	if err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusOK, viewSeries(res))
}
