package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// seedSeries writes one hour of history for client c1 of z1: a counter per client and one enforcer counter.
func seedSeries(t *testing.T, e *testEnv) {
	t.Helper()
	hour := e.now.UnixMilli() - e.now.UnixMilli()%time.Hour.Milliseconds()
	if err := e.st.AddStats(context.Background(), []store.StatSample{
		{Scope: "zone", Zone: "z1", Client: "c1", Metric: "signals_accepted", Label: "ssh", Hour: hour, Value: 3},
		{Scope: "zone", Zone: "z1", Client: "c1", Metric: "enforcer", Label: "sync_errors", Hour: hour, Value: 2},
		{Scope: "zone", Zone: "z1", Client: "c1", Metric: "trust", Hour: hour, Value: 0.5, Gauge: true},
		{Scope: "peer", Client: "", Metric: "messages", Label: "peer-a", Hour: hour, Value: 4},
	}); err != nil {
		t.Fatal(err)
	}
}

type seriesReply struct {
	Range  string `json:"range"`
	Series []struct {
		Metric string     `json:"metric"`
		Label  string     `json:"label"`
		Points []*float64 `json:"points"`
	} `json:"series"`
	Clients *[]struct {
		ClientID string `json:"client_id"`
		Accepted uint64 `json:"accepted"`
	} `json:"clients"`
}

func (r seriesReply) has(metric string) bool {
	for _, l := range r.Series {
		if l.Metric == metric {
			return true
		}
	}
	return false
}

// The range is required and must be one of the three; the answer has the shape of the contract.
func TestSeriesRangeIsRequired(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	viewer := e.addToken("v", store.RoleViewer, "zone:z1", time.Hour)
	for _, path := range []string{"/api/v1/zones/z1/series", "/api/v1/zones/z1/series?range=1y"} {
		if r := e.bearer(viewer, http.MethodGet, path, nil); r.status != http.StatusBadRequest {
			t.Fatalf("%s: %d %s, want 400", path, r.status, r.body)
		}
	}
	masterViewer := e.addToken("mv", store.RoleViewer, "master", time.Hour)
	if r := e.bearer(masterViewer, http.MethodGet, "/api/v1/peer-series?range=", nil); r.status != http.StatusBadRequest {
		t.Fatalf("peers without range: %d %s, want 400", r.status, r.body)
	}
	r := e.bearer(viewer, http.MethodGet, "/api/v1/zones/z1/series?range=7d", nil)
	var got seriesReply
	r.json(&got)
	if r.status != http.StatusOK || got.Range != "7d" || got.Clients == nil {
		t.Fatalf("zone series: %d %s", r.status, r.body)
	}
}

// Scope and roles: a foreign zone is not found; enforcer counters need operator; trust is shown to viewers.
func TestSeriesScopeAndRoles(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	e.masterZone("z2")
	e.pendingClient("z1", "c1", "5.5.5.7")
	seedSeries(t, e)
	viewer := e.addToken("v", store.RoleViewer, "zone:z1", time.Hour)
	op := e.addToken("o", store.RoleOperator, "zone:z1", time.Hour)

	if r := e.bearer(viewer, http.MethodGet, "/api/v1/zones/z2/series?range=24h", nil); r.status != http.StatusNotFound {
		t.Fatalf("foreign zone: %d %s", r.status, r.body)
	}
	if r := e.bearer(viewer, http.MethodGet, "/api/v1/zones/z1/series?range=24h&client=nope", nil); r.status != http.StatusNotFound {
		t.Fatalf("unknown client: %d %s", r.status, r.body)
	}

	var vs, ov seriesReply
	rv := e.bearer(viewer, http.MethodGet, "/api/v1/zones/z1/series?range=24h&client=c1", nil)
	rv.json(&vs)
	if rv.status != http.StatusOK || vs.has("enforcer") || !vs.has("trust") || vs.Clients != nil {
		t.Fatalf("viewer client series: %d %s", rv.status, rv.body)
	}
	ro := e.bearer(op, http.MethodGet, "/api/v1/zones/z1/series?range=24h&client=c1", nil)
	ro.json(&ov)
	if ro.status != http.StatusOK || !ov.has("enforcer") {
		t.Fatalf("operator client series: %d %s", ro.status, ro.body)
	}
	// The zone series of a viewer lists the clients for the ranking.
	rz := e.bearer(viewer, http.MethodGet, "/api/v1/zones/z1/series?range=24h", nil)
	var zs seriesReply
	rz.json(&zs)
	if rz.status != http.StatusOK || zs.Clients == nil || len(*zs.Clients) != 1 || (*zs.Clients)[0].Accepted != 3 {
		t.Fatalf("zone series: %d %s", rz.status, rz.body)
	}
}

// The peer series has the scope of the peer list: a zone-scoped token gets the same answer for both.
func TestPeerSeriesHasTheScopeOfThePeerList(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	zoneViewer := e.addToken("zv", store.RoleViewer, "zone:z1", time.Hour)
	masterViewer := e.addToken("mv", store.RoleViewer, "master", time.Hour)
	peers := e.bearer(zoneViewer, http.MethodGet, "/api/v1/peers", nil)
	series := e.bearer(zoneViewer, http.MethodGet, "/api/v1/peer-series?range=24h", nil)
	if series.status != peers.status {
		t.Fatalf("zone viewer: series %d, peers %d", series.status, peers.status)
	}
	if r := e.bearer(masterViewer, http.MethodGet, "/api/v1/peer-series?range=24h", nil); r.status != http.StatusOK {
		t.Fatalf("master viewer: %d %s", r.status, r.body)
	}
}

// The program version of a client is shown to operators and above only; a client that reported none has null.
func TestClientVersionShownToOperators(t *testing.T) {
	e := newEnv(t, nil)
	e.masterZone("z1")
	e.pendingClient("z1", "c1", "5.5.5.7")
	e.pendingClient("z1", "c2", "5.5.5.8")
	if err := e.st.SetClientVersion(context.Background(), "z1", "c1", "0.4.0"); err != nil {
		t.Fatal(err)
	}
	viewer := e.addToken("v", store.RoleViewer, "zone:z1", time.Hour)
	op := e.addToken("o", store.RoleOperator, "zone:z1", time.Hour)
	var vc, oc []clientView
	rv := e.bearer(viewer, http.MethodGet, "/api/v1/zones/z1/clients", nil)
	rv.json(&vc)
	if rv.status != http.StatusOK || len(vc) != 2 || vc[0].Version != nil {
		t.Fatalf("viewer: %d %s", rv.status, rv.body)
	}
	ro := e.bearer(op, http.MethodGet, "/api/v1/zones/z1/clients", nil)
	ro.json(&oc)
	if ro.status != http.StatusOK || len(oc) != 2 || oc[0].Version == nil || *oc[0].Version != "0.4.0" ||
		oc[1].Version != nil {
		t.Fatalf("operator: %d %s", ro.status, ro.body)
	}
}
