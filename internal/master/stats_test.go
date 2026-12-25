package master

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// flakyStore fails the first failAdds writes of the statistics and counts the version writes.
type flakyStore struct {
	store.Store
	failAdds    int
	addWrites   int
	versionSets int
}

func (f *flakyStore) AddStats(ctx context.Context, s []store.StatSample) error {
	if f.failAdds > 0 {
		f.failAdds--
		return errors.New("disk full")
	}
	f.addWrites++
	return f.Store.AddStats(ctx, s)
}

func (f *flakyStore) SetClientVersion(ctx context.Context, zone, id, version string) error {
	f.versionSets++
	return f.Store.SetClientVersion(ctx, zone, id, version)
}

// seriesLine returns the points of one line of a series, or nil if the line is missing.
func seriesLine(res SeriesResult, metric, label string) []*float64 {
	for _, l := range res.Series {
		if l.Metric == metric && l.Label == label {
			return l.Points
		}
	}
	return nil
}

func sumPoints(pts []*float64) float64 {
	var n float64
	for _, p := range pts {
		if p != nil {
			n += *p
		}
	}
	return n
}

func viewerActor() Actor { return Actor{Name: "viewer", Role: store.RoleViewer} }

// Buckets count back from the hour in progress: the last point is the current hour.
func TestSeriesCountsPerHourAndClient(t *testing.T) {
	e := newEnv(t)
	e.clock.Add(2 * time.Hour) // the history starts at 12:00; the hours before it are unknown
	c1 := e.enroll("z1", store.KindClient)
	c2 := e.enroll("z1", store.KindClient)
	now := e.m.Now()
	e.m.countStat(now, "zone", "z1", c1.id, "signals_accepted", "ssh", 2)
	e.m.countStat(now-time.Hour.Milliseconds(), "zone", "z1", c1.id, "signals_accepted", "ssh", 1)
	e.m.countStat(now, "zone", "z1", c2.id, "signals_accepted", "ssh", 1)
	e.m.countStat(now, "zone", "z1", c2.id, "signals_rejected", "malformed", 4)
	res, err := e.m.Series(e.ctx, viewerActor(), "z1", "", "24h")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Series) == 0 || res.BucketMs != time.Hour.Milliseconds() || len(seriesLine(res, "signals_accepted", "ssh")) != 24 {
		t.Fatalf("shape: %+v", res)
	}
	pts := seriesLine(res, "signals_accepted", "ssh")
	if *pts[23] != 3 || *pts[22] != 1 || *pts[21] != 0 || pts[0] != nil {
		t.Fatalf("ssh points %v %v %v %v", *pts[23], *pts[22], *pts[21], pts[0])
	}
	if sumPoints(seriesLine(res, "signals_rejected", "malformed")) != 4 {
		t.Fatalf("rejected %v", seriesLine(res, "signals_rejected", "malformed"))
	}
	if len(res.Clients) != 2 || res.Clients[0].ClientID != c1.id || res.Clients[0].Accepted != 3 ||
		res.Clients[1].Accepted != 1 || res.Clients[1].Rejected != 4 {
		t.Fatalf("clients %+v", res.Clients)
	}
}

// The 7-day and 30-day ranges have 28 buckets of 6 hours and 30 buckets of a day.
func TestSeriesBucketShapes(t *testing.T) {
	tests := []struct {
		rng     string
		buckets int
		bucket  time.Duration
	}{
		{"24h", 24, time.Hour},
		{"7d", 28, 6 * time.Hour},
		{"30d", 30, 24 * time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.rng, func(t *testing.T) {
			e := newEnv(t)
			e.clock.Add(8 * 24 * time.Hour)
			now := e.m.Now()
			at := now - 7*time.Hour.Milliseconds()
			e.m.countStat(at, "zone", "z1", "", "blocks_created", "local", 1)
			res, err := e.m.Series(e.ctx, viewerActor(), "z1", "", tt.rng)
			if err != nil {
				t.Fatal(err)
			}
			if res.BucketMs != tt.bucket.Milliseconds() || res.ToMs != hourStart(now)+time.Hour.Milliseconds() ||
				res.FromMs != res.ToMs-int64(tt.buckets)*tt.bucket.Milliseconds() {
				t.Fatalf("range %+v", res)
			}
			pts := seriesLine(res, "blocks_created", "local")
			if len(pts) != tt.buckets {
				t.Fatalf("%d points, want %d", len(pts), tt.buckets)
			}
			idx := int((hourStart(at) - res.FromMs) / res.BucketMs)
			if idx < 0 || idx >= tt.buckets || pts[idx] == nil || *pts[idx] != 1 || sumPoints(pts) != 1 {
				t.Fatalf("count in bucket %d: %v", idx, pts)
			}
		})
	}
}

// A fresh installation shows the running bucket at once in every range; the buckets before it are unknown, not zero.
func TestHistoryStartsAtFirstStart(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e.clock.Add(30 * time.Minute)
	m2, err := New(Options{Config: e.cfg, Store: st, Keys: e.keys, CA: e.ca, Clock: e.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	wantSince := e.m.Now()
	if m2.statsSince != wantSince {
		t.Fatalf("since %d, want %d", m2.statsSince, wantSince)
	}
	if err := m2.CreateZone(ctx, admin(), "z1", testPolicy(t)); err != nil {
		t.Fatal(err)
	}
	m2.countStat(m2.Now(), "zone", "z1", "", "blocks_created", "local", 2)
	for _, rng := range []string{"24h", "7d", "30d"} {
		res, err := m2.Series(ctx, viewerActor(), "z1", "", rng)
		if err != nil {
			t.Fatal(err)
		}
		pts := seriesLine(res, "blocks_created", "local")
		last := len(pts) - 1
		if last < 1 || pts[last] == nil || *pts[last] != 2 || pts[last-1] != nil {
			t.Fatalf("%s: points %v, want 2 in the last bucket and unknown before it", rng, pts)
		}
	}
	// A later start keeps the first one.
	e.clock.Add(2 * time.Hour)
	m3, err := New(Options{Config: e.cfg, Store: st, Keys: e.keys, CA: e.ca, Clock: e.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	if m3.statsSince != wantSince {
		t.Fatalf("since after a restart %d, want %d", m3.statsSince, wantSince)
	}
}

// Counts that were not flushed are written at Close, and a master on the same database shows them.
func TestStatsSurviveRestart(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.m.countStat(e.m.Now(), "zone", "z1", "", "blocks_created", "manual", 3)
	if err := e.m.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := store.Open(ctx, filepath.Join(e.cfg.DataDir, "master.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	m2, err := New(Options{Config: e.cfg, Store: st2, Keys: e.keys, CA: e.ca, Clock: e.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	res, err := m2.Series(ctx, viewerActor(), "z1", "", "24h")
	if err != nil {
		t.Fatal(err)
	}
	if sumPoints(seriesLine(res, "blocks_created", "manual")) != 3 {
		t.Fatalf("after restart: %v", seriesLine(res, "blocks_created", "manual"))
	}
}

// A failed write keeps the values, and the next flush writes them once.
func TestFailedFlushKeepsCountsWithoutDoubleCounting(t *testing.T) {
	e := newEnv(t)
	fs := &flakyStore{Store: e.m.st, failAdds: 1}
	e.m.st = fs
	now := e.m.Now()
	e.m.countStat(now, "zone", "z1", "", "blocks_created", "local", 2)
	if err := e.m.flushStats(e.ctx); err == nil {
		t.Fatal("flush succeeded against a failing store")
	}
	e.m.countStat(now, "zone", "z1", "", "blocks_created", "local", 1)
	if err := e.m.flushStats(e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.m.flushStats(e.ctx); err != nil {
		t.Fatal(err)
	}
	res, err := e.m.Series(e.ctx, viewerActor(), "z1", "", "24h")
	if err != nil {
		t.Fatal(err)
	}
	if got := sumPoints(seriesLine(res, "blocks_created", "local")); got != 3 {
		t.Fatalf("total %v, want 3", got)
	}
}

// Rejected signals are counted per client and reason, accepted ones per scenario, once the batch is stored.
func TestSignalsCountedByClientAndReason(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	cl, err := e.m.st.Client(e.ctx, "z1", c.id)
	if err != nil {
		t.Fatal(err)
	}
	now := e.m.Now()
	id := func(n byte) string { return hex.EncodeToString(append(make([]byte, 15), n)) }
	ip := netip.MustParseAddr("93.184.216.34")
	batch := wire.SignalBatch{ID: id(9), Signals: []wire.Signal{
		{ID: id(1), IP: ip, Scenario: "ssh", ObservedAtMs: now},
		{ID: id(2), IP: ip, Scenario: "nope", ObservedAtMs: now},
		{ID: "zz", IP: ip, Scenario: "ssh", ObservedAtMs: now},
	}}
	cc := caller{zone: "z1", id: c.id, kind: store.KindClient, client: cl, addr: netip.MustParseAddr("5.5.5.7")}
	ack, err := e.m.processBatch(e.ctx, cc, batch)
	if err != nil {
		t.Fatal(err)
	}
	if ack.Accepted != 1 || ack.Rejected != 2 {
		t.Fatalf("ack %+v", ack)
	}
	res, err := e.m.Series(e.ctx, viewerActor(), "z1", c.id, "24h")
	if err != nil {
		t.Fatal(err)
	}
	if sumPoints(seriesLine(res, "signals_accepted", "ssh")) != 1 ||
		sumPoints(seriesLine(res, "signals_rejected", "unknown_scenario")) != 1 ||
		sumPoints(seriesLine(res, "signals_rejected", "malformed")) != 1 {
		t.Fatalf("series %+v", res.Series)
	}
}

// The enforcer counters: the first report sets the base, growth counts, a smaller value is a restart, and unknown,
// negative or absurd values count nothing.
func TestEnforcerIncrease(t *testing.T) {
	tests := []struct {
		name     string
		base     map[string]int64
		counters map[string]int64
		want     map[string]int64
		wantBase map[string]int64
	}{
		{"first report sets the base", map[string]int64{},
			map[string]int64{"sync_errors": 5}, map[string]int64{}, map[string]int64{"sync_errors": 5}},
		{"growth counts", map[string]int64{"sync_errors": 5},
			map[string]int64{"sync_errors": 7}, map[string]int64{"sync_errors": 2}, map[string]int64{"sync_errors": 7}},
		{"restart counts the new value", map[string]int64{"sync_errors": 9},
			map[string]int64{"sync_errors": 2}, map[string]int64{"sync_errors": 2}, map[string]int64{"sync_errors": 2}},
		{"unknown name ignored", map[string]int64{},
			map[string]int64{"made_up": 4}, map[string]int64{}, map[string]int64{}},
		{"gauge ignored", map[string]int64{"set_entries": 1},
			map[string]int64{"set_entries": 9}, map[string]int64{}, map[string]int64{"set_entries": 1}},
		{"negative ignored, base kept", map[string]int64{"sync_errors": 3},
			map[string]int64{"sync_errors": -1}, map[string]int64{}, map[string]int64{"sync_errors": 3}},
		{"absurd value ignored", map[string]int64{"sync_errors": 3},
			map[string]int64{"sync_errors": 1 << 60}, map[string]int64{}, map[string]int64{"sync_errors": 3}},
		{"absurd step ignored", map[string]int64{"sync_errors": 3},
			map[string]int64{"sync_errors": 1 << 40}, map[string]int64{}, map[string]int64{"sync_errors": 1 << 40}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := enforcerIncrease(tt.base, tt.counters)
			if len(got) != len(tt.want) {
				t.Fatalf("increase %v, want %v", got, tt.want)
			}
			for k, v := range tt.want {
				if got[k] != v {
					t.Fatalf("increase %v, want %v", got, tt.want)
				}
			}
			for k, v := range tt.wantBase {
				if tt.base[k] != v {
					t.Fatalf("base %v, want %v", tt.base, tt.wantBase)
				}
			}
		})
	}
}

// Enforcer counters reach the history from heartbeats, and only operators see them.
func TestEnforcerSeriesFromHeartbeats(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	rep := func(n int64) *wire.EnforcerReport {
		r := reportAt(e.m.Now())
		r.Counters["sync_errors"] = n
		return r
	}
	heartbeatAs(t, e, c, wire.Heartbeat{Report: rep(5)})
	heartbeatAs(t, e, c, wire.Heartbeat{Report: rep(7)})
	heartbeatAs(t, e, c, wire.Heartbeat{Report: rep(1)}) // restart
	op, err := e.m.Series(e.ctx, operator(), "z1", c.id, "24h")
	if err != nil {
		t.Fatal(err)
	}
	if got := sumPoints(seriesLine(op, "enforcer", "sync_errors")); got != 3 {
		t.Fatalf("operator sees %v, want 3", got)
	}
	view, err := e.m.Series(e.ctx, viewerActor(), "z1", c.id, "24h")
	if err != nil {
		t.Fatal(err)
	}
	if seriesLine(view, "enforcer", "sync_errors") != nil {
		t.Fatal("viewer sees the enforcer counters")
	}
}

// A manual block is counted once by its source; an allow is not a block; the gauges are sampled.
func TestBlocksCreatedAndGauges(t *testing.T) {
	e := newEnv(t)
	if _, err := e.m.ManualBlock(e.ctx, operator(), "z1", netip.MustParsePrefix("93.184.216.0/24"), "test",
		time.Hour, false); err != nil {
		t.Fatal(err)
	}
	if err := e.m.ManualAllow(e.ctx, operator(), "z1", netip.MustParsePrefix("198.51.100.0/24"), "test", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := e.m.statsJob(e.ctx); err != nil {
		t.Fatal(err)
	}
	res, err := e.m.Series(e.ctx, viewerActor(), "z1", "", "24h")
	if err != nil {
		t.Fatal(err)
	}
	if sumPoints(seriesLine(res, "blocks_created", "manual")) != 1 {
		t.Fatalf("blocks_created %v", seriesLine(res, "blocks_created", "manual"))
	}
	if pts := seriesLine(res, "blocks_active", ""); pts == nil || *pts[23] != 1 {
		t.Fatalf("blocks_active %v", pts)
	}
}

// Counts older than the retention are deleted by the prune job; newer ones stay.
func TestRetentionPrunesOldHours(t *testing.T) {
	e := newEnv(t)
	now := e.m.Now()
	day := 24 * time.Hour.Milliseconds()
	e.m.countStat(now-31*day, "zone", "z1", "", "blocks_created", "local", 1)
	e.m.countStat(now-29*day, "zone", "z1", "", "blocks_created", "local", 1)
	if err := e.m.flushStats(e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.m.pruneJob(e.ctx); err != nil {
		t.Fatal(err)
	}
	sums, err := e.m.st.StatSums(e.ctx, store.StatFilter{Scope: "zone", Zone: "z1", Metrics: []string{"blocks_created"},
		FromMs: now - 40*day, ToMs: now + statsHourMs}, 1<<40)
	if err != nil {
		t.Fatal(err)
	}
	if len(sums) != 1 || sums[0].Value != 1 {
		t.Fatalf("after prune %+v, want the 29-day count only", sums)
	}
}

// Removing a client keeps the zone totals; its trust and enforcer history goes.
func TestRemovedClientKeepsZoneTotals(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	now := e.m.Now()
	e.m.countStat(now, "zone", "z1", c.id, "signals_accepted", "ssh", 4)
	e.m.setStat(now, "zone", "z1", c.id, "trust", "", 0.7)
	e.m.countStat(now, "zone", "z1", c.id, "enforcer", "sync_errors", 2)
	if err := e.m.RemoveClient(e.ctx, operator(), "z1", c.id); err != nil {
		t.Fatal(err)
	}
	res, err := e.m.Series(e.ctx, viewerActor(), "z1", "", "24h")
	if err != nil {
		t.Fatal(err)
	}
	if sumPoints(seriesLine(res, "signals_accepted", "ssh")) != 4 {
		t.Fatalf("zone total after removal %v", seriesLine(res, "signals_accepted", "ssh"))
	}
	rows, err := e.m.st.StatHours(e.ctx, store.StatFilter{Scope: "zone", Zone: "z1", Client: c.id,
		Metrics: []string{"trust", "enforcer"}, FromMs: now - statsHourMs, ToMs: now + statsHourMs})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("trust or enforcer history left: %+v", rows)
	}
}

// Bad input is refused: an unknown range, an unknown client or zone.
func TestSeriesRefusesUnknownInput(t *testing.T) {
	e := newEnv(t)
	if _, err := e.m.Series(e.ctx, viewerActor(), "z1", "", "1y"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("range: %v", err)
	}
	if _, err := e.m.Series(e.ctx, viewerActor(), "z1", "missing", "24h"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("client: %v", err)
	}
	if _, err := e.m.Series(e.ctx, viewerActor(), "nope", "", "24h"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("zone: %v", err)
	}
	if _, err := e.m.Series(e.ctx, Actor{Name: "x"}, "z1", "", "24h"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("no role: %v", err)
	}
}

// Peer counts appear in the peer series.
func TestPeerSeries(t *testing.T) {
	e := newEnv(t)
	e.m.countPeer("messages", "peer-a", 3)
	e.m.countPeer("decisions_adopted", "peer-a", 2)
	res, err := e.m.PeerSeries(e.ctx, viewerActor(), "24h")
	if err != nil {
		t.Fatal(err)
	}
	if sumPoints(seriesLine(res, "messages", "peer-a")) != 3 || sumPoints(seriesLine(res, "decisions_adopted", "peer-a")) != 2 {
		t.Fatalf("peer series %+v", res.Series)
	}
}

// The pending values are bounded: keys beyond the limit are dropped and counted.
func TestPendingStatsAreBounded(t *testing.T) {
	e := newEnv(t)
	now := e.m.Now()
	for i := 0; i < maxStatsPending+5; i++ {
		e.m.countStat(now+int64(i)*statsHourMs, "zone", "z1", "", "blocks_created", "local", 1)
	}
	e.m.stats.mu.Lock()
	n, dropped := len(e.m.stats.pending), e.m.stats.dropped
	e.m.stats.mu.Unlock()
	if n != maxStatsPending || dropped != 5 {
		t.Fatalf("pending %d dropped %d", n, dropped)
	}
}

// The version of a client is stored when it changes, and invalid values count as not reported.
func TestClientVersionStoredOnChange(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"valid", "0.4.0", "0.4.0"},
		{"valid with suffixes", "1.0.0-rc1+build~2", "1.0.0-rc1+build~2"},
		{"too long", string(make([]byte, 33)), ""},
		{"bad characters", "0.4.0 beta", ""},
		{"missing", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			fs := &flakyStore{Store: e.m.st}
			e.m.st = fs
			c := e.enroll("z1", store.KindClient)
			cl, err := e.m.st.Client(e.ctx, "z1", c.id)
			if err != nil {
				t.Fatal(err)
			}
			cc := caller{zone: "z1", id: c.id, kind: store.KindClient, client: cl}
			e.m.storeVersion(e.ctx, cc, tt.in)
			got, err := e.m.st.Client(e.ctx, "z1", c.id)
			if err != nil {
				t.Fatal(err)
			}
			if got.Version != tt.want {
				t.Fatalf("stored %q, want %q", got.Version, tt.want)
			}
		})
	}
}

// The same version heartbeat after heartbeat is written once only.
func TestClientVersionWrittenOnlyOnChange(t *testing.T) {
	e := newEnv(t)
	fs := &flakyStore{Store: e.m.st}
	e.m.st = fs
	c := e.enroll("z1", store.KindClient)
	for i := 0; i < 3; i++ {
		cl, err := e.m.st.Client(e.ctx, "z1", c.id)
		if err != nil {
			t.Fatal(err)
		}
		e.m.storeVersion(e.ctx, caller{zone: "z1", id: c.id, kind: store.KindClient, client: cl}, "0.4.0")
	}
	if fs.versionSets != 1 {
		t.Fatalf("version writes %d, want 1", fs.versionSets)
	}
	cl, err := e.m.st.Client(e.ctx, "z1", c.id)
	if err != nil {
		t.Fatal(err)
	}
	if cl.Version != "0.4.0" {
		t.Fatalf("version %q", cl.Version)
	}
}

// readCountStore counts the reads of the statistics and zones, to see whether a query reached the store.
type readCountStore struct {
	store.Store
	reads int
}

func (r *readCountStore) Zone(ctx context.Context, zone string) (store.Zone, error) {
	r.reads++
	return r.Store.Zone(ctx, zone)
}

func (r *readCountStore) StatSums(ctx context.Context, f store.StatFilter, bucketMs int64) ([]store.StatSum, error) {
	r.reads++
	return r.Store.StatSums(ctx, f, bucketMs)
}

// A series query waits for the one query slot and gives up with its context. Once the slot is free, queries run again.
func TestSeriesWaitsForItsSlot(t *testing.T) {
	e := newEnv(t)
	rc := &readCountStore{Store: e.m.st}
	e.m.st = rc
	e.m.seriesSem <- struct{}{} // another series query holds the slot
	ctx, cancel := context.WithCancel(e.ctx)
	cancel()
	if _, err := e.m.Series(ctx, viewerActor(), "z1", "", "24h"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Series while the slot is held: %v, want context.Canceled", err)
	}
	if _, err := e.m.PeerSeries(ctx, viewerActor(), "24h"); !errors.Is(err, context.Canceled) {
		t.Fatalf("PeerSeries while the slot is held: %v, want context.Canceled", err)
	}
	if rc.reads != 0 {
		t.Fatalf("%d store reads while the slot is held, want none", rc.reads)
	}
	<-e.m.seriesSem
	if _, err := e.m.Series(e.ctx, viewerActor(), "z1", "", "24h"); err != nil {
		t.Fatalf("Series after release: %v", err)
	}
	if _, err := e.m.PeerSeries(e.ctx, viewerActor(), "24h"); err != nil {
		t.Fatalf("PeerSeries after release: %v", err)
	}
}

// After a restart the trust of an active client is the stored one, not the initial trust of the zone.
func TestRestartSamplesStoredTrust(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	if err := e.m.st.SetClientTrust(e.ctx, "z1", c.id, 0.01); err != nil {
		t.Fatal(err)
	}
	m2, err := New(Options{Config: e.cfg, Store: e.m.st, Keys: e.keys, CA: e.ca, Clock: e.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	if err := m2.sampleGauges(e.ctx); err != nil {
		t.Fatal(err)
	}
	res, err := m2.Series(e.ctx, viewerActor(), "z1", c.id, "24h")
	if err != nil {
		t.Fatal(err)
	}
	pts := seriesLine(res, "trust", "")
	if len(pts) != 24 || pts[23] == nil || *pts[23] != 0.01 {
		t.Fatalf("trust points %v, want 0.01 in the current hour", pts)
	}
}

// gateStore holds the first statistics write until the test releases it, and records when a client's series is
// dropped.
type gateStore struct {
	store.Store
	started chan struct{} // closed when AddStats is entered
	release chan struct{} // AddStats waits for it to be closed
	dropped chan struct{} // closed when DropClientSeries is entered
}

func (g *gateStore) AddStats(ctx context.Context, s []store.StatSample) error {
	close(g.started)
	<-g.release
	return g.Store.AddStats(ctx, s)
}

func (g *gateStore) DropClientSeries(ctx context.Context, zone, client string) error {
	close(g.dropped)
	return g.Store.DropClientSeries(ctx, zone, client)
}

// A flush that is writing the values of a removed client does not write them after the removal: the drop waits for
// the flush.
func TestDropClientSeriesWaitsForFlush(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	e.m.setStat(e.m.Now(), "zone", "z1", c.id, "trust", "", 0.5)
	g := &gateStore{Store: e.m.st, started: make(chan struct{}), release: make(chan struct{}), dropped: make(chan struct{})}
	e.m.st = g
	flushDone := make(chan error, 1)
	go func() { flushDone <- e.m.flushStats(e.ctx) }()
	<-g.started // the flush has taken the values and is writing them
	dropDone := make(chan error, 1)
	go func() { dropDone <- e.m.dropClientSeries(e.ctx, "z1", c.id) }()
	// A drop that does not wait for the flush enters the store now. A waiting drop does not, and the timeout only
	// bounds that wait.
	select {
	case <-g.dropped:
	case <-time.After(time.Second):
	}
	close(g.release)
	if err := <-flushDone; err != nil {
		t.Fatal(err)
	}
	if err := <-dropDone; err != nil {
		t.Fatal(err)
	}
	rows, err := e.m.st.StatHours(e.ctx, store.StatFilter{Scope: "zone", Zone: "z1", Client: c.id, Metrics: []string{"trust"},
		FromMs: 0, ToMs: 1 << 62})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("%d trust rows of the removed client after the drop, want none", len(rows))
	}
}

// A batch that the rate limiter refuses is sent again later and must not count as received messages.
func TestRefusedPeerBatchIsNotCounted(t *testing.T) {
	b := newFedNode(t, "beta", false)
	g := newFedNode(t, "gamma", false)
	b.peer(g, "apply", "{}")
	b.m.fed.setRates("gamma", RateLimits{MessagesPerMinute: 1, MessageBurst: 1, VerifyPerMinute: 60, VerifyBurst: 60})
	// Two messages exceed the burst of one, so the limiter refuses the whole batch.
	err := b.m.ReceivePeerBatch(context.Background(), "gamma", wire.PeerBatch{Messages: []wire.PeerMessage{{}, {}}})
	if !errors.Is(err, peer.ErrRetry) {
		t.Fatalf("refused batch: %v, want peer.ErrRetry", err)
	}
	res, err := b.m.PeerSeries(context.Background(), viewerActor(), "24h")
	if err != nil {
		t.Fatal(err)
	}
	if sumPoints(seriesLine(res, "messages", "gamma")) != 0 {
		t.Fatalf("messages counted for a refused batch: %v", seriesLine(res, "messages", "gamma"))
	}
}
