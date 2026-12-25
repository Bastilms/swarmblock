package master

import (
	"context"
	"fmt"
	"math"
	"sort"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// seriesShape returns the number of buckets and the bucket length of a range. The buckets count back from the end
// of the hour in progress.
func seriesShape(rng string) (buckets int, bucketMs int64, ok bool) {
	switch rng {
	case "24h":
		return 24, statsHourMs, true
	case "7d":
		return 28, 6 * statsHourMs, true
	case "30d":
		return 30, 24 * statsHourMs, true
	}
	return 0, 0, false
}

// SeriesLine is one metric with one label. A nil point is unknown: a bucket that ended before the start of the history, or a gauge
// without a sample in its bucket.
type SeriesLine struct {
	Metric, Label string
	Points        []*float64
}

// ClientTotal is the signals of one client over the range.
type ClientTotal struct {
	ClientID           string
	Accepted, Rejected uint64
}

// SeriesResult is a time series of a zone, a client or the peers.
type SeriesResult struct {
	Range                  string
	BucketMs, FromMs, ToMs int64
	SinceMs                int64
	Series                 []SeriesLine
	Clients                []ClientTotal // zone series without a client: sums per client, largest first
	buckets                int
}

// newSeriesResult sets the buckets of a range.
func (m *Master) newSeriesResult(rng string, buckets int, bucketMs int64) SeriesResult {
	toMs := hourStart(m.Now()) + statsHourMs
	return SeriesResult{Range: rng, BucketMs: bucketMs, FromMs: toMs - int64(buckets)*bucketMs, ToMs: toMs,
		SinceMs: m.statsSince, buckets: buckets}
}

// known reports whether bucket i has recorded time. The bucket in which the history starts counts too, so a new
// installation shows its numbers at once.
func (r *SeriesResult) known(i int) bool {
	return r.FromMs+int64(i+1)*r.BucketMs > r.SinceMs
}

// Series returns the time series of a zone, or of one client of it (viewer). The enforcer counters of a client need
// operator, like its enforcer report. Unknown range, zone or client are errors.
func (m *Master) Series(ctx context.Context, actor Actor, zone, client, rng string) (SeriesResult, error) {
	if err := actor.require(store.RoleViewer); err != nil {
		return SeriesResult{}, err
	}
	buckets, bucketMs, ok := seriesShape(rng)
	if !ok {
		return SeriesResult{}, fmt.Errorf("%w: unknown range %q", ErrInvalid, rng)
	}
	release, err := m.acquireSeries(ctx)
	if err != nil {
		return SeriesResult{}, err
	}
	defer release()
	if _, err := m.st.Zone(ctx, zone); err != nil {
		return SeriesResult{}, mapStoreErr(err)
	}
	if client != "" {
		if _, err := m.st.Client(ctx, zone, client); err != nil {
			return SeriesResult{}, mapStoreErr(err)
		}
	}
	if err := m.flushStats(ctx); err != nil {
		return SeriesResult{}, err
	}
	res := m.newSeriesResult(rng, buckets, bucketMs)
	zf := store.StatFilter{Scope: "zone", Zone: zone, FromMs: res.FromMs, ToMs: res.ToMs}
	if client == "" {
		f := zf
		if err := m.collectCounters(ctx, &res, f, []string{"signals_accepted", "signals_rejected", "blocks_created"}, true); err != nil {
			return SeriesResult{}, err
		}
		if err := m.collectGauges(ctx, &res, f, []string{"blocks_active", "clients_active"}); err != nil {
			return SeriesResult{}, err
		}
	} else {
		f := zf
		f.Client = client
		if err := m.collectCounters(ctx, &res, f, []string{"signals_accepted", "signals_rejected"}, false); err != nil {
			return SeriesResult{}, err
		}
		if err := m.collectGauges(ctx, &res, f, []string{"trust"}); err != nil {
			return SeriesResult{}, err
		}
		if actor.require(store.RoleOperator) == nil {
			if err := m.collectCounters(ctx, &res, f, []string{"enforcer"}, false); err != nil {
				return SeriesResult{}, err
			}
		}
	}
	return finishSeries(res), nil
}

// PeerSeries returns the decisions adopted and withdrawn and the messages per peer (viewer), like the peer list.
func (m *Master) PeerSeries(ctx context.Context, actor Actor, rng string) (SeriesResult, error) {
	if err := actor.require(store.RoleViewer); err != nil {
		return SeriesResult{}, err
	}
	buckets, bucketMs, ok := seriesShape(rng)
	if !ok {
		return SeriesResult{}, fmt.Errorf("%w: unknown range %q", ErrInvalid, rng)
	}
	release, err := m.acquireSeries(ctx)
	if err != nil {
		return SeriesResult{}, err
	}
	defer release()
	if err := m.flushStats(ctx); err != nil {
		return SeriesResult{}, err
	}
	res := m.newSeriesResult(rng, buckets, bucketMs)
	f := store.StatFilter{Scope: "peer", FromMs: res.FromMs, ToMs: res.ToMs}
	if err := m.collectCounters(ctx, &res, f, []string{"decisions_adopted", "decisions_withdrawn", "messages"}, false); err != nil {
		return SeriesResult{}, err
	}
	return finishSeries(res), nil
}

// seriesAcc collects the values of one line before its points are set.
type seriesAcc struct {
	vals    []float64
	present []bool
}

// collectCounters adds the counters of the filter to res: summed per label over the clients, and, with ranking,
// the signal totals per client.
func (m *Master) collectCounters(ctx context.Context, res *SeriesResult, f store.StatFilter, metrics []string, ranking bool) error {
	f.Metrics = metrics
	sums, err := m.st.StatSums(ctx, f, res.BucketMs)
	if err != nil {
		return mapStoreErr(err)
	}
	lines := map[[2]string]*seriesAcc{}
	totals := map[string]*ClientTotal{}
	for _, x := range sums {
		if x.Bucket < 0 || x.Bucket >= res.buckets {
			continue
		}
		k := [2]string{x.Metric, x.Label}
		a := lines[k]
		if a == nil {
			a = &seriesAcc{vals: make([]float64, res.buckets), present: make([]bool, res.buckets)}
			lines[k] = a
		}
		a.vals[x.Bucket] += x.Value
		a.present[x.Bucket] = true
		if ranking && (x.Metric == "signals_accepted" || x.Metric == "signals_rejected") {
			t := totals[x.Client]
			if t == nil {
				t = &ClientTotal{ClientID: x.Client}
				totals[x.Client] = t
			}
			n := uint64(math.Round(x.Value))
			if x.Metric == "signals_accepted" {
				t.Accepted += n
			} else {
				t.Rejected += n
			}
		}
	}
	for k, a := range lines {
		res.Series = append(res.Series, res.line(k[0], k[1], a, true))
	}
	for _, t := range totals {
		if t.Accepted > 0 || t.Rejected > 0 {
			res.Clients = append(res.Clients, *t)
		}
	}
	return nil
}

// collectGauges adds the gauges of the filter to res. A gauge takes the last sample of each bucket.
func (m *Master) collectGauges(ctx context.Context, res *SeriesResult, f store.StatFilter, metrics []string) error {
	f.Metrics = metrics
	rows, err := m.st.StatHours(ctx, f)
	if err != nil {
		return mapStoreErr(err)
	}
	lines := map[[2]string]*seriesAcc{}
	for _, x := range rows {
		b := int((x.Hour - res.FromMs) / res.BucketMs)
		if b < 0 || b >= res.buckets {
			continue
		}
		k := [2]string{x.Metric, x.Label}
		a := lines[k]
		if a == nil {
			a = &seriesAcc{vals: make([]float64, res.buckets), present: make([]bool, res.buckets)}
			lines[k] = a
		}
		a.vals[b] = x.Value // rows come in hour order: the last sample wins
		a.present[b] = true
	}
	for k, a := range lines {
		res.Series = append(res.Series, res.line(k[0], k[1], a, false))
	}
	return nil
}

// line turns the collected values into points: counters are 0 where nothing was counted, gauges nil.
func (r *SeriesResult) line(metric, label string, a *seriesAcc, counter bool) SeriesLine {
	pts := make([]*float64, r.buckets)
	for i := range pts {
		if !r.known(i) || (!counter && !a.present[i]) {
			continue
		}
		v := a.vals[i]
		pts[i] = &v
	}
	return SeriesLine{Metric: metric, Label: label, Points: pts}
}

// finishSeries sorts the lines by metric and label, and the clients by accepted signals, largest first.
func finishSeries(res SeriesResult) SeriesResult {
	sort.Slice(res.Series, func(i, j int) bool {
		if res.Series[i].Metric != res.Series[j].Metric {
			return res.Series[i].Metric < res.Series[j].Metric
		}
		return res.Series[i].Label < res.Series[j].Label
	})
	sort.Slice(res.Clients, func(i, j int) bool {
		if res.Clients[i].Accepted != res.Clients[j].Accepted {
			return res.Clients[i].Accepted > res.Clients[j].Accepted
		}
		return res.Clients[i].ClientID < res.Clients[j].ClientID
	})
	return res
}

// acquireSeries takes the one slot of the series queries. Each query reads many rows through the reader pool, which
// client authentication needs too, so only one runs at a time. The caller calls release when done.
func (m *Master) acquireSeries(ctx context.Context) (release func(), err error) {
	select {
	case m.seriesSem <- struct{}{}:
		return func() { <-m.seriesSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ValidSeriesRange reports whether rng is a range of the series endpoints.
func ValidSeriesRange(rng string) bool {
	_, _, ok := seriesShape(rng)
	return ok
}
