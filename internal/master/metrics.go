package master

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
)

// Metrics is the registry of the master: counters and gauges with labels, written in Prometheus text format.
// Names follow the reference (crates/swarmblock-master/src/metrics.rs). No histograms yet.
type Metrics struct {
	mu   sync.Mutex
	list []collector

	alarms            *Counter
	signalsAccepted   *Counter
	signalsRejected   *Counter
	batchesRejected   *Counter
	decisionsMade     *Counter
	trustPenalties    *Counter
	certRenewals      *Counter
	enrollments       *Counter
	snapshotsSent     *Counter
	deltasSent        *Counter
	streams           *Gauge
	knownFetches      *Counter
	externalClassical *Counter
	accessClassical   *Gauge // set at each scrape from the access master, see access.go
}

type collector interface {
	expose(w io.Writer)
}

// Counter is a value that only goes up, per label set.
type Counter struct {
	name, help string
	labels     []string
	mu         sync.Mutex
	vals       map[string]float64
}

// Gauge is a value per label set that can go up and down.
type Gauge struct {
	name, help string
	labels     []string
	mu         sync.Mutex
	vals       map[string]float64
}

func newMetrics() *Metrics {
	m := &Metrics{}
	m.alarms = m.counter("swarmblock_enforcer_alarms_total", "Alarms raised by the master.", "name")
	m.signalsAccepted = m.counter("swarmblock_signals_accepted_total", "Signals accepted.", "zone")
	m.signalsRejected = m.counter("swarmblock_signals_rejected_total", "Signals rejected.", "zone", "reason")
	m.batchesRejected = m.counter("swarmblock_batches_rejected_total", "Signal batches rejected.", "zone", "reason")
	m.decisionsMade = m.counter("swarmblock_decisions_created_total", "Decisions created.", "zone")
	m.trustPenalties = m.counter("swarmblock_trust_penalties_total", "Trust penalties.", "zone", "reason")
	m.certRenewals = m.counter("swarmblock_cert_renewals_total", "Certificate renewals.", "kind", "result")
	m.enrollments = m.counter("swarmblock_enrollments_total", "Enrollments.", "result")
	m.snapshotsSent = m.counter("swarmblock_snapshots_sent_total", "Snapshots sent.", "zone")
	m.deltasSent = m.counter("swarmblock_deltas_sent_total", "Deltas sent.", "zone")
	m.streams = m.gauge("swarmblock_streams_active", "Open streams.")
	m.knownFetches = m.counter("swarmblock_known_service_fetches_total", "Known-service downloads.", "service", "result")
	m.externalClassical = m.counter("swarmblock_external_classical_tls_total",
		"External TLS connections without post-quantum key exchange.", "path")
	m.accessClassical = m.gauge("swarmblock_access_classical_connections",
		"Access master connections of external paths without post-quantum key exchange.", "path")
	return m
}

// CountClassical counts a connection of an external path (admin, known_services) without the post-quantum key
// exchange.
func (m *Metrics) CountClassical(path string) { m.externalClassical.Inc(path) }

func (m *Metrics) counter(name, help string, labels ...string) *Counter {
	c := &Counter{name: name, help: help, labels: labels, vals: map[string]float64{}}
	m.mu.Lock()
	m.list = append(m.list, c)
	m.mu.Unlock()
	return c
}

func (m *Metrics) gauge(name, help string, labels ...string) *Gauge {
	g := &Gauge{name: name, help: help, labels: labels, vals: map[string]float64{}}
	m.mu.Lock()
	m.list = append(m.list, g)
	m.mu.Unlock()
	return g
}

// Inc adds one to the series with the given label values.
func (c *Counter) Inc(values ...string) { c.Add(1, values...) }

// Add adds v to the series with the given label values.
func (c *Counter) Add(v float64, values ...string) {
	c.mu.Lock()
	c.vals[labelKey(c.labels, values)] += v
	c.mu.Unlock()
}

// Set sets the series with the given label values.
func (g *Gauge) Set(v float64, values ...string) {
	g.mu.Lock()
	g.vals[labelKey(g.labels, values)] = v
	g.mu.Unlock()
}

// Add adds v to the series with the given label values.
func (g *Gauge) Add(v float64, values ...string) {
	g.mu.Lock()
	g.vals[labelKey(g.labels, values)] += v
	g.mu.Unlock()
}

func (c *Counter) expose(w io.Writer) { expose(w, "counter", c.name, c.help, &c.mu, c.vals) }
func (g *Gauge) expose(w io.Writer)   { expose(w, "gauge", g.name, g.help, &g.mu, g.vals) }

func expose(w io.Writer, typ, name, help string, mu *sync.Mutex, vals map[string]float64) {
	mu.Lock()
	defer mu.Unlock()
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
	for _, k := range slices.Sorted(maps.Keys(vals)) {
		if k == "" {
			fmt.Fprintf(w, "%s %g\n", name, vals[k])
		} else {
			fmt.Fprintf(w, "%s{%s} %g\n", name, k, vals[k])
		}
	}
}

func labelKey(names, values []string) string {
	var b strings.Builder
	for i, n := range names {
		v := ""
		if i < len(values) {
			v = values[i]
		}
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%s=%q", n, v)
	}
	return b.String()
}

// WriteTo writes all series in Prometheus text format.
func (m *Metrics) WriteTo(w io.Writer) (int64, error) {
	m.mu.Lock()
	list := slices.Clone(m.list)
	m.mu.Unlock()
	cw := &countWriter{w: w}
	for _, c := range list {
		c.expose(cw)
	}
	return cw.n, cw.err
}

type countWriter struct {
	w   io.Writer
	n   int64
	err error
}

func (c *countWriter) Write(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	c.err = err
	return n, err
}
