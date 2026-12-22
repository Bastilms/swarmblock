package bouncer

import (
	"fmt"
	"io"
	"slices"
	"sync"
)

// Metrics holds the counters and gauges of the bouncer, rendered in the text format of Prometheus. Keys carry
// their labels, for example `swarmblock_bouncer_entries{target="cf"}`.
type Metrics struct {
	mu   sync.Mutex
	vals map[string]float64
}

// NewMetrics returns an empty set.
func NewMetrics() *Metrics {
	return &Metrics{vals: make(map[string]float64)}
}

// Set stores a gauge value.
func (m *Metrics) Set(key string, v float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vals[key] = v
}

// Add increments a counter.
func (m *Metrics) Add(key string, v float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vals[key] += v
}

// Write renders the values sorted by key.
func (m *Metrics) Write(w io.Writer) error {
	m.mu.Lock()
	keys := make([]string, 0, len(m.vals))
	for k := range m.vals {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	defer m.mu.Unlock()
	for _, k := range keys {
		if _, err := fmt.Fprintf(w, "%s %g\n", k, m.vals[k]); err != nil {
			return err
		}
	}
	return nil
}
