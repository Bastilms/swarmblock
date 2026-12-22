package master

import (
	"sync"
	"sync/atomic"
)

// Bus delivers change notifications per zone. Notifications are merged: a subscriber gets at most one pending
// wake-up and reads the changes after its cursor, so it never needs the events themselves.
type Bus interface {
	Publish(zone string)
	Subscribe(zone string) Subscription
}

// Subscription is one listener of a zone.
type Subscription interface {
	// Wake has at most one pending value.
	Wake() <-chan struct{}
	// Missed reports whether publications were merged or lost since the last call. The subscriber must then
	// re-read its state from its cursor, which it does on every wake-up anyway.
	Missed() bool
	Close()
}

type memBus struct {
	mu   sync.Mutex
	subs map[string]map[*memSub]struct{}
}

type memSub struct {
	bus    *memBus
	zone   string
	ch     chan struct{}
	missed atomic.Bool
}

func newMemBus() *memBus {
	return &memBus{subs: map[string]map[*memSub]struct{}{}}
}

func (b *memBus) Subscribe(zone string) Subscription {
	s := &memSub{bus: b, zone: zone, ch: make(chan struct{}, 1)}
	b.mu.Lock()
	if b.subs[zone] == nil {
		b.subs[zone] = map[*memSub]struct{}{}
	}
	b.subs[zone][s] = struct{}{}
	b.mu.Unlock()
	return s
}

func (b *memBus) Publish(zone string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for s := range b.subs[zone] {
		select {
		case s.ch <- struct{}{}:
		default:
			s.missed.Store(true) // merged with the pending wake-up
		}
	}
}

func (s *memSub) Wake() <-chan struct{} { return s.ch }

func (s *memSub) Missed() bool { return s.missed.Swap(false) }

func (s *memSub) Close() {
	s.bus.mu.Lock()
	delete(s.bus.subs[s.zone], s)
	if len(s.bus.subs[s.zone]) == 0 {
		delete(s.bus.subs, s.zone)
	}
	s.bus.mu.Unlock()
}
