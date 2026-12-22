package access

import (
	"log/slog"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// maxKeys is the hard upper limit of tracked keys per Limiter. At the limit even known keys are refused, so the
// memory never grows beyond it.
const maxKeys = 100_000

// sweepMinInterval is the smallest time between two sweeps at the limit; it bounds the CPU use of an attack.
const sweepMinInterval = time.Second

// alarmInterval is the smallest time between two log lines about a full table.
const alarmInterval = time.Minute

// Limiter is a token-bucket limit per key (IP address, account, domain).
type Limiter struct {
	mu    sync.Mutex
	limit rate.Limit
	burst int
	keys  map[string]*rate.Limiter
	max   int // hard upper limit of keys (maxKeys; tests lower it)

	lastSweep time.Time
	lastAlarm time.Time
}

// NewLimiter allows burst requests at once and then limit per second per key.
func NewLimiter(limit rate.Limit, burst int) *Limiter {
	return &Limiter{limit: limit, burst: burst, max: maxKeys, keys: map[string]*rate.Limiter{}}
}

// PerHour returns a limit of n requests per hour (burst n).
func PerHour(n int) (rate.Limit, int) {
	return rate.Every(time.Hour / time.Duration(n)), n
}

// PerMinute returns a limit of n requests per minute (burst n).
func PerMinute(n int) (rate.Limit, int) {
	return rate.Every(time.Minute / time.Duration(n)), n
}

// Allow takes one token of key; false if the key is over its limit or the table is full.
func (l *Limiter) Allow(key string, now time.Time) bool {
	ok, _ := l.take(key, now)
	return ok
}

// AllowFailOpen is Allow, except that a full table lets the key through. Only for limits whose refusal would
// block everyone (a full table of addresses must not stop all sign-in links).
func (l *Limiter) AllowFailOpen(key string, now time.Time) bool {
	ok, full := l.take(key, now)
	return ok || full
}

// take returns whether key may pass and whether the table refused it because it is full.
func (l *Limiter) take(key string, now time.Time) (ok, full bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.keys) >= l.max {
		if l.lastSweep.IsZero() || now.Sub(l.lastSweep) >= sweepMinInterval {
			l.lastSweep = now
			l.sweep()
		}
		if len(l.keys) >= l.max {
			if l.lastAlarm.IsZero() || now.Sub(l.lastAlarm) >= alarmInterval {
				l.lastAlarm = now
				slog.Warn("rate limiter key table full; keys refused")
			}
			return false, true
		}
	}
	lim, known := l.keys[key]
	if !known {
		lim = rate.NewLimiter(l.limit, l.burst)
		l.keys[key] = lim
	}
	return lim.AllowN(now, 1), false
}

// sweep forgets the keys whose bucket is full again: they would get the same budget as new keys, so no limit
// is lost. Keys with a used budget stay, so idleness does not reset a limit.
func (l *Limiter) sweep() {
	for k, lim := range l.keys {
		if lim.Tokens() >= float64(l.burst) {
			delete(l.keys, k)
		}
	}
}
