package master

import (
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// maxLimiterKeys bounds the memory of the per-key limiters. Above it the table is reset: a reset only loosens
// limits for a short time, and an attacker cannot grow the table without bound.
const maxLimiterKeys = 100_000

type limiters struct {
	mu    sync.Mutex
	cfg   Limits
	byKey map[string]*rate.Limiter
}

func newLimiters(cfg Limits) limiters {
	return limiters{cfg: cfg, byKey: map[string]*rate.Limiter{}}
}

// allow takes one token for key of the given kind; kinds have their own rate and burst.
func (m *Master) takeToken(kind, key string) bool {
	per, burst := m.lim.cfg.kind(kind)
	m.lim.mu.Lock()
	defer m.lim.mu.Unlock()
	k := kind + "|" + key
	l := m.lim.byKey[k]
	if l == nil {
		if len(m.lim.byKey) >= maxLimiterKeys {
			m.lim.byKey = map[string]*rate.Limiter{}
		}
		l = rate.NewLimiter(rate.Every(time.Minute/time.Duration(per)), burst)
		m.lim.byKey[k] = l
	}
	return l.Allow()
}

func (l Limits) kind(kind string) (per, burst int) {
	switch kind {
	case "signals":
		return l.SignalsPerMinute, l.SignalsBurst
	case "heartbeat":
		return l.HeartbeatPerMinute, l.HeartbeatBurst
	case "stream":
		return l.StreamPerMinute, l.StreamBurst
	case "renew":
		return l.RenewPerMinute, l.RenewBurst
	case "enroll":
		return l.EnrollPerMinute, l.EnrollBurst
	}
	return 6, 3 // abuse reports
}
