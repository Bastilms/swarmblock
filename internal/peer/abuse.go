package peer

// Abuse thresholds (ADR-0022): a peer that causes more than AbuseThreshold counted faults within one window is
// refused for the cooldown.
const (
	AbuseThreshold  = 50
	AbuseWindowMs   = 10 * 60 * 1000
	AbuseCooldownMs = 30 * 60 * 1000
	// PenaltyIntervalMs is the least time between two trust penalties of one peer (reference: trust_penalty_interval).
	PenaltyIntervalMs = 10 * 60 * 1000
)

// Abuse counts the faults of one peer and times its trust penalties. The zero value is ready to use.
type Abuse struct {
	windowStart int64
	count       int
	until       int64
	penaltyFrom int64 // no penalty before this time
}

// PenaltyDue reports whether a trust penalty may be applied at nowMs.
func (a *Abuse) PenaltyDue(nowMs int64) bool { return nowMs >= a.penaltyFrom }

// MarkPenalty starts the penalty interval at nowMs; call it after the penalty is stored.
func (a *Abuse) MarkPenalty(nowMs int64) { a.penaltyFrom = nowMs + PenaltyIntervalMs }

// Fault records a counted fault at nowMs and reports whether the peer is now in cooldown.
func (a *Abuse) Fault(nowMs int64) bool {
	if nowMs-a.windowStart >= AbuseWindowMs {
		a.windowStart, a.count = nowMs, 0
	}
	a.count++
	if a.count >= AbuseThreshold {
		a.until = nowMs + AbuseCooldownMs
		a.windowStart, a.count = nowMs, 0
	}
	return nowMs < a.until
}

// Cooling reports whether the peer is in cooldown at nowMs.
func (a *Abuse) Cooling(nowMs int64) bool { return nowMs < a.until }
