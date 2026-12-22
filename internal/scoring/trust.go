package scoring

import (
	"math"
	"net/netip"
)

// ClientInfo identifies a client in the trust evaluation.
type ClientInfo struct {
	ID       string
	Subnet   netip.Prefix // /24 or /48
	Operator string
}

// Outcome is the result of a confirmation.
type Outcome int

const (
	// Gained: the confirmed client's trust rose.
	Gained Outcome = iota
	// SameClient: a client cannot confirm itself.
	SameClient
	// NotIndependent: the confirming client sits in the same subnet.
	NotIndependent
	// Locked: the confirmed client is in its blocking period after a penalty.
	Locked
	// AtMaxTrust: the confirmed client already has max_trust.
	AtMaxTrust
	// SourceCapReached: this confirming client has used its confirmations for the period.
	SourceCapReached
	// PeriodCapReached: the period's gain cap is used up.
	PeriodCapReached
)

// PenaltyReason tells why a client lost trust.
type PenaltyReason int

const (
	FalsePositive PenaltyReason = iota
	RateLimitViolation
	InvalidSignature
)

type trustState struct {
	trust       float64
	period      int64
	gained      float64
	lockedUntil int64
	perSource   map[string]uint32
	penalty     PenaltyReason
	penaltyAt   int64
	penalized   bool
}

// Ledger keeps the trust of each client of a zone. Trust starts low and rises only through independent
// confirmations, is capped per period, and is lowered and locked by penalties.
type Ledger struct {
	p       Policy
	clients map[string]*trustState
}

// NewLedger returns an empty ledger for a validated policy.
func NewLedger(p Policy) (*Ledger, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &Ledger{p: p, clients: map[string]*trustState{}}, nil
}

func (l *Ledger) fresh(now int64) *trustState {
	return &trustState{
		trust:       l.p.Trust.InitialTrust,
		period:      floorDiv(now, int64(l.p.Trust.PeriodSecs)),
		lockedUntil: math.MinInt64,
		perSource:   map[string]uint32{},
	}
}

// Trust returns the current trust of a client, the initial trust if unknown.
func (l *Ledger) Trust(id string) float64 {
	if s, ok := l.clients[id]; ok {
		return s.trust
	}
	return l.p.Trust.InitialTrust
}

// SetTrust sets the trust of a client, for example when it is restored from storage. The value is limited
// to [0, max_trust]; NaN counts as 0. The blocking period and the period counters stay as they are.
func (l *Ledger) SetTrust(id string, trust float64, now int64) {
	trust = min(max(finiteOrZero(trust), 0), l.p.MaxTrust)
	s, ok := l.clients[id]
	if !ok {
		s = l.fresh(now)
		l.clients[id] = s
	}
	s.trust = trust
}

// Forget drops everything the ledger holds about a client: its trust, its lockout and its period counters. The
// client starts again with the initial trust if it is seen later. Suspension keeps the trust, removal does not.
func (l *Ledger) Forget(id string) {
	delete(l.clients, id)
}

// LastPenalty returns the reason and time of the last penalty of a client.
func (l *Ledger) LastPenalty(id string) (PenaltyReason, int64, bool) {
	s, ok := l.clients[id]
	if !ok || !s.penalized {
		return 0, 0, false
	}
	return s.penalty, s.penaltyAt, true
}

// Confirm records that confirming vouches for a report of confirmed. It returns the trust gained (0 unless
// the outcome is Gained) and the outcome.
func (l *Ledger) Confirm(confirmed, confirming ClientInfo, now int64) (float64, Outcome) {
	if confirmed.ID == confirming.ID {
		return 0, SameClient
	}
	if confirmed.Subnet == confirming.Subnet {
		return 0, NotIndependent
	}
	tp := l.p.Trust
	s, ok := l.clients[confirmed.ID]
	if !ok {
		s = l.fresh(now)
		l.clients[confirmed.ID] = s
	}
	if period := floorDiv(now, int64(tp.PeriodSecs)); s.period != period {
		s.period, s.gained = period, 0
		clear(s.perSource)
	}
	switch {
	case now < s.lockedUntil:
		return 0, Locked
	case s.trust >= l.p.MaxTrust:
		return 0, AtMaxTrust
	case s.perSource[confirming.ID] >= tp.MaxConfirmationsPerSource:
		return 0, SourceCapReached
	}
	gain := tp.GainPerConfirmation
	if confirmed.Operator != confirming.Operator {
		gain *= tp.OtherOperatorFactor
	}
	room := tp.GainCapPerPeriod - s.gained
	if room <= 0 {
		return 0, PeriodCapReached
	}
	gain = min(finiteOrZero(gain), room, l.p.MaxTrust-s.trust)
	s.trust += gain
	s.gained += gain
	s.perSource[confirming.ID]++
	return gain, Gained
}

// Penalize lowers the trust of a client by the penalty and locks its confirmations for LockoutSecs. It
// returns the new trust.
func (l *Ledger) Penalize(id string, reason PenaltyReason, now int64) float64 {
	s, ok := l.clients[id]
	if !ok {
		s = l.fresh(now)
		l.clients[id] = s
	}
	s.trust = max(s.trust-l.p.Trust.Penalty, 0)
	s.lockedUntil = now + int64(l.p.Trust.LockoutSecs)
	s.penalty, s.penaltyAt, s.penalized = reason, now, true
	return s.trust
}
