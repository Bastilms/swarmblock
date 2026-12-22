package peer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Limits of relayed messages, checked before decoding (ADR-0021).
const (
	// HopLimit is the most hops a decision may have. shortcut: fixed here, the reference makes it configurable.
	HopLimit           = 4
	MaxDecisionBytes   = 16 << 10
	MaxRevocationBytes = 4 << 10
)

// Reason names why a peer message was refused. Reasons in Counted are faults the sending master is responsible
// for and count against it (ADR-0022); the others are refused without a penalty.
type Reason string

const (
	ReasonBadSignature   Reason = "bad_signature"
	ReasonKeyMismatch    Reason = "key_mismatch"
	ReasonMalformed      Reason = "malformed"
	ReasonTooLarge       Reason = "too_large"
	ReasonTooManyEntries Reason = "too_many_entries"
	ReasonHopLimit       Reason = "hop_limit"
	ReasonUnknownOrigin  Reason = "unknown_origin"
	ReasonNotYetValid    Reason = "not_yet_valid"
	ReasonExpired        Reason = "expired"
	ReasonTooLong        Reason = "ttl_too_long"
	ReasonLoop           Reason = "loop"
	ReasonAction         Reason = "action"
	ReasonScenario       Reason = "scenario"
	ReasonScore          Reason = "score"
	ReasonTrust          Reason = "trust"
	ReasonTombstone      Reason = "tombstone"
	ReasonDisabled       Reason = "peer_disabled"
	ReasonProtected      Reason = "protected"
	ReasonNoTargetZone   Reason = "no_target_zone"
	ReasonSenderLimit    Reason = "sender_limit"
	ReasonSourceLimit    Reason = "source_limit"
	ReasonNotShareable   Reason = "not_shareable"
	ReasonPrefixTooWide  Reason = "prefix_too_wide"
)

// Counted reports whether a refusal for this reason counts against the sender.
func (r Reason) Counted() bool {
	switch r {
	case ReasonBadSignature, ReasonKeyMismatch, ReasonMalformed, ReasonTooLarge, ReasonTooManyEntries:
		return true
	}
	return false
}

// Rejected is a deterministic refusal of one message. Other errors are transient and keep the batch unprocessed.
type Rejected struct {
	Reason Reason
	Detail string
}

func (e *Rejected) Error() string { return string(e.Reason) + ": " + e.Detail }

// Reject returns a refusal with the given reason.
func Reject(r Reason, format string, args ...any) error {
	return &Rejected{Reason: r, Detail: fmt.Sprintf(format, args...)}
}

// ErrBudget means the signature check budget of the sender is spent; the batch is retried later.
var ErrBudget = errors.New("signature check budget exhausted")

// Pin is a known master: its ID, operator, trust and the signing key that the peer table holds.
type Pin struct {
	Master   string
	Operator string
	Trust    float64
	Key      *sign.PublicKey
}

// Pins maps key IDs to the pinned masters.
type Pins map[string]Pin

// Link is the hash that a hop binds to the payload before it: hex SHA-256.
func Link(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// SignHop signs the hop of master after the payload prev.
func SignHop(kp *sign.KeyPair, prev []byte, master string) (wire.Signed, error) {
	return kp.Sign(sign.ContextHop, wire.Hop{PrevHash: Link(prev), Master: master})
}

// VerifyChain checks the origin signature and every hop of a relayed decision, and returns the decision as the
// origin signed it. The last link must be signed by sender, the master that delivered it; without hops the
// origin must be sender. charge is called before each signature check and reports whether the budget allows it.
// It also returns the masters of the chain, origin first.
func VerifyChain(pins Pins, r wire.RelayedDecision, sender string, charge func() bool) (wire.Decision, []string, error) {
	if len(r.Hops) > HopLimit {
		return wire.Decision{}, nil, Reject(ReasonHopLimit, "%d hops", len(r.Hops))
	}
	origin, ok := pins[r.Origin.KeyID]
	if !ok {
		return wire.Decision{}, nil, Reject(ReasonUnknownOrigin, "origin key %.16s", r.Origin.KeyID)
	}
	if len(r.Origin.Payload) > MaxDecisionBytes {
		return wire.Decision{}, nil, Reject(ReasonTooLarge, "decision %d bytes", len(r.Origin.Payload))
	}
	if !charge() {
		return wire.Decision{}, nil, ErrBudget
	}
	var d wire.Decision
	if err := (sign.KeySet{r.Origin.KeyID: origin.Key}).Verify(sign.ContextDecision, r.Origin, MaxDecisionBytes, &d); err != nil {
		return wire.Decision{}, nil, Reject(ReasonBadSignature, "origin: %v", err)
	}
	if d.Origin != origin.Master {
		return wire.Decision{}, nil, Reject(ReasonKeyMismatch, "origin %s signed by %s", d.Origin, origin.Master)
	}
	chain := []string{origin.Master}
	prev := r.Origin.Payload
	for i, h := range r.Hops {
		pin, ok := pins[h.KeyID]
		if !ok {
			return wire.Decision{}, nil, Reject(ReasonUnknownOrigin, "hop %d key %.16s", i, h.KeyID)
		}
		if !charge() {
			return wire.Decision{}, nil, ErrBudget
		}
		var hop wire.Hop
		if err := (sign.KeySet{h.KeyID: pin.Key}).Verify(sign.ContextHop, h, 1<<10, &hop); err != nil {
			return wire.Decision{}, nil, Reject(ReasonBadSignature, "hop %d: %v", i, err)
		}
		if hop.PrevHash != Link(prev) || hop.Master != pin.Master {
			return wire.Decision{}, nil, Reject(ReasonMalformed, "hop %d does not follow its link", i)
		}
		chain = append(chain, pin.Master)
		prev = h.Payload
	}
	last := chain[len(chain)-1]
	if last != sender {
		return wire.Decision{}, nil, Reject(ReasonMalformed, "chain ends at %s, delivered by %s", last, sender)
	}
	return d, chain, nil
}

// SelfRelay is the relayed form of a decision this master forwards: the chain it got, plus its own hop.
func SelfRelay(kp *sign.KeyPair, self string, chain wire.RelayedDecision) (wire.RelayedDecision, error) {
	prev := chain.Origin.Payload
	if n := len(chain.Hops); n > 0 {
		prev = chain.Hops[n-1].Payload
	}
	h, err := SignHop(kp, prev, self)
	if err != nil {
		return wire.RelayedDecision{}, err
	}
	out := wire.RelayedDecision{Origin: chain.Origin, Hops: append(append([]wire.Signed{}, chain.Hops...), h)}
	return out, nil
}

// EncodeRelay is the JSON form of a chain as stored.
func EncodeRelay(r wire.RelayedDecision) ([]byte, error) { return json.Marshal(r) }

// Chained reports whether master is one of the chain's masters, so the decision must not go back to it.
func Chained(chain []string, master string) bool {
	for _, m := range chain {
		if m == master {
			return true
		}
	}
	return false
}

// CheckBody runs the checks of a decision body that need no signature, before the chain is verified. Structural
// faults count against the sender, as they cannot come from a valid origin; the other refusals do not.
func CheckBody(d wire.Decision, nowMs, skewMs int64) error {
	if id, err := hex.DecodeString(d.ID); err != nil || len(id) != 16 {
		return Reject(ReasonMalformed, "decision id %q", d.ID)
	}
	if !d.Target.IsValid() || d.Target != d.Target.Masked() || d.Source != wire.Local || d.AdminWide ||
		d.ExpiresAtMs <= d.CreatedAtMs || len(d.Scenarios) > maxPolicyList ||
		(len(d.Scenarios) == 0 && !d.SingleSource) {
		return Reject(ReasonMalformed, "decision body of %s", d.Target)
	}
	// Both times are bounded before the receiver subtracts them: a negative creation time with a far expiry
	// overflows the TTL and would pass the TTL check.
	if d.CreatedAtMs <= 0 {
		return Reject(ReasonMalformed, "created at %d", d.CreatedAtMs)
	}
	if d.ExpiresAtMs-nowMs > maxPolicySecs*1000 {
		return Reject(ReasonTooLong, "expiry %d is beyond the longest TTL", d.ExpiresAtMs)
	}
	for _, s := range d.Scenarios {
		if s == "" || len(s) > maxScenarioLen || containsControl(s) {
			return Reject(ReasonMalformed, "scenario %q", s)
		}
	}
	switch {
	case d.Action != wire.Block:
		return Reject(ReasonAction, "%s is not adopted from peers", d.Action)
	case d.CreatedAtMs > nowMs+skewMs:
		return Reject(ReasonNotYetValid, "created at %d", d.CreatedAtMs)
	case d.ExpiresAtMs <= nowMs-skewMs:
		return Reject(ReasonExpired, "expired at %d", d.ExpiresAtMs)
	case !d.Shareable:
		return Reject(ReasonNotShareable, "decision %s is not shareable", d.ID)
	}
	minBits := 24
	if !d.Target.Addr().Is4() {
		minBits = 64
	}
	if d.Target.Bits() < minBits {
		return Reject(ReasonPrefixTooWide, "%s", d.Target)
	}
	return nil
}
