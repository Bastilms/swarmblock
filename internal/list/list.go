// Package list receives the signed block lists of a master (snapshots and deltas) and computes the
// blocks a client, bouncer or agent must set. Signatures are checked by the caller; this package takes
// verified values.
package list

import (
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// maxAdminWideTTL caps the lifetime of admin_wide decisions (7 days, in ms).
const maxAdminWideTTL = 7 * 24 * 3600 * 1000

// Errors of Apply.
var (
	ErrZone      = errors.New("list belongs to another zone")
	ErrRollback  = errors.New("list version is older than the last accepted one")
	ErrVersions  = errors.New("delta to_version is not greater than from_version")
	ErrNeedSnap  = errors.New("delta does not apply to the current state: snapshot needed")
	ErrExpired   = errors.New("valid_until has passed")
	ErrMalformed = errors.New("malformed list")
	ErrAllowlist = errors.New("invalid allowlist")
)

// ListState tells whether the current state may still be used.
type ListState int

const (
	// Empty: no list has been accepted yet.
	Empty ListState = iota
	// Valid: the last accepted list has not expired.
	Valid
	// Expired: valid_until of the last accepted list has passed (ADR-0025: its blocks stay until their own expiry).
	Expired
)

// Entry is a decision of the current list that passed validation. Target is normalised.
type Entry struct {
	wire.Decision
	// Wide is wider than the automatic width; such blocks count against the wide-block limit.
	Wide bool
}

// Receiver holds the current list of one zone.
type Receiver struct {
	zone       string
	maxEntries int
	have       bool
	version    uint64 // last accepted version, also the rollback floor
	validUntil int64
	entries    map[string]Entry
	allowlist  []netip.Prefix
	// Discarded counts entries dropped as invalid, Evicted entries dropped at the size limit.
	// Both are cumulative over successful applications.
	Discarded, Evicted uint64
}

// NewReceiver returns a receiver for zone that keeps at most maxEntries decisions.
func NewReceiver(zone string, maxEntries int) *Receiver {
	return &Receiver{zone: zone, maxEntries: maxEntries}
}

// Apply accepts a verified list: a snapshot when From is 0, otherwise a delta on top of version From.
// Removes of a delta are applied before its upserts. Invalid entries are discarded one by one; a list
// that fails any other check leaves the state unchanged.
func (r *Receiver) Apply(l wire.List, now int64) error {
	if l.Zone != r.zone {
		return fmt.Errorf("%w: %q", ErrZone, l.Zone)
	}
	allow, err := parseAllowlist(l.Allowlist)
	if err != nil {
		return err
	}
	snapshot := l.From == 0
	if snapshot && len(l.Removes) > 0 {
		return fmt.Errorf("%w: snapshot carries removes", ErrMalformed)
	}
	if !snapshot && l.Version <= l.From {
		return fmt.Errorf("%w: %d not after %d", ErrVersions, l.Version, l.From)
	}
	if l.Version < r.version {
		return fmt.Errorf("%w: %d < %d", ErrRollback, l.Version, r.version)
	}
	if !snapshot && (!r.have || r.version != l.From) {
		return fmt.Errorf("%w: have %d, delta from %d", ErrNeedSnap, r.version, l.From)
	}
	if l.ValidUntilMs <= now {
		return fmt.Errorf("%w: %d at %d", ErrExpired, l.ValidUntilMs, now)
	}

	entries := make(map[string]Entry, len(l.Upserts))
	if !snapshot {
		entries = maps.Clone(r.entries)
		for _, id := range l.Removes {
			delete(entries, id)
		}
	}
	discarded := 0
	for _, d := range l.Upserts {
		e, err := r.validate(d)
		if err != nil {
			discarded++
			continue
		}
		entries[e.ID] = e
	}
	evicted := evict(entries, r.maxEntries, now)

	r.have, r.version, r.validUntil = true, l.Version, l.ValidUntilMs
	r.entries, r.allowlist = entries, allow
	r.Discarded += uint64(discarded)
	r.Evicted += uint64(evicted)
	return nil
}

// Status tells at time now whether the current list is valid, expired or absent.
func (r *Receiver) Status(now int64) ListState {
	switch {
	case !r.have:
		return Empty
	case r.validUntil > now:
		return Valid
	default:
		return Expired
	}
}

// Version returns the version of the last accepted list, 0 if none.
func (r *Receiver) Version() uint64 {
	return r.version
}

// Allowlist returns the master allowlist of the last accepted list. It stays in force after expiry.
// The slice must not be modified.
func (r *Receiver) Allowlist() []netip.Prefix {
	return r.allowlist
}

// validate checks one decision of the zone and returns it in its normalised form.
func (r *Receiver) validate(d wire.Decision) (Entry, error) {
	b, err := hex.DecodeString(d.ID)
	if err != nil || len(b) != 16 || hex.EncodeToString(b) != d.ID {
		return Entry{}, fmt.Errorf("id %q is not 16 bytes of lower-case hex", d.ID)
	}
	if d.Zone != r.zone {
		return Entry{}, ErrZone
	}
	switch d.Action {
	case wire.Block, wire.Allow, wire.Observe:
	default:
		return Entry{}, fmt.Errorf("unknown action %q", d.Action)
	}
	switch d.Source {
	case wire.Local, wire.Peer, wire.Community, wire.Manual:
	default:
		return Entry{}, fmt.Errorf("unknown source %q", d.Source)
	}
	if math.IsNaN(d.Score) || math.IsInf(d.Score, 0) || math.IsNaN(d.Confidence) || math.IsInf(d.Confidence, 0) {
		return Entry{}, errors.New("score or confidence not finite")
	}
	if d.Strike < 0 || d.Strike > math.MaxUint8 {
		return Entry{}, fmt.Errorf("strike %d outside 0..255", d.Strike)
	}
	if d.ExpiresAtMs <= d.CreatedAtMs {
		return Entry{}, errors.New("expires_at_ms is not after created_at_ms")
	}
	class, err := netset.Check(d.Target, d.AdminWide)
	if err != nil {
		return Entry{}, err
	}
	d.Target = netset.Normalize(d.Target)
	if d.AdminWide {
		switch {
		case d.Source != wire.Manual:
			return Entry{}, errors.New("admin_wide requires source manual")
		case d.AuditID <= 0:
			return Entry{}, errors.New("admin_wide requires an audit_id")
		case d.Shareable:
			return Entry{}, errors.New("admin_wide must not be shareable")
		case d.ExpiresAtMs-d.CreatedAtMs > maxAdminWideTTL:
			return Entry{}, fmt.Errorf("admin_wide ttl %d ms exceeds %d ms", d.ExpiresAtMs-d.CreatedAtMs, maxAdminWideTTL)
		}
	}
	return Entry{Decision: d, Wide: class == netset.Wide}, nil
}

// parseAllowlist normalises the allowlist and refuses prefixes that would allow everything.
func parseAllowlist(ps []netip.Prefix) ([]netip.Prefix, error) {
	if len(ps) > wire.MaxAllowlist {
		return nil, fmt.Errorf("%w: %d entries, limit %d", ErrAllowlist, len(ps), wire.MaxAllowlist)
	}
	out := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		if !p.IsValid() {
			return nil, fmt.Errorf("%w: invalid prefix", ErrAllowlist)
		}
		if p = netset.Normalize(p); p.Bits() == 0 {
			return nil, fmt.Errorf("%w: %v would allow everything", ErrAllowlist, p)
		}
		out = append(out, p)
	}
	return out, nil
}

// evict brings the entries down to max. Expired entries go first, then non-allow before allow entries (an
// evicted allow would re-activate a block), then the lowest score, then the shortest remaining lifetime.
// It returns the number of removed entries.
func evict(entries map[string]Entry, max int, now int64) int {
	if len(entries) <= max {
		return 0
	}
	before := len(entries)
	for id, e := range entries {
		if e.ExpiresAtMs <= now {
			delete(entries, id)
		}
	}
	if excess := len(entries) - max; excess > 0 {
		order := slices.Collect(maps.Values(entries))
		slices.SortFunc(order, func(a, b Entry) int {
			return cmp.Or(
				cmp.Compare(isAllow(a), isAllow(b)),
				cmp.Compare(a.Score, b.Score),
				cmp.Compare(a.ExpiresAtMs, b.ExpiresAtMs),
				cmp.Compare(a.ID, b.ID),
			)
		})
		for _, e := range order[:excess] {
			delete(entries, e.ID)
		}
	}
	return before - len(entries)
}

func isAllow(e Entry) int {
	if e.Action == wire.Allow {
		return 1
	}
	return 0
}
