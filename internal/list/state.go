package list

import (
	"net/netip"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// State is what the receiver keeps across a restart (ADR-0025): the rollback floor, the validity of the last
// list and the master allowlist. Allow holds the active allow decisions at export time; Restore ignores it.
type State struct {
	Version      uint64
	ValidUntilMs int64
	Allowlist    []netip.Prefix
	Allow        []netip.Prefix
}

// Export returns the state at time now.
func (r *Receiver) Export(now int64) State {
	s := State{Version: r.version, ValidUntilMs: r.validUntil, Allowlist: r.allowlist}
	for _, e := range r.entries {
		if e.Action == wire.Allow && e.ExpiresAtMs > now {
			s.Allow = append(s.Allow, e.Target)
		}
	}
	return s
}

// Restore sets the rollback floor and the allowlist of a receiver that has just started. No entries come back,
// so the next list must be a snapshot: a delta would apply to nothing.
func (r *Receiver) Restore(s State) {
	r.version = s.Version
	r.validUntil = s.ValidUntilMs
	r.allowlist = s.Allowlist
}
