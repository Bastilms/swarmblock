package master

import (
	"context"
	"fmt"
	"net/netip"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// globalScope is the scope of the allowlist that applies to all zones.
const globalScope = "global"

// Allowlist returns the entries of a scope: "global" or a zone ID.
func (m *Master) Allowlist(scope string) []netip.Prefix {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]netip.Prefix{}, m.allow[allowKey(scope)]...)
}

func allowKey(scope string) string {
	if scope == globalScope {
		return globalScope
	}
	return "zone:" + scope
}

// SetAllowlist replaces the allowlist of a scope. Global lists need admin, zone lists operator. Entries wider
// than /24 (IPv4) or /64 (IPv6) need admin and a reason, which goes into the audit event (ADR-0016); the floor of
// the built-in checks applies to all. The signed list of a
// zone (global, zone and known-service entries together) must stay within wire.MaxAllowlist: a change is refused
// only if that size is above the limit AND larger than before. A change that would split an admin-wide block into
// too many parts is refused (422). The list, its audit event and the version bump of every affected zone are one
// transaction; memory changes after it, then the blocks are adjusted. See ApproveClient for ErrAdjustFailed.
func (m *Master) SetAllowlist(ctx context.Context, actor Actor, scope string, entries []string,
	reason string) (AdjustResult, error) {
	need := store.RoleOperator
	if scope == globalScope {
		need = store.RoleAdmin
	} else if !validID(scope) {
		return AdjustResult{}, fmt.Errorf("%w: scope", ErrInvalid)
	}
	if err := actor.require(need); err != nil {
		return AdjustResult{}, err
	}
	parsed, err := parseAllowEntries(actor, entries, reason)
	if err != nil {
		return AdjustResult{}, err
	}
	key := allowKey(scope)

	m.decide.Lock()
	defer m.decide.Unlock()
	if scope != globalScope {
		if _, err := m.st.Zone(ctx, scope); err != nil {
			return AdjustResult{}, mapStoreErr(err)
		}
	}
	zones, err := m.affectedZones(ctx, scope)
	if err != nil {
		return AdjustResult{}, err
	}
	// Check the candidate before anything changes; memory is not touched here.
	for _, z := range zones {
		cur := m.listsOf(z)
		next := cur
		if scope == globalScope {
			next.global = parsed
		} else {
			next.zone = parsed
		}
		if err := m.checkSignedLimit(cur, next); err != nil {
			return AdjustResult{}, err
		}
		if err := m.checkFragmentation(ctx, z, next); err != nil {
			return AdjustResult{}, err
		}
	}

	m.allowMu.Lock()
	err = m.st.SetAllowlist(ctx, key, toStrings(parsed), m.Now(), actor.Name, zones,
		*m.auditBy(actor, "allowlist.set", scope, map[string]any{"entries": len(parsed), "reason": reason}))
	if err != nil {
		m.allowMu.Unlock()
		return AdjustResult{}, mapStoreErr(err)
	}
	m.allow[key] = parsed
	m.allowMu.Unlock()
	for _, z := range zones {
		m.notify(z)
	}
	if scope == globalScope {
		return m.runAdjustLocked(ctx, "", "allowlist_change")
	}
	return m.runAdjustLocked(ctx, scope, "allowlist_change")
}

// parseAllowEntries checks the entries of an allowlist change and returns them merged. An entry wider than the
// operator limit needs an admin and a reason.
func parseAllowEntries(actor Actor, entries []string, reason string) ([]netip.Prefix, error) {
	if len(reason) > maxReasonLen {
		return nil, fmt.Errorf("%w: reason is at most %d characters", ErrInvalid, maxReasonLen)
	}
	var out []netip.Prefix
	for _, e := range entries {
		p, err := netip.ParsePrefix(e)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		if _, err := netset.Check(p, true); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		if _, err := netset.Check(p, false); err != nil {
			if actor.Role != store.RoleAdmin {
				return nil, fmt.Errorf("%w: wider than the operator limit", ErrForbidden)
			}
			if reason == "" {
				return nil, fmt.Errorf("%w: a wide allowlist entry needs a reason", ErrInvalid)
			}
		}
		out = append(out, netset.Normalize(p))
	}
	return netset.Merge(out), nil
}

// signedAllowlist is the list a zone receives: global, zone and adopted known-service entries of scope global,
// merged. It is the same for the wire, the limit and the refusal checks.
func signedAllowlist(in lists) []netip.Prefix {
	all := make([]netip.Prefix, 0, len(in.global)+len(in.zone)+len(in.knownGlobal))
	all = append(append(append(all, in.global...), in.zone...), in.knownGlobal...)
	return netset.Merge(all)
}

// checkSignedLimit refuses a candidate whose signed list is above the wire limit and larger than the current one.
func (m *Master) checkSignedLimit(cur, next lists) error {
	n, c := len(signedAllowlist(next)), len(signedAllowlist(cur))
	if n > wire.MaxAllowlist && n > c {
		return fmt.Errorf("%w: the signed allowlist would have %d entries, the limit is %d", ErrInvalid, n, wire.MaxAllowlist)
	}
	return nil
}

// affectedZones lists the zones a change of a scope reaches.
func (m *Master) affectedZones(ctx context.Context, scope string) ([]string, error) {
	if scope != globalScope {
		return []string{scope}, nil
	}
	zs, err := m.st.Zones(ctx)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	out := make([]string, 0, len(zs))
	for _, z := range zs {
		out = append(out, z.ID)
	}
	return out, nil
}

// checkFragmentation refuses a candidate that would split an admin-wide block into too many parts (ADR-0016).
func (m *Master) checkFragmentation(ctx context.Context, zone string, in lists) error {
	protected, err := m.protectedSetWith(ctx, zone, in)
	if err != nil {
		return err
	}
	blocks, err := m.activeBlocks(ctx, zone)
	if err != nil {
		return err
	}
	for _, p := range planAdjust(blocks, protected) {
		if p.Kind == AdjustFragmented && p.Decision.AdminWide {
			return fmt.Errorf("%w: admin_block_fragmented: %s", ErrInvalid, p.Decision.Target)
		}
	}
	return nil
}

func toStrings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}
