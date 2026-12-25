package master

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// maxReasonLen bounds the reason an operator gives for a manual decision.
const maxReasonLen = 512

// ManualBlock blocks a prefix in a zone (operator; admin for wide prefixes and admin_wide blocks). The reason and
// the TTL are mandatory. Parts of the prefix that a protection covers are cut out; the blocked parts are returned.
// All parts are stored in one transaction with the audit event.
func (m *Master) ManualBlock(ctx context.Context, actor Actor, zone string, target netip.Prefix, reason string,
	ttl time.Duration, adminWide bool) ([]netip.Prefix, error) {
	if err := actor.require(store.RoleOperator); err != nil {
		return nil, err
	}
	target, err := m.checkManual(actor, target, reason, ttl, adminWide)
	if err != nil {
		return nil, err
	}
	m.decide.Lock()
	defer m.decide.Unlock()
	sh, err := m.shields(ctx, zone, true)
	if err != nil {
		return nil, err
	}
	var all []netip.Prefix
	for _, s := range sh {
		all = append(all, s.set.Prefixes()...)
	}
	parts, err := netset.New(all...).Cut(target, maxPartsPerBlock)
	switch {
	case errors.Is(err, netset.ErrTooManyParts):
		return nil, fmt.Errorf("%w: block would be cut into too many parts", ErrInvalid)
	case err != nil:
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	case len(parts) == 0:
		return nil, fmt.Errorf("%w: prefix is fully protected", ErrConflict)
	}
	if adminWide {
		n, err := m.countAdminWide(ctx, zone)
		if err != nil {
			return nil, err
		}
		if n+len(parts) > m.cfg.MaxWideBlocks {
			return nil, fmt.Errorf("%w: wide block limit reached", ErrConflict)
		}
	}
	ds, err := m.manualDecisions(zone, parts, wire.Block, adminWide, ttl)
	if err != nil {
		return nil, err
	}
	audit := m.auditBy(actor, "decision.manual_block", zone+"/"+target.String(), map[string]any{
		"reason": reason, "ttl_ms": ttl.Milliseconds(), "admin_wide": adminWide, "parts": len(parts),
	})
	_, err = m.st.PutDecisions(ctx, zone, ds, audit)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	m.countBlocks(zone, ds...)
	for _, d := range ds {
		if err := m.confirmPeerDecisionsFor(ctx, zone, d.Target); err != nil {
			m.log.Error("confirm peer decisions", "error", err, "zone", zone, "target", d.Target.String())
		}
	}
	m.notify(zone)
	return parts, nil
}

// ManualAllow puts a prefix on the allow list of a zone (operator; admin for wide prefixes). Blocks overlapping
// it are cut around it by the adjustment that follows; nothing else changes.
func (m *Master) ManualAllow(ctx context.Context, actor Actor, zone string, target netip.Prefix, reason string,
	ttl time.Duration) error {
	if err := actor.require(store.RoleOperator); err != nil {
		return err
	}
	target, err := m.checkManual(actor, target, reason, ttl, false)
	if err != nil {
		return err
	}
	m.decide.Lock()
	defer m.decide.Unlock()
	ds, err := m.manualDecisions(zone, []netip.Prefix{target}, wire.Allow, false, ttl)
	if err != nil {
		return err
	}
	audit := m.auditBy(actor, "decision.manual_allow", zone+"/"+target.String(),
		map[string]any{"reason": reason, "ttl_ms": ttl.Milliseconds()})
	_, err = m.st.PutDecisions(ctx, zone, ds, audit)
	if err != nil {
		return mapStoreErr(err)
	}
	m.notify(zone)
	_, err = m.runAdjustLocked(ctx, zone, "manual_allow")
	return err
}

// RemoveDecision removes an active block or allow decision (operator; admin for admin-wide blocks).
func (m *Master) RemoveDecision(ctx context.Context, actor Actor, zone, id string) error {
	if err := actor.require(store.RoleOperator); err != nil {
		return err
	}
	m.decide.Lock()
	defer m.decide.Unlock()
	d, err := m.findDecision(ctx, zone, id)
	if err != nil {
		return err
	}
	if d.AdminWide {
		if err := actor.require(store.RoleAdmin); err != nil {
			return err
		}
	}
	audit := m.auditBy(actor, "decision.remove", zone+"/"+d.Target.String(), map[string]any{"decision_id": id})
	if _, err := m.st.RemoveDecision(ctx, zone, id, m.Now(), audit); err != nil {
		return mapStoreErr(err)
	}
	if err := m.peerDecisionRemoved(ctx, zone, d); err != nil {
		m.log.Error("penalize peers of a removed decision", "error", err, "zone", zone, "decision", id)
	}
	m.notify(zone)
	return nil
}

// findDecision returns the active decision with the ID in a zone.
func (m *Master) findDecision(ctx context.Context, zone, id string) (wire.Decision, error) {
	for _, a := range []wire.Action{wire.Block, wire.Allow} {
		ds, err := m.activeDecisions(ctx, zone, a)
		if err != nil {
			return wire.Decision{}, err
		}
		for _, d := range ds {
			if d.ID == id {
				return d, nil
			}
		}
	}
	return wire.Decision{}, fmt.Errorf("%w: decision %s", ErrNotFound, id)
}

// checkManual validates the input of a manual decision. Wide prefixes and admin-wide blocks need admin.
func (m *Master) checkManual(actor Actor, target netip.Prefix, reason string, ttl time.Duration, adminWide bool) (netip.Prefix, error) {
	if reason == "" || len(reason) > maxReasonLen {
		return netip.Prefix{}, fmt.Errorf("%w: reason is required, at most %d characters", ErrInvalid, maxReasonLen)
	}
	if ttl <= 0 || ttl > time.Duration(m.cfg.MaxAdminWideTTL) {
		return netip.Prefix{}, fmt.Errorf("%w: ttl must be positive and at most %s", ErrInvalid,
			time.Duration(m.cfg.MaxAdminWideTTL))
	}
	class, err := netset.Check(target, true)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	target = netset.Normalize(target)
	if class == netset.Wide || adminWide {
		if err := actor.require(store.RoleAdmin); err != nil {
			return netip.Prefix{}, err
		}
	}
	if class == netset.Wide && !adminWide {
		return netip.Prefix{}, fmt.Errorf("%w: wide prefix needs admin_wide", ErrInvalid)
	}
	return target, nil
}

// manualDecisions builds the decisions of a manual action, one per part.
func (m *Master) manualDecisions(zone string, parts []netip.Prefix, action wire.Action, adminWide bool,
	ttl time.Duration) ([]wire.Decision, error) {
	ms := m.Now()
	out := make([]wire.Decision, 0, len(parts))
	for _, p := range parts {
		id, err := newID()
		if err != nil {
			return nil, err
		}
		// Narrow manual blocks are shared as single source with peers that have send_enabled (ADR-0016).
		shared := action == wire.Block && !adminWide
		out = append(out, wire.Decision{
			ID: id, Zone: zone, Target: p, Action: action, Source: wire.Manual, AdminWide: adminWide,
			Shareable: shared, SingleSource: shared,
			CreatedAtMs: ms, ExpiresAtMs: ms + ttl.Milliseconds(), Origin: m.cfg.MasterID,
		})
	}
	return out, nil
}

// countAdminWide counts the active admin-wide blocks of a zone.
func (m *Master) countAdminWide(ctx context.Context, zone string) (int, error) {
	blocks, err := m.activeBlocks(ctx, zone)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, d := range blocks {
		if d.AdminWide {
			n++
		}
	}
	return n, nil
}
