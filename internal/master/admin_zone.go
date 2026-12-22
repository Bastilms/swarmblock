package master

import (
	"context"
	"encoding/json"
	"fmt"

	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

const (
	stateDryMaster = "dry_run.master"
)

// CreateZone adds a zone with a policy (admin only). The change is audited before it is made.
func (m *Master) CreateZone(ctx context.Context, actor Actor, zone string, pol scoring.Policy) error {
	if err := actor.require(store.RoleAdmin); err != nil {
		return err
	}
	if !ValidZoneID(zone) {
		return fmt.Errorf("%w: zone ID", ErrInvalid)
	}
	if err := pol.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	b, err := json.Marshal(pol)
	if err != nil {
		return err
	}
	if _, err := m.st.AppendAudit(ctx, *m.auditBy(actor, "zone.create", zone, nil)); err != nil {
		return mapStoreErr(err)
	}
	return mapStoreErr(m.st.CreateZone(ctx, zone, b, m.Now()))
}

// SetZonePolicy replaces the policy of a zone (admin only). The score board of the zone starts again with the new
// policy: scores are not carried over.
func (m *Master) SetZonePolicy(ctx context.Context, actor Actor, zone string, pol scoring.Policy) error {
	if err := actor.require(store.RoleAdmin); err != nil {
		return err
	}
	if err := pol.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	b, err := json.Marshal(pol)
	if err != nil {
		return err
	}
	if _, err := m.st.AppendAudit(ctx, *m.auditBy(actor, "zone.policy", zone, nil)); err != nil {
		return mapStoreErr(err)
	}
	// Trust of changed clients is written back before the runtime is dropped, so it is not lost.
	if err := m.flushTrust(ctx); err != nil {
		return err
	}
	if err := m.st.SetZonePolicy(ctx, zone, b); err != nil {
		return mapStoreErr(err)
	}
	m.mu.Lock()
	delete(m.zones, zone)
	m.mu.Unlock()
	return nil
}

// Zone returns one zone.
func (m *Master) Zone(ctx context.Context, zone string) (store.Zone, error) {
	z, err := m.st.Zone(ctx, zone)
	return z, mapStoreErr(err)
}

// Zones returns all zones.
func (m *Master) Zones(ctx context.Context) ([]store.Zone, error) {
	zs, err := m.st.Zones(ctx)
	return zs, mapStoreErr(err)
}

// SetMasterDryRun switches the dry run of the whole master (operator). Every zone takes a new version, so the
// enforcers refuse a replayed frame with the old dry run; all streams are told.
func (m *Master) SetMasterDryRun(ctx context.Context, actor Actor, dry wire.DryRun) error {
	if err := actor.require(store.RoleOperator); err != nil {
		return err
	}
	b, err := json.Marshal(dry)
	if err != nil {
		return err
	}
	zs, err := m.st.Zones(ctx)
	if err != nil {
		return mapStoreErr(err)
	}
	ids := make([]string, 0, len(zs))
	for _, z := range zs {
		ids = append(ids, z.ID)
	}
	audit := m.auditBy(actor, "dry_run.master", "master",
		map[string]any{"enabled": dry.Enabled, "until_ms": dry.UntilMs})
	if err := m.st.SetStatesAndBump(ctx, map[string]string{stateDryMaster: string(b)}, ids, audit); err != nil {
		return mapStoreErr(err)
	}
	for _, id := range ids {
		m.notify(id)
	}
	return nil
}

// SetZoneDryRun switches the dry run of one zone (operator).
func (m *Master) SetZoneDryRun(ctx context.Context, actor Actor, zone string, dry wire.DryRun) error {
	if err := actor.require(store.RoleOperator); err != nil {
		return err
	}
	audit := m.auditBy(actor, "dry_run.zone", zone, map[string]any{"enabled": dry.Enabled, "until_ms": dry.UntilMs})
	if err := m.st.SetZoneDryRun(ctx, zone, dry, *audit); err != nil {
		return mapStoreErr(err)
	}
	m.notify(zone)
	return nil
}

// SetClientDryRun switches the dry run of one client or bouncer (operator). The zone takes a new version.
func (m *Master) SetClientDryRun(ctx context.Context, actor Actor, zone, id string, dry wire.DryRun) error {
	if err := actor.require(store.RoleOperator); err != nil {
		return err
	}
	audit := m.auditBy(actor, "dry_run.target", zone+"/"+id,
		map[string]any{"enabled": dry.Enabled, "until_ms": dry.UntilMs})
	if err := m.st.SetClientDryRun(ctx, zone, id, dry, *audit); err != nil {
		return mapStoreErr(err)
	}
	m.notify(zone)
	return nil
}

// MasterDryRun is the dry run of the master; none set means off.
func (m *Master) MasterDryRun(ctx context.Context) (wire.DryRun, error) {
	s, err := m.st.State(ctx, stateDryMaster)
	if err == store.ErrNotFound {
		return wire.DryRun{}, nil
	}
	if err != nil {
		return wire.DryRun{}, err
	}
	var d wire.DryRun
	if err := json.Unmarshal([]byte(s), &d); err != nil {
		return wire.DryRun{}, fmt.Errorf("state %s: %w", stateDryMaster, err)
	}
	return d, nil
}
