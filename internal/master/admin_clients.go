package master

import (
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// Client returns one client or bouncer.
func (m *Master) Client(ctx context.Context, zone, id string) (store.Client, error) {
	c, err := m.st.Client(ctx, zone, id)
	return c, mapStoreErr(err)
}

// Clients returns the clients and bouncers of a zone.
func (m *Master) Clients(ctx context.Context, zone string) ([]store.Client, error) {
	cs, err := m.st.Clients(ctx, zone)
	return cs, mapStoreErr(err)
}

// ApproveClient activates a pending client (operator). The address last seen from the client is confirmed and
// protected. If expected is given, it must be that address; otherwise the approval is refused with ErrConflict and
// the client stays pending. Without a seen address nothing is confirmed. The trust, if given, replaces the stored
// trust; a client without trust gets the zone's trust.initial_trust (as the reference does). Status, confirmed address, trust and audit event are one transaction; the blocks are adjusted after it.
// If some blocks could not be adjusted, the error wraps ErrAdjustFailed and the result has the counts.
func (m *Master) ApproveClient(ctx context.Context, actor Actor, zone, id string, expected *netip.Addr,
	trust *float64) (AdjustResult, error) {
	if err := actor.require(store.RoleOperator); err != nil {
		return AdjustResult{}, err
	}
	z, err := m.zone(ctx, zone)
	if err != nil {
		return AdjustResult{}, err
	}
	if trust != nil && (math.IsNaN(*trust) || *trust <= 0 || *trust > z.policy.MaxTrust) {
		return AdjustResult{}, fmt.Errorf("%w: trust must be greater than 0 and at most max_trust", ErrInvalid)
	}
	m.decide.Lock()
	defer m.decide.Unlock()
	c, err := m.st.Client(ctx, zone, id)
	if err != nil {
		return AdjustResult{}, mapStoreErr(err)
	}
	if c.Status != store.StatusPending {
		return AdjustResult{}, fmt.Errorf("%w: client is %s", ErrConflict, c.Status)
	}
	if trust != nil && c.Kind != store.KindClient {
		return AdjustResult{}, fmt.Errorf("%w: trust can only be set for clients, not bouncers", ErrInvalid)
	}
	// A client without trust gets the initial trust of the zone, so its signals count from the first approval.
	if trust == nil && c.Kind == store.KindClient && c.Trust <= 0 {
		t := z.policy.Trust.InitialTrust
		trust = &t
	}
	seen := c.LastAddr
	if expected != nil && (seen == "" || seen != netset.NormalizeAddr(*expected).String()) {
		return AdjustResult{}, fmt.Errorf("%w: address seen is %q, not the expected one", ErrConflict, seen)
	}
	var confirmed *string
	if seen != "" {
		confirmed = &seen
	}
	active := store.StatusActive
	audit := m.auditBy(actor, "client.approve", zone+"/"+id, map[string]any{"address": seen})
	if err := m.st.UpdateClient(ctx, zone, id, store.ClientChange{Status: &active, Trust: trust,
		ConfirmedAddr: confirmed}, *audit); err != nil {
		return AdjustResult{}, mapStoreErr(err)
	}
	if trust != nil {
		m.setTrust(z, id, *trust)
	}
	m.notify(zone)
	return m.runAdjustLocked(ctx, zone, "client_approved")
}

// SuspendClient stops a client: its stream ends and it is refused until unsuspended (operator).
func (m *Master) SuspendClient(ctx context.Context, actor Actor, zone, id string) error {
	if err := actor.require(store.RoleOperator); err != nil {
		return err
	}
	m.decide.Lock()
	defer m.decide.Unlock()
	return m.changeClientStatus(ctx, actor, zone, id, store.StatusActive, store.StatusSuspended, "client.suspend")
}

// UnsuspendClient returns a suspended client to pending (operator). It needs a new approval: its last and its
// confirmed address are forgotten, its key and trust stay. Protection of the client ends with the suspension.
func (m *Master) UnsuspendClient(ctx context.Context, actor Actor, zone, id string) error {
	if err := actor.require(store.RoleOperator); err != nil {
		return err
	}
	m.decide.Lock()
	defer m.decide.Unlock()
	return m.changeClientStatus(ctx, actor, zone, id, store.StatusSuspended, store.StatusPending, "client.unsuspend")
}

// changeClientStatus moves a client from one status to another, with the audit event, in one transaction (caller
// holds decide). Leaving the status with the addresses forgotten is the unsuspend of a client.
func (m *Master) changeClientStatus(ctx context.Context, actor Actor, zone, id string, from, to store.ClientStatus,
	action string) error {
	c, err := m.st.Client(ctx, zone, id)
	if err != nil {
		return mapStoreErr(err)
	}
	if c.Status != from {
		return fmt.Errorf("%w: client is %s", ErrConflict, c.Status)
	}
	ch := store.ClientChange{Status: &to, ForgetAddrs: to == store.StatusPending}
	if err := m.st.UpdateClient(ctx, zone, id, ch, *m.auditBy(actor, action, zone+"/"+id, nil)); err != nil {
		return mapStoreErr(err)
	}
	if to == store.StatusSuspended || to == store.StatusPending {
		if err := m.dropClientState(ctx, zone, id); err != nil {
			return err
		}
	}
	m.notify(zone)
	return nil
}

// RemoveClient deletes a client. Its key and certificate are revoked first, in the same transaction as the
// removal (ADR-0023); its streams end because the next authentication fails.
func (m *Master) RemoveClient(ctx context.Context, actor Actor, zone, id string) error {
	if err := actor.require(store.RoleOperator); err != nil {
		return err
	}
	m.decide.Lock()
	defer m.decide.Unlock()
	c, err := m.st.Client(ctx, zone, id)
	if err != nil {
		return mapStoreErr(err)
	}
	keyID, err := hex.DecodeString(c.KeyID)
	if err != nil {
		return fmt.Errorf("client %s key id: %w", id, err)
	}
	now := m.Now()
	revoke := []store.Revocation{{Kind: store.RevokeKeyID, Value: keyID, Reason: "client removed", RevokedAtMs: now}}
	if len(c.CertSerial) > 0 {
		revoke = append(revoke, store.Revocation{Kind: store.RevokeCertSerial, Value: c.CertSerial,
			Reason: "client removed", RevokedAtMs: now})
	}
	audit := m.auditBy(actor, "client.remove", zone+"/"+id, nil)
	if err := m.st.RemoveClient(ctx, zone, id, revoke, *audit); err != nil {
		return mapStoreErr(err)
	}
	m.mu.Lock()
	delete(m.lastSeen, zone+"/"+id)
	m.mu.Unlock()
	if err := m.dropClientState(ctx, zone, id); err != nil {
		return fmt.Errorf("client %s removed, zone state not dropped: %w", id, err)
	}
	if err := m.dropClientSeries(ctx, zone, id); err != nil {
		return fmt.Errorf("client %s removed, statistics not dropped: %w", id, err)
	}
	if err := m.forgetTrust(ctx, zone, id); err != nil {
		return fmt.Errorf("client %s removed, trust not dropped: %w", id, err)
	}
	m.notify(zone)
	return nil
}

// forgetTrust drops the trust of a removed client from the ledger, so that an enrollment with the same key starts
// with the initial trust. Suspension keeps the trust (see dropClientState).
func (m *Master) forgetTrust(ctx context.Context, zone, id string) error {
	z, err := m.zone(ctx, zone)
	if err != nil {
		return err
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	z.ledger.Forget(id)
	return nil
}

// dropClientState forgets what the master keeps in memory about a client that is removed or no longer active: its
// report, its signal IDs, its reporters and its pending trust write-back.
func (m *Master) dropClientState(ctx context.Context, zone, id string) error {
	m.forgetReport(zone, id)
	z, err := m.zone(ctx, zone)
	if err != nil {
		return err
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	delete(z.seeded, id)
	delete(z.dirty, id)
	delete(z.seen, id)
	for key, rs := range z.reporters {
		delete(rs, id)
		if len(rs) == 0 {
			delete(z.reporters, key)
		}
	}
	return nil
}

// ConfirmClientAddress confirms the address a client was last seen at (operator). The address must be the one
// the master holds now; otherwise nothing changes (ADR-0022). The confirmed address protects existing blocks.
// The blocks are adjusted after the change; see ApproveClient for ErrAdjustFailed.
func (m *Master) ConfirmClientAddress(ctx context.Context, actor Actor, zone, id string, addr netip.Addr) (AdjustResult, error) {
	if err := actor.require(store.RoleOperator); err != nil {
		return AdjustResult{}, err
	}
	m.decide.Lock()
	defer m.decide.Unlock()
	c, err := m.st.Client(ctx, zone, id)
	if err != nil {
		return AdjustResult{}, mapStoreErr(err)
	}
	if c.Status != store.StatusActive {
		return AdjustResult{}, fmt.Errorf("%w: client is %s", ErrConflict, c.Status)
	}
	want := netset.NormalizeAddr(addr).String()
	if c.LastAddr != want {
		return AdjustResult{}, fmt.Errorf("%w: address seen is %q, not %q", ErrConflict, c.LastAddr, want)
	}
	audit := m.auditBy(actor, "client.address_confirmed", zone+"/"+id, map[string]any{"address": want})
	if err := m.st.UpdateClient(ctx, zone, id, store.ClientChange{ConfirmedAddr: &want}, *audit); err != nil {
		return AdjustResult{}, mapStoreErr(err)
	}
	return m.runAdjustLocked(ctx, zone, "client_address_confirmed")
}

// setTrust keeps the in-memory ledger of a zone in step with the stored trust.
func (m *Master) setTrust(z *zoneRT, id string, trust float64) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.ledger.SetTrust(id, trust, m.Now()/1000)
	delete(z.dirty, id)
}
