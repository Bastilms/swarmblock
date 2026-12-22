package master

import (
	"context"
	"net/netip"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Reasons a prefix is protected: the answer to "why must this prefix not be blocked in this zone".
const (
	ReasonBuiltin      = "builtin"
	ReasonAllowlist    = "allowlist"
	ReasonAdminNetwork = "admin_network"
	ReasonPeer         = "peer"
	ReasonOwnAddress   = "own_address"
	ReasonKnownService = "known_service"
	ReasonClient       = "client_address"
	ReasonManualAllow  = "manual_allow"
)

// shield is one source of protection with its reason.
type shield struct {
	reason string
	set    *netset.Set
}

// lists are the inputs of the protections of one zone. A candidate value can be checked before it is stored.
type lists struct {
	global      []netip.Prefix // allowlist "global"
	zone        []netip.Prefix // allowlist "zone:<id>"
	knownGlobal []netip.Prefix // adopted known-service entries of scope global: protect locally, sent to clients
	ownNew      []netip.Prefix // own addresses that protect new blocks
	ownAdj      []netip.Prefix // own addresses that protect existing blocks
	peers       []netip.Prefix // confirmed peer addresses: protect new and existing blocks
	peersNew    []netip.Prefix // all peer addresses: protect new blocks
	adminNw     []netip.Prefix
}

// listsOf copies the current inputs of a zone.
func (m *Master) listsOf(zone string) lists {
	m.allowMu.RLock()
	defer m.allowMu.RUnlock()
	return lists{
		global:      append([]netip.Prefix{}, m.allow[globalScope]...),
		zone:        append([]netip.Prefix{}, m.allow[allowKey(zone)]...),
		knownGlobal: m.known.adopted(globalScope),
		ownNew:      m.own.protectNew(),
		ownAdj:      m.own.protectAdjust(),
		peers:       m.peers,
		peersNew:    m.peersNew,
		adminNw:     m.adminNet,
	}
}

// shields lists the protections that apply to a zone, in the order of their reasons. Creation also protects the
// addresses last seen from the zone's active clients: a block that would be created now must not cover them.
// Existing blocks are adjusted only against confirmed addresses (ADR-0022).
func (m *Master) shields(ctx context.Context, zone string, creation bool) ([]shield, error) {
	return m.shieldsWith(ctx, zone, creation, m.listsOf(zone))
}

// shieldsWith is shields for the given inputs, so that a change can be checked before it is applied.
func (m *Master) shieldsWith(ctx context.Context, zone string, creation bool, in lists) ([]shield, error) {
	clients, err := m.st.Clients(ctx, zone)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	// Active allow decisions protect like the allowlist: the enforcer keeps them, so blocks are cut around them
	// and no block is created over them.
	allows, err := m.activeDecisions(ctx, zone, wire.Allow)
	if err != nil {
		return nil, err
	}
	allowed := make([]netip.Prefix, 0, len(allows))
	for _, d := range allows {
		allowed = append(allowed, d.Target)
	}
	var clientAddrs []netip.Prefix
	for _, c := range clients {
		if c.Status != store.StatusActive {
			continue
		}
		addrs := []string{c.ConfirmedAddr}
		if creation {
			addrs = append(addrs, c.LastAddr)
		}
		for _, s := range addrs {
			if a, err := netip.ParseAddr(s); err == nil {
				clientAddrs = append(clientAddrs, netset.Key(a))
			}
		}
	}
	own, peers := in.ownAdj, in.peers
	if creation {
		own, peers = in.ownNew, in.peersNew
	}
	return []shield{
		{ReasonBuiltin, m.builtin},
		{ReasonManualAllow, netset.New(allowed...)},
		{ReasonAllowlist, netset.New(append(append([]netip.Prefix{}, in.global...), in.zone...)...)},
		{ReasonAdminNetwork, netset.New(in.adminNw...)},
		{ReasonPeer, netset.New(peers...)},
		{ReasonOwnAddress, netset.New(own...)},
		{ReasonKnownService, netset.New(in.knownGlobal...)},
		{ReasonClient, netset.New(clientAddrs...)},
	}, nil
}

// Protection answers why p must not be blocked in zone. It returns the first reason whose set overlaps p, or
// ok false if nothing protects it. creation selects the rules for new blocks (see shields).
func (m *Master) Protection(ctx context.Context, zone string, p netip.Prefix, creation bool) (reason string, ok bool, err error) {
	sh, err := m.shields(ctx, zone, creation)
	if err != nil {
		return "", false, err
	}
	p = netset.Normalize(p)
	for _, s := range sh {
		if s.set.Overlaps(p) {
			return s.reason, true, nil
		}
	}
	return "", false, nil
}

// protectedSet is the union of all protections of a zone, for planning adjustments.
func (m *Master) protectedSet(ctx context.Context, zone string) (*netset.Set, error) {
	return m.protectedSetWith(ctx, zone, m.listsOf(zone))
}

// protectedSetWith is protectedSet for the given inputs.
func (m *Master) protectedSetWith(ctx context.Context, zone string, in lists) (*netset.Set, error) {
	sh, err := m.shieldsWith(ctx, zone, false, in)
	if err != nil {
		return nil, err
	}
	var all []netip.Prefix
	for _, s := range sh {
		all = append(all, s.set.Prefixes()...)
	}
	return netset.New(all...), nil
}

// allowlistHit reports whether addr is covered by the built-in set or by the global or zone allowlist. Signals
// about such addresses are discarded and count as false positives (signals.go).
func (m *Master) allowlistHit(zone string, addr netip.Addr) bool {
	in := m.listsOf(zone)
	if _, ok := m.builtin.Match(addr); ok {
		return true
	}
	for _, p := range append(in.global, in.zone...) {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
