package master

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Known services are lists of networks of CDNs, crawlers and root servers (ADR-0016). Each configured service is
// downloaded once a day. A first list and a large change wait as pending for an operator; a small change is
// adopted and audited. The 20 % rule compares with the last CONFIRMED list, so small automatic steps cannot add
// up. Adopted entries protect like an allowlist; those of scope "global" are also sent to clients.

const (
	scopeCommunity = "community"
	maxKnownName   = 48
	// largeChangePercent: a change of more than this share of the entries, or of the covered space of one
	// family, is large. shortcut: fixed at 20 %, make it configurable when an operator needs another value.
	largeChangePercent = 20
	// knownAlarmInterval is the least time between two failure alarms of one service.
	knownAlarmInterval = 24 * time.Hour
	// MaxListed is how many added and removed entries an audit event lists; the counts are always complete.
	MaxListed        = 50
	stateKnownPrefix = "known_service:"
)

// knownMinBits are the widest networks a known service may list: /8 for IPv4, /19 for IPv6.
var knownMinBits = map[bool]int{true: 8, false: 19}

// KnownService is the state of one configured known service, for the API.
type KnownService struct {
	Name          string
	Scope         string
	Entries       int
	AdoptedAtMs   int64
	LastSuccessMs int64
	LastError     string
	LastErrorMs   int64
	Pending       *PendingService
}

// PendingService is a downloaded list that waits for ConfirmKnownServices. Hash names it.
type PendingService struct {
	Hash       string
	FoundAtMs  int64
	Entries    int
	Added      []netip.Prefix
	Removed    []netip.Prefix
	IPv4Before uint64
	IPv4After  uint64
}

// knownRecord is the persisted state of one service: its lists and metadata, in one state value.
type knownRecord struct {
	Adopted       []string `json:"adopted,omitempty"`
	Confirmed     []string `json:"confirmed,omitempty"`
	AdoptedAtMs   int64    `json:"adopted_at_ms,omitempty"`
	Pending       []string `json:"pending,omitempty"`
	PendingAtMs   int64    `json:"pending_at_ms,omitempty"`
	LastSuccessMs int64    `json:"last_success_ms,omitempty"`
	LastError     string   `json:"last_error,omitempty"`
	LastErrorMs   int64    `json:"last_error_ms,omitempty"`
	LastAlarmMs   int64    `json:"last_alarm_ms,omitempty"`
}

// knownEntry is the in-memory state of one configured service. Its lists are parsed once.
type knownEntry struct {
	cfg           KnownServiceConfig
	adopted       []netip.Prefix // in force
	confirmed     []netip.Prefix // baseline of the 20 % rule
	pending       []netip.Prefix // waits for an operator
	adoptedAtMs   int64
	pendingAtMs   int64
	lastSuccessMs int64
	lastError     string
	lastErrorMs   int64
	lastAlarmMs   int64
}

// knownState is the state of all configured services, in config order. Guarded by allowMu.
type knownState struct {
	entries []*knownEntry
}

// adopted returns the adopted entries of the services of one scope, merged. Only scope "global" protects locally
// and goes to the clients; scope "community" feeds CommunityAllowlist alone.
func (k knownState) adopted(scope string) []netip.Prefix {
	var out []netip.Prefix
	for _, e := range k.entries {
		if e.cfg.Scope == scope {
			out = append(out, e.adopted...)
		}
	}
	return netset.Merge(out)
}

// CommunityAllowlist returns the adopted entries of the services of scope "community", merged. The peer package
// reads it for the community allowlist. These entries neither protect locally nor go to clients.
func (m *Master) CommunityAllowlist() []netip.Prefix {
	m.allowMu.RLock()
	defer m.allowMu.RUnlock()
	return m.known.adopted(scopeCommunity)
}

// entry returns the state of the named service, or nil.
func (k knownState) entry(name string) *knownEntry {
	for _, e := range k.entries {
		if e.cfg.Name == name {
			return e
		}
	}
	return nil
}

// with returns the state with the adopted list of one service replaced by nets (a candidate, not stored).
func (k knownState) with(name string, nets []netip.Prefix) knownState {
	out := knownState{entries: make([]*knownEntry, 0, len(k.entries))}
	for _, e := range k.entries {
		c := *e
		if e.cfg.Name == name {
			c.adopted = nets
		}
		out.entries = append(out.entries, &c)
	}
	return out
}

func (e *knownEntry) record() knownRecord {
	return knownRecord{
		Adopted: toStrings(e.adopted), Confirmed: toStrings(e.confirmed), AdoptedAtMs: e.adoptedAtMs,
		Pending: toStrings(e.pending), PendingAtMs: e.pendingAtMs, LastSuccessMs: e.lastSuccessMs,
		LastError: e.lastError, LastErrorMs: e.lastErrorMs, LastAlarmMs: e.lastAlarmMs,
	}
}

func entryFrom(cfg KnownServiceConfig, rec knownRecord) (*knownEntry, error) {
	e := &knownEntry{cfg: cfg, adoptedAtMs: rec.AdoptedAtMs, pendingAtMs: rec.PendingAtMs,
		lastSuccessMs: rec.LastSuccessMs, lastError: rec.LastError, lastErrorMs: rec.LastErrorMs,
		lastAlarmMs: rec.LastAlarmMs}
	var err error
	if e.adopted, err = parsePrefixes(rec.Adopted); err != nil {
		return nil, err
	}
	if e.confirmed, err = parsePrefixes(rec.Confirmed); err != nil {
		return nil, err
	}
	if e.pending, err = parsePrefixes(rec.Pending); err != nil {
		return nil, err
	}
	return e, nil
}

// loadKnown restores the state of the configured services at start. State of a service that is no longer
// configured is ignored, so a removed service leaves at the next start.
func (m *Master) loadKnown(ctx context.Context) error {
	var k knownState
	for _, cfg := range m.cfg.KnownServices {
		var rec knownRecord
		s, err := m.st.State(ctx, stateKnownPrefix+cfg.Name)
		switch {
		case errors.Is(err, store.ErrNotFound):
		case err != nil:
			return mapStoreErr(err)
		default:
			if err := json.Unmarshal([]byte(s), &rec); err != nil {
				return fmt.Errorf("known service %s: stored state: %w", cfg.Name, err)
			}
		}
		e, err := entryFrom(cfg, rec)
		if err != nil {
			return fmt.Errorf("known service %s: %w", cfg.Name, err)
		}
		k.entries = append(k.entries, e)
	}
	m.allowMu.Lock()
	m.known = k
	m.allowMu.Unlock()
	return nil
}

// parsePrefixes parses stored entries. Absent state stays nil: nil means "no list", an empty list is not one.
func parsePrefixes(ss []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range ss {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// KnownServices returns the state of the configured services, in config order.
func (m *Master) KnownServices() []KnownService {
	m.allowMu.RLock()
	defer m.allowMu.RUnlock()
	out := make([]KnownService, 0, len(m.known.entries))
	for _, e := range m.known.entries {
		ks := KnownService{
			Name: e.cfg.Name, Scope: e.cfg.Scope, Entries: len(e.adopted), AdoptedAtMs: e.adoptedAtMs,
			LastSuccessMs: e.lastSuccessMs, LastError: e.lastError, LastErrorMs: e.lastErrorMs,
		}
		if e.pending != nil {
			added, removed := diffPrefixes(e.adopted, e.pending)
			ks.Pending = &PendingService{
				Hash: hashEntries(toStrings(e.pending)), FoundAtMs: e.pendingAtMs, Entries: len(e.pending),
				Added: added, Removed: removed, // complete: the operator confirms a hash of all entries
				IPv4Before: ipv4Count(e.adopted), IPv4After: ipv4Count(e.pending),
			}
		}
		out = append(out, ks)
	}
	return out
}

func capList(ps []netip.Prefix) []netip.Prefix {
	if len(ps) > MaxListed {
		return ps[:MaxListed]
	}
	return ps
}

// ConfirmKnownServices makes the pending list of the named service the confirmed one and applies it (admin). The
// hash names the list the operator saw: if the pending list changed since, nothing changes and ErrConflict is
// returned.
func (m *Master) ConfirmKnownServices(ctx context.Context, actor Actor, name, hash string) error {
	if err := actor.require(store.RoleAdmin); err != nil {
		return err
	}
	m.decide.Lock()
	defer m.decide.Unlock()
	m.allowMu.RLock()
	e := m.known.entry(name)
	var cur knownEntry
	if e != nil {
		cur = *e
	}
	m.allowMu.RUnlock()
	switch {
	case e == nil:
		return fmt.Errorf("%w: known service %s", ErrNotFound, name)
	case cur.pending == nil:
		return fmt.Errorf("%w: no pending list", ErrConflict)
	case hashEntries(toStrings(cur.pending)) != hash:
		return fmt.Errorf("%w: the pending list changed since it was shown", ErrConflict)
	}
	refused, err := m.adoptKnown(ctx, e, cur.pending, "known_service.confirm", actor.Name, true)
	if err != nil {
		return err
	}
	if refused != "" {
		return fmt.Errorf("%w: %s", ErrInvalid, refused)
	}
	return nil
}

// refreshKnownJob downloads every configured service. It runs at start and then once a day.
func (m *Master) refreshKnownJob(ctx context.Context) error {
	var errs error
	for _, cfg := range m.cfg.KnownServices {
		if err := m.refreshKnown(ctx, cfg); err != nil {
			errs = errors.Join(errs, err)
		}
	}
	return errs
}

// refreshKnown downloads one service and decides on the list: unchanged, adopted (a small change against the last
// confirmed list), or pending (first list or large change). A failed download keeps the last state.
func (m *Master) refreshKnown(ctx context.Context, cfg KnownServiceConfig) error {
	nets, err := m.fetchKnown(ctx, cfg)
	if err != nil {
		m.met.knownFetches.Inc(cfg.Name, "failed")
		return m.failKnown(ctx, cfg.Name, err.Error())
	}
	m.met.knownFetches.Inc(cfg.Name, "ok")
	m.decide.Lock()
	defer m.decide.Unlock()
	m.allowMu.RLock()
	e := m.known.entry(cfg.Name)
	m.allowMu.RUnlock()
	if e == nil {
		return nil
	}
	now := m.Now()
	if slices.Equal(e.adopted, nets) {
		next := *e
		next.lastSuccessMs, next.lastError, next.lastErrorMs = now, "", 0
		next.pending, next.pendingAtMs = nil, 0
		return m.saveKnown(ctx, e, next, nil, nil)
	}
	if e.confirmed != nil && !largeChange(e.confirmed, nets) {
		// A newer small change replaces a pending list, adopted or refused alike.
		_, err := m.adoptKnown(ctx, e, nets, "known_service.adopt", "system", false)
		return err
	}
	// The first list or a large change waits for the operator.
	next := *e
	next.lastSuccessMs, next.lastError, next.lastErrorMs = now, "", 0
	next.pending, next.pendingAtMs = nets, now
	added, removed := diffPrefixes(e.adopted, nets)
	audit := m.audit("system", "alarm.known_service_pending", cfg.Name, map[string]any{
		"hash": hashEntries(toStrings(nets)), "entries": len(nets), "added_count": len(added),
		"removed_count": len(removed), "added": toStrings(capList(added)), "removed": toStrings(capList(removed)),
	})
	return m.saveKnown(ctx, e, next, nil, audit)
}

// adoptKnown applies a list of one service (caller holds decide). It refuses a list that would push the signed
// allowlist over its limit or split an admin-wide block into too many parts; the refusal is recorded and alarmed
// and returned as text, with nothing else changed. Otherwise the audit event, the new state and the version bumps
// of the zones are one transaction, then the blocks are adjusted.
func (m *Master) adoptKnown(ctx context.Context, e *knownEntry, nets []netip.Prefix, action, actor string,
	confirmed bool) (string, error) {
	now := m.Now()
	m.allowMu.RLock()
	cand := m.known.with(e.cfg.Name, nets)
	m.allowMu.RUnlock()
	var zones []string
	if e.cfg.Scope == globalScope {
		zs, err := m.st.Zones(ctx)
		if err != nil {
			return "", mapStoreErr(err)
		}
		for _, z := range zs {
			zones = append(zones, z.ID)
		}
		if reason, err := m.checkKnownLimits(ctx, zones, cand); err != nil {
			return "", err
		} else if reason != "" {
			next := *e
			next.pending = nil
			next.pendingAtMs = 0
			next.lastSuccessMs, next.lastError, next.lastErrorMs = now, reason, now
			audit := m.audit("system", "alarm.known_service_refused", e.cfg.Name, map[string]any{"reason": reason})
			return reason, m.saveKnown(ctx, e, next, nil, audit)
		}
	}
	added, removed := diffPrefixes(e.adopted, nets)
	next := *e
	next.adopted = nets
	next.adoptedAtMs = now
	next.lastSuccessMs, next.lastError, next.lastErrorMs = now, "", 0
	next.pending, next.pendingAtMs = nil, 0
	if confirmed {
		next.confirmed = nets
	}
	audit := m.audit(actor, action, e.cfg.Name, map[string]any{
		"scope": e.cfg.Scope, "entries": len(nets), "added_count": len(added), "removed_count": len(removed),
		"added": toStrings(capList(added)), "removed": toStrings(capList(removed)),
	})
	if err := m.saveKnown(ctx, e, next, zones, audit); err != nil {
		return "", err
	}
	// The caller holds the decide lock.
	_, err := m.runAdjustLocked(ctx, "", "known_services")
	return "", err
}

// checkKnownLimits returns the reason a candidate state is refused, or "". It checks every zone: the signed list
// may not grow past the wire limit, and no admin-wide block may be split too far.
func (m *Master) checkKnownLimits(ctx context.Context, zones []string, cand knownState) (string, error) {
	for _, z := range zones {
		cur := m.listsOf(z)
		next := cur
		next.knownGlobal = cand.adopted(globalScope)
		curLen, nextLen := len(signedAllowlist(cur)), len(signedAllowlist(next))
		if nextLen > wire.MaxAllowlist && nextLen > curLen {
			return fmt.Sprintf("the effective allowlist would exceed %d entries", wire.MaxAllowlist), nil
		}
		if err := m.checkFragmentation(ctx, z, next); err != nil {
			if errors.Is(err, ErrInvalid) {
				return "an admin_wide block would be split into too many parts", nil
			}
			return "", err
		}
	}
	return "", nil
}

// failKnown records a failed download and alarms at most once a day. The last adopted state stays in force.
func (m *Master) failKnown(ctx context.Context, name, reason string) error {
	m.decide.Lock()
	defer m.decide.Unlock()
	m.allowMu.RLock()
	e := m.known.entry(name)
	m.allowMu.RUnlock()
	if e == nil {
		return nil
	}
	now := m.Now()
	next := *e
	next.lastError, next.lastErrorMs = reason, now
	var audit *store.AuditEvent
	if e.lastAlarmMs == 0 || now-e.lastAlarmMs >= knownAlarmInterval.Milliseconds() {
		next.lastAlarmMs = now
		audit = m.audit("system", "alarm.known_service_failed", name, map[string]any{"reason": reason})
	}
	m.log.Error("known service list not updated; the last state stays", "service", name, "reason", reason)
	return m.saveKnown(ctx, e, next, nil, audit)
}

// saveKnown stores the state of one service, with an optional audit event and version bumps of zones, in one
// transaction, and then sets it in memory. The memory change follows the store change, under allowMu, so a stream
// that sees the new version also sees the new list.
func (m *Master) saveKnown(ctx context.Context, e *knownEntry, next knownEntry, zones []string,
	audit *store.AuditEvent) error {
	raw, err := json.Marshal(next.record())
	if err != nil {
		return err
	}
	m.allowMu.Lock()
	defer m.allowMu.Unlock()
	states := map[string]string{stateKnownPrefix + next.cfg.Name: string(raw)}
	if err := m.st.SetStatesAndBump(ctx, states, zones, audit); err != nil {
		return mapStoreErr(err)
	}
	*e = next
	for _, z := range zones {
		m.notify(z)
	}
	return nil
}

// largeChange reports whether moving from old to nets is large: more than 20 % of the entries, or of the covered
// address space of one family, is added or removed. An empty old list counts as large.
func largeChange(old, nets []netip.Prefix) bool {
	added, removed := diffPrefixes(old, nets)
	moved := append(added, removed...)
	if len(moved)*100 > largeChangePercent*len(old) {
		return true
	}
	for _, v4 := range []bool{true, false} {
		lhs := new(big.Int).Mul(coveredSpace(moved, v4), big.NewInt(100))
		rhs := new(big.Int).Mul(coveredSpace(old, v4), big.NewInt(largeChangePercent))
		if lhs.Cmp(rhs) > 0 {
			return true
		}
	}
	return false
}

// coveredSpace is the number of addresses of one family covered by ps.
func coveredSpace(ps []netip.Prefix, v4 bool) *big.Int {
	sum := new(big.Int)
	for _, p := range ps {
		if p.Addr().Is4() != v4 {
			continue
		}
		sum.Add(sum, new(big.Int).Lsh(big.NewInt(1), uint(p.Addr().BitLen()-p.Bits())))
	}
	return sum
}

// ipv4Count is the number of IPv4 addresses covered by ps.
func ipv4Count(ps []netip.Prefix) uint64 {
	return coveredSpace(ps, true).Uint64()
}

// diffPrefixes returns the entries of nets that are not in old, and of old that are not in nets, both sorted.
func diffPrefixes(old, nets []netip.Prefix) (added, removed []netip.Prefix) {
	oldSet := make(map[netip.Prefix]bool, len(old))
	for _, p := range old {
		oldSet[p] = true
	}
	newSet := make(map[netip.Prefix]bool, len(nets))
	for _, p := range nets {
		newSet[p] = true
		if !oldSet[p] {
			added = append(added, p)
		}
	}
	for _, p := range old {
		if !newSet[p] {
			removed = append(removed, p)
		}
	}
	slices.SortFunc(added, netset.Compare)
	slices.SortFunc(removed, netset.Compare)
	return added, removed
}

// hashEntries fingerprints a list of canonical entries. A confirmation names the pending list by it.
func hashEntries(entries []string) string {
	h := sha256.New()
	h.Write([]byte("swarmblock known service v1\n"))
	for _, e := range entries {
		h.Write([]byte(e))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// mergeKnown sorts, drops networks contained in another one and joins sibling halves into their parent. A parent
// is never wider than the narrowest permitted prefix of its family.
func mergeKnown(nets []netip.Prefix) []netip.Prefix {
	nets = slices.Clone(nets)
	slices.SortFunc(nets, netset.Compare)
	nets = slices.Compact(nets)
	var out []netip.Prefix
	for _, n := range nets {
		// Sorted and disjoint: a container of n is always the last kept network.
		if len(out) > 0 && out[len(out)-1].Contains(n.Addr()) && out[len(out)-1].Bits() <= n.Bits() {
			continue
		}
		out = append(out, n)
		for len(out) >= 2 {
			a, b := out[len(out)-2], out[len(out)-1]
			if a.Bits() != b.Bits() || a.Bits() == 0 {
				break
			}
			parent := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
			if parent.Bits() < knownMinBits[a.Addr().Is4()] || !parent.Contains(b.Addr()) {
				break
			}
			out = append(out[:len(out)-2], parent)
		}
	}
	return out
}
