package enforce

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
	"git.ar21.de/sebleh/swarmblock/internal/list"
	"git.ar21.de/sebleh/swarmblock/internal/liststore"
	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Names of the counters, as shown by the status command and sent with the heartbeat.
var counterNames = []string{
	"immediate_blocked", "immediate_rejected_invalid", "immediate_rejected_protected", "immediate_rejected_limit",
	"would_block_total", "would_block_current", "would_reject_total", "cut_entries", "rejected_entries",
	"rejected_wide_blocks", "evicted_set_entries", "set_entries", "forwards_accepted", "forwards_rejected",
	"discarded_entries", "receiver_evicted", "sync_errors", "peers_rejected",
}

// Kinds of cases that are not produced by the list (see list.CaseCut and the other list kinds).
const (
	caseImmediateProtected = "immediate_rejected_protected"
	caseImmediateLimit     = "immediate_rejected_limit"
	caseWouldBlock         = "would_block"
)

const (
	resyncInterval  = 30 * time.Second // the backend is synced at least this often
	caseCapacity    = 20               // cases kept for the status
	maxExtra        = 8                // master addresses reported by the daemon
	extraInterval   = time.Minute      // least time between two changes of the extra set
	maxControlBytes = 16 << 10         // a control frame is small
)

// Config is the enforcer configuration the core needs. Durations are zero to disable where that is allowed.
type Config struct {
	Zone, ClientID     string
	Allowlist          []netip.Prefix // local allowlist
	LocalDryRun        bool
	DryRunMax          time.Duration // 0: no limit
	DryRunAlarmEvery   time.Duration
	MasterSilence      time.Duration // without a valid master message the master counts as unreachable
	MaxSetEntries      int           // size of the backend set
	MaxParts           int           // sub-prefix budget when cutting
	MaxWideBlocks      int
	ImmediateMaxTTL    time.Duration
	ImmediateRate      int // new immediate blocks per ImmediatePeriod
	ImmediatePeriod    time.Duration
	ImmediateMaxActive int
	Masters            []netip.Addr // configured master_endpoints: never refused as extra protected
	StateFile          string       // empty: nothing persisted (tests)
}

// cand is a block of the last valid list (or a local block) with its expiry.
type cand struct {
	net       netip.Prefix
	expiresMs int64
	score     float64
}

type caseKey struct {
	kind string
	net  netip.Prefix
	id   string
}

type dryState struct {
	raw, latched   bool
	since          time.Time
	lastAlarm      time.Time
	controlExpired bool
	sources        []wire.DrySource
}

// Core checks the signed messages and computes the block set. It is not safe for concurrent use; the caller
// serialises calls.
type Core struct {
	cfg     Config
	backend Backend
	keys    sign.KeySet
	recv    *list.Receiver
	ctl     *list.Control
	now     func() time.Time

	derived   []netip.Prefix // never-block hosts of the system
	extra     []netip.Prefix // master addresses reported by the daemon
	extraAt   time.Time      // when extra last changed (rate limit)
	protected *netset.Set    // built-in, local allowlist, derived, extra

	local    map[netip.Prefix]int64 // local immediate blocks: expiry in Unix ms
	rate     []time.Time
	counters map[string]int64
	cases    []wire.EnforcerCase
	dry      dryState

	lastValid      []cand // blocks of the last valid list, each with its own expiry (ADR-0025)
	fallback       bool
	bootRestored   bool
	lastMaster     time.Time
	applied        []Entry // what the backend holds, nil if unknown
	lastSync       time.Time
	wouldSeen      map[netip.Prefix]bool
	reconcileCases map[caseKey]bool

	// persistence (state.go)
	store        *liststore.Store // nil: nothing persisted
	masterDry    *bool
	ctlVersion   uint64
	dirtyFloor   bool // version, control or master dry run changed: written at once
	dirtyEntries bool
}

// NewCore returns a core for one zone that trusts key. derived is the never-block set of the system.
func NewCore(cfg Config, backend Backend, key *sign.PublicKey, derived []netip.Prefix) *Core {
	c := &Core{
		cfg:            cfg,
		backend:        backend,
		keys:           sign.KeySet{key.KeyID(): key},
		recv:           list.NewReceiver(cfg.Zone, cfg.MaxSetEntries),
		ctl:            list.NewControl(cfg.Zone, cfg.ClientID),
		now:            time.Now,
		local:          map[netip.Prefix]int64{},
		counters:       map[string]int64{},
		wouldSeen:      map[netip.Prefix]bool{},
		reconcileCases: map[caseKey]bool{},
		derived:        derived,
	}
	if cfg.StateFile != "" {
		c.store = liststore.New(cfg.StateFile, cfg.MaxSetEntries)
	}
	for _, n := range counterNames {
		c.counters[n] = 0
	}
	c.rebuildProtected()
	return c
}

func (c *Core) rebuildProtected() {
	ps := append(netset.Builtin().Prefixes(), c.cfg.Allowlist...)
	ps = append(ps, c.derived...)
	ps = append(ps, c.extra...)
	c.protected = netset.New(ps...)
}

// protectedWith is the never-block set plus the master allowlist, and with withAllow the active allow decisions.
func (c *Core) protectedWith(nowMs int64, withAllow bool) *netset.Set {
	st := c.recv.Export(nowMs)
	ps := append(slices.Clone(c.protected.Prefixes()), st.Allowlist...)
	if withAllow {
		ps = append(ps, st.Allow...)
	}
	return netset.New(ps...)
}

// SetDerived replaces the never-block hosts of the system. A change reconciles at once.
func (c *Core) SetDerived(ctx context.Context, nets []netip.Prefix) {
	nets = sortUnique(nets)
	if slices.Equal(nets, c.derived) {
		return
	}
	c.derived = nets
	c.rebuildProtected()
	c.reconcile(ctx, c.now())
}

// Handle answers one request.
func (c *Core) Handle(ctx context.Context, req ipc.Request) ipc.Response {
	t := c.now()
	switch req.Kind {
	case ipc.KindForward:
		return c.forward(ctx, req, t)
	case ipc.KindImmediate:
		if req.Immediate == nil {
			return ipc.Response{Outcome: ipc.RejectedInvalid, Detail: "missing immediate block"}
		}
		return c.immediate(ctx, *req.Immediate, t)
	case ipc.KindExtraProtected:
		return c.setExtra(ctx, req.Addrs, t)
	case ipc.KindStatus:
		st := c.Status(t)
		return ipc.Response{Outcome: ipc.Applied, Detail: "status", Status: &st}
	}
	return ipc.Response{Outcome: ipc.RejectedInvalid, Detail: "unknown request kind"}
}

// Tick reconciles periodically: expiry, resync, the dry-run alarm.
func (c *Core) Tick(ctx context.Context) {
	t := c.now()
	c.reconcile(ctx, t)
	if c.dry.raw && !c.dry.latched && (c.dry.lastAlarm.IsZero() || t.Sub(c.dry.lastAlarm) >= c.cfg.DryRunAlarmEvery) {
		c.dry.lastAlarm = t
		slog.Warn("ALARM: dry-run still active", "would_block_current", c.counters["would_block_current"],
			"would_block_total", c.counters["would_block_total"])
	}
}

var (
	errKindMismatch = errors.New("snapshot or delta does not match from_version")
	errOtherTarget  = errors.New("control frame for another target")
)

func (c *Core) forward(ctx context.Context, req ipc.Request, t time.Time) ipc.Response {
	if req.Signed == nil {
		return ipc.Response{Outcome: ipc.RejectedInvalid, Detail: "missing signed message"}
	}
	nowMs := t.UnixMilli()
	before := c.recv.Version()
	var err error
	switch req.Message {
	case ipc.MsgSnapshot, ipc.MsgDelta:
		var l wire.List
		if err = c.keys.Verify(sign.ContextList, *req.Signed, wire.MaxListBytes, &l); err == nil {
			if (req.Message == ipc.MsgSnapshot) != (l.From == 0) {
				err = errKindMismatch
			} else {
				err = c.recv.Apply(l, nowMs)
			}
		}
	case ipc.MsgControl:
		var f wire.Control
		if err = c.keys.Verify(sign.ContextControl, *req.Signed, maxControlBytes, &f); err == nil {
			switch {
			case f.Target != c.cfg.ClientID:
				err = fmt.Errorf("%w: control frame made for %q", errOtherTarget, f.Target)
			case f.Version < c.ctlVersion:
				err = fmt.Errorf("%w: control %d < %d", list.ErrRollback, f.Version, c.ctlVersion)
			case c.ctl.Stale(f):
				// A replay has no effect: no counter, no master contact.
				return ipc.Response{Outcome: ipc.Applied, Detail: "control frame not newer: ignored"}
			default:
				if err = c.ctl.ApplyControl(f, nowMs, t); err == nil {
					c.ctlVersion = f.Version
					c.dirtyFloor = true
				}
			}
		}
	default:
		return ipc.Response{Outcome: ipc.RejectedInvalid, Detail: "unknown message kind"}
	}
	if err != nil {
		c.counters["forwards_rejected"]++
		slog.Warn("signed message rejected", "kind", req.Message, "err", err)
		return ipc.Response{Outcome: outcomeOf(err), Detail: err.Error()}
	}
	c.counters["forwards_accepted"]++
	if c.recv.Version() != before {
		c.dirtyFloor = true
	}
	c.lastMaster = t
	c.bootRestored = false
	c.reconcile(ctx, t)
	if err := c.persistIfDue(t); err != nil {
		return ipc.Response{Outcome: ipc.Error, Detail: "accepted but not persisted: " + err.Error()}
	}
	return ipc.Response{Outcome: ipc.Applied, Detail: "accepted"}
}

func outcomeOf(err error) string {
	switch {
	case errors.Is(err, sign.ErrSignature), errors.Is(err, sign.ErrUnknownKey):
		return ipc.RejectedSignature
	case errors.Is(err, list.ErrNeedSnap):
		return ipc.NeedSnapshot
	default:
		return ipc.RejectedInvalid
	}
}

func (c *Core) immediate(ctx context.Context, req ipc.Immediate, t time.Time) ipc.Response {
	nowMs := t.UnixMilli()
	dry := c.dry.raw && !c.dry.latched
	reject := func(counter, outcome, msg string) ipc.Response {
		c.counters[counter]++
		if dry {
			c.counters["would_reject_total"]++
			slog.Info("dry-run: would reject (local immediate block)", "detail", msg)
		}
		return ipc.Response{Outcome: outcome, Detail: msg}
	}
	const invalid = "immediate_rejected_invalid"
	if !req.IP.IsValid() {
		return reject(invalid, ipc.RejectedInvalid, "address missing")
	}
	if !validScenario(req.Scenario) {
		return reject(invalid, ipc.RejectedInvalid, "invalid scenario name")
	}
	ip := req.IP.Unmap()
	var net netip.Prefix
	switch req.Scope {
	case ipc.ScopeAddress:
		net = netip.PrefixFrom(ip, ip.BitLen())
	case ipc.ScopeSlash64:
		if !ip.Is6() {
			return reject(invalid, ipc.RejectedInvalid, "invalid scope for address family")
		}
		net = netip.PrefixFrom(ip, 64).Masked()
	default:
		return reject(invalid, ipc.RejectedInvalid, "invalid scope")
	}
	if _, err := netset.Check(net, false); err != nil {
		return reject(invalid, ipc.RejectedTooWide, err.Error())
	}
	if req.TTLSecs == 0 {
		return reject(invalid, ipc.RejectedInvalid, "ttl_secs must be > 0")
	}
	if c.protectedWith(nowMs, true).Overlaps(net) {
		c.pushCase(caseImmediateProtected, net, "", nowMs)
		return reject("immediate_rejected_protected", ipc.RejectedProtected, fmt.Sprintf("%s is protected", net))
	}
	if dry {
		c.counters["would_block_total"]++
		c.pushCase(caseWouldBlock, net, "", nowMs)
		slog.Info("dry-run: would block (local immediate block)", "net", net, "scenario", req.Scenario)
		return ipc.Response{Outcome: ipc.WouldBlock, Detail: "would block " + net.String()}
	}
	ttl := min(time.Duration(req.TTLSecs)*time.Second, c.cfg.ImmediateMaxTTL)
	expires := nowMs + ttl.Milliseconds()
	for n, exp := range c.local {
		if exp <= nowMs {
			delete(c.local, n)
		}
	}
	if exp, ok := c.local[net]; ok && exp >= expires {
		return ipc.Response{Outcome: ipc.AlreadyBlocked, Detail: net.String() + " already blocked"}
	}
	_, refresh := c.local[net]
	if !refresh && len(c.local) >= c.cfg.ImmediateMaxActive {
		c.pushCase(caseImmediateLimit, net, "", nowMs)
		return reject("immediate_rejected_limit", ipc.RejectedLimit, "too many active local blocks")
	}
	kept := c.rate[:0]
	for _, at := range c.rate {
		if t.Sub(at) < c.cfg.ImmediatePeriod {
			kept = append(kept, at)
		}
	}
	c.rate = kept
	if len(c.rate) >= c.cfg.ImmediateRate {
		c.pushCase(caseImmediateLimit, net, "", nowMs)
		return reject("immediate_rejected_limit", ipc.RejectedLimit, "rate limit for local blocks reached")
	}
	if err := c.backend.AddTemporary(ctx, net, ttl); err != nil {
		slog.Error("local immediate block failed", "net", net, "err", err)
		return ipc.Response{Outcome: ipc.Error, Detail: "backend error"}
	}
	c.rate = append(c.rate, t)
	c.local[net] = expires
	c.applied = nil
	c.counters["immediate_blocked"]++
	slog.Info("local immediate block", "net", net, "ttl", ttl, "scenario", req.Scenario)
	return ipc.Response{Outcome: ipc.Blocked, Detail: "blocked " + net.String()}
}

// setExtra replaces the extra protected addresses the daemon reports (the master's). The daemon is not trusted:
// an address inside a block of the current or last valid list, or of a local block, is refused, unless it is a
// configured master endpoint. Changes are rate limited.
func (c *Core) setExtra(ctx context.Context, addrs []netip.Addr, t time.Time) ipc.Response {
	if len(addrs) > maxExtra {
		return ipc.Response{Outcome: ipc.RejectedLimit, Detail: fmt.Sprintf("more than %d extra protected addresses", maxExtra)}
	}
	nets := make([]netip.Prefix, 0, len(addrs))
	for _, a := range addrs {
		if !a.IsValid() || a.IsUnspecified() {
			return ipc.Response{Outcome: ipc.RejectedInvalid, Detail: "extra protected entry is not a host address"}
		}
		a = a.Unmap()
		nets = append(nets, netip.PrefixFrom(a, a.BitLen()))
	}
	nets = sortUnique(nets)
	if slices.Equal(nets, c.extra) {
		return ipc.Response{Outcome: ipc.Applied, Detail: "extra protected unchanged"}
	}
	if !c.extraAt.IsZero() && t.Sub(c.extraAt) < extraInterval {
		return ipc.Response{Outcome: ipc.RejectedLimit, Detail: "extra protected changes are rate limited"}
	}
	nowMs := t.UnixMilli()
	for _, n := range nets {
		if slices.Contains(c.cfg.Masters, n.Addr()) {
			continue
		}
		if b, ok := c.blockCovering(n.Addr(), nowMs); ok {
			slog.Error("ALARM: extra protected address refused: it lies inside an active block",
				"addr", n.Addr(), "block", b)
			return ipc.Response{Outcome: ipc.RejectedProtected, Detail: fmt.Sprintf("%s is inside block %s", n.Addr(), b)}
		}
	}
	// Every change is logged: the set exempts addresses from blocking.
	slog.Info("extra protected addresses changed (master addresses reported by the daemon)", "total", len(nets))
	c.extra = nets
	c.extraAt = t
	c.rebuildProtected()
	c.reconcile(ctx, t)
	return ipc.Response{Outcome: ipc.Applied, Detail: fmt.Sprintf("%d extra protected addresses", len(nets))}
}

// blockCovering returns a block of the last valid list or a local block, unexpired at nowMs, that contains a.
func (c *Core) blockCovering(a netip.Addr, nowMs int64) (netip.Prefix, bool) {
	for _, cd := range c.lastValid {
		if cd.expiresMs > nowMs && cd.net.Contains(a) {
			return cd.net, true
		}
	}
	for n, exp := range c.local {
		if exp > nowMs && n.Contains(a) {
			return n, true
		}
	}
	return netip.Prefix{}, false
}

// Status is the answer to a status request at time t.
func (c *Core) Status(t time.Time) ipc.Status {
	nowMs := t.UnixMilli()
	state := c.recv.Status(nowMs)
	counters := make(map[string]int64, len(counterNames))
	for _, n := range counterNames {
		counters[n] = c.counters[n]
	}
	counters["discarded_entries"] = int64(c.recv.Discarded)
	counters["receiver_evicted"] = int64(c.recv.Evicted)
	sources := slices.Clone(c.dry.sources)
	extra := make([]string, 0, len(c.extra))
	for _, p := range c.extra {
		extra = append(extra, p.Addr().String())
	}
	return ipc.Status{
		EnforcerReport: wire.EnforcerReport{
			TimeMs:      nowMs,
			Backend:     c.backend.Name(),
			DryRun:      c.dry.raw && !c.dry.latched && !(c.fallback && c.bootRestored),
			DrySources:  sources,
			ListVersion: c.recv.Version(),
			ListExpired: state == list.Expired,
			Fallback:    c.fallback,
			Counters:    counters,
			Cases:       slices.Clone(c.cases),
		},
		ControlExpired:   c.dry.controlExpired,
		MaxReached:       c.dry.latched,
		ListState:        listStateName(state),
		MasterReachable:  c.masterReachable(t),
		LocalEntries:     len(c.local),
		ProtectedEntries: c.protected.Len(),
		Extra:            extra,
	}
}

func listStateName(s list.ListState) string {
	switch s {
	case list.Valid:
		return "valid"
	case list.Expired:
		return "expired"
	default:
		return "empty"
	}
}

func (c *Core) masterReachable(t time.Time) bool {
	return !c.lastMaster.IsZero() && t.Sub(c.lastMaster) < c.cfg.MasterSilence
}

func (c *Core) updateDryRun(t time.Time) {
	st := c.ctl.Effective(list.LocalDryRun{Enabled: c.cfg.LocalDryRun}, t, c.masterReachable(t))
	c.dry.sources = st.Sources
	c.dry.controlExpired = st.ControlExpired
	// The master's dry run is kept with the entries; without a control frame it is unknown and stays as it was.
	if !slices.Contains(st.Sources, wire.DryAwaitingControl) {
		master := slices.ContainsFunc(st.Sources, func(s wire.DrySource) bool {
			return s == wire.DryMaster || s == wire.DryZone || s == wire.DryTarget
		})
		if c.masterDry == nil || *c.masterDry != master {
			c.masterDry = &master
			c.dirtyFloor = true
		}
	}
	raw := st.Active
	switch {
	case raw && !c.dry.raw:
		c.dry.since, c.dry.latched, c.dry.lastAlarm, c.applied = t, false, t, nil
		slog.Warn("dry-run entered; no new blocks will be set", "sources", st.Sources)
	case !raw && c.dry.raw:
		c.dry.since, c.dry.latched, c.applied = time.Time{}, false, nil
		slog.Warn("dry-run left; initial reconciliation with the signed blocklist")
	}
	c.dry.raw = raw
	if raw && !c.dry.latched && c.cfg.DryRunMax > 0 && !c.dry.since.IsZero() && t.Sub(c.dry.since) >= c.cfg.DryRunMax {
		c.dry.latched, c.applied = true, nil
		slog.Error("ALARM: dry-run ended by the configured maximum duration", "max", c.cfg.DryRunMax)
	}
	if c.dry.controlExpired {
		slog.Error("ALARM: signed dry-run control information expired and the master is unreachable; staying in the last valid state")
	}
}

// reconcile computes the target set from the list, the last valid list and the local blocks, and applies it.
func (c *Core) reconcile(ctx context.Context, t time.Time) {
	nowMs := t.UnixMilli()
	c.updateDryRun(t)
	listValid := c.recv.Status(nowMs) == list.Valid
	// No valid list in force: the blocks of the last valid list stay until their own expiry (ADR-0025).
	fallback := !listValid && slices.ContainsFunc(c.lastValid, func(cd cand) bool { return cd.expiresMs > nowMs })
	if fallback != c.fallback {
		c.fallback = fallback
		switch {
		case fallback:
			slog.Error("ALARM: no valid blocklist (valid_until passed or none received since the start); enforcing the blocks of the last valid list until their own expiry")
		case listValid:
			slog.Info("valid blocklist received; fallback ended")
		}
	}
	dry := c.dry.raw && !c.dry.latched && !(fallback && c.bootRestored)
	current := map[caseKey]bool{}
	var cands []cand
	switch {
	case listValid:
		d := c.recv.DesiredBlocks(nowMs, c.protected, list.Limits{
			MaxParts: c.cfg.MaxParts, MaxWide: c.cfg.MaxWideBlocks, MaxBlocks: c.cfg.MaxSetEntries,
		})
		var cut, rejected, wide int64
		for _, cs := range d.Cases {
			current[caseKey{cs.Kind, cs.Target, cs.DecisionID}] = true
			switch cs.Kind {
			case list.CaseCut:
				cut++
			case list.CaseRejectedPart:
				rejected++
			case list.CaseRejectedWide:
				wide++
			}
		}
		c.counters["cut_entries"], c.counters["rejected_entries"], c.counters["rejected_wide_blocks"] = cut, rejected, wide
		c.counters["evicted_set_entries"] = int64(d.Evicted)
		if rejected+wide > 0 {
			slog.Warn("entries rejected", "part_budget", rejected, "wide_limit", wide, "dry_run", dry)
		}
		for _, b := range d.Blocks {
			cands = append(cands, cand{net: b.Net, expiresMs: b.ExpiresMs, score: b.Score})
		}
		if !slices.Equal(cands, c.lastValid) {
			c.lastValid = cands
			c.dirtyEntries = true
		}
	case fallback:
		// A clock behind the last write (no NTP after a boot) cannot judge the expiry times: the backend keeps
		// its entries until the clock has caught up. Only what the protected set covers leaves.
		if nowMs < c.storedAtMs() {
			slog.Warn("the clock is behind the last write of the blocklist state; holding the entries until it has caught up")
			if err := c.persistIfDue(t); err != nil {
				slog.Error("cannot persist the blocklist state", "err", err)
			}
			c.holdCut(ctx, c.protectedWith(nowMs, false), t)
			return
		}
		var live []cand
		for _, cd := range c.lastValid {
			if cd.expiresMs > nowMs {
				live = append(live, cd)
			}
		}
		cands = c.cutAround(live, c.protectedWith(nowMs, false))
	}
	if err := c.persistIfDue(t); err != nil {
		slog.Error("cannot persist the blocklist state", "err", err)
	}
	c.recordCases(current, nowMs)

	shield := c.protectedWith(nowMs, listValid)
	for n, exp := range c.local {
		if exp <= nowMs || shield.Overlaps(n) {
			delete(c.local, n)
		}
	}
	for n, exp := range c.local {
		cands = append(cands, cand{net: n, expiresMs: exp, score: math.MaxFloat64})
	}
	merged := map[netip.Prefix]cand{}
	for _, cd := range cands {
		m, ok := merged[cd.net]
		if !ok {
			merged[cd.net] = cd
			continue
		}
		m.expiresMs = max(m.expiresMs, cd.expiresMs)
		m.score = max(m.score, cd.score)
		merged[cd.net] = m
	}
	all := make([]cand, 0, len(merged))
	for _, cd := range merged {
		all = append(all, cd)
	}
	if excess := len(all) - c.cfg.MaxSetEntries; excess > 0 {
		slices.SortFunc(all, func(a, b cand) int {
			return cmp.Or(cmp.Compare(a.score, b.score), cmp.Compare(a.expiresMs, b.expiresMs), netset.Compare(a.net, b.net))
		})
		all = all[excess:]
		c.counters["evicted_set_entries"] += int64(excess)
		slog.Error("ALARM: set limit reached, entries evicted", "evicted", excess)
	}
	slices.SortFunc(all, func(a, b cand) int { return netset.Compare(a.net, b.net) })
	target := make([]Entry, 0, len(all))
	for _, cd := range all {
		target = append(target, Entry{Net: cd.net, ExpiresMs: cd.expiresMs})
	}
	if dry {
		c.reconcileDry(ctx, target, t)
		return
	}
	c.wouldSeen = map[netip.Prefix]bool{}
	c.counters["would_block_current"] = 0
	c.apply(ctx, target, false, t)
}

// cutAround cuts every block around the shield: the parts keep the expiry of their block. A block that would
// need more parts than the budget is rejected, as in the list path.
func (c *Core) cutAround(blocks []cand, shield *netset.Set) []cand {
	var out []cand
	for _, cd := range blocks {
		parts, err := shield.Cut(cd.net, c.cfg.MaxParts)
		if err != nil {
			c.counters["rejected_entries"]++
			slog.Warn("entry rejected: cutting around the protected addresses exceeds the part budget", "net", cd.net)
			continue
		}
		for _, p := range parts {
			out = append(out, cand{net: p, expiresMs: cd.expiresMs, score: cd.score})
		}
	}
	return out
}

// holdCut keeps the entries of the backend while the clock is behind: what the shield covers is cut out of
// them, nothing else changes.
func (c *Core) holdCut(ctx context.Context, shield *netset.Set, t time.Time) {
	cur, err := c.backend.List(ctx)
	if err != nil {
		c.counters["sync_errors"]++
		slog.Error("backend list failed", "err", err)
		return
	}
	cands := make([]cand, 0, len(cur))
	for _, e := range cur {
		cands = append(cands, cand{net: e.Net, expiresMs: e.ExpiresMs})
	}
	var target []Entry
	for _, cd := range c.cutAround(cands, shield) {
		exp := cd.expiresMs
		if exp == 0 {
			exp = t.UnixMilli() + 60_000 // unknown expiry of the backend: as in the dry-run path
		}
		target = append(target, Entry{Net: cd.net, ExpiresMs: exp})
	}
	slices.SortFunc(target, func(a, b Entry) int { return netset.Compare(a.Net, b.Net) })
	c.apply(ctx, target, false, t)
}

// recordCases adds the cases that were not part of the previous reconciliation, so a long-standing cut appears once.
func (c *Core) recordCases(current map[caseKey]bool, nowMs int64) {
	for k := range current {
		if !c.reconcileCases[k] {
			c.pushCase(k.kind, k.net, k.id, nowMs)
		}
	}
	c.reconcileCases = current
}

func (c *Core) pushCase(kind string, net netip.Prefix, id string, nowMs int64) {
	if len(c.cases) == caseCapacity {
		c.cases = c.cases[1:]
	}
	c.cases = append(c.cases, wire.EnforcerCase{Kind: kind, Target: net, DecisionID: id, TimeMs: nowMs})
}

// reconcileDry sets nothing new: it counts what would be blocked and keeps the entries that are already there.
func (c *Core) reconcileDry(ctx context.Context, target []Entry, t time.Time) {
	cur, err := c.backend.List(ctx)
	if err != nil {
		c.counters["sync_errors"]++
		slog.Error("backend list failed", "err", err)
		return
	}
	nowMs := t.UnixMilli()
	curSet := make([]netip.Prefix, 0, len(cur))
	for _, e := range cur {
		curSet = append(curSet, e.Net)
	}
	wantSet := make([]netip.Prefix, 0, len(target))
	fmap := make(map[netip.Prefix]int64, len(target))
	for _, e := range target {
		wantSet = append(wantSet, e.Net)
		fmap[e.Net] = e.ExpiresMs
	}
	have, want := netset.New(curSet...), netset.New(wantSet...)
	would := map[netip.Prefix]bool{}
	for _, e := range target {
		if !have.Covers(e.Net) {
			would[e.Net] = true
		}
	}
	var effective []Entry
	for _, e := range cur {
		if !want.Covers(e.Net) {
			continue
		}
		exp := e.ExpiresMs
		if exp == 0 {
			exp = fmap[e.Net]
			if exp == 0 {
				exp = nowMs + 60_000
			}
		}
		effective = append(effective, Entry{Net: e.Net, ExpiresMs: exp})
	}
	slices.SortFunc(effective, func(a, b Entry) int { return netset.Compare(a.Net, b.Net) })
	newly := 0
	for n := range would {
		if !c.wouldSeen[n] {
			newly++
			c.pushCase(caseWouldBlock, n, "", nowMs)
		}
	}
	c.counters["would_block_total"] += int64(newly)
	c.counters["would_block_current"] = int64(len(would))
	c.wouldSeen = would
	c.apply(ctx, effective, true, t)
}

// apply syncs the backend unless the set is unchanged and was synced recently. netsOnly compares prefixes only.
func (c *Core) apply(ctx context.Context, target []Entry, netsOnly bool, t time.Time) {
	unchanged := c.applied != nil && sameEntries(c.applied, target, netsOnly)
	fresh := !c.lastSync.IsZero() && t.Sub(c.lastSync) < resyncInterval
	if unchanged && fresh {
		return
	}
	if err := c.backend.Sync(ctx, target); err != nil {
		c.counters["sync_errors"]++
		c.applied = nil
		slog.Error("backend sync failed", "err", err)
		return
	}
	c.counters["set_entries"] = int64(len(target))
	c.applied = target
	c.lastSync = t
}

func sameEntries(a, b []Entry, netsOnly bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Net != b[i].Net || (!netsOnly && a[i].ExpiresMs != b[i].ExpiresMs) {
			return false
		}
	}
	return true
}

func anyLive(cs []cand, nowMs int64) bool {
	return slices.ContainsFunc(cs, func(cd cand) bool { return cd.expiresMs > nowMs })
}

func validScenario(s string) bool {
	return s != "" && len(s) <= 128 && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f })
}

func sortUnique(ps []netip.Prefix) []netip.Prefix {
	ps = slices.Clone(ps)
	slices.SortFunc(ps, netset.Compare)
	return slices.Compact(ps)
}
