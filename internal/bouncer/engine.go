package bouncer

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"sync"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/list"
	"git.ar21.de/sebleh/swarmblock/internal/liststore"
	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// ErrPersist marks a state file that could not be written; the stream must not go on from there.
var ErrPersist = errors.New("state file not written")

// Bounds of the engine: the decisions of one list, the bytes of one control frame (ADR-0021), the deltas kept
// for consumers (an older base needs a snapshot), and the entries of the state file.
const (
	maxListEntries     = 1_000_000
	maxControlBytes    = 16 << 10
	maxPublishedDeltas = 512
)

// Engine holds what the bouncer knows from its master: the signed list, the dry-run control frames, the
// protected set and the blocks the targets should hold. It checks every signed message itself (ADR-0028).
type Engine struct {
	mu        sync.Mutex
	zone      string
	bouncerID string
	keys      sign.KeySet
	recv      *list.Receiver
	ctl       *list.Control
	ctlVer    uint64 // rollback floor of control frames, restored into list.Control (RestoreFloor)
	masterDry *bool  // master, zone or target dry run in effect at the last control frame or check; nil if unknown
	localDry  bool
	maxParts  int
	maxWide   int
	store     *liststore.Store // nil: nothing persisted
	// floorDirty and entriesDirty say what Persist still has to write (see liststore).
	floorDirty, entriesDirty bool
	base                     []netip.Prefix // built-in set, local allowlist and never_block
	resolved                 []netip.Prefix // addresses of the hosts the bouncer talks to
	// restored are the blocks of the state file. They count until the first list of this run is accepted.
	restored      []liststore.Entry
	restoredKnown bool // the state file of this zone was read
	bootRestore   bool // restored blocks may be set without a control frame (ADR-0025)
	// Published messages for the consumers, unchanged from the master.
	snapshot                  *wire.Signed
	snapVersion               uint64
	snapMasterMs, snapValidMs int64
	deltas                    []publishedDelta
	deltaBudget               int // bytes of one deltas answer (see DeltasFrom)
	// ctlFrame is the last control frame accepted from the master, served to the agents unchanged (ADR-0017).
	ctlFrame      *wire.Signed
	ctlValidUntil int64
}

type publishedDelta struct {
	from, to uint64
	size     int // encoded size, counted against deltaBudget
	msg      wire.Signed
}

// EngineConfig is what the engine needs from the configuration.
type EngineConfig struct {
	Zone       string
	BouncerID  string
	Master     *sign.PublicKey
	LocalDry   bool
	MaxParts   int
	MaxWide    int
	StateFile  string // empty: nothing is persisted (tests)
	Base       []netip.Prefix
	MaxEntries int // entries of the state file beyond this count are not restored
}

// NewEngine starts an engine and restores the state file (ADR-0025). A corrupt state file stops the start.
func NewEngine(cfg EngineConfig) (*Engine, error) {
	e := &Engine{
		zone:        cfg.Zone,
		bouncerID:   cfg.BouncerID,
		keys:        sign.KeySet{cfg.Master.KeyID(): cfg.Master},
		recv:        list.NewReceiver(cfg.Zone, maxListEntries),
		ctl:         list.NewControl(cfg.Zone, cfg.BouncerID),
		localDry:    cfg.LocalDry,
		maxParts:    cfg.MaxParts,
		maxWide:     cfg.MaxWide,
		base:        cfg.Base,
		deltaBudget: wire.MaxListBytes,
	}
	if cfg.StateFile == "" {
		return e, nil
	}
	e.store = liststore.New(cfg.StateFile, maxListEntries)
	r, err := e.store.Load(cfg.Zone)
	if err != nil || !r.HaveFloor {
		return e, err
	}
	f := r.Floor
	e.recv.Restore(list.State{Version: f.Version, ValidUntilMs: f.ValidUntilMs, Allowlist: f.Allowlist})
	e.ctlVer = f.ControlVersion
	e.ctl.RestoreFloor(f.ControlVersion, f.ControlMasterTimeMs)
	e.masterDry = f.MasterDryRun
	e.restoredKnown = true
	if len(r.Entries) <= cfg.MaxEntries {
		e.restored = r.Entries
	} else {
		slog.Warn("state file has more entries than the limit; not restoring the blocks", "entries", len(r.Entries))
	}
	e.restored = liststore.Vet(e.restored, e.maxWide)
	e.bootRestore = f.MasterDryRun != nil && !*f.MasterDryRun && !cfg.LocalDry
	if len(e.restored) > 0 {
		slog.Info("restored blocks of the last valid list", "count", len(e.restored))
	}
	return e, nil
}

// Handle takes one stream message. It returns true when the stream must restart from version 0 (a delta that
// does not apply to the state). Nothing is stored before its signature and checks pass.
func (e *Engine) Handle(sm wire.SyncMessage, now, mono time.Time) (needSnapshot bool, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case sm.Snapshot != nil:
		return e.handleList(*sm.Snapshot, now)
	case sm.Delta != nil:
		return e.handleList(*sm.Delta, now)
	case sm.Control != nil:
		return false, e.handleControl(*sm.Control, now, mono)
	}
	return false, nil
}

func (e *Engine) handleList(signed wire.Signed, now time.Time) (bool, error) {
	var l wire.List
	if err := e.keys.Verify(sign.ContextList, signed, wire.MaxListBytes, &l); err != nil {
		return false, fmt.Errorf("list rejected: %w", err)
	}
	if err := e.recv.Apply(l, now.UnixMilli()); err != nil {
		if errors.Is(err, list.ErrNeedSnap) {
			return true, nil
		}
		return false, fmt.Errorf("list rejected: %w", err)
	}
	if l.From == 0 {
		e.snapshot, e.snapVersion, e.deltas = &signed, l.Version, nil
		e.snapMasterMs, e.snapValidMs = l.MasterTimeMs, l.ValidUntilMs
	} else if e.snapshot != nil {
		b, err := json.Marshal(signed)
		if err != nil {
			return false, err
		}
		e.deltas = append(e.deltas, publishedDelta{from: l.From, to: l.Version, size: len(b), msg: signed})
		if len(e.deltas) > maxPublishedDeltas {
			e.deltas = e.deltas[len(e.deltas)-maxPublishedDeltas:]
		}
	}
	// A list accepted in this run replaces the restored blocks (ADR-0025).
	e.restored, e.bootRestore = nil, false
	e.floorDirty, e.entriesDirty = true, true
	return false, e.persistLocked(now)
}

func (e *Engine) handleControl(signed wire.Signed, now, mono time.Time) error {
	var f wire.Control
	if err := e.keys.Verify(sign.ContextControl, signed, maxControlBytes, &f); err != nil {
		return fmt.Errorf("control frame rejected: %w", err)
	}
	if f.Target != e.bouncerID {
		return fmt.Errorf("control frame rejected: made for %q, not for this bouncer", f.Target)
	}
	if f.Version < e.ctlVer {
		return fmt.Errorf("control frame rejected: %w: %d < %d", list.ErrRollback, f.Version, e.ctlVer)
	}
	if e.ctl.Stale(f) {
		return nil // a replay has no effect, as in the enforcer
	}
	if err := e.ctl.ApplyControl(f, now.UnixMilli(), mono); err != nil {
		return fmt.Errorf("control frame rejected: %w", err)
	}
	e.ctlVer = f.Version
	e.ctlFrame, e.ctlValidUntil = &signed, f.ValidUntilMs
	e.bootRestore = false
	// The master just answered, so the frame counts as reachable.
	e.trackMasterDry(e.ctl.Effective(list.LocalDryRun{Enabled: e.localDry}, mono, true))
	e.floorDirty = true
	return e.persistLocked(now)
}

// trackMasterDry keeps the master's dry run as the enforcer does: on when the master, a zone or this target has
// dry run in effect (ADR-0025). Without a control frame it stays as it was.
func (e *Engine) trackMasterDry(d list.DryRun) {
	if slices.Contains(d.Sources, wire.DryAwaitingControl) {
		return
	}
	master := slices.ContainsFunc(d.Sources, func(s wire.DrySource) bool {
		return s == wire.DryMaster || s == wire.DryZone || s == wire.DryTarget
	})
	if e.masterDry == nil || *e.masterDry != master {
		e.masterDry = &master
		e.floorDirty = true
	}
}

// Persist writes what changed: the floor at once, the entries when they are due (liststore). A failed write is
// returned; the caller logs it and tries again on its next tick.
func (e *Engine) Persist(now time.Time) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.persistLocked(now)
}

func (e *Engine) persistLocked(now time.Time) error {
	if e.store == nil {
		return nil
	}
	if e.floorDirty {
		st := e.recv.Export(now.UnixMilli())
		f := liststore.Floor{Zone: e.zone, Version: st.Version, ValidUntilMs: st.ValidUntilMs,
			Allowlist: st.Allowlist, ControlVersion: e.ctlVer, ControlMasterTimeMs: e.ctl.MasterTime(),
			MasterDryRun: e.masterDry}
		if err := e.store.SaveFloor(f); err != nil {
			return fmt.Errorf("%w: %w", ErrPersist, err)
		}
		e.floorDirty = false
	}
	if e.entriesDirty && e.store.EntriesDue(now) {
		var entries []liststore.Entry
		for _, b := range e.desiredLocked(now.UnixMilli()).Blocks {
			entries = append(entries, liststore.Entry{Net: b.Net, ExpiresMs: b.ExpiresMs, Score: b.Score})
		}
		if err := e.store.SaveEntries(now, e.zone, entries); err != nil {
			return fmt.Errorf("%w: %w", ErrPersist, err)
		}
		e.entriesDirty = false
	}
	return nil
}

// Desired is the set of blocks at one point in time.
type Desired struct {
	Blocks []list.Block
	Status list.ListState
	Known  bool // a list of this run or the state file says what the targets should hold
}

// DesiredBlocks computes the blocks at now. Entries that reached their own expiry are dropped; an expired list
// keeps its entries (ADR-0025).
func (e *Engine) DesiredBlocks(now time.Time) Desired {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.desiredLocked(now.UnixMilli())
}

func (e *Engine) storedAtMs() int64 {
	if e.store == nil {
		return 0
	}
	return e.store.StoredAtMs()
}

func (e *Engine) desiredLocked(nowMs int64) Desired {
	// The master's allowlist counts for restored entries too: they were cut by it when they were written, but the
	// state file is not trusted again (ADR-0025).
	prot := netset.New(append(append(slices.Clone(e.base), e.resolved...), e.recv.Allowlist()...)...)
	if st := e.recv.Status(nowMs); st != list.Empty {
		// MaxBlocks is unbounded here: each target applies its own limit (capBlocks).
		ds := e.recv.DesiredBlocks(nowMs, prot, list.Limits{MaxParts: e.maxParts, MaxWide: e.maxWide, MaxBlocks: math.MaxInt})
		return Desired{Blocks: ds.Blocks, Status: st, Known: true}
	}
	// No list in this run: the restored blocks count until their own expiry. While the clock is behind the last
	// write (no NTP after a boot) it cannot judge expiry, so they are all held, as the enforcer holds them
	// (core.go, fallback). Only the protected addresses leave.
	holding := nowMs < e.storedAtMs()
	out := Desired{Status: list.Empty, Known: e.restoredKnown}
	for _, r := range e.restored {
		if !holding && r.ExpiresMs <= nowMs {
			continue
		}
		parts, err := prot.Cut(r.Net, e.maxParts)
		if err != nil {
			continue
		}
		for _, p := range parts {
			out.Blocks = append(out.Blocks, list.Block{Net: p, ExpiresMs: r.ExpiresMs, Score: r.Score})
		}
	}
	return out
}

// SetResolved replaces the addresses of the hosts the bouncer talks to. They are never blocked, so that the
// bouncer cannot cut itself off from its master or its targets.
func (e *Engine) SetResolved(nets []netip.Prefix) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.resolved = nets
}

// DryState is the effective dry-run state (ADR-0017).
type DryState struct {
	Active         bool
	ControlExpired bool
	Sources        []wire.DrySource
}

// DryStatus computes the dry-run state at monotonic time mono. Restored blocks are set without a control frame
// only when the state file allows it (ADR-0025); otherwise the fail-safe applies. A change of the master's dry
// run (a limit passed) is recorded here and written by the next Persist.
func (e *Engine) DryStatus(mono time.Time, masterReachable bool) DryState {
	e.mu.Lock()
	defer e.mu.Unlock()
	d := e.ctl.Effective(list.LocalDryRun{Enabled: e.localDry}, mono, masterReachable)
	e.trackMasterDry(d)
	if e.bootRestore {
		d.Active = e.localDry
	}
	return DryState{Active: d.Active, ControlExpired: d.ControlExpired, Sources: d.Sources}
}

// Snapshot returns the last snapshot as the master signed it, nil before the first one.
func (e *Engine) Snapshot() *wire.Signed {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.snapshot
}

// DeltasFrom returns the signed deltas that follow version from, in order, up to the byte budget of one answer
// (at least one). A consumer that gets fewer takes the rest on its next request. ok is false when from is neither
// the snapshot version nor the base of a kept delta: the consumer then needs the snapshot.
func (e *Engine) DeltasFrom(from uint64) (out []wire.Signed, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.snapshot == nil {
		return nil, false
	}
	if from == e.recv.Version() {
		return nil, true
	}
	i := slices.IndexFunc(e.deltas, func(d publishedDelta) bool { return d.from == from })
	if i < 0 && from != e.snapVersion {
		return nil, false
	}
	used := 0
	for ; i >= 0 && i < len(e.deltas); i++ {
		if len(out) > 0 && used+e.deltas[i].size > e.deltaBudget {
			break
		}
		used += e.deltas[i].size
		out = append(out, e.deltas[i].msg)
	}
	return out, true
}

// Control returns the last control frame of the master that is still valid at now, nil if there is none. The
// agents of this bouncer take it unchanged.
func (e *Engine) Control(now time.Time) *wire.Signed {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ctlFrame == nil || e.ctlValidUntil <= now.UnixMilli() {
		return nil
	}
	return e.ctlFrame
}

// SnapshotStale reports whether the snapshot has used three quarters of its validity. The master sends no new
// snapshot to a stream that only gets deltas, so the bouncer asks for one (a new stream from version 0) before an
// agent that starts from version 0 would get an expired snapshot.
func (e *Engine) SnapshotStale(now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.snapshot == nil {
		return false
	}
	return now.UnixMilli() >= e.snapMasterMs+(e.snapValidMs-e.snapMasterMs)*3/4
}

// Version is the version of the last accepted list in this run (0 if none).
func (e *Engine) Version() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.recv.Version()
}

// ListValid reports whether a list accepted in this run is valid at now. After a restart only the restored blocks
// are held, so the stream and the agents ask the master for a snapshot.
func (e *Engine) ListValid(now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.recv.Status(now.UnixMilli()) == list.Valid
}

// ListAccepted reports whether a list was accepted in this run, valid or expired. An expired list still holds its
// entries and takes deltas, so an agent that has one must not ask for a snapshot from version 0.
func (e *Engine) ListAccepted(now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.recv.Status(now.UnixMilli()) != list.Empty
}
