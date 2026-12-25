package master

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// writeDeadline ends a stream whose reader does not take a line in time; the reader then reconnects.
const writeDeadline = 30 * time.Second

// snapEntry is the signed snapshot of a zone at one version, shared by all subscribers. It is reused only while its
// valid_until lies in the future: a list whose validity has passed is refused by clients.
type snapEntry struct {
	version    uint64
	validUntil int64
	line       []byte
}

// snapshotCache holds the latest signed snapshot per zone. Its mutex is held while a snapshot is built, so
// concurrent subscribers of one zone share one build.
type snapshotCache struct {
	mu      sync.Mutex
	entries map[string]snapEntry
}

// maxDeltaFroms bounds the delta lines kept per zone. All of them lead to the zone's current version; the streams of
// one change wave start from one or two versions, so a few slots serve them and the memory stays small.
const maxDeltaFroms = 4

// deltaEntry is the signed delta of a zone from one version to the zone's current version, shared by the streams at
// that cursor. Like snapEntry it is reused only while its valid_until lies in the future.
type deltaEntry struct {
	validUntil int64
	line       []byte
}

// zoneDeltas holds the delta lines of one zone. version is the version all lines lead to; a newer version drops them.
type zoneDeltas struct {
	build   sync.Mutex // held while a delta is built, so the streams at one cursor share one build
	version uint64
	lines   map[uint64]deltaEntry // by from version
}

// deltaCache holds the delta lines per zone. Its mutex guards the maps and is never held during a build, so a build
// in one zone does not block another zone.
type deltaCache struct {
	mu    sync.Mutex
	zones map[string]*zoneDeltas
}

// handleStream sends the state of one zone as newline-delimited SyncMessage lines. The stream starts with a
// snapshot (from 0) or with the changes after the cursor, then sends every change on the bus. Each wake-up
// authenticates the client again, so a suspended or removed client loses the stream at once.
func (m *Master) handleStream(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	from, err := parseCursor(r.URL.Query().Get("from"))
	if err != nil {
		http.Error(w, "invalid cursor", http.StatusBadRequest)
		return
	}
	c, err := m.authenticate(ctx, r, store.KindClient, store.KindBouncer)
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	if !m.takeToken("stream", zoneKey(c)) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	release, ok := m.openStream(zoneKey(c), cancel)
	if !ok {
		http.Error(w, "too many streams", http.StatusTooManyRequests)
		return
	}
	defer release()
	sub := m.bus.Subscribe(c.zone)
	defer sub.Close()
	m.met.streams.Add(1)
	defer m.met.streams.Add(-1)

	w.Header().Set("Content-Type", "application/x-ndjson")
	rc := http.NewResponseController(w)
	// A stream from 0 starts with a snapshot; a cursor of 0 is also a valid zone version, so "started" is explicit.
	st := &streamState{cursor: from, started: from > 0}
	for {
		if err := m.sendUpdate(ctx, w, rc, c, st); err != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-sub.Wake():
		case <-time.After(time.Until(c.notAfter)):
			return // the certificate expired: the client renews and reconnects
		}
		if c, err = m.authenticate(ctx, r, store.KindClient, store.KindBouncer); err != nil {
			return
		}
	}
}

// streamSlot is one open stream, registered until its handler returns.
type streamSlot struct {
	cancel   context.CancelFunc
	released bool
}

// streamSlots counts the open streams per client and in total. Guarded by its own mutex (a leaf lock).
type streamSlots struct {
	mu       sync.Mutex
	total    int
	byClient map[string][]*streamSlot // oldest first
}

// openStream registers a stream of the client key. Above MaxStreamsPerClient the oldest stream of the client is
// cancelled; above MaxStreamsTotal the stream is refused. The returned function releases the slot.
func (m *Master) openStream(key string, cancel context.CancelFunc) (func(), bool) {
	m.slots.mu.Lock()
	defer m.slots.mu.Unlock()
	if m.slots.total >= m.cfg.MaxStreamsTotal {
		return nil, false
	}
	s := &streamSlot{cancel: cancel}
	list := append(m.slots.byClient[key], s)
	for len(list) > m.cfg.MaxStreamsPerClient {
		list[0].cancel()
		list = list[1:]
	}
	m.slots.byClient[key] = list
	m.slots.total++
	return func() {
		m.slots.mu.Lock()
		defer m.slots.mu.Unlock()
		if s.released {
			return
		}
		s.released = true
		m.slots.total--
		list := m.slots.byClient[key]
		for i, o := range list {
			if o == s {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(m.slots.byClient, key)
		} else {
			m.slots.byClient[key] = list
		}
	}, true
}

// streamState is what one stream has sent so far.
type streamState struct {
	cursor   uint64
	started  bool // a snapshot or a delta has been sent
	scenVer  uint64
	sentScen bool
}

func parseCursor(s string) (uint64, error) {
	if s == "" {
		return 0, nil
	}
	return strconv.ParseUint(s, 10, 64)
}

// sendUpdate sends what changed for the stream: a snapshot or delta, the control frame, and the scenario package
// if it is new. It returns an error if the connection is gone or the reader is too slow.
func (m *Master) sendUpdate(ctx context.Context, w http.ResponseWriter, rc *http.ResponseController, c caller,
	st *streamState) error {
	now := m.Now()
	if !st.started {
		if err := m.sendSnapshot(ctx, w, rc, c.zone, st); err != nil {
			return err
		}
		st.started = true
	} else if st.cursor == 0 {
		// A delta from version 0 would carry From 0, which the wire reads as a snapshot. A zone still at version 0
		// is therefore sent whole.
		if err := m.sendSnapshot(ctx, w, rc, c.zone, st); err != nil {
			return err
		}
	} else {
		line, to, err := m.deltaLine(ctx, c.zone, st.cursor)
		switch {
		case errors.Is(err, store.ErrNeedSnapshot):
			if err := m.sendSnapshot(ctx, w, rc, c.zone, st); err != nil {
				return err
			}
		case err != nil:
			return err
		case line != nil:
			if err := writeRaw(w, rc, line); err != nil {
				return err
			}
			m.met.deltasSent.Inc(c.zone)
			st.cursor = to
		}
	}
	if err := m.sendControl(ctx, w, rc, c, st.cursor, now); err != nil {
		return err
	}
	if c.kind == store.KindClient {
		return m.sendScenarios(w, rc, st)
	}
	return nil
}

// sendSnapshot sends the snapshot of the zone. All subscribers of one version share the same signed bytes.
func (m *Master) sendSnapshot(ctx context.Context, w http.ResponseWriter, rc *http.ResponseController, zone string,
	st *streamState) error {
	line, version, err := m.snapshotLine(ctx, zone)
	if err != nil {
		return err
	}
	if err := writeRaw(w, rc, line); err != nil {
		return err
	}
	m.met.snapshotsSent.Inc(zone)
	st.cursor = version
	return nil
}

// snapshotLine returns the signed snapshot line of a zone, rebuilt only when the zone version changed.
func (m *Master) snapshotLine(ctx context.Context, zone string) ([]byte, uint64, error) {
	m.snaps.mu.Lock()
	defer m.snaps.mu.Unlock()
	row, err := m.st.Zone(ctx, zone)
	if err != nil {
		return nil, 0, mapStoreErr(err)
	}
	now := m.Now()
	if e, ok := m.snaps.entries[zone]; ok && e.version == row.Version && e.validUntil > now {
		return e.line, e.version, nil
	}
	snap, err := m.st.Snapshot(ctx, zone, now)
	if err != nil {
		return nil, 0, mapStoreErr(err)
	}
	list, err := m.listOf(ctx, zone, 0, snap.Version, now)
	if err != nil {
		return nil, 0, err
	}
	line, dropped, err := m.snapshotWithin(list, snap.Decisions)
	if err != nil {
		return nil, 0, err
	}
	if dropped > 0 {
		m.alarm(ctx, "snapshot_truncated", "snapshot_truncated/"+zone, zone,
			"snapshot exceeds the limits; the lowest-scoring blocks are left out", map[string]any{"dropped": dropped})
	}
	m.snaps.entries[zone] = snapEntry{version: snap.Version, validUntil: list.ValidUntilMs, line: line}
	return line, snap.Version, nil
}

// deltaLine returns the signed delta line of a zone from version from, and the version it leads to. The line is nil if
// the zone has not changed since from. Streams at one cursor share one build; a line another stream built for a newer
// version than the one read here is served as it is.
func (m *Master) deltaLine(ctx context.Context, zone string, from uint64) ([]byte, uint64, error) {
	row, err := m.st.Zone(ctx, zone)
	if err != nil {
		return nil, 0, mapStoreErr(err)
	}
	if row.Version == from {
		return nil, from, nil
	}
	zd := m.deltas.zone(zone)
	if line, to, ok := m.deltas.get(zd, from, row.Version, m.Now()); ok {
		return line, to, nil
	}
	zd.build.Lock()
	defer zd.build.Unlock()
	now := m.Now()
	if line, to, ok := m.deltas.get(zd, from, row.Version, now); ok {
		return line, to, nil
	}
	// The version comes from the same read as the changes, so the line is labelled with what it contains, even if
	// the zone changed after row was read.
	delta, err := m.st.ChangesSince(ctx, zone, from)
	if err != nil {
		return nil, 0, err
	}
	if delta.Version == from {
		return nil, from, nil
	}
	list, err := m.listOf(ctx, zone, from, delta.Version, now)
	if err != nil {
		return nil, 0, err
	}
	for _, ch := range delta.Changes {
		if ch.Decision != nil {
			list.Upserts = append(list.Upserts, *ch.Decision)
		} else {
			list.Removes = append(list.Removes, ch.ID)
		}
	}
	signed, err := m.keys.Sign(sign.ContextList, list)
	if err != nil {
		return nil, 0, err
	}
	line, err := json.Marshal(wire.SyncMessage{Delta: &signed})
	if err != nil {
		return nil, 0, err
	}
	line = append(line, '\n')
	m.deltas.put(zd, from, deltaEntry{validUntil: list.ValidUntilMs, line: line}, delta.Version, now)
	return line, delta.Version, nil
}

// zone returns the delta lines of a zone, created on first use.
func (c *deltaCache) zone(id string) *zoneDeltas {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.zones == nil {
		c.zones = map[string]*zoneDeltas{}
	}
	zd, ok := c.zones[id]
	if !ok {
		zd = &zoneDeltas{}
		c.zones[id] = zd
	}
	return zd
}

// get returns the line from one version if it is cached and still valid at now, with the version it leads to. The
// cached lines lead to the newest version, which may be past version: the zone never goes back.
func (c *deltaCache) get(zd *zoneDeltas, from, version uint64, now int64) ([]byte, uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if zd.version < version {
		return nil, 0, false
	}
	e, ok := zd.lines[from]
	if !ok || e.validUntil <= now {
		return nil, 0, false
	}
	return e.line, zd.version, true
}

// put caches a line that leads to version. A line for an older version than the cached one is dropped: a newer
// version has already replaced it. Lines past their validity are dropped in every zone, so a zone that is no longer
// streamed does not keep its lines.
func (c *deltaCache) put(zd *zoneDeltas, from uint64, e deltaEntry, version uint64, now int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, other := range c.zones {
		for k, o := range other.lines {
			if o.validUntil <= now {
				delete(other.lines, k)
			}
		}
	}
	if version < zd.version {
		return
	}
	if version > zd.version || zd.lines == nil {
		zd.version, zd.lines = version, map[uint64]deltaEntry{}
	}
	if _, ok := zd.lines[from]; !ok && len(zd.lines) >= maxDeltaFroms {
		for k := range zd.lines {
			delete(zd.lines, k)
			break
		}
	}
	zd.lines[from] = e
}

// maxSnapshotDecisions bounds the decisions of one snapshot (the reference's limit).
const maxSnapshotDecisions = 100_000

// snapshotWithin signs the snapshot of list with the decisions ds. Above maxSnapshotDecisions or wire.MaxListBytes
// the lowest-scoring blocks are left out, never allows; it returns how many blocks were dropped.
func (m *Master) snapshotWithin(list wire.List, ds []wire.Decision) ([]byte, int, error) {
	ds, dropped := capDecisions(ds, maxSnapshotDecisions)
	for {
		list.Upserts = ds
		signed, err := m.keys.Sign(sign.ContextList, list)
		if err != nil {
			return nil, 0, err
		}
		line, err := json.Marshal(wire.SyncMessage{Snapshot: &signed})
		if err != nil {
			return nil, 0, err
		}
		if len(line) < wire.MaxListBytes {
			return append(line, '\n'), dropped, nil
		}
		// Too large: leave out a tenth of the remaining blocks and sign again.
		var more int
		ds, more = capDecisions(ds, len(ds)-len(ds)/10-1)
		dropped += more
		if more == 0 {
			return nil, 0, errors.New("snapshot allows exceed the wire limit")
		}
	}
}

// capDecisions returns at most limit decisions: all allows, and the blocks with the highest scores. It returns the
// number of blocks left out. Allows are never left out, so the result may exceed max if the allows alone do.
func capDecisions(ds []wire.Decision, limit int) ([]wire.Decision, int) {
	if len(ds) <= limit {
		return ds, 0
	}
	var allows, blocks []wire.Decision
	for _, d := range ds {
		if d.Action == wire.Allow {
			allows = append(allows, d)
		} else {
			blocks = append(blocks, d)
		}
	}
	sort.SliceStable(blocks, func(i, j int) bool { return blocks[i].Score > blocks[j].Score })
	keep := min(max(limit-len(allows), 0), len(blocks))
	return append(allows, blocks[:keep]...), len(blocks) - keep
}

// listOf builds the header of a list: the allowlist of the zone and its validity. Upserts and Removes are added
// by the caller.
func (m *Master) listOf(ctx context.Context, zone string, from, version uint64, now int64) (wire.List, error) {
	allow, err := m.wireAllowlist(ctx, zone)
	if err != nil {
		return wire.List{}, err
	}
	return wire.List{
		Zone: zone, From: from, Version: version,
		ValidUntilMs: now + time.Duration(m.cfg.ListValidity).Milliseconds(),
		MasterTimeMs: now, Allowlist: allow,
	}, nil
}

// wireAllowlist is the list a zone receives with every list: global and zone allowlists and the adopted known-service
// entries of scope global, merged. It never exceeds wire.MaxAllowlist; the admin functions refuse larger lists, so
// the cut here is a safety net that raises an alarm.
func (m *Master) wireAllowlist(ctx context.Context, zone string) ([]netip.Prefix, error) {
	all := signedAllowlist(m.listsOf(zone))
	if len(all) <= wire.MaxAllowlist {
		return all, nil
	}
	m.alarm(ctx, "allowlist_over_cap", "allowlist_over_cap/"+zone, zone,
		"allowlist exceeds the wire limit and is cut", map[string]any{"entries": len(all)})
	return all[:wire.MaxAllowlist], nil
}

// sendControl sends the dry-run switches that apply to this client, with the zone version.
func (m *Master) sendControl(ctx context.Context, w http.ResponseWriter, rc *http.ResponseController, c caller,
	version uint64, now int64) error {
	zone, err := m.st.Zone(ctx, c.zone)
	if err != nil {
		return mapStoreErr(err)
	}
	master, err := m.MasterDryRun(ctx)
	if err != nil {
		return err
	}
	ctl := wire.Control{
		Zone: c.zone, Target: c.id, Version: version,
		ValidUntilMs: now + time.Duration(m.cfg.ListValidity).Milliseconds(), MasterTimeMs: now,
		Master: master, ZoneDry: zone.DryRun, TargetDry: c.client.DryRun,
	}
	signed, err := m.keys.Sign(sign.ContextControl, ctl)
	if err != nil {
		return err
	}
	return writeLine(w, rc, wire.SyncMessage{Control: &signed})
}

// sendScenarios sends the scenario package once per version to a stream.
func (m *Master) sendScenarios(w http.ResponseWriter, rc *http.ResponseController, st *streamState) error {
	m.mu.Lock()
	pkg, ver := m.scenPkg, m.scenVersion
	m.mu.Unlock()
	if pkg == nil || (st.sentScen && st.scenVer == ver) {
		return nil
	}
	if err := writeLine(w, rc, wire.SyncMessage{Scenarios: pkg}); err != nil {
		return err
	}
	st.sentScen, st.scenVer = true, ver
	return nil
}

// writeLine writes one JSON line. The write deadline makes a slow reader fail here.
func writeLine(w http.ResponseWriter, rc *http.ResponseController, v any) error {
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeRaw(w, rc, append(line, '\n'))
}

func writeRaw(w http.ResponseWriter, rc *http.ResponseController, line []byte) error {
	if err := rc.SetWriteDeadline(time.Now().Add(writeDeadline)); err != nil {
		return err
	}
	if _, err := w.Write(line); err != nil {
		return err
	}
	if err := rc.Flush(); err != nil {
		return err
	}
	// An idle stream must not be reset by the deadline of its last line.
	return rc.SetWriteDeadline(time.Time{})
}
