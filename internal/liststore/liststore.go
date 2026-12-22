// Package liststore keeps the state of a list receiver across restarts (ADR-0025): the rollback floors, the
// validity and allowlist of the last accepted list, the master's dry run in effect, and the blocks of that list
// with their own expiry. Remote bouncers, bouncer agents and the enforcer share it.
//
// The state lives in two files. The floor is small and written at once on every change. The entries can be
// megabytes during an attack, so they are written at most once per EntriesInterval (the first write at once).
// The floor is always written first: a crash between both leaves a floor newer than the entries, never older.
package liststore

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// EntriesInterval bounds the writes of the entries file.
const EntriesInterval = time.Minute

// Entry is a block of the last valid list, enforced until its own expiry.
type Entry struct {
	Net       netip.Prefix `json:"net"`
	ExpiresMs int64        `json:"expires_ms"`
	Score     float64      `json:"score"`
}

// Floor is written at once: the rollback floor of the list and of the control frames, the validity and
// allowlist of the last list, and the master's dry run when the entries were written (nil: unknown).
type Floor struct {
	Zone           string         `json:"zone"`
	Version        uint64         `json:"version"`
	ValidUntilMs   int64          `json:"valid_until_ms"`
	Allowlist      []netip.Prefix `json:"allowlist"`
	ControlVersion uint64         `json:"control_version"`
	// ControlMasterTimeMs is the master time of the last control frame; with the version it is the replay floor.
	ControlMasterTimeMs int64 `json:"control_master_time_ms"`
	MasterDryRun        *bool `json:"master_dry_run"`
}

type entriesFile struct {
	Zone       string  `json:"zone"`
	StoredAtMs int64   `json:"stored_at_ms"` // the time of the write; the caller keeps the entries while the clock is behind it
	Entries    []Entry `json:"entries"`
}

// Restored is what Load found. HaveFloor is false when there is nothing for this zone; the entries are then
// not used either.
type Restored struct {
	Floor      Floor
	HaveFloor  bool
	Entries    []Entry
	StoredAtMs int64
}

// Store reads and writes the two files of one receiver.
type Store struct {
	floorPath, entriesPath string
	maxEntries             int
	storedAt               int64     // StoredAtMs of the last write (or the restored one)
	lastEntries            time.Time // zero until the first write of this run
}

// New returns the store for the floor file at path; the entries go to path+".entries". maxEntries bounds the
// entries written: the highest scores first.
func New(path string, maxEntries int) *Store {
	return &Store{floorPath: path, entriesPath: path + ".entries", maxEntries: maxEntries}
}

// Load reads both files for zone. A missing file is not an error. A corrupt floor is an error: the rollback
// floor would be lost, so the caller must not start (remove the file to reset it deliberately). A corrupt
// entries file starts empty with a warning.
func (s *Store) Load(zone string) (Restored, error) {
	var r Restored
	data, err := fsutil.ReadLimited(s.floorPath, wire.MaxListBytes, fsutil.ForbidSecret)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return r, nil
	case err != nil:
		return r, fmt.Errorf("cannot read state file: %w", err)
	}
	if err := json.Unmarshal(data, &r.Floor); err != nil {
		return Restored{}, fmt.Errorf("state file %s is corrupt; remove it to reset the rollback protection: %w", s.floorPath, err)
	}
	if r.Floor.Zone != zone {
		slog.Warn("state file is for another zone; ignoring it", "zone", r.Floor.Zone)
		return Restored{}, nil
	}
	r.HaveFloor = true
	s.loadEntries(zone, &r)
	return r, nil
}

func (s *Store) loadEntries(zone string, r *Restored) {
	data, err := fsutil.ReadLimited(s.entriesPath, wire.MaxListBytes, fsutil.ForbidSecret)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var f entriesFile
	if err == nil {
		err = json.Unmarshal(data, &f)
	}
	if err != nil {
		slog.Warn("blocklist entries file is unreadable; starting without restored blocks", "path", s.entriesPath, "err", err)
		return
	}
	if f.Zone != zone {
		return
	}
	r.Entries, r.StoredAtMs = f.Entries, f.StoredAtMs
	s.storedAt = f.StoredAtMs
}

// SaveFloor writes the floor at once.
func (s *Store) SaveFloor(f Floor) error {
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return fsutil.WriteAtomic(s.floorPath, data, 0o600)
}

// EntriesDue tells whether the entries may be written at now: at once for the first write of this run, then
// once per EntriesInterval.
func (s *Store) EntriesDue(now time.Time) bool {
	return s.lastEntries.IsZero() || now.Sub(s.lastEntries) >= EntriesInterval
}

// SaveEntries writes the entries. The stored time never moves back, so a clock behind the last write keeps the
// restored entries (see StoredAtMs).
func (s *Store) SaveEntries(now time.Time, zone string, entries []Entry) error {
	slices.SortFunc(entries, func(a, b Entry) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(b.ExpiresMs, a.ExpiresMs))
	})
	entries = entries[:min(len(entries), s.maxEntries)]
	stored := max(now.UnixMilli(), s.storedAt)
	data, err := json.Marshal(entriesFile{Zone: zone, StoredAtMs: stored, Entries: entries})
	if err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(s.entriesPath, data, 0o600); err != nil {
		return err
	}
	s.storedAt, s.lastEntries = stored, now
	return nil
}

// StoredAtMs is the time of the last entries write, restored or written in this run.
func (s *Store) StoredAtMs() int64 { return s.storedAt }

// Vet applies the size checks of a list to restored blocks: entries that netset refuses are dropped, and wide
// entries beyond maxWide keep the longest remaining lifetime. The number of dropped entries is logged.
func Vet(entries []Entry, maxWide int) []Entry {
	var standard, wide []Entry
	for _, r := range entries {
		class, err := netset.Check(r.Net, true)
		switch {
		case err != nil:
		case class == netset.Wide:
			wide = append(wide, r)
		default:
			standard = append(standard, r)
		}
	}
	slices.SortFunc(wide, func(a, b Entry) int {
		return cmp.Or(cmp.Compare(b.ExpiresMs, a.ExpiresMs), netset.Compare(a.Net, b.Net))
	})
	if len(wide) > maxWide {
		wide = wide[:maxWide]
	}
	out := append(standard, wide...)
	if dropped := len(entries) - len(out); dropped > 0 {
		slog.Warn("restored blocks refused by the size checks; dropped", "dropped", dropped)
	}
	return out
}
