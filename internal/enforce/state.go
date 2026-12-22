package enforce

import (
	"log/slog"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/list"
	"git.ar21.de/sebleh/swarmblock/internal/liststore"
)

// LoadState restores the state files before the first request (ADR-0025; liststore holds the format). A corrupt
// floor file is an error: the rollback floor would be lost, so the enforcer does not start (remove the file to
// reset it deliberately). A file of another zone is ignored. Blocks are restored without a control frame only if
// the master was not in dry run when they were written and local dry run is off; otherwise the fail-safe applies.
func (c *Core) LoadState() error {
	if c.store == nil {
		return nil
	}
	r, err := c.store.Load(c.cfg.Zone)
	if err != nil || !r.HaveFloor {
		return err
	}
	f := r.Floor
	c.recv.Restore(list.State{Version: f.Version, ValidUntilMs: f.ValidUntilMs, Allowlist: f.Allowlist})
	c.ctlVersion = f.ControlVersion
	c.ctl.RestoreFloor(f.ControlVersion, f.ControlMasterTimeMs)
	c.masterDry = f.MasterDryRun
	if len(r.Entries) > c.cfg.MaxSetEntries {
		slog.Warn("state file has more entries than the limit; not restoring the blocks", "entries", len(r.Entries))
		return nil
	}
	for _, e := range liststore.Vet(r.Entries, c.cfg.MaxWideBlocks) {
		c.lastValid = append(c.lastValid, cand{net: e.Net, expiresMs: e.ExpiresMs, score: e.Score})
	}
	if len(c.lastValid) > 0 {
		slog.Info("restored blocks of the last valid list", "count", len(c.lastValid))
	}
	c.bootRestored = f.MasterDryRun != nil && !*f.MasterDryRun && !c.cfg.LocalDryRun
	return nil
}

// persistIfDue writes the floor at once when it changed and the entries when they changed and are due (at most
// once per liststore.EntriesInterval). The floor goes first, so a crash between both leaves it newer.
func (c *Core) persistIfDue(t time.Time) error {
	if c.store == nil {
		return nil
	}
	if c.dirtyFloor {
		st := c.recv.Export(t.UnixMilli())
		f := liststore.Floor{Zone: c.cfg.Zone, Version: st.Version, ValidUntilMs: st.ValidUntilMs,
			Allowlist: st.Allowlist, ControlVersion: c.ctlVersion, ControlMasterTimeMs: c.ctl.MasterTime(),
			MasterDryRun: c.masterDry}
		if err := c.store.SaveFloor(f); err != nil {
			return err
		}
		c.dirtyFloor = false
	}
	if c.dirtyEntries && c.store.EntriesDue(t) {
		entries := make([]liststore.Entry, 0, len(c.lastValid))
		for _, cd := range c.lastValid {
			entries = append(entries, liststore.Entry{Net: cd.net, ExpiresMs: cd.expiresMs, Score: cd.score})
		}
		if err := c.store.SaveEntries(t, c.cfg.Zone, entries); err != nil {
			return err
		}
		c.dirtyEntries = false
	}
	return nil
}

// storedAtMs is the time of the last entries write; 0 without a state file.
func (c *Core) storedAtMs() int64 {
	if c.store == nil {
		return 0
	}
	return c.store.StoredAtMs()
}
