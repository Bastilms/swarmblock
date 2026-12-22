package list

import (
	"fmt"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// LocalDryRun is the local dry-run switch of a client or bouncer (configuration). Until is the local
// deadline on the monotonic clock; the zero value means no limit.
type LocalDryRun struct {
	Enabled bool
	Until   time.Time
}

// DryRun is the effective dry-run state. Active is the OR of Sources. ControlExpired raises the alarm
// that the control frame has expired while the master cannot be reached.
type DryRun struct {
	Active         bool
	Sources        []wire.DrySource
	ControlExpired bool
}

// Control holds the last accepted dry-run control frame of a zone (ADR-0017).
type Control struct {
	zone, target string
	have         bool
	version      uint64
	validUntil   int64
	masterTime   int64
	floor        bool      // version and master time were restored from the state file (RestoreFloor)
	received     time.Time // monotonic receipt time, the base of the switch deadlines
	masterSw     wire.DryRun
	zoneSw       wire.DryRun
	targetSw     wire.DryRun // zero unless the frame is made for this target
}

// NewControl returns a control receiver for zone and the client or bouncer ID target.
func NewControl(zone, target string) *Control {
	return &Control{zone: zone, target: target}
}

// ApplyControl accepts a verified control frame. nowMs is the wall clock, used for
// valid_until on receipt; mono is the monotonic clock (time.Now) and starts the
// deadlines of the switches. A frame made for another target still counts for the master and zone
// switches; its target switch is ignored. A stale frame (see Stale) is ignored without error. On error the state
// is unchanged.
func (c *Control) ApplyControl(f wire.Control, nowMs int64, mono time.Time) error {
	if f.Zone != c.zone {
		return fmt.Errorf("%w: %q", ErrZone, f.Zone)
	}
	if (c.have || c.floor) && f.Version < c.version {
		return fmt.Errorf("%w: %d < %d", ErrRollback, f.Version, c.version)
	}
	if c.Stale(f) {
		return nil
	}
	if f.ValidUntilMs <= nowMs {
		return fmt.Errorf("%w: %d at %d", ErrExpired, f.ValidUntilMs, nowMs)
	}
	var target wire.DryRun
	if f.Target == c.target {
		target = f.TargetDry
	}
	*c = Control{
		zone: c.zone, target: c.target,
		have: true, version: f.Version, validUntil: f.ValidUntilMs, masterTime: f.MasterTimeMs,
		received: mono, masterSw: f.Master, zoneSw: f.ZoneDry, targetSw: target,
	}
	return nil
}

// Stale reports whether f is a replay: neither its version nor its master time is newer than the last accepted
// frame. A stale frame has no effect, so it must not restart the dry-run deadlines or the master reachability.
// A frame of the same version with a newer master time is a refresh and is not stale.
func (c *Control) Stale(f wire.Control) bool {
	return (c.have || c.floor) && f.Version <= c.version && f.MasterTimeMs <= c.masterTime
}

// RestoreFloor sets the replay floor of control frames from the state file, so that a frame that was already
// accepted before a restart is still a replay. It is no accepted frame: the fail-safe dry run still applies.
func (c *Control) RestoreFloor(version uint64, masterTimeMs int64) {
	c.floor = true
	c.version = version
	c.masterTime = masterTimeMs
}

// MasterTime is the master time of the last accepted or restored frame (0 without one), for the state file.
func (c *Control) MasterTime() int64 { return c.masterTime }

// Effective computes the dry-run state at monotonic time mono. Without any accepted frame the fail-safe
// applies: dry run until the first control frame arrives. The master's deadline runs on its signed time
// plus the monotonic time elapsed since receipt. masterReachable tells whether the master answered; while
// it does not and valid_until has passed, the last state stays and the alarm is raised.
func (c *Control) Effective(local LocalDryRun, mono time.Time, masterReachable bool) DryRun {
	var d DryRun
	if local.Enabled && (local.Until.IsZero() || mono.Before(local.Until)) {
		d.Sources = append(d.Sources, wire.DryLocal)
	}
	if !c.have {
		d.Sources = append(d.Sources, wire.DryAwaitingControl)
	} else {
		elapsed := max(0, mono.Sub(c.received).Milliseconds())
		masterNow := c.masterTime + elapsed
		on := func(s wire.DryRun) bool {
			return s.Enabled && (s.UntilMs == 0 || masterNow < s.UntilMs)
		}
		if on(c.masterSw) {
			d.Sources = append(d.Sources, wire.DryMaster)
		}
		if on(c.zoneSw) {
			d.Sources = append(d.Sources, wire.DryZone)
		}
		if on(c.targetSw) {
			d.Sources = append(d.Sources, wire.DryTarget)
		}
		d.ControlExpired = masterNow >= c.validUntil && !masterReachable
	}
	d.Active = len(d.Sources) > 0
	return d
}
