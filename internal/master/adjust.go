package master

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// maxPartsPerBlock bounds the parts one block may be cut into. It is fixed here; the reference makes it configurable.
const maxPartsPerBlock = 64

// AdjustKind is what the planner does with one block decision.
type AdjustKind int

const (
	AdjustCut        AdjustKind = iota + 1 // replaced by its parts outside the protected prefixes
	AdjustLift                             // fully protected: removed
	AdjustFragmented                       // cutting needs more parts than the budget allows
)

// Planned is the planned change of one block decision.
type Planned struct {
	Decision wire.Decision
	Kind     AdjustKind
	Parts    []netip.Prefix
}

// planAdjust decides, for every block decision that overlaps the protected set, what happens to it. It is the
// only planner of existing blocks: allowlist changes, approvals, address confirmations, peer and own addresses,
// known services, startup and retries all go through it, so the rules cannot differ between them.
func planAdjust(blocks []wire.Decision, protected *netset.Set) []Planned {
	var out []Planned
	for _, d := range blocks {
		if d.Action != wire.Block || !protected.Overlaps(d.Target) {
			continue
		}
		parts, err := protected.Cut(d.Target, maxPartsPerBlock)
		switch {
		case err != nil:
			out = append(out, Planned{Decision: d, Kind: AdjustFragmented})
		case len(parts) == 0:
			out = append(out, Planned{Decision: d, Kind: AdjustLift})
		default:
			out = append(out, Planned{Decision: d, Kind: AdjustCut, Parts: parts})
		}
	}
	return out
}

// AdjustResult counts what one pass did. Failed counts zones whose blocks could not be adjusted; their retry is
// scheduled. Kept counts admin-wide blocks kept because they cannot be cut.
type AdjustResult struct {
	Cut, Lifted, Kept, Failed int
}

// runAdjust plans and applies the adjustment of existing blocks for one zone, or for all zones if zone is empty.
// Each change is one store transaction that writes its audit event (fail-closed). A failed change is recorded and
// retried with backoff; a fragmented admin-wide block is kept and raises an alarm. trigger names the cause. If some
// change failed, the error wraps ErrAdjustFailed with the counts; the change that caused the pass stays valid.
func (m *Master) runAdjust(ctx context.Context, zone, trigger string) (AdjustResult, error) {
	m.decide.Lock()
	defer m.decide.Unlock()
	return m.runAdjustLocked(ctx, zone, trigger)
}

// runAdjustLocked is runAdjust for callers that hold the decide lock.
func (m *Master) runAdjustLocked(ctx context.Context, zone, trigger string) (AdjustResult, error) {
	var res AdjustResult
	zones := []string{zone}
	if zone == "" {
		rows, err := m.st.Zones(ctx)
		if err != nil {
			return res, mapStoreErr(err)
		}
		zones = zones[:0]
		for _, z := range rows {
			zones = append(zones, z.ID)
		}
	}
	for _, z := range zones {
		if err := m.adjustZone(ctx, z, trigger, &res); err != nil {
			m.recordRetry(z)
			m.log.Error("adjustment failed", "zone", z, "trigger", trigger, "error", err)
			res.Failed++
			continue
		}
		m.clearRetry(z)
	}
	if res.Failed > 0 {
		return res, fmt.Errorf("%w: %d zone(s), retry scheduled", ErrAdjustFailed, res.Failed)
	}
	return res, nil
}

// adjustZone applies the plan of one zone. A failing change does not stop the pass: the others are still done,
// and the joined errors make the zone retry.
func (m *Master) adjustZone(ctx context.Context, zone, trigger string, res *AdjustResult) error {
	protected, err := m.protectedSet(ctx, zone)
	if err != nil {
		return err
	}
	blocks, err := m.activeBlocks(ctx, zone)
	if err != nil {
		return err
	}
	now := m.Now()
	var failed error
	for _, p := range planAdjust(blocks, protected) {
		if err := m.applyPlanned(ctx, zone, trigger, now, p, res); err != nil {
			failed = errors.Join(failed, err)
		}
	}
	return failed
}

// applyPlanned performs one planned change in its own store transaction.
func (m *Master) applyPlanned(ctx context.Context, zone, trigger string, now int64, p Planned, res *AdjustResult) error {
	d := p.Decision
	switch p.Kind {
	case AdjustFragmented:
		if d.AdminWide {
			res.Kept++
			m.alarm(ctx, "admin_wide_block_kept", zone+"/"+d.Target.String(), zone,
				"admin-wide block kept: it cannot be cut to the allowlists", map[string]any{"target": d.Target.String()})
			return nil
		}
		audit := m.audit("system", "decision.lifted_fragmented", zone+"/"+d.Target.String(),
			map[string]any{"trigger": trigger})
		if _, err := m.st.RemoveDecision(ctx, zone, d.ID, now, audit); err != nil {
			return fmt.Errorf("lift fragmented %s: %w", d.Target, err)
		}
		res.Lifted++
		m.notify(zone)
		return nil
	case AdjustLift:
		audit := m.audit("system", "decision.lifted", zone+"/"+d.Target.String(), map[string]any{"trigger": trigger})
		if _, err := m.st.RemoveDecision(ctx, zone, d.ID, now, audit); err != nil {
			return fmt.Errorf("lift %s: %w", d.Target, err)
		}
		res.Lifted++
		m.notify(zone)
		return nil
	case AdjustCut:
		parts, err := newParts(d, p.Parts)
		if err != nil {
			return err
		}
		audit := m.audit("system", "decision.cut", zone+"/"+d.Target.String(),
			map[string]any{"trigger": trigger, "parts": len(parts)})
		if _, err := m.st.ReplaceDecision(ctx, zone, d.ID, parts, now, audit); err != nil {
			return fmt.Errorf("cut %s: %w", d.Target, err)
		}
		res.Cut++
		m.notify(zone)
	}
	return nil
}

// activeBlocks returns all active block decisions of a zone, in version order.
func (m *Master) activeBlocks(ctx context.Context, zone string) ([]wire.Decision, error) {
	return m.activeDecisions(ctx, zone, wire.Block)
}

// activeDecisions returns all active decisions with the action of a zone, in version order.
func (m *Master) activeDecisions(ctx context.Context, zone string, action wire.Action) ([]wire.Decision, error) {
	var out []wire.Decision
	var after uint64
	now := m.Now()
	for {
		page, err := m.st.ListDecisions(ctx, zone, store.DecisionFilter{Action: action}, now, after, 1000)
		if err != nil {
			return nil, mapStoreErr(err)
		}
		out = append(out, page...)
		if len(page) < 1000 {
			return out, nil
		}
		after = page[len(page)-1].Version
	}
}

// newParts builds the decisions that replace a cut block: same content, new IDs, one per part.
func newParts(d wire.Decision, parts []netip.Prefix) ([]wire.Decision, error) {
	out := make([]wire.Decision, 0, len(parts))
	for _, p := range parts {
		id, err := newID()
		if err != nil {
			return nil, err
		}
		c := d
		c.ID = id
		c.Target = p
		c.Version = 0
		out = append(out, c)
	}
	return out, nil
}

// recordRetry sets the backoff of a zone after a failed pass: 10 minutes, doubling, at most 6 hours.
func (m *Master) recordRetry(zone string) {
	m.mu.Lock()
	r := m.retry[zone]
	if r == nil {
		r = &retryState{}
		m.retry[zone] = r
	}
	r.failures++
	backoff := retryBackoff(r.failures)
	r.due = m.Now() + backoff.Milliseconds()
	m.mu.Unlock()
	// Raised on every failed pass, at most once a day while the failure lasts.
	m.alarmEvery(context.Background(), 24*time.Hour, "adjustment_failed", "adjustment_failed/"+zone, zone,
		"adjustment of existing blocks failed; retry scheduled", map[string]any{"retry_in_ms": backoff.Milliseconds()})
}

func (m *Master) clearRetry(zone string) {
	m.mu.Lock()
	delete(m.retry, zone)
	m.mu.Unlock()
}

// retryDue runs the adjustment again for zones whose backoff has passed.
func (m *Master) retryDue(ctx context.Context) error {
	now := m.Now()
	m.mu.Lock()
	var due []string
	for z, r := range m.retry {
		if r.due <= now {
			due = append(due, z)
		}
	}
	m.mu.Unlock()
	var errs error
	for _, z := range due {
		if _, err := m.runAdjust(ctx, z, "retry"); err != nil {
			errs = errors.Join(errs, err)
		}
	}
	return errs
}

// retryBackoff is 10 minutes for the first failure, doubling, capped at 6 hours.
func retryBackoff(failures int) time.Duration {
	d := 10 * time.Minute
	for i := 1; i < failures && d < 6*time.Hour; i++ {
		d *= 2
	}
	if d > 6*time.Hour {
		d = 6 * time.Hour
	}
	return d
}
