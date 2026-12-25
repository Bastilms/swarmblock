package master

import (
	"context"
	"net/http"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// touchInterval limits how often a heartbeat writes the last-seen time of a client.
const touchInterval = 30 * time.Second

// Limits of the enforcer report. They bound what a client can make the master store and log.
const (
	maxReportCounters = 64
	maxReportName     = 64
	maxReportSources  = 8
)

// handleHeartbeat takes the report of a client. The report replaces the previous one only if it is valid; the
// alarms of its content are raised by judgeHeartbeat.
func (m *Master) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, err := m.authenticate(ctx, r, store.KindClient, store.KindBouncer)
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	if !m.takeToken("heartbeat", zoneKey(c)) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	var hb wire.Heartbeat
	if err := decodeLimited(w, r, wire.MaxHeartbeatBytes, &hb); err != nil {
		http.Error(w, "invalid heartbeat", http.StatusBadRequest)
		return
	}
	m.judgeHeartbeat(ctx, c, hb)
	if err := m.touch(ctx, c); err != nil {
		m.log.Error("touch client", "zone", c.zone, "client", c.id, "error", err)
	}
	m.storeVersion(ctx, c, hb.Version)
	writeJSON(w, wire.HeartbeatAck{ServerTimeMs: m.Now()})
}

// clientReport is what the master keeps per client from its heartbeats (in memory only).
type clientReport struct {
	rep                 *wire.EnforcerReport
	receivedMs          int64
	unreachable         bool
	invalidStreak       int
	awaitingSinceMs     int64 // first heartbeat that reported the start-up wait; 0 if none
	scenarioVersion     uint64
	scenarioDiffSinceMs int64 // first heartbeat with another scenario version; 0 if it matches
	// counters is the last value of each cumulative enforcer counter, see enforcerIncrease.
	counters map[string]int64
}

// storeVersion keeps the program version a client reported. Only a change is written. An invalid or missing
// version counts as not reported and is stored as empty.
func (m *Master) storeVersion(ctx context.Context, c caller, version string) {
	if !wire.ValidVersion(version) {
		version = ""
	}
	if version == c.client.Version {
		return
	}
	if err := m.st.SetClientVersion(ctx, c.zone, c.id, version); err != nil {
		m.log.Error("store client version", "zone", c.zone, "client", c.id, "error", err)
	}
}

// touch writes the last-seen time of a client, at most once per touchInterval.
func (m *Master) touch(ctx context.Context, c caller) error {
	now := m.Now()
	key := zoneKey(c)
	m.mu.Lock()
	last := m.lastSeen[key]
	if now-last < touchInterval.Milliseconds() {
		m.mu.Unlock()
		return nil
	}
	m.lastSeen[key] = now
	m.mu.Unlock()
	return m.st.TouchClient(ctx, c.zone, c.id, now)
}

// Limits of the enforcer report that the report itself is judged by. The reference drops a report whose time is
// implausible, or whose cases are malformed; one case with an implausible time is dropped alone.
const (
	reportMaxClockAhead = 5 * time.Minute
	reportMaxAge        = 24 * time.Hour
	reportMaxCaseAge    = 366 * 24 * time.Hour
	// invalidReportStreak is how many dropped reports in a row raise the alarm.
	invalidReportStreak = 5
	// awaitingControlAlarm is how long a client may wait for its first control frame.
	awaitingControlAlarm = 15 * time.Minute
	// scenarioStaleAlarm is how long a client may run another scenario version than the master.
	scenarioStaleAlarm = 24 * time.Hour
	// decisionIDLen is the length of a decision ID in hex.
	decisionIDLen = 32
)

// judgeHeartbeat stores the report of a client if it is valid, and raises the alarms of the report, the heartbeat
// and the scenario version. A dropped report only counts towards the invalid streak.
func (m *Master) judgeHeartbeat(ctx context.Context, c caller, hb wire.Heartbeat) {
	now := m.Now()
	key := zoneKey(c)
	var rep *wire.EnforcerReport
	dropped := false
	if hb.Report != nil {
		if err := validateReport(hb.Report); err != nil {
			m.met.batchesRejected.Inc(c.zone, "heartbeat")
			dropped = true
		} else if err := checkReportTimes(hb.Report, now); err != nil {
			m.met.batchesRejected.Inc(c.zone, "heartbeat")
			dropped = true
		} else {
			rep = hb.Report
		}
	}

	m.reportsMu.Lock()
	if m.reports == nil {
		m.reports = map[string]*clientReport{}
	}
	cr := m.reports[key]
	if cr == nil {
		cr = &clientReport{}
		m.reports[key] = cr
	}
	cr.unreachable = hb.EnforcerUnreachable
	cr.scenarioVersion = hb.ScenarioVersion
	if dropped {
		cr.invalidStreak++
	}
	var inc map[string]int64
	if rep != nil {
		cr.invalidStreak = 0
		cr.rep, cr.receivedMs = rep, now
		if cr.counters == nil {
			cr.counters = map[string]int64{}
		}
		inc = enforcerIncrease(cr.counters, rep.Counters)
		if awaitingControl(rep) {
			if cr.awaitingSinceMs == 0 {
				cr.awaitingSinceMs = now
			}
		} else {
			cr.awaitingSinceMs = 0
		}
	}
	streak, awaitingSince := cr.invalidStreak, cr.awaitingSinceMs
	m.reportsMu.Unlock()
	for name, n := range inc {
		m.countStat(now, "zone", c.zone, c.id, "enforcer", name, float64(n))
	}

	if hb.EnforcerUnreachable {
		m.alarm(ctx, "enforcer_unreachable", "enforcer_unreachable/"+key, c.zone,
			"enforcer of a client is unreachable", map[string]any{"client": c.id})
	}
	if rep != nil {
		m.judgeReport(ctx, c, rep, now)
	}
	if dropped && streak >= invalidReportStreak {
		m.alarm(ctx, "enforcer_report_invalid", "enforcer_report_invalid/"+key, c.zone,
			"enforcer reports are dropped", map[string]any{"client": c.id, "streak": streak})
	}
	if awaitingSince != 0 && now-awaitingSince > awaitingControlAlarm.Milliseconds() {
		m.alarm(ctx, "enforcer_awaiting_control", "enforcer_awaiting_control/"+key, c.zone,
			"enforcer waits for its first control frame", map[string]any{"client": c.id})
	}
	m.judgeScenario(ctx, c, hb.ScenarioVersion, now)
}

// judgeReport raises the alarms of one valid report: list expired, dry run nobody requested, rejected entries,
// sync errors.
func (m *Master) judgeReport(ctx context.Context, c caller, rep *wire.EnforcerReport, now int64) {
	key := zoneKey(c)
	if rep.ListExpired {
		m.alarm(ctx, "enforcer_list_expired", "enforcer_list_expired/"+key, c.zone,
			"enforcer has no valid list", map[string]any{"client": c.id})
	}
	if rep.DryRun && !onlyStartupWait(rep) {
		requested, err := m.dryRunRequested(ctx, c, now)
		if err != nil {
			m.log.Error("dry run state", "zone", c.zone, "client", c.id, "error", err)
		} else if !requested {
			m.alarm(ctx, "dry_run_unrequested", "dry_run_unrequested/"+key, c.zone,
				"dry run is active on a client, but the master did not request it", map[string]any{"client": c.id})
		}
	}
	if rep.Counters["rejected_entries"]+rep.Counters["rejected_wide_blocks"] > 0 {
		m.alarm(ctx, "enforcer_rejected", "enforcer_rejected/"+key, c.zone,
			"enforcer rejected entries of the list", map[string]any{"client": c.id})
	}
	if rep.Counters["sync_errors"] > 0 {
		m.alarm(ctx, "enforcer_sync_errors", "enforcer_sync_errors/"+key, c.zone,
			"enforcer had sync errors", map[string]any{"client": c.id})
	}
}

// judgeScenario alarms when a client has run a scenario version other than the master's for longer than a day.
// The time since the mismatch began is kept per client; a matching version clears it.
func (m *Master) judgeScenario(ctx context.Context, c caller, version uint64, now int64) {
	m.mu.Lock()
	want := m.scenVersion
	m.mu.Unlock()
	key := zoneKey(c)
	m.reportsMu.Lock()
	cr := m.reports[key]
	if want == 0 || version == want {
		cr.scenarioDiffSinceMs = 0
	} else if cr.scenarioDiffSinceMs == 0 {
		cr.scenarioDiffSinceMs = now
	}
	since := cr.scenarioDiffSinceMs
	m.reportsMu.Unlock()
	if since != 0 && now-since > scenarioStaleAlarm.Milliseconds() {
		m.alarm(ctx, "scenario_version_stale", "scenario_version_stale/"+key, c.zone,
			"client runs another scenario version than the master", map[string]any{"client": c.id, "version": version})
	}
}

// dryRunRequested reports whether the master asked for a dry run that applies to the client: the master, the zone
// or the client itself, while the switch is on and not expired.
func (m *Master) dryRunRequested(ctx context.Context, c caller, now int64) (bool, error) {
	zone, err := m.st.Zone(ctx, c.zone)
	if err != nil {
		return false, mapStoreErr(err)
	}
	master, err := m.MasterDryRun(ctx)
	if err != nil {
		return false, err
	}
	on := func(d wire.DryRun) bool { return d.Enabled && (d.UntilMs == 0 || d.UntilMs > now) }
	return on(master) || on(zone.DryRun) || on(c.client.DryRun), nil
}

// awaitingControl reports whether the report names the start-up wait for a control frame as its dry-run source.
func awaitingControl(rep *wire.EnforcerReport) bool {
	for _, s := range rep.DrySources {
		if s == wire.DryAwaitingControl {
			return true
		}
	}
	return false
}

// onlyStartupWait reports whether the dry run of a report is the start-up wait alone, which is expected.
func onlyStartupWait(rep *wire.EnforcerReport) bool {
	if len(rep.DrySources) == 0 {
		return false
	}
	for _, s := range rep.DrySources {
		if s != wire.DryAwaitingControl {
			return false
		}
	}
	return true
}

// checkReportTimes refuses a report whose time is implausible and removes the cases whose time is. A malformed case
// refuses the whole report.
func checkReportTimes(rep *wire.EnforcerReport, now int64) error {
	if rep.TimeMs <= 0 || rep.TimeMs > now+reportMaxClockAhead.Milliseconds() ||
		rep.TimeMs < now-reportMaxAge.Milliseconds() {
		return errInvalidReport
	}
	for _, c := range rep.Cases {
		if !c.Target.IsValid() || (c.DecisionID != "" && len(c.DecisionID) != decisionIDLen) {
			return errInvalidReport
		}
	}
	kept := rep.Cases[:0]
	for _, c := range rep.Cases {
		if c.TimeMs > 0 && c.TimeMs <= rep.TimeMs+reportMaxClockAhead.Milliseconds() &&
			c.TimeMs >= rep.TimeMs-reportMaxCaseAge.Milliseconds() {
			kept = append(kept, c)
		}
	}
	rep.Cases = kept
	return nil
}

// EnforcerReport returns the latest valid report of a client, when it was received, and whether its enforcer was
// unreachable at the last heartbeat. The report is nil if none was received since the start.
func (m *Master) EnforcerReport(zone, id string) (rep *wire.EnforcerReport, receivedMs int64, unreachable bool) {
	m.reportsMu.Lock()
	defer m.reportsMu.Unlock()
	cr := m.reports[zone+"/"+id]
	if cr == nil {
		return nil, 0, false
	}
	return cr.rep, cr.receivedMs, cr.unreachable
}

// ScenarioVersion returns the scenario version the client reported at its last heartbeat (0 if none).
func (m *Master) ScenarioVersion(zone, id string) uint64 {
	m.reportsMu.Lock()
	defer m.reportsMu.Unlock()
	if cr := m.reports[zone+"/"+id]; cr != nil {
		return cr.scenarioVersion
	}
	return 0
}

// forgetReport drops the report and the alarm state of a client that was suspended or removed.
func (m *Master) forgetReport(zone, id string) {
	m.reportsMu.Lock()
	delete(m.reports, zone+"/"+id)
	m.reportsMu.Unlock()
}

func validateReport(rep *wire.EnforcerReport) error {
	if len(rep.Cases) > wire.MaxReportCases || len(rep.Counters) > maxReportCounters || len(rep.DrySources) > maxReportSources {
		return errInvalidReport
	}
	if len(rep.Backend) > maxReportName {
		return errInvalidReport
	}
	for k := range rep.Counters {
		if len(k) > maxReportName {
			return errInvalidReport
		}
	}
	return nil
}
