//! Enforcer reports that clients attach to their heartbeat.
//!
//! The master validates each report strictly. A report that fails the check as a whole is
//! dropped with a counted reason; the heartbeat itself always succeeds. A single case with an
//! implausible time is skipped (and counted), the rest of the report is kept. A valid report
//! replaces the previous one of the client (memory only: after a master restart, clients send a
//! new report with the next heartbeat). The conditions in [`Condition`] raise an alarm, as audit
//! entry and metric, at most once per client and condition within [`ALARM_DEDUPE_MS`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

use ipnet::IpNet;
use serde_json::json;
use swarmblock_proto::v1::{CaseKind, DryRunSource, EnforcerCase, EnforcerReport, IpPrefix};

use crate::error::MasterError;
use crate::state::{MasterState, MasterStore};
use crate::store::Millis;

/// Maximum number of cases in one report.
pub const MAX_REPORT_CASES: usize = 20;
/// Maximum number of dry-run sources in one report.
pub const MAX_DRY_RUN_SOURCES: usize = 8;
/// Maximum length of the backend name.
pub const MAX_BACKEND_LEN: usize = 32;
/// Length of a decision ID.
pub const DECISION_ID_LEN: usize = 16;
/// A report or case may be this far ahead of the master clock (clock skew).
pub const MAX_CLOCK_AHEAD_MS: Millis = 5 * 60 * 1000;
/// A report must not be older than this compared with the master clock.
pub const MAX_REPORT_AGE_MS: Millis = 24 * 60 * 60 * 1000;
/// A case must not be older than this compared with its report (the buffer keeps the most
/// recent cases, which can be old on a quiet client).
pub const MAX_CASE_AGE_MS: Millis = 366 * 24 * 60 * 60 * 1000;
/// Minimum time between two alarms of the same client and condition.
pub const ALARM_DEDUPE_MS: Millis = 60 * 60 * 1000;
/// Above this number of remembered alarm times, expired ones are removed.
const ALARM_CLEANUP_THRESHOLD: usize = 10_000;
/// Time in `awaiting-control` (fail-safe dry run at start-up) after which the master alarms.
pub const AWAITING_CONTROL_ALARM_MS: Millis = 15 * 60 * 1000;
/// Consecutive dropped reports of one client after which the master alarms.
pub const INVALID_REPORT_STREAK: u32 = 5;

/// Reason for dropping a report (metric label).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// Section missing (counters or state).
    Missing,
    /// Backend name empty, too long or not printable.
    Backend,
    /// Too many dry-run sources, or a source value that is not known.
    DryRunSource,
    /// Too many cases.
    TooManyCases,
    /// Unknown or unset case kind.
    Kind,
    /// Prefix does not parse, is not canonical or has a wrong length.
    Prefix,
    /// Decision ID has the wrong length.
    DecisionId,
    /// Report time implausible.
    Time,
}

impl DropReason {
    /// Label value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Backend => "backend",
            Self::DryRunSource => "dry_run_sources",
            Self::TooManyCases => "too_many_cases",
            Self::Kind => "kind",
            Self::Prefix => "prefix",
            Self::DecisionId => "decision_id",
            Self::Time => "time",
        }
    }
}

/// Alarm condition (metric label and audit action suffix).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Condition {
    /// The enforcer did not answer the client's status request.
    EnforcerUnreachable,
    /// The signed list has expired or the fallback state is enforced.
    ListExpiredOrFallback,
    /// Entries were rejected at the last reconciliation.
    RejectedEntries,
    /// Dry run is active on the client by a source other than the start-up wait, although the
    /// master did not request it.
    DryRunUnrequested,
    /// The client has waited for its first control frame for longer than
    /// [`AWAITING_CONTROL_ALARM_MS`].
    EnforcerAwaitingControl,
    /// The client sent [`INVALID_REPORT_STREAK`] reports in a row that the master dropped.
    EnforcerReportInvalid,
}

impl Condition {
    /// Label value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EnforcerUnreachable => "enforcer_unreachable",
            Self::ListExpiredOrFallback => "list_expired_or_fallback",
            Self::RejectedEntries => "rejected_entries",
            Self::DryRunUnrequested => "dry_run_unrequested",
            Self::EnforcerAwaitingControl => "enforcer_awaiting_control",
            Self::EnforcerReportInvalid => "enforcer_report_invalid",
        }
    }

    /// Audit action.
    #[must_use]
    pub fn audit_action(self) -> &'static str {
        match self {
            Self::EnforcerUnreachable => "alarm.enforcer_unreachable",
            Self::ListExpiredOrFallback => "alarm.list_expired_or_fallback",
            Self::RejectedEntries => "alarm.rejected_entries",
            Self::DryRunUnrequested => "alarm.dry_run_unrequested",
            Self::EnforcerAwaitingControl => "alarm.enforcer_awaiting_control",
            Self::EnforcerReportInvalid => "alarm.enforcer_report_invalid",
        }
    }
}

/// Network of a prefix; `None` if it does not parse, is not canonical or has a wrong length.
pub(crate) fn prefix_net(p: &IpPrefix) -> Option<IpNet> {
    let ip = match p.addr.len() {
        4 => IpAddr::from(<[u8; 4]>::try_from(p.addr.as_slice()).ok()?),
        16 => IpAddr::from(<[u8; 16]>::try_from(p.addr.as_slice()).ok()?),
        _ => return None,
    };
    let len = u8::try_from(p.prefix_len).ok()?;
    let net = IpNet::new(ip, len).ok()?;
    // Only canonical networks (host bits zero) are accepted.
    (net.trunc() == net).then_some(net)
}

fn case_kind_ok(kind: i32) -> bool {
    CaseKind::try_from(kind).is_ok_and(|k| k != CaseKind::Unspecified)
}

fn dry_run_source_ok(source: i32) -> bool {
    DryRunSource::try_from(source).is_ok_and(|s| s != DryRunSource::Unspecified)
}

/// Checks of a case other than its time. A violation drops the whole report.
fn validate_case_fields(c: &EnforcerCase) -> Result<(), DropReason> {
    if !case_kind_ok(c.kind) {
        return Err(DropReason::Kind);
    }
    let target = c.target.as_ref().ok_or(DropReason::Prefix)?;
    prefix_net(target).ok_or(DropReason::Prefix)?;
    if !(c.decision_id.is_empty() || c.decision_id.len() == DECISION_ID_LEN) {
        return Err(DropReason::DecisionId);
    }
    Ok(())
}

/// Whether the time of a case is plausible compared with its report. An implausible case is
/// skipped, not the whole report.
fn case_time_plausible(c: &EnforcerCase, report_time_ms: Millis) -> bool {
    c.time_ms > 0
        && c.time_ms <= report_time_ms.saturating_add(MAX_CLOCK_AHEAD_MS)
        && c.time_ms >= report_time_ms.saturating_sub(MAX_CASE_AGE_MS)
}

/// Strict validation of a report received at master time `now`. A violation of the report as a
/// whole drops it (the error). A case with an implausible time is removed from `r` instead; the
/// number of removed cases is returned.
pub fn validate(r: &mut EnforcerReport, now: Millis) -> Result<usize, DropReason> {
    if r.counters.is_none() {
        return Err(DropReason::Missing);
    }
    {
        let state = r.state.as_ref().ok_or(DropReason::Missing)?;
        let backend_ok = (1..=MAX_BACKEND_LEN).contains(&state.backend.len())
            && state.backend.bytes().all(|b| b.is_ascii_graphic());
        if !backend_ok {
            return Err(DropReason::Backend);
        }
        let sources_ok = state.dry_run_sources.len() <= MAX_DRY_RUN_SOURCES
            && state.dry_run_sources.iter().all(|&s| dry_run_source_ok(s));
        if !sources_ok {
            return Err(DropReason::DryRunSource);
        }
    }
    if r.cases.len() > MAX_REPORT_CASES {
        return Err(DropReason::TooManyCases);
    }
    let plausible = r.report_time_ms > 0
        && r.report_time_ms <= now.saturating_add(MAX_CLOCK_AHEAD_MS)
        && r.report_time_ms >= now.saturating_sub(MAX_REPORT_AGE_MS);
    if !plausible {
        return Err(DropReason::Time);
    }
    for c in &r.cases {
        validate_case_fields(c)?;
    }
    let report_time_ms = r.report_time_ms;
    let before = r.cases.len();
    r.cases.retain(|c| case_time_plausible(c, report_time_ms));
    Ok(before - r.cases.len())
}

/// What the master knows about one heartbeat and the client's history.
#[derive(Debug, Clone, Copy)]
pub struct Facts<'a> {
    /// The valid report of this heartbeat, if any.
    pub report: Option<&'a EnforcerReport>,
    /// A report was sent with this heartbeat and dropped by [`validate`].
    pub dropped: bool,
    /// The daemon could not reach its enforcer for this heartbeat.
    pub unreachable: bool,
    /// The master requests dry run for the client (see [`dry_run_requested`]).
    pub dry_run_requested: bool,
    /// Consecutive dropped reports of the client, including this one.
    pub invalid_streak: u32,
    /// Master time the client was first seen in `awaiting-control` (kept until a report without
    /// that source arrives).
    pub awaiting_since: Option<Millis>,
    /// Master time of the heartbeat.
    pub now: Millis,
}

/// Conditions that hold for this heartbeat.
#[must_use]
pub fn conditions(f: &Facts<'_>) -> Vec<Condition> {
    let mut out = Vec::new();
    if f.unreachable {
        out.push(Condition::EnforcerUnreachable);
    }
    if let Some(r) = f.report {
        if let Some(st) = r.state.as_ref() {
            if st.list_expired || st.fallback_active {
                out.push(Condition::ListExpiredOrFallback);
            }
            // The start-up dry run (awaiting-control) alone is expected and does not count. A
            // report without any source comes from a client before the sources were sent: its
            // dry run is unknown and alarms as before.
            let only_startup_wait = !st.dry_run_sources.is_empty()
                && st
                    .dry_run_sources
                    .iter()
                    .all(|&s| s == DryRunSource::AwaitingControl as i32);
            if st.dry_run_active && !only_startup_wait && !f.dry_run_requested {
                out.push(Condition::DryRunUnrequested);
            }
        }
        if let Some(c) = r.counters.as_ref() {
            if c.rejected_entries.saturating_add(c.rejected_wide_blocks) > 0 {
                out.push(Condition::RejectedEntries);
            }
        }
    }
    if f.awaiting_since
        .is_some_and(|t| f.now.saturating_sub(t) > AWAITING_CONTROL_ALARM_MS)
    {
        out.push(Condition::EnforcerAwaitingControl);
    }
    if f.dropped && f.invalid_streak >= INVALID_REPORT_STREAK {
        out.push(Condition::EnforcerReportInvalid);
    }
    out
}

/// What one heartbeat delivered, as the store takes it.
#[derive(Debug, Default)]
pub struct Delivery {
    /// Valid report of the heartbeat (already validated).
    pub report: Option<EnforcerReport>,
    /// A report was sent and dropped.
    pub dropped: bool,
    /// The enforcer did not answer.
    pub unreachable: bool,
    /// The master requests dry run for the client.
    pub dry_run_requested: bool,
}

/// Latest state of one client's enforcer, as stored.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    /// Latest valid report, if any.
    pub report: Option<EnforcerReport>,
    /// Master time the report was received (Unix ms; 0 if none).
    pub received_ms: Millis,
    /// Whether the last heartbeat reported that the enforcer did not answer.
    pub unreachable: bool,
}

type Key = (String, String);

#[derive(Debug, Default)]
struct Inner {
    latest: HashMap<Key, Snapshot>,
    alarms: HashMap<(String, String, Condition), Millis>,
    /// Consecutive dropped reports per client; reset by a valid report.
    invalid_streak: HashMap<Key, u32>,
    /// First master time of the current `awaiting-control` phase per client.
    awaiting_since: HashMap<Key, Millis>,
}

/// In-memory store of the enforcer reports and the alarm state.
#[derive(Debug, Default)]
pub struct EnforcerReports {
    inner: Mutex<Inner>,
}

impl EnforcerReports {
    /// Empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Latest state of a client.
    #[must_use]
    pub fn snapshot(&self, zone_id: &str, client_id: &str) -> Option<Snapshot> {
        self.lock()
            .latest
            .get(&(zone_id.to_owned(), client_id.to_owned()))
            .cloned()
    }

    /// Stores what a heartbeat delivered and updates the per-client history. A valid report
    /// replaces the previous one, the unreachable flag is always taken from the heartbeat.
    /// Returns the conditions whose alarm is due now (not raised within [`ALARM_DEDUPE_MS`]) and
    /// records them as raised.
    pub fn record(
        &self,
        zone_id: &str,
        client_id: &str,
        now: Millis,
        d: Delivery,
    ) -> Vec<Condition> {
        let mut g = self.lock();
        let key = (zone_id.to_owned(), client_id.to_owned());
        let streak = if d.dropped {
            let s = g.invalid_streak.entry(key.clone()).or_insert(0);
            *s = s.saturating_add(1);
            *s
        } else if d.report.is_some() {
            g.invalid_streak.remove(&key);
            0
        } else {
            g.invalid_streak.get(&key).copied().unwrap_or(0)
        };
        if let Some(r) = d.report.as_ref() {
            let awaiting = r.state.as_ref().is_some_and(|st| {
                st.dry_run_sources
                    .contains(&(DryRunSource::AwaitingControl as i32))
            });
            if awaiting {
                g.awaiting_since.entry(key.clone()).or_insert(now);
            } else {
                g.awaiting_since.remove(&key);
            }
        }
        let awaiting_since = g.awaiting_since.get(&key).copied();
        let conds = conditions(&Facts {
            report: d.report.as_ref(),
            dropped: d.dropped,
            unreachable: d.unreachable,
            dry_run_requested: d.dry_run_requested,
            invalid_streak: streak,
            awaiting_since,
            now,
        });
        let entry = g.latest.entry(key.clone()).or_default();
        entry.unreachable = d.unreachable;
        if let Some(r) = d.report {
            entry.report = Some(r);
            entry.received_ms = now;
        }
        let mut due = Vec::new();
        for c in conds {
            let alarm_key = (key.0.clone(), key.1.clone(), c);
            let last = g.alarms.get(&alarm_key).copied();
            if last.is_none_or(|t| now.saturating_sub(t) >= ALARM_DEDUPE_MS) {
                g.alarms.insert(alarm_key, now);
                due.push(c);
            }
        }
        if g.alarms.len() >= ALARM_CLEANUP_THRESHOLD {
            g.alarms
                .retain(|_, t| now.saturating_sub(*t) < ALARM_DEDUPE_MS);
        }
        due
    }

    /// Drops all state of a client that was removed or suspended: report, alarm dedupe and
    /// the start-up and drop histories.
    pub fn forget(&self, zone_id: &str, client_id: &str) {
        let mut g = self.lock();
        let key = (zone_id.to_owned(), client_id.to_owned());
        g.latest.remove(&key);
        g.invalid_streak.remove(&key);
        g.awaiting_since.remove(&key);
        g.alarms
            .retain(|(z, c, _), _| !(z == zone_id && c == client_id));
    }
}

fn active(enabled: bool, until: Option<Millis>, now: Millis) -> bool {
    enabled && until.is_none_or(|u| u > now)
}

/// Whether the master currently requests dry run for the client: master-wide, zone or client
/// switch, each with its expiry (the sources of the control information).
async fn dry_run_requested<S: MasterStore>(
    state: &MasterState<S>,
    zone_id: &str,
    client_id: &str,
    now: Millis,
) -> Result<bool, MasterError> {
    let master = state.master_dry_run().await?;
    if active(master.enabled, master.until, now) {
        return Ok(true);
    }
    let zone = state.store.get_zone(zone_id).await?;
    if zone.is_some_and(|z| active(z.dry_run, z.dry_run_until, now)) {
        return Ok(true);
    }
    let client = state.store.get_client(zone_id, client_id).await?;
    Ok(client.is_some_and(|c| active(c.dry_run, c.dry_run_until, now)))
}

/// Handles the report and the unreachable flag of one heartbeat. Never fails: an invalid
/// report is dropped and counted, a storage error is logged.
pub async fn record_heartbeat<S: MasterStore>(
    state: &MasterState<S>,
    zone_id: &str,
    client_id: &str,
    report: Option<EnforcerReport>,
    unreachable: bool,
) {
    let now = state.now();
    let mut dropped = false;
    let valid = match report {
        Some(mut r) => match validate(&mut r, now) {
            Ok(skipped) => {
                crate::metrics::enforcer_report(zone_id);
                if skipped > 0 {
                    crate::metrics::enforcer_cases_skipped(zone_id, "time", skipped as u64);
                    tracing::warn!(
                        zone = zone_id,
                        client = client_id,
                        skipped,
                        "enforcer report: cases with implausible time skipped"
                    );
                }
                Some(r)
            }
            Err(reason) => {
                dropped = true;
                crate::metrics::enforcer_report_dropped(zone_id, reason.as_str());
                tracing::warn!(
                    zone = zone_id,
                    client = client_id,
                    reason = reason.as_str(),
                    "enforcer report dropped"
                );
                None
            }
        },
        None => None,
    };
    let requested = match valid.as_ref().and_then(|r| r.state.as_ref()) {
        Some(st) if st.dry_run_active => {
            match dry_run_requested(state, zone_id, client_id, now).await {
                Ok(v) => v,
                Err(e) => {
                    // Without a known state no alarm is raised for this heartbeat.
                    tracing::error!(zone = zone_id, client = client_id, error = %e, "cannot read the dry-run request");
                    true
                }
            }
        }
        _ => true,
    };
    let report_time_ms = valid.as_ref().map(|r| r.report_time_ms);
    let due = state.enforcer_reports.record(
        zone_id,
        client_id,
        now,
        Delivery {
            report: valid,
            dropped,
            unreachable,
            dry_run_requested: requested,
        },
    );
    for c in due {
        crate::metrics::enforcer_alarm(zone_id, c.as_str());
        tracing::error!(
            zone = zone_id,
            client = client_id,
            condition = c.as_str(),
            "ALARM: enforcer of the client reports a problem"
        );
        state
            .audit(
                "system",
                c.audit_action(),
                Some(format!("{zone_id}/{client_id}")),
                json!({ "condition": c.as_str(), "report_time_ms": report_time_ms }),
            )
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use swarmblock_proto::v1::{EnforcerCounters, EnforcerState};

    const NOW: Millis = 1_700_000_000_000;
    const AWAITING: i32 = DryRunSource::AwaitingControl as i32;
    const LOCAL: i32 = DryRunSource::Local as i32;

    fn base() -> EnforcerReport {
        EnforcerReport {
            report_time_ms: NOW,
            counters: Some(EnforcerCounters::default()),
            state: Some(EnforcerState {
                backend: "nftables".into(),
                dry_run_active: false,
                list_version: 1,
                fallback_active: false,
                list_expired: false,
                dry_run_sources: vec![],
            }),
            cases: vec![],
        }
    }

    fn with_rejected(rejected: u64) -> EnforcerReport {
        let mut r = base();
        r.counters.as_mut().unwrap().rejected_entries = rejected;
        r
    }

    fn dry_run(sources: Vec<i32>) -> EnforcerReport {
        let mut r = base();
        let st = r.state.as_mut().unwrap();
        st.dry_run_active = true;
        st.dry_run_sources = sources;
        r
    }

    fn case(kind: i32, addr: Vec<u8>, len: u32, id: Vec<u8>, time: Millis) -> EnforcerCase {
        EnforcerCase {
            kind,
            target: Some(IpPrefix {
                addr,
                prefix_len: len,
            }),
            decision_id: id,
            time_ms: time,
        }
    }

    fn cut(time: Millis) -> EnforcerCase {
        case(CaseKind::Cut as i32, vec![192, 0, 2, 0], 24, vec![], time)
    }

    fn facts(report: Option<&EnforcerReport>) -> Facts<'_> {
        Facts {
            report,
            dropped: false,
            unreachable: false,
            dry_run_requested: true,
            invalid_streak: 0,
            awaiting_since: None,
            now: NOW,
        }
    }

    fn unreachable() -> Delivery {
        Delivery {
            unreachable: true,
            dry_run_requested: true,
            ..Default::default()
        }
    }

    fn delivered(report: EnforcerReport) -> Delivery {
        Delivery {
            report: Some(report),
            dry_run_requested: true,
            ..Default::default()
        }
    }

    fn dropped() -> Delivery {
        Delivery {
            dropped: true,
            dry_run_requested: true,
            ..Default::default()
        }
    }

    #[test]
    fn a_plausible_report_is_valid() {
        let mut r = base();
        r.cases = vec![
            case(
                CaseKind::Cut as i32,
                vec![192, 0, 2, 0],
                24,
                vec![1; 16],
                NOW,
            ),
            case(
                CaseKind::ImmediateRejectedLimit as i32,
                vec![0; 16],
                128,
                vec![],
                NOW - 1000,
            ),
        ];
        assert_eq!(validate(&mut r, NOW), Ok(0));
        assert_eq!(r.cases.len(), 2);
        // An empty report (no cases) is valid as well.
        assert_eq!(validate(&mut base(), NOW), Ok(0));
    }

    #[test]
    fn invalid_reports_are_rejected_with_reason() {
        let mut r = base();
        r.counters = None;
        assert_eq!(validate(&mut r, NOW), Err(DropReason::Missing));

        let mut r = base();
        r.state.as_mut().unwrap().backend = String::new();
        assert_eq!(validate(&mut r, NOW), Err(DropReason::Backend));
        let mut r = base();
        r.state.as_mut().unwrap().backend = "x".repeat(MAX_BACKEND_LEN + 1);
        assert_eq!(validate(&mut r, NOW), Err(DropReason::Backend));
        let mut r = base();
        r.state.as_mut().unwrap().backend = "nft\u{7}".into();
        assert_eq!(validate(&mut r, NOW), Err(DropReason::Backend));

        let mut r = base();
        r.cases = (0..=MAX_REPORT_CASES)
            .map(|_| case(CaseKind::Cut as i32, vec![192, 0, 2, 0], 24, vec![], NOW))
            .collect();
        assert_eq!(validate(&mut r, NOW), Err(DropReason::TooManyCases));

        let mut r = base();
        r.cases = vec![case(0, vec![192, 0, 2, 0], 24, vec![], NOW)];
        assert_eq!(validate(&mut r, NOW), Err(DropReason::Kind));
        r.cases = vec![case(99, vec![192, 0, 2, 0], 24, vec![], NOW)];
        assert_eq!(validate(&mut r, NOW), Err(DropReason::Kind));

        // Prefixes: wrong length, too long, host bits set, missing.
        for (addr, len) in [
            (vec![192, 0, 2], 24),
            (vec![192, 0, 2, 0], 33),
            (vec![192, 0, 2, 1], 24),
            (vec![0; 16], 129),
        ] {
            let mut r = base();
            r.cases = vec![case(CaseKind::Cut as i32, addr, len, vec![], NOW)];
            assert_eq!(validate(&mut r, NOW), Err(DropReason::Prefix));
        }
        let mut r = base();
        r.cases = vec![EnforcerCase {
            kind: CaseKind::Cut as i32,
            target: None,
            decision_id: vec![],
            time_ms: NOW,
        }];
        assert_eq!(validate(&mut r, NOW), Err(DropReason::Prefix));

        let mut r = base();
        r.cases = vec![case(
            CaseKind::Cut as i32,
            vec![192, 0, 2, 0],
            24,
            vec![1; 15],
            NOW,
        )];
        assert_eq!(validate(&mut r, NOW), Err(DropReason::DecisionId));

        let mut r = base();
        r.report_time_ms = NOW + MAX_CLOCK_AHEAD_MS + 1;
        assert_eq!(validate(&mut r, NOW), Err(DropReason::Time));
        let mut r = base();
        r.report_time_ms = NOW - MAX_REPORT_AGE_MS - 1;
        assert_eq!(validate(&mut r, NOW), Err(DropReason::Time));
        let mut r = base();
        r.report_time_ms = 0;
        assert_eq!(validate(&mut r, NOW), Err(DropReason::Time));
    }

    #[test]
    fn implausible_case_time_skips_only_that_case() {
        let mut r = base();
        r.cases = vec![
            cut(NOW),
            cut(0),
            cut(NOW + MAX_CLOCK_AHEAD_MS + 1),
            cut(NOW - MAX_CASE_AGE_MS - 1),
            cut(NOW - 1000),
        ];
        assert_eq!(validate(&mut r, NOW), Ok(3));
        let times: Vec<Millis> = r.cases.iter().map(|c| c.time_ms).collect();
        assert_eq!(times, vec![NOW, NOW - 1000]);

        // The boundaries themselves are plausible.
        let mut r = base();
        r.cases = vec![cut(NOW + MAX_CLOCK_AHEAD_MS), cut(NOW - MAX_CASE_AGE_MS)];
        assert_eq!(validate(&mut r, NOW), Ok(0));
    }

    #[test]
    fn invalid_case_fields_still_drop_the_whole_report() {
        // A bad kind next to a skippable case: the report is dropped, not only the case.
        let mut r = base();
        r.cases = vec![cut(0), case(99, vec![192, 0, 2, 0], 24, vec![], NOW)];
        assert_eq!(validate(&mut r, NOW), Err(DropReason::Kind));
    }

    #[test]
    fn dry_run_sources_are_bounded_and_known() {
        let mut r = dry_run(vec![LOCAL, AWAITING]);
        assert_eq!(validate(&mut r, NOW), Ok(0));
        let mut r = dry_run(vec![0]);
        assert_eq!(validate(&mut r, NOW), Err(DropReason::DryRunSource));
        let mut r = dry_run(vec![99]);
        assert_eq!(validate(&mut r, NOW), Err(DropReason::DryRunSource));
        let mut r = dry_run(vec![LOCAL; MAX_DRY_RUN_SOURCES]);
        assert_eq!(validate(&mut r, NOW), Ok(0));
        let mut r = dry_run(vec![LOCAL; MAX_DRY_RUN_SOURCES + 1]);
        assert_eq!(validate(&mut r, NOW), Err(DropReason::DryRunSource));
    }

    #[test]
    fn conditions_follow_the_report_and_the_request() {
        assert!(conditions(&facts(None)).is_empty());
        let mut f = facts(None);
        f.unreachable = true;
        assert_eq!(conditions(&f), vec![Condition::EnforcerUnreachable]);

        let mut r = base();
        r.state.as_mut().unwrap().list_expired = true;
        r.counters.as_mut().unwrap().rejected_wide_blocks = 1;
        let c = conditions(&facts(Some(&r)));
        assert!(c.contains(&Condition::ListExpiredOrFallback));
        assert!(c.contains(&Condition::RejectedEntries));
        assert!(!c.contains(&Condition::DryRunUnrequested));

        let mut r = base();
        r.state.as_mut().unwrap().fallback_active = true;
        assert_eq!(
            conditions(&facts(Some(&r))),
            vec![Condition::ListExpiredOrFallback]
        );
    }

    #[test]
    fn dry_run_alarm_ignores_the_start_up_wait_only() {
        // Dry run by the master request: no alarm.
        assert!(conditions(&facts(Some(&dry_run(vec![LOCAL])))).is_empty());

        // Only awaiting-control, not requested: no alarm (expected at start-up).
        let waiting = dry_run(vec![AWAITING]);
        let mut f = facts(Some(&waiting));
        f.dry_run_requested = false;
        assert!(conditions(&f).is_empty());

        // A report without sources (client before the sources were sent): alarm as before.
        let unknown = dry_run(vec![]);
        let mut f = facts(Some(&unknown));
        f.dry_run_requested = false;
        assert_eq!(conditions(&f), vec![Condition::DryRunUnrequested]);

        // Another source active besides awaiting-control, not requested: alarm.
        let both = dry_run(vec![AWAITING, LOCAL]);
        let mut f = facts(Some(&both));
        f.dry_run_requested = false;
        assert_eq!(conditions(&f), vec![Condition::DryRunUnrequested]);
        let local = dry_run(vec![LOCAL]);
        let mut f = facts(Some(&local));
        f.dry_run_requested = false;
        assert_eq!(conditions(&f), vec![Condition::DryRunUnrequested]);
    }

    #[test]
    fn rejected_sum_saturates_instead_of_wrapping() {
        let mut r = with_rejected(u64::MAX);
        r.counters.as_mut().unwrap().rejected_wide_blocks = 1;
        assert_eq!(
            conditions(&facts(Some(&r))),
            vec![Condition::RejectedEntries]
        );
        let mut r = with_rejected(u64::MAX);
        r.counters.as_mut().unwrap().rejected_wide_blocks = u64::MAX;
        assert_eq!(
            conditions(&facts(Some(&r))),
            vec![Condition::RejectedEntries]
        );
        assert!(conditions(&facts(Some(&with_rejected(0)))).is_empty());
    }

    #[test]
    fn awaiting_control_alarm_needs_more_than_fifteen_minutes() {
        let mut f = facts(None);
        f.awaiting_since = Some(NOW);
        f.now = NOW + AWAITING_CONTROL_ALARM_MS;
        assert!(conditions(&f).is_empty());
        f.now = NOW + AWAITING_CONTROL_ALARM_MS + 1;
        assert_eq!(conditions(&f), vec![Condition::EnforcerAwaitingControl]);
    }

    #[test]
    fn dropped_report_alarm_at_the_fifth_drop_in_a_row() {
        let mut f = facts(None);
        f.dropped = true;
        f.invalid_streak = INVALID_REPORT_STREAK - 1;
        assert!(conditions(&f).is_empty());
        f.invalid_streak = INVALID_REPORT_STREAK;
        assert_eq!(conditions(&f), vec![Condition::EnforcerReportInvalid]);
        // Not dropped in this heartbeat (for example unreachable): no alarm from the streak.
        f.dropped = false;
        assert!(conditions(&f).is_empty());
    }

    #[test]
    fn streak_of_dropped_reports_is_reset_by_a_valid_report_only() {
        let store = EnforcerReports::new();
        for i in 0..4 {
            assert!(store.record("z1", "c1", NOW + i, dropped()).is_empty());
        }
        // A heartbeat without report does not reset the streak.
        assert!(store
            .record("z1", "c1", NOW + 4, Delivery::default())
            .is_empty());
        assert_eq!(
            store.record("z1", "c1", NOW + 5, dropped()),
            vec![Condition::EnforcerReportInvalid]
        );

        // A valid report resets it: four drops afterwards stay silent.
        let other = EnforcerReports::new();
        for i in 0..4 {
            other.record("z1", "c1", NOW + i, dropped());
        }
        assert!(other
            .record("z1", "c1", NOW + 4, delivered(base()))
            .is_empty());
        for i in 0..4 {
            assert!(other.record("z1", "c1", NOW + 5 + i, dropped()).is_empty());
        }
    }

    #[test]
    fn awaiting_control_keeps_first_seen_time_and_is_cleared_by_a_valid_report() {
        let store = EnforcerReports::new();
        assert!(store
            .record("z1", "c1", NOW, delivered(dry_run(vec![AWAITING])))
            .is_empty());
        // Seen again later: the first time stays.
        assert!(store
            .record(
                "z1",
                "c1",
                NOW + 10 * 60_000,
                delivered(dry_run(vec![AWAITING]))
            )
            .is_empty());
        assert_eq!(
            store.record(
                "z1",
                "c1",
                NOW + AWAITING_CONTROL_ALARM_MS + 1,
                delivered(dry_run(vec![AWAITING]))
            ),
            vec![Condition::EnforcerAwaitingControl]
        );

        // Control frame received: a report without awaiting-control clears the phase.
        let store = EnforcerReports::new();
        store.record("z1", "c1", NOW, delivered(dry_run(vec![AWAITING])));
        store.record("z1", "c1", NOW + 1, delivered(base()));
        assert!(store
            .record(
                "z1",
                "c1",
                NOW + 2 * AWAITING_CONTROL_ALARM_MS,
                delivered(base())
            )
            .is_empty());
        // A new phase starts from its own first-seen time.
        store.record(
            "z1",
            "c1",
            NOW + 3 * AWAITING_CONTROL_ALARM_MS,
            delivered(dry_run(vec![AWAITING])),
        );
        assert!(store
            .record(
                "z1",
                "c1",
                NOW + 3 * AWAITING_CONTROL_ALARM_MS + AWAITING_CONTROL_ALARM_MS,
                unreachable()
            )
            .iter()
            .all(|c| *c != Condition::EnforcerAwaitingControl));
    }

    #[test]
    fn alarms_are_deduplicated_per_client_and_condition_for_one_hour() {
        let store = EnforcerReports::new();
        assert_eq!(
            store.record("z1", "c1", NOW, unreachable()),
            vec![Condition::EnforcerUnreachable]
        );
        // Repeated within the hour: nothing.
        assert!(store
            .record("z1", "c1", NOW + ALARM_DEDUPE_MS - 1, unreachable())
            .is_empty());
        // Another client or zone is not deduplicated against this one.
        assert_eq!(
            store.record("z1", "c2", NOW, unreachable()),
            vec![Condition::EnforcerUnreachable]
        );
        assert_eq!(
            store.record("z2", "c1", NOW, unreachable()),
            vec![Condition::EnforcerUnreachable]
        );
        // Another condition of the same client is not deduplicated either.
        assert_eq!(
            store.record("z1", "c1", NOW, delivered(with_rejected(1))),
            vec![Condition::RejectedEntries]
        );
        // After the hour the alarm is raised again.
        assert_eq!(
            store.record("z1", "c1", NOW + ALARM_DEDUPE_MS, unreachable()),
            vec![Condition::EnforcerUnreachable]
        );
    }

    #[test]
    fn forget_removes_report_and_alarm_state_of_one_client_only() {
        let store = EnforcerReports::new();
        store.record("z1", "c1", NOW, delivered(base()));
        store.record("z1", "c1", NOW, unreachable());
        store.record("z1", "c2", NOW, delivered(base()));
        store.record("z1", "c2", NOW, unreachable());
        store.record("z1", "c1", NOW, dropped());

        store.forget("z1", "c1");
        assert!(store.snapshot("z1", "c1").is_none());
        assert!(store.snapshot("z1", "c2").is_some());
        // Alarm dedupe of the forgotten client is gone; the other client stays deduplicated.
        assert_eq!(
            store.record("z1", "c1", NOW + 1, unreachable()),
            vec![Condition::EnforcerUnreachable]
        );
        assert!(store.record("z1", "c2", NOW + 1, unreachable()).is_empty());
    }

    #[test]
    fn valid_report_replaces_the_previous_and_unreachable_is_taken_from_the_heartbeat() {
        let store = EnforcerReports::new();
        assert!(store.snapshot("z1", "c1").is_none());
        store.record("z1", "c1", NOW, delivered(base()));
        let mut second = base();
        second.report_time_ms = NOW + 1;
        second.state.as_mut().unwrap().list_version = 7;
        store.record("z1", "c1", NOW + 1, delivered(second));
        let s = store.snapshot("z1", "c1").unwrap();
        assert_eq!(s.report.unwrap().state.unwrap().list_version, 7);
        assert_eq!(s.received_ms, NOW + 1);
        assert!(!s.unreachable);
        // A heartbeat without report keeps the last report and records the flag.
        store.record("z1", "c1", NOW + 2, unreachable());
        let s = store.snapshot("z1", "c1").unwrap();
        assert!(s.report.is_some());
        assert_eq!(s.received_ms, NOW + 1);
        assert!(s.unreachable);
    }
}
