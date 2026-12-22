//! Conversion of the enforcer status into the report that the daemon attaches to each
//! heartbeat. Only operator-relevant counters and state are sent (ADR-0013: data minimization).

use swarmblock_proto::v1::{
    CaseKind as PbCaseKind, DryRunSource as PbDryRunSource, EnforcerCase, EnforcerCounters,
    EnforcerReport, EnforcerState, IpPrefix,
};

use crate::ipc::{CaseInfo, CaseKind, Counters, DryRunSourceKind, ListState, StatusInfo};

/// Maximum number of cases in one report (the master rejects longer reports).
pub const MAX_REPORT_CASES: usize = 20;

/// Maps an enforcer case kind to the wire kind; `None` for unknown or unset kinds.
#[must_use]
pub fn wire_kind(kind: i32) -> Option<PbCaseKind> {
    Some(match CaseKind::try_from(kind).ok()? {
        CaseKind::Unspecified => return None,
        CaseKind::Cut => PbCaseKind::Cut,
        CaseKind::RejectedBudget => PbCaseKind::RejectedBudget,
        CaseKind::RejectedWideLimit => PbCaseKind::RejectedWideLimit,
        CaseKind::ImmediateRejectedProtected => PbCaseKind::ImmediateRejectedProtected,
        CaseKind::ImmediateRejectedLimit => PbCaseKind::ImmediateRejectedLimit,
        CaseKind::WouldBlock => PbCaseKind::WouldBlock,
    })
}

/// Maps an enforcer dry-run source to the wire value; `None` for unknown or unset values.
#[must_use]
pub fn wire_dry_run_source(source: i32) -> Option<PbDryRunSource> {
    Some(match DryRunSourceKind::try_from(source).ok()? {
        DryRunSourceKind::Unspecified => return None,
        DryRunSourceKind::Local => PbDryRunSource::Local,
        DryRunSourceKind::MasterGlobal => PbDryRunSource::MasterGlobal,
        DryRunSourceKind::Zone => PbDryRunSource::Zone,
        DryRunSourceKind::Target => PbDryRunSource::Target,
        DryRunSourceKind::AwaitingControl => PbDryRunSource::AwaitingControl,
    })
}

fn wire_case(c: &CaseInfo) -> Option<EnforcerCase> {
    Some(EnforcerCase {
        kind: wire_kind(c.kind)? as i32,
        target: Some(IpPrefix {
            addr: c.ip.clone(),
            prefix_len: c.prefix_len,
        }),
        decision_id: c.decision_id.clone(),
        time_ms: c.time_ms,
    })
}

fn wire_counters(c: &Counters) -> EnforcerCounters {
    EnforcerCounters {
        immediate_blocked: c.immediate_blocked,
        immediate_rejected_invalid: c.immediate_rejected_invalid,
        immediate_rejected_protected: c.immediate_rejected_protected,
        immediate_rejected_limit: c.immediate_rejected_limit,
        would_block_total: c.would_block_total,
        would_reject_total: c.would_reject_total,
        forwards_rejected: c.forwards_rejected,
        discarded_entries: c.discarded_entries,
        receiver_evicted: c.receiver_evicted,
        sync_errors: c.sync_errors,
        peers_rejected: c.peers_rejected,
        would_block_current: c.would_block_current,
        cut_entries: c.cut_entries,
        rejected_entries: c.rejected_entries,
        rejected_wide_blocks: c.rejected_wide_blocks,
        evicted_set_entries: c.evicted_set_entries,
        set_entries: c.set_entries,
    }
}

/// Builds the report from the enforcer status and counters at `now_ms` (client clock).
/// Cases of unknown kind are left out; at most [`MAX_REPORT_CASES`] cases are sent, the
/// most recent ones.
#[must_use]
pub fn report_from_status(status: &StatusInfo, counters: &Counters, now_ms: i64) -> EnforcerReport {
    let skip = status.recent_cases.len().saturating_sub(MAX_REPORT_CASES);
    let cases = status.recent_cases[skip..]
        .iter()
        .filter_map(wire_case)
        .collect();
    EnforcerReport {
        report_time_ms: now_ms,
        counters: Some(wire_counters(counters)),
        state: Some(EnforcerState {
            backend: status.backend.clone(),
            dry_run_active: status.dry_run_active,
            list_version: status.list_version,
            fallback_active: status.fallback_active,
            list_expired: status.list_state == ListState::Expired as i32,
            dry_run_sources: status
                .dry_run_sources
                .iter()
                .filter_map(|&s| wire_dry_run_source(s))
                .map(|s| s as i32)
                .collect(),
        }),
        cases,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::CaseKind;
    use std::net::Ipv4Addr;

    fn case(kind: CaseKind, last: u8) -> CaseInfo {
        CaseInfo {
            kind: kind as i32,
            ip: Ipv4Addr::new(192, 0, 2, last).octets().to_vec(),
            prefix_len: 32,
            decision_id: vec![1; 16],
            time_ms: i64::from(last),
        }
    }

    #[test]
    fn report_maps_state_counters_and_cases() {
        let status = StatusInfo {
            backend: "nftables".into(),
            dry_run_active: true,
            list_state: ListState::Expired as i32,
            list_version: 42,
            fallback_active: true,
            recent_cases: vec![case(CaseKind::Cut, 1), case(CaseKind::WouldBlock, 2)],
            ..Default::default()
        };
        let counters = Counters {
            immediate_blocked: 3,
            rejected_entries: 2,
            forwards_accepted: 99,
            ..Default::default()
        };
        let r = report_from_status(&status, &counters, 1_000);
        assert_eq!(r.report_time_ms, 1_000);
        let st = r.state.unwrap();
        assert_eq!(st.backend, "nftables");
        assert!(st.dry_run_active && st.fallback_active && st.list_expired);
        assert_eq!(st.list_version, 42);
        let c = r.counters.unwrap();
        assert_eq!(c.immediate_blocked, 3);
        assert_eq!(c.rejected_entries, 2);
        assert_eq!(r.cases.len(), 2);
        assert_eq!(r.cases[0].kind, PbCaseKind::Cut as i32);
        assert_eq!(r.cases[1].kind, PbCaseKind::WouldBlock as i32);
        assert_eq!(r.cases[1].time_ms, 2);
        assert_eq!(r.cases[1].target.as_ref().unwrap().prefix_len, 32);
    }

    #[test]
    fn report_maps_dry_run_sources_and_skips_unknown_values() {
        let status = StatusInfo {
            dry_run_active: true,
            dry_run_sources: vec![
                DryRunSourceKind::AwaitingControl as i32,
                DryRunSourceKind::Zone as i32,
                DryRunSourceKind::Unspecified as i32,
                99,
            ],
            ..Default::default()
        };
        let r = report_from_status(&status, &Counters::default(), 1);
        assert_eq!(
            r.state.unwrap().dry_run_sources,
            vec![
                PbDryRunSource::AwaitingControl as i32,
                PbDryRunSource::Zone as i32
            ]
        );
    }

    #[test]
    fn report_caps_cases_and_skips_unknown_kinds() {
        let mut cases: Vec<CaseInfo> = (0..25).map(|i| case(CaseKind::Cut, i)).collect();
        cases.push(CaseInfo {
            kind: 999,
            ..case(CaseKind::Cut, 99)
        });
        let status = StatusInfo {
            recent_cases: cases,
            ..Default::default()
        };
        let r = report_from_status(&status, &Counters::default(), 1);
        // 26 cases: the 6 oldest are skipped, the unknown kind among the last 20 is left out.
        assert_eq!(r.cases.len(), MAX_REPORT_CASES - 1);
        assert_eq!(r.cases[0].time_ms, 6);
    }
}
