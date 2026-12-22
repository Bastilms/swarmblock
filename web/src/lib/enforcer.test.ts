import { describe, expect, it } from 'vitest';
import type { EnforcerReportView } from '../api/types';
import { caseKindLabel, counterRows, reportSummary } from './enforcer';

function report(patch: Partial<EnforcerReportView['state']> = {}, counters: Partial<EnforcerReportView['counters']> = {}): EnforcerReportView {
  const base = {
    immediate_blocked: 0, immediate_rejected_invalid: 0, immediate_rejected_protected: 0, immediate_rejected_limit: 0,
    would_block_total: 0, would_reject_total: 0, forwards_rejected: 0, discarded_entries: 0, receiver_evicted: 0,
    sync_errors: 0, peers_rejected: 0, would_block_current: 0, cut_entries: 0, rejected_entries: 0,
    rejected_wide_blocks: 0, evicted_set_entries: 0, set_entries: 0,
  };
  return {
    report_time_ms: 1, received_at_ms: 2,
    counters: { ...base, ...counters },
    state: { backend: 'nftables', dry_run_active: false, list_version: 1, fallback_active: false, list_expired: false, ...patch },
    cases: [],
  };
}

describe('enforcer report helpers', () => {
  it('summarizes the report in priority order', () => {
    expect(reportSummary(null, null)).toBe('kein Bericht');
    expect(reportSummary(report(), true)).toBe('Enforcer nicht erreichbar');
    expect(reportSummary(report({ list_expired: true }), false)).toBe('Liste abgelaufen oder Fallback');
    expect(reportSummary(report({ fallback_active: true }), false)).toBe('Liste abgelaufen oder Fallback');
    expect(reportSummary(report({ dry_run_active: true }), false)).toBe('Dry-Run aktiv');
    expect(reportSummary(report({}, { rejected_wide_blocks: 2 }), false)).toBe('Einträge abgelehnt');
    expect(reportSummary(report(), false)).toBe('OK');
  });

  it('lists every counter once, in display order', () => {
    const rows = counterRows(report({}, { immediate_blocked: 5 }).counters);
    expect(rows).toHaveLength(17);
    expect(rows[0]).toEqual({ key: 'immediate_blocked', label: 'Sofortsperren gesetzt', value: 5 });
    expect(new Set(rows.map((r) => r.key)).size).toBe(17);
  });

  it('labels every case kind', () => {
    const kinds = ['cut', 'rejected_budget', 'rejected_wide_limit', 'immediate_rejected_protected', 'immediate_rejected_limit', 'would_block'] as const;
    const labels = kinds.map(caseKindLabel);
    expect(new Set(labels).size).toBe(kinds.length);
    expect(labels.every((l) => l.length > 0)).toBe(true);
  });
});
