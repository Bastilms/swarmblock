import { describe, expect, it } from 'vitest';
import type { EnforcerReportView } from '../api/types';
import { caseKindLabel, COUNTER_LABELS, counterRows, reportSummary } from './enforcer';

function report(patch: Partial<EnforcerReportView> = {}, counters: Record<string, number> = {}): EnforcerReportView {
  return {
    time_ms: 1,
    received_at_ms: 2,
    backend: 'nftables',
    dry_run: false,
    list_version: 1,
    counters,
    ...patch,
  };
}

describe('enforcer report helpers', () => {
  it('summarizes the report in priority order', () => {
    expect(reportSummary(null, null)).toBe('kein Bericht');
    expect(reportSummary(report(), true)).toBe('Enforcer nicht erreichbar');
    expect(reportSummary(report({ list_expired: true }), false)).toBe('Liste abgelaufen oder Fallback');
    expect(reportSummary(report({ fallback: true }), false)).toBe('Liste abgelaufen oder Fallback');
    expect(reportSummary(report({ dry_run: true }), false)).toBe('Dry-Run aktiv');
    expect(reportSummary(report({}, { rejected_wide_blocks: 2 }), false)).toBe('Einträge abgelehnt');
    expect(reportSummary(report(), false)).toBe('OK');
  });

  it('lists every counter once, in display order, and counts a missing counter as 0', () => {
    const rows = counterRows({ immediate_blocked: 5 });
    expect(rows).toHaveLength(Object.keys(COUNTER_LABELS).length);
    expect(rows[0]).toEqual({ key: 'immediate_blocked', label: 'Sofortsperren gesetzt', value: 5 });
    expect(rows.find((r) => r.key === 'set_entries')?.value).toBe(0);
    expect(new Set(rows.map((r) => r.key)).size).toBe(rows.length);
  });

  it('labels every case kind and shows unknown kinds as they come', () => {
    const kinds = ['cut', 'rejected_budget', 'rejected_wide_limit', 'immediate_rejected_protected', 'immediate_rejected_limit', 'would_block'];
    const labels = kinds.map(caseKindLabel);
    expect(new Set(labels).size).toBe(kinds.length);
    expect(labels.every((l) => l.length > 0)).toBe(true);
    expect(caseKindLabel('future_kind')).toBe('future_kind');
  });
});
