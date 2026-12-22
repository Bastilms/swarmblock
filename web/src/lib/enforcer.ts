import type { EnforcerCaseView, EnforcerCountersView, EnforcerReportView } from '../api/types';

/** German label of a case kind. */
export function caseKindLabel(kind: EnforcerCaseView['kind']): string {
  switch (kind) {
    case 'cut':
      return 'Ausgeschnitten';
    case 'rejected_budget':
      return 'Abgelehnt (Teilbudget)';
    case 'rejected_wide_limit':
      return 'Abgelehnt (Limit breiter Blöcke)';
    case 'immediate_rejected_protected':
      return 'Sofortsperre abgelehnt (geschützt)';
    case 'immediate_rejected_limit':
      return 'Sofortsperre abgelehnt (Limit)';
    case 'would_block':
      return 'Dry-Run: würde sperren';
  }
}

/** German labels of the counters, in display order. */
export const COUNTER_LABELS: Record<keyof EnforcerCountersView, string> = {
  immediate_blocked: 'Sofortsperren gesetzt',
  immediate_rejected_invalid: 'Sofortsperren ungültig',
  immediate_rejected_protected: 'Sofortsperren abgelehnt (geschützt)',
  immediate_rejected_limit: 'Sofortsperren abgelehnt (Limit)',
  would_block_total: 'Dry-Run: würde sperren (gesamt)',
  would_reject_total: 'Dry-Run: würde ablehnen (gesamt)',
  forwards_rejected: 'Nachrichten abgelehnt',
  discarded_entries: 'Einträge verworfen',
  receiver_evicted: 'Einträge verdrängt (Empfänger)',
  sync_errors: 'Abgleichfehler',
  peers_rejected: 'Peers abgelehnt',
  would_block_current: 'Dry-Run: aktuell würde sperren',
  cut_entries: 'Aktuell ausgeschnitten',
  rejected_entries: 'Aktuell abgelehnt (Teilbudget)',
  rejected_wide_blocks: 'Aktuell abgelehnt (Limit breiter Blöcke)',
  evicted_set_entries: 'Aktuell verdrängt (Set-Limit)',
  set_entries: 'Einträge im Set',
};

/** Counter rows in display order: label and value. */
export function counterRows(counters: EnforcerCountersView): { key: keyof EnforcerCountersView; label: string; value: number }[] {
  return (Object.keys(COUNTER_LABELS) as (keyof EnforcerCountersView)[]).map((key) => ({
    key,
    label: COUNTER_LABELS[key],
    value: counters[key],
  }));
}

/** Short summary of a report for the client table. */
export function reportSummary(report: EnforcerReportView | null, unreachable: boolean | null): string {
  if (unreachable === true) return 'Enforcer nicht erreichbar';
  if (!report) return 'kein Bericht';
  if (report.state.list_expired || report.state.fallback_active) return 'Liste abgelaufen oder Fallback';
  if (report.state.dry_run_active) return 'Dry-Run aktiv';
  if (report.counters.rejected_entries + report.counters.rejected_wide_blocks > 0) return 'Einträge abgelehnt';
  return 'OK';
}
