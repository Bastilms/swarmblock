import type { AdjustCounts } from '../api/types';

/** Warning for a change that is stored but left blocks the master retries; null when all were adjusted. */
export function adjustWarning(c: AdjustCounts | void | null | undefined): string | null {
  if (!c || c.failed === 0) return null;
  return `Gespeichert. ${c.failed} Sperren konnten noch nicht angepasst werden, der Master versucht es erneut`;
}
