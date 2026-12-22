const DE = 'de-DE';

/** Date and time without seconds, for tables. */
export function fmtTime(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return '–';
  return new Date(ms).toLocaleString(DE, { dateStyle: 'short', timeStyle: 'short' });
}

/** Date and time with seconds (audit log, exact values in `title`). */
export function fmtTimeFull(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return '–';
  return new Date(ms).toLocaleString(DE, { dateStyle: 'medium', timeStyle: 'medium' });
}

export const fmtInt = (n: number): string => n.toLocaleString(DE);

/** Remaining time as text: "noch 45 min", "noch 7 h", "noch 3 d", or "abgelaufen". */
export function remainingLabel(expiresMs: number, now: number): string {
  const diff = expiresMs - now;
  if (diff <= 0) return 'abgelaufen';
  const minutes = Math.floor(diff / 60_000);
  if (minutes < 60) return `noch ${Math.max(1, minutes)} min`;
  const hours = Math.floor(diff / 3_600_000);
  if (hours < 48) return `noch ${hours} h`;
  return `noch ${Math.floor(hours / 24)} d`;
}

/** Share of the lifetime still left, clamped to 0..1. */
export function timeShare(createdMs: number, expiresMs: number, now: number): number {
  const total = expiresMs - createdMs;
  if (total <= 0 || expiresMs <= now) return 0;
  return Math.min(1, Math.max(0, (expiresMs - now) / total));
}

export const TTL_UNITS = { s: 1, m: 60, h: 3600, d: 86400 } as const;
export type TtlUnit = keyof typeof TTL_UNITS;

/** Value * unit in seconds; null for invalid input. */
export function ttlSecs(value: string, unit: TtlUnit): number | null {
  const n = Number(value);
  if (!Number.isInteger(n) || n <= 0) return null;
  return n * TTL_UNITS[unit];
}

/** datetime-local value -> Unix ms (null if empty/invalid). */
export function localToMs(v: string): number | null {
  if (!v) return null;
  const t = new Date(v).getTime();
  return Number.isNaN(t) ? null : t;
}

export function splitLines(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** German label of an API status; the API value itself is unchanged. */
export const STATUS_LABEL: Record<string, string> = { active: 'aktiv', pending: 'wartend', suspended: 'gesperrt', removed: 'entfernt' };
