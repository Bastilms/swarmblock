export function fmtTime(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return '–';
  return new Date(ms).toLocaleString('de-DE');
}

export const TTL_UNITS = { s: 1, m: 60, h: 3600, d: 86400 } as const;
export type TtlUnit = keyof typeof TTL_UNITS;

/** Wert * Einheit in Sekunden; null bei ungueltiger Eingabe. */
export function ttlSecs(value: string, unit: TtlUnit): number | null {
  const n = Number(value);
  if (!Number.isInteger(n) || n <= 0) return null;
  return n * TTL_UNITS[unit];
}

/** datetime-local-Wert -> Unix-ms (null bei leer/ungueltig). */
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
