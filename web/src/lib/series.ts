import type { SeriesRow, SeriesView } from '../api/types';
import { fmtInt, fmtTime } from './format';

export type Range = SeriesView['range'];
export const RANGES: Range[] = ['24h', '7d', '30d'];
export const RANGE_LABEL: Record<Range, string> = { '24h': '24 h', '7d': '7 Tage', '30d': '30 Tage' };

export function parseRange(v: string | null): Range {
  return RANGES.includes(v as Range) ? (v as Range) : '24h';
}

/** Number of buckets of a response. */
export function bucketCount(s: Pick<SeriesView, 'from_ms' | 'to_ms' | 'bucket_ms'>): number {
  return Math.max(0, Math.round((s.to_ms - s.from_ms) / s.bucket_ms));
}

/** Start of each bucket, from the response (buckets run from from_ms in steps of bucket_ms). */
export function bucketStarts(s: Pick<SeriesView, 'from_ms' | 'bucket_ms'>, count: number): number[] {
  return Array.from({ length: count }, (_, i) => s.from_ms + i * s.bucket_ms);
}

/**
 * Sum of one metric over all its rows (labels or zones), bucket by bucket. The sum adds the known
 * points only; a bucket is unknown (null) if no row knows it. No row for the metric counts as zero.
 */
export function sumPoints(rows: SeriesRow[], metric: string, count: number): (number | null)[] {
  const matching = rows.filter((r) => r.metric === metric);
  if (matching.length === 0) return Array.from({ length: count }, () => 0);
  return Array.from({ length: count }, (_, i) => {
    let sum: number | null = null;
    for (const row of matching) {
      const p = row.points[i];
      if (p !== null && p !== undefined) sum = (sum ?? 0) + p;
    }
    return sum;
  });
}

/** Points of one label of one metric. */
export function pointsOf(rows: SeriesRow[], metric: string, label: string, count: number): (number | null)[] {
  const row = rows.find((r) => r.metric === metric && r.label === label);
  return Array.from({ length: count }, (_, i) => row?.points[i] ?? null);
}

/** Labels of a metric with their totals over all buckets (unknown buckets are not counted), largest first. */
export function labelTotals(rows: SeriesRow[], metric: string): { label: string; total: number }[] {
  return rows
    .filter((r) => r.metric === metric)
    .map((r) => ({ label: r.label, total: r.points.reduce<number>((s, p) => s + (p ?? 0), 0) }))
    .sort((a, b) => b.total - a.total || a.label.localeCompare(b.label));
}

/**
 * Round step of the value axis: 1, 2 or 5 times a power of ten. Whole steps never go below 1
 * (counts are whole); decimal steps (`whole` false, e.g. trust 0 to 1) go below 1.
 */
export function niceStep(max: number, ticks = 4, whole = true): number {
  const raw = max / ticks;
  if (whole && raw <= 1) return 1;
  if (!(raw > 0)) return 0.25;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const f = raw / mag;
  const nice = f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10;
  return nice * mag;
}

/** Floating point noise removed from axis values: 0.1 + 0.2 is 0.3. */
const clean = (v: number) => Number(v.toPrecision(12));

/** Axis from 0 to a round maximum, with the tick values. Called only with known values. */
export function valueAxis(maxValue: number, whole = true): { max: number; ticks: number[] } {
  const step = niceStep(maxValue, 4, whole);
  const steps = Math.max(1, Math.ceil(maxValue / step - 1e-9));
  const ticks = Array.from({ length: steps + 1 }, (_, k) => clean(k * step));
  return { max: clean(steps * step), ticks };
}

const dayKey = (ms: number) => new Date(ms).toDateString();

/**
 * Indices of the buckets that get a label. 24 h: every n-th hour. 7 Tage: the first bucket of
 * each day. 30 Tage: every n-th day, so that the labels fit.
 */
export function axisLabelIndices(starts: number[], range: Range, maxLabels: number): number[] {
  if (range === '7d') return starts.flatMap((t, i) => (i === 0 || dayKey(t) !== dayKey(starts[i - 1]!) ? [i] : []));
  const step = Math.max(1, Math.ceil(starts.length / Math.max(1, maxLabels)));
  return starts.flatMap((_, i) => (i % step === 0 ? [i] : []));
}

/** Short time label: "14:00" for 24 h, "25.12." for 7 and 30 days. Local time. */
export function bucketLabel(ms: number, range: Range): string {
  if (range === '24h') return new Date(ms).toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit' });
  return new Date(ms).toLocaleDateString('de-DE', { day: '2-digit', month: '2-digit' });
}

/** Full label of a bucket for readouts: "25.12. 14:00 bis 15:00" (24 h) or "25.12. bis 26.12. 06:00" (7 and 30 days). */
export function bucketSpanLabel(startMs: number, bucketMs: number, range: Range): string {
  const end = startMs + bucketMs;
  if (range === '24h') {
    const d = new Date(startMs).toLocaleDateString('de-DE', { day: '2-digit', month: '2-digit' });
    return `${d} ${bucketLabel(startMs, range)} bis ${bucketLabel(end, range)}`;
  }
  const day = (ms: number) => new Date(ms).toLocaleDateString('de-DE', { day: '2-digit', month: '2-digit' });
  const hour = (ms: number) => new Date(ms).toLocaleTimeString('de-DE', { hour: '2-digit', minute: '2-digit' });
  return bucketMs < 86_400_000 ? `${day(startMs)} ${hour(startMs)} bis ${hour(end)}` : `${day(startMs)} bis ${day(end - 1)}`;
}

/** Value for text: German thousands separators and `decimals` digits, "unbekannt" for a gap. */
export function valueText(v: number | null | undefined, decimals = 0): string {
  if (v === null || v === undefined) return 'unbekannt';
  if (decimals === 0) return fmtInt(v);
  return v.toLocaleString('de-DE', { minimumFractionDigits: decimals, maximumFractionDigits: decimals });
}

/** Count for text: German thousands separators, "unbekannt" for a gap. */
export function countText(v: number | null | undefined): string {
  return valueText(v, 0);
}

/** Note when counting started inside the range; null if the whole range is recorded. */
export function sinceNote(sinceMs: number, fromMs: number): string | null {
  return sinceMs > fromMs ? `Aufzeichnung seit ${fmtTime(sinceMs)}` : null;
}

/** Total of the known values; null only if no value is known. */
export function total(points: (number | null)[]): number | null {
  let s: number | null = null;
  for (const p of points) if (p !== null) s = (s ?? 0) + p;
  return s;
}

/**
 * German labels of the reasons of swarmblock_signals_rejected_total (constants reject* in
 * internal/master/signals.go). Unknown reasons are shown as they come.
 */
export const REJECT_REASON_LABEL: Record<string, string> = {
  malformed: 'Nachricht fehlerhaft',
  window: 'Außerhalb des Zeitfensters',
  protected: 'Geschützt (Allowlist)',
  unknown_scenario: 'Szenario nicht bekannt',
  duplicate: 'Doppelt eingereicht',
  observation: 'Nicht gewertet',
  key_share: 'Schlüsselanteil erschöpft',
  seen_capacity: 'Kapazität erreicht',
};

export function reasonLabel(reason: string): string {
  return REJECT_REASON_LABEL[reason] ?? reason;
}
