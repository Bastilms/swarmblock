import type { SeriesClientTotal, StatsView } from '../api/types';

const HOUR_MS = 3_600_000;
const STEPS_H = [1, 2, 3, 6, 12, 24];

export interface TimelineRow {
  zone: string;
  target: string;
  score: number;
  expiresMs: number;
  /** Share of the shared scale that the line covers, 0..1. */
  share: number;
}

export interface Timeline {
  rows: TimelineRow[];
  ticks: { atMs: number; pct: number }[];
}

/**
 * Top targets of all zones, merged, sorted by expiry and limited. Entries that already expired
 * are dropped. The scale ends at the longest remaining entry shown.
 */
export function buildTimeline(zones: { zone: string; top_targets: StatsView['top_targets'] }[], now: number, limit = 12): Timeline {
  const live = zones
    .flatMap((z) => z.top_targets.map((t) => ({ zone: z.zone, target: t.target, score: t.score, expiresMs: t.expires_at_ms })))
    .filter((r) => r.expiresMs > now)
    .sort((a, b) => a.expiresMs - b.expiresMs || a.zone.localeCompare(b.zone) || a.target.localeCompare(b.target))
    .slice(0, limit);
  if (live.length === 0) return { rows: [], ticks: [] };
  const endMs = live[live.length - 1]!.expiresMs;
  const span = endMs - now;
  const pct = (at: number) => ((at - now) / span) * 100;
  // First full hour after now; the step is the smallest one that gives at most five labels.
  const firstTick = (Math.floor(now / HOUR_MS) + 1) * HOUR_MS;
  const step = STEPS_H.find((h) => Math.floor((endMs - firstTick) / (h * HOUR_MS)) < 5) ?? 24;
  const ticks: Timeline['ticks'] = [];
  // Ticks within the first tenth would sit on the "jetzt" label.
  for (let at = firstTick; at < endMs; at += step * HOUR_MS) if (pct(at) >= 10) ticks.push({ atMs: at, pct: pct(at) });
  return {
    rows: live.map((r) => ({ ...r, share: (r.expiresMs - now) / span })),
    ticks,
  };
}

/** Signals per scenario, summed over the zones and clients, largest first. */
export function aggregateSignals(zones: { signals: StatsView['signals'] }[]): { scenario: string; count: number }[] {
  const sums = new Map<string, number>();
  for (const z of zones) for (const s of z.signals) sums.set(s.scenario, (sums.get(s.scenario) ?? 0) + s.count);
  return [...sums.entries()]
    .map(([scenario, count]) => ({ scenario, count }))
    .sort((a, b) => b.count - a.count || a.scenario.localeCompare(b.scenario));
}

/** Clients of all zones by accepted signals, largest first; the first `limit` only. */
export function rankClients(zones: { zone: string; clients?: SeriesClientTotal[] }[], limit = 10): (SeriesClientTotal & { zone: string })[] {
  return zones
    .flatMap((z) => (z.clients ?? []).map((c) => ({ ...c, zone: z.zone })))
    .sort((a, b) => b.accepted - a.accepted || b.rejected - a.rejected || a.zone.localeCompare(b.zone) || a.client_id.localeCompare(b.client_id))
    .slice(0, limit);
}
